# -*- coding: utf-8 -*-
"""批量实验框架。

包含六组实验：

1. **主实验**：20 000 行数据库 × 27 种攻击 × 2 种嵌入方案（DM-QIM / LSB），
   每种配置重复 T 次，统计提取率、检测成功率与置信区间；
2. **保真度实验**：逐列测量 MAE、最大误差、相对误差，并抽样误差分布；
3. **规模实验**：500 ~ 20 000 行，观察"冗余度随数据量变化"对鲁棒性的影响；
4. **重复度消融**：固定 r = 1,3,5,7,9,11,15，量化冗余与鲁棒性的关系；
5. **最坏情况实验**：假设密钥泄露，攻击者可定向翻转比特，刻画安全下界；
6. **误检实验**：错误口令 / 错误水印下重复提取，实测误检率并与理论值对照。

所有实验都在数据库副本上进行，可重复运行（固定随机种子）。
"""

from __future__ import annotations

import json
import math
import os
import random
import shutil
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable, Optional

from .attacks import ATTACK_LIBRARY, KEY_AWARE_ATTACKS, AttackSpec, apply_attack
from .crypto import KeySet, b64d, derive_master
from .dataset import build_demo_database
from .metrics import summarize, wilson_interval
from .qim import SCHEME_LSB, SCHEME_QIM
from .schema import ColumnSpec, open_database, plan_columns
from .watermark import EmbedConfig, embed_database, extract_database, load_metadata

__all__ = ["run_experiments", "summarize_main", "ExperimentReport"]

DEFAULT_MESSAGE = "DBWM-2026-DEMO-0001"
DEFAULT_PASS = "correct horse battery staple"


# ---------------------------------------------------------------------------
# 工具
# ---------------------------------------------------------------------------
def _now() -> str:
    """生成带时区的 ISO 时间戳，写入实验 meta。"""
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _explicit_columns(db_path: str, table: str, key_column: str, specs: list[ColumnSpec]) -> dict:
    """构造"只允许这些列"的显式配置，用于让 LSB 与 QIM 使用同一组载体列。"""
    db = open_database(db_path)
    try:
        cols = db.columns(table)
    finally:
        db.close()
    explicit = {c.name: {"enabled": False} for c in cols}
    for s in specs:
        explicit[s.name] = {"enabled": True, "delta": s.delta}
    return explicit


def _cleanup(path: str) -> None:
    """及时删除中间数据库，避免长时间实验占满磁盘。"""
    for p in (path, path + "-wal", path + "-shm"):
        try:
            os.remove(p)
        except OSError:
            pass


def measure_distortion(
    orig_db: str,
    wm_db: str,
    table: str,
    key_column: str,
    specs: list[ColumnSpec],
    sample_limit: int = 20000,
) -> dict:
    """独立测量嵌入前后的数值差异（不依赖嵌入器自身上报的统计）。

    逐主键对齐原库与水印库，只统计 specs 中载体列的数值。返回的
    ``error_sample`` 是 ``all_err`` 的前 sample_limit 项；每列都有 sample_limit
    行时它只覆盖第一列——当图注/直方图引用它时务必说明“非全列汇总”。
    """
    a = open_database(orig_db)
    b = open_database(wm_db)
    try:
        names = [s.name for s in specs]
        # 主键→原值行，用 PK 对齐；不依赖物理行号，因此可用于重排后的攻击副本比较。
        rows_a = {
            r[0]: r[1:]
            for r in a.fetch_all(
                "SELECT " + ", ".join(a.q(c) for c in [key_column] + names) + f" FROM {a.q(table)}"
            )
        }
        errors: dict[str, list[float]] = {n: [] for n in names}
        rel: dict[str, list[float]] = {n: [] for n in names}
        for row in b.fetch_all(
            "SELECT " + ", ".join(b.q(c) for c in [key_column] + names) + f" FROM {b.q(table)}"
        ):
            pk = row[0]
            base = rows_a.get(pk)
            if base is None:
                continue
            for i, name in enumerate(names):
                va, vb = base[i], row[i + 1]
                if va is None or vb is None:
                    continue
                try:
                    fa, fb = float(va), float(vb)
                except (TypeError, ValueError):
                    continue
                diff = abs(fb - fa)
                errors[name].append(diff)
                if abs(fa) > 1e-9:
                    rel[name].append(diff / abs(fa))
    finally:
        a.close()
        b.close()

    # 先按列求 MAE / 相对 MAE / 最大误差，再做全列等权汇总。
    per_column = {}
    all_err: list[float] = []
    all_rel: list[float] = []
    for name in names:
        errs = errors[name]
        all_err.extend(errs)
        all_rel.extend(rel[name])
        per_column[name] = {
            "n": len(errs),
            "mae": sum(errs) / len(errs) if errs else 0.0,
            "max": max(errs) if errs else 0.0,
            "changed_ratio": sum(1 for e in errs if e > 0) / len(errs) if errs else 0.0,
            "relative_mae": sum(rel[name]) / len(rel[name]) if rel[name] else 0.0,
        }
    return {
        "per_column": per_column,
        "overall": {
            "n": len(all_err),
            "mae": sum(all_err) / len(all_err) if all_err else 0.0,
            "max": max(all_err) if all_err else 0.0,
            "relative_mae": sum(all_rel) / len(all_rel) if all_rel else 0.0,
        },
        "error_sample": all_err[:sample_limit],
    }


# ---------------------------------------------------------------------------
# 实验主体
# ---------------------------------------------------------------------------
@dataclass
class ExperimentReport:
    """实验结果容器：``data`` 可序列化为 JSON 供报告/图表使用。"""

    data: dict

    def save(self, path: str) -> str:
        """写出 UTF-8 JSON；自动创建父目录并返回保存路径。"""
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.data, fh, ensure_ascii=False, indent=2)
        return path


def run_experiments(
    out_dir: str,
    *,
    trials: int = 8,
    rows: int = 20000,
    schemes: tuple[str, ...] = (SCHEME_QIM, SCHEME_LSB),
    watermark_bits: int = 128,
    message: str = DEFAULT_MESSAGE,
    passphrase: str = DEFAULT_PASS,
    seed: int = 20261203,
    protected: Iterable[str] = ("amount",),
    quick: bool = False,
    log=print,
) -> ExperimentReport:
    """执行全部实验并返回结果对象。

    六组实验：主攻击矩阵（各方案×攻击×trials轮）、独立保真度、规模扫描、
    重复度消融、密钥泄露定向攻击、误检（错误口令 + 错误期望水印）。
    中间数据库写入 out_dir/_work 并在清理后删除。``quick=True`` 时减少重复次数。
    """
    os.makedirs(out_dir, exist_ok=True)
    work = os.path.join(out_dir, "_work")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work, exist_ok=True)
    t_start = time.time()
    rng = random.Random(seed)
    protected = list(protected)

    data: dict = {
        "meta": {
            "generated_at": _now(),
            "trials": trials,
            "rows": rows,
            "watermark_bits": watermark_bits,
            "schemes": list(schemes),
            "seed": seed,
            "quick": quick,
        },
        "main": [],
        "fidelity": [],
        "size": [],
        "repetition": [],
        "key_aware": [],
        "fpr": {},
        "column_report": [],
    }

    def embed(path_in, path_out, scheme, **kwargs):
        """构造本轮共享的 EmbedConfig 并调用嵌入引擎（嵌套小工具，避免重复参数）。"""
        cfg = EmbedConfig(
            table="sales",
            protected=protected,
            scheme=scheme,
            watermark_bits=watermark_bits,
            **kwargs,
        )
        return embed_database(
            path_in, path_out, message=message, passphrase=passphrase, config=cfg
        )

    # ---------------- 实验 1 + 2：主实验与保真度 ----------------------------
    log(f"[1/6] 主实验：{trials} 轮 × {len(ATTACK_LIBRARY)} 种攻击 × {len(schemes)} 种方案")
    for trial in range(trials):
        t0 = time.time()
        demo = os.path.join(work, f"demo_{trial}.db")
        build_demo_database(demo, rows=rows, customers=max(200, rows // 4), seed=seed + trial)

        qim_specs: list[ColumnSpec] = []
        for scheme in schemes:
            wm_db = os.path.join(work, f"wm_{scheme}_{trial}.db")
            if scheme == SCHEME_LSB and qim_specs:
                # 公平对比关键：强制 LSB 使用与同轮 QIM 相同的载体列和显式 delta。
                meta = embed(demo, wm_db, scheme,
                             columns=_explicit_columns(demo, "sales", "id", qim_specs))
            else:
                meta = embed(demo, wm_db, scheme)
                if scheme == SCHEME_QIM:
                    # 记录本轮 QIM 的列规划，让随后构造的 LSB 沿用同一载体列集合。
                    qim_specs = [ColumnSpec.from_dict(d) for d in meta["columns"]]

            if scheme == SCHEME_QIM:
                dist = measure_distortion(demo, wm_db, "sales", "id", qim_specs)
                data["fidelity"].append(
                    {
                        "trial": trial,
                        "scheme": scheme,
                        "columns": [c.name for c in qim_specs],
                        "distortion": dist,
                        "stats": meta["stats"],
                        "codec": meta["codec"],
                        "watermark": meta["watermark"]["hex"],
                    }
                )
                if trial == 0:
                    data["column_report"] = meta["column_report"]

            # 攻击矩阵：每个攻击都从水印库重新复制，因此不同攻击间不会相互叠加。
            for spec in ATTACK_LIBRARY:
                att_db = os.path.join(work, f"att_{scheme}_{trial}_{spec.name}.db")
                info = apply_attack(wm_db, att_db, meta, spec, seed=seed + trial * 31)
                res = extract_database(att_db, meta, passphrase=passphrase)
                data["main"].append(
                    {
                        "trial": trial,
                        "scheme": scheme,
                        "attack": spec.to_dict(),
                        "attack_key": spec.key(),
                        "ber": res["ber"],
                        "extraction_rate": res["extraction_rate"],
                        "detected": bool(res["detected"]),
                        "p_value": res["p_value"],
                        "neg_log10_p": res["neg_log10_p"],
                        "chip_accuracy": res["chip_accuracy"],
                        "rows_scanned": res["rows_scanned"],
                        "rows_voted": res["rows_voted"],
                        "rows_after": info.get("rows_after", 0),
                        "avg_chip_votes": res["avg_chip_votes"],
                    }
                )
                _cleanup(att_db)
        log(f"    trial {trial + 1}/{trials} 完成，用时 {time.time() - t0:.1f}s")

    # ---------------- 实验 3：数据规模 --------------------------------------
    sizes = [500, 1000, 2000, 5000, 10000, 20000]
    size_attacks = [
        AttackSpec("modify", 0.50, "round", name="r50", label="取整 50%"),
        AttackSpec("modify", 0.50, "small", name="s50", label="微扰 50%"),
        AttackSpec("modify", 0.70, "uniform", name="u70", label="重写 70%"),
    ]
    log(f"[2/6] 规模实验：{sizes}")
    for size in sizes:
        for rep in range(3 if quick else 4):
            demo = os.path.join(work, f"demo_s{size}_{rep}.db")
            build_demo_database(demo, rows=size, customers=200, seed=seed + 100 + rep)
            for scheme in schemes:
                wm_db = os.path.join(work, f"wm_s{size}_{scheme}_{rep}.db")
                # 注意：旧规模实验在这里让 LSB 也走自动列规划，未强制同列；
                # 因而其中 QIM/LSB 的规模对比不是严格的单变量对照。公平复跑见
                # scripts/run_followup_qim_vs_lsb.py（固定同一组载体列）。
                meta = embed(demo, wm_db, scheme)
                if scheme == SCHEME_QIM:
                    specs = [ColumnSpec.from_dict(d) for d in meta["columns"]]
                for spec in size_attacks:
                    att_db = os.path.join(work, f"att_s{size}_{scheme}_{rep}_{spec.name}.db")
                    apply_attack(wm_db, att_db, meta, spec, seed=seed + rep * 7)
                    res = extract_database(att_db, meta, passphrase=passphrase)
                    data["size"].append(
                        {
                            "rows": size,
                            "scheme": scheme,
                            "repetition": meta["codec"]["repetition"],
                            "chips": meta["codec"]["chips"],
                            "rows_per_chip": meta["stats"]["rows_per_chip"],
                            "attack": spec.to_dict(),
                            "attack_key": spec.key(),
                            "ber": res["ber"],
                            "extraction_rate": res["extraction_rate"],
                            "detected": bool(res["detected"]),
                            "chip_accuracy": res["chip_accuracy"],
                        }
                    )
                    _cleanup(att_db)
                _cleanup(wm_db)
        log(f"    size={size} 完成")

    # ---------------- 实验 4：重复度消融 ------------------------------------
    reps = [1, 3, 5, 7, 9, 11, 15]
    rep_attacks = [
        AttackSpec("delete", 0.50, name="d50", label="删除 50%"),
        AttackSpec("modify", 0.80, "uniform", name="u80", label="重写 80%"),
        AttackSpec("insert", 2.00, name="i200", label="插入 200%"),
    ]
    log(f"[3/6] 重复度消融：{reps}")
    for rep in range(2 if quick else 3):
        demo = os.path.join(work, f"demo_rep_{rep}.db")
        build_demo_database(demo, rows=10000, customers=500, seed=seed + 200 + rep)
        for r in reps:
            wm_db = os.path.join(work, f"wm_rep_{r}_{rep}.db")
            # 重复度消融只跑 QIM；r 从 1 到 15，C=L×r 随 r 变化。
            meta = embed(demo, wm_db, SCHEME_QIM, repetition=r)
            for spec in rep_attacks:
                att_db = os.path.join(work, f"att_rep_{r}_{rep}_{spec.name}.db")
                apply_attack(wm_db, att_db, meta, spec, seed=seed + rep)
                res = extract_database(att_db, meta, passphrase=passphrase)
                data["repetition"].append(
                    {
                        "repetition": r,
                        "chips": meta["codec"]["chips"],
                        "rows_per_chip": meta["stats"]["rows_per_chip"],
                        "attack": spec.to_dict(),
                        "attack_key": spec.key(),
                        "ber": res["ber"],
                        "extraction_rate": res["extraction_rate"],
                        "detected": bool(res["detected"]),
                        "chip_accuracy": res["chip_accuracy"],
                    }
                )
                _cleanup(att_db)
            _cleanup(wm_db)
        log(f"    round {rep + 1} 完成")

    # ---------------- 实验 5：密钥泄露后的最坏情况 --------------------------
    log("[4/6] 最坏情况实验（密钥泄露）")
    demo = os.path.join(work, "demo_worst.db")
    build_demo_database(demo, rows=rows, customers=max(200, rows // 4), seed=seed + 7)
    wm_db = os.path.join(work, "wm_worst.db")
    meta = embed(demo, wm_db, SCHEME_QIM)
    # 最坏情况允许攻击者知道口令并重建 KeySet；普通攻击 keys=None。
    keys = KeySet(derive_master(passphrase, b64d(meta["kdf"]["salt"]), meta["kdf"]["iterations"]))
    for spec in KEY_AWARE_ATTACKS:
        att_db = os.path.join(work, f"att_worst_{spec.name}.db")
        info = apply_attack(wm_db, att_db, meta, spec, seed=seed, keys=keys)
        res = extract_database(att_db, meta, passphrase=passphrase)
        data["key_aware"].append(
            {
                "attack": spec.to_dict(),
                "ber": res["ber"],
                "extraction_rate": res["extraction_rate"],
                "detected": bool(res["detected"]),
                "chip_accuracy": res["chip_accuracy"],
                "modified_cells": info.get("modified_cells"),
            }
        )
        _cleanup(att_db)
    log(f"    {[(d['attack']['rate'], round(d['ber'], 3)) for d in data['key_aware']]}")

    # ---------------- 实验 6：误检 ------------------------------------------
    log("[5/6] 误检实验")
    false_hits = 0
    n_fp = 100
    p_values = []
    for i in range(n_fp):
        # 错口令：攻击者算出的所有映射都错，但 extraction 仍可能偶尔出现；统计检测次数。
        res = extract_database(wm_db, meta, passphrase=f"wrong-{i}-{rng.random():.8f}")
        false_hits += 1 if res["detected"] else 0
        p_values.append(res["p_value"])
    # 错误的"期望水印"（口令正确、水印不同）
    wrong_wm_hits = 0
    bits = [rng.randint(0, 1) for _ in range(watermark_bits)]
    for i in range(50):
        # 口令正确但期望水印换随机串：用于独立考察“错认成别的消息”的风险。
        res = extract_database(wm_db, meta, passphrase=passphrase, expected_bits=bits)
        wrong_wm_hits += 1 if res["detected"] else 0
    lo, hi = wilson_interval(false_hits, n_fp)
    data["fpr"] = {
        "wrong_key_trials": n_fp,
        "wrong_key_detections": false_hits,
        "wrong_key_rate": false_hits / n_fp,
        "wrong_key_ci": [lo, hi],
        "wrong_watermark_trials": 50,
        "wrong_watermark_detections": wrong_wm_hits,
        "min_p_value": min(p_values),
        "theoretical_single_trial": 2.0 ** (-watermark_bits),
        "tau": meta["params"]["tau"],
    }
    _cleanup(wm_db)

    data["meta"].update(
        {
            "elapsed_seconds": round(time.time() - t_start, 1),
            "table": "sales",
            "protected": protected,
            "attack_count": len(ATTACK_LIBRARY),
        }
    )
    log(f"[6/6] 全部完成，用时 {data['meta']['elapsed_seconds']}s")

    shutil.rmtree(work, ignore_errors=True)
    return ExperimentReport(data)


# ---------------------------------------------------------------------------
# 汇总
# ---------------------------------------------------------------------------
def summarize_main(data: dict) -> list[dict]:
    """把主实验原始记录聚合成"方案 × 攻击"的汇总表。"""
    groups: dict[tuple, list[dict]] = {}
    for rec in data["main"]:
        groups.setdefault((rec["scheme"], rec["attack_key"]), []).append(rec)

    out = []
    # 每组记录按方案+攻击聚合：均值、标准差、最坏 BER、检出率与 Wilson 区间。
    for (scheme, key), recs in groups.items():
        bers = [r["ber"] for r in recs]
        accs = [r["extraction_rate"] for r in recs]
        det = sum(1 for r in recs if r["detected"])
        n = len(recs)
        lo, hi = wilson_interval(det, n)
        out.append(
            {
                "scheme": scheme,
                "attack_key": key,
                "attack": recs[0]["attack"],
                "n": n,
                "ber_mean": sum(bers) / n,
                "ber_std": summarize(bers)["std"] or 0.0,
                "ber_max": max(bers),
                "extraction_mean": sum(accs) / n,
                "detect_rate": det / n,
                "detect_ci": [lo, hi],
                "neg_log10_p_mean": sum(r["neg_log10_p"] for r in recs) / n,
                "chip_accuracy_mean": sum(r["chip_accuracy"] for r in recs) / n,
            }
        )
    order = {a.name: i for i, a in enumerate(ATTACK_LIBRARY)}
    out.sort(key=lambda r: (r["scheme"], order.get(r["attack"].get("name", ""), 999)))
    return out
