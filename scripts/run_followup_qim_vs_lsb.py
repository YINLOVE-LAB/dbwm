# -*- coding: utf-8 -*-
"""公平复跑 DM-QIM 与 LSB 的低冗余对比。

原 results/benchmark.json 的 size 实验里，LSB 走自动列规划，2000 行时会
比 QIM 多选 rating 列；这里固定同一组 QIM 规划出的载体列，重新用 20 个
新种子跑 2000/5000 行，并补一个 2000 行的取整比例扫描。
"""
from __future__ import annotations

import json
import os
import shutil
import statistics
import tempfile
import time
from datetime import datetime
from pathlib import Path

from dbwm.attacks import AttackSpec, apply_attack
from dbwm.benchmark import DEFAULT_MESSAGE, DEFAULT_PASS, _explicit_columns
from dbwm.dataset import build_demo_database
from dbwm.qim import SCHEME_LSB, SCHEME_QIM
from dbwm.schema import ColumnSpec
from dbwm.watermark import EmbedConfig, embed_database, extract_database

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "results" / "followup_qim_vs_lsb.json"
WORK = ROOT / "results" / "_followup_work"

TRIALS = 20
BASE_SEED = 20261222
ROWS = (2000, 5000)
MAIN_ATTACKS = [
    AttackSpec("modify", 0.50, "round", name="r50", label="取整 50%"),
    AttackSpec("modify", 0.50, "small", name="s50", label="微扰 50%"),
    AttackSpec("modify", 0.70, "uniform", name="u70", label="重写 70%"),
]
SWEEP_RATES = (0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9)


def embed(demo: str, wm_db: str, scheme: str, columns=None) -> dict:
    cfg = EmbedConfig(
        table="sales",
        protected=["amount"],
        scheme=scheme,
        watermark_bits=128,
        **({"columns": columns} if columns is not None else {}),
    )
    return embed_database(
        demo,
        wm_db,
        message=DEFAULT_MESSAGE,
        passphrase=DEFAULT_PASS,
        config=cfg,
    )


def main() -> None:
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    started = time.time()
    data = {
        "meta": {
            "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "trials": TRIALS,
            "base_seed": BASE_SEED,
            "watermark_bits": 128,
            "rows": list(ROWS),
            "schemes": [SCHEME_QIM, SCHEME_LSB],
            "message": DEFAULT_MESSAGE,
            "same_carrier_columns": True,
            "carrier_columns": ["distance", "freight", "price"],
            "note": "在每轮内，两种方案使用同一份源库、同一组 QIM 规划出的载体列、同一攻击种子；独立重复 20 轮。",
        },
        "main": [],
        "round_sweep_2000": [],
    }
    t0 = time.time()
    for trial in range(TRIALS):
        demo_seed = BASE_SEED + 100 + trial
        attack_seed = BASE_SEED + trial * 17
        for rows in ROWS:
            demo = str(WORK / f"demo_{rows}_{trial}.db")
            build_demo_database(demo, rows=rows, customers=200, seed=demo_seed)
            qim_meta = None
            for scheme in (SCHEME_QIM, SCHEME_LSB):
                wm_db = str(WORK / f"wm_{rows}_{scheme}_{trial}.db")
                columns = None
                if scheme == SCHEME_LSB:
                    specs = [ColumnSpec.from_dict(d) for d in qim_meta["columns"]]
                    columns = _explicit_columns(demo, "sales", "id", specs)
                meta = embed(demo, wm_db, scheme, columns)
                if scheme == SCHEME_QIM:
                    qim_meta = meta
                    meta_cols = [c["name"] for c in meta["columns"]]
                    meta_units = [c["units"] for c in meta["columns"]]
                    if meta_cols != data["meta"]["carrier_columns"]:
                        raise AssertionError(f"unexpected carrier columns: {meta_cols}")
                else:
                    if [c["name"] for c in meta["columns"]] != meta_cols:
                        raise AssertionError("QIM/LSB carrier columns differ")
                for spec in MAIN_ATTACKS:
                    att_db = str(WORK / f"att_{rows}_{scheme}_{trial}_{spec.name}.db")
                    apply_attack(wm_db, att_db, meta, spec, seed=attack_seed)
                    res = extract_database(att_db, meta, passphrase=DEFAULT_PASS)
                    data["main"].append(
                        {
                            "trial": trial,
                            "rows": rows,
                            "scheme": scheme,
                            "repetition": meta["codec"]["repetition"],
                            "chips": meta["codec"]["chips"],
                            "carrier_columns": meta_cols,
                            "carrier_units": meta_units,
                            "attack_key": spec.key(),
                            "attack_label": spec.label,
                            "ber": res["ber"],
                            "extraction_rate": res["extraction_rate"],
                            "detected": bool(res["detected"]),
                            "p_value": res["p_value"],
                        }
                    )
                    os.remove(att_db)
                if rows == 2000:
                    for j, rate in enumerate(SWEEP_RATES):
                        spec = AttackSpec(
                            "modify", rate, "round",
                            name=f"round{int(rate * 100)}", label=f"取整 {int(rate * 100)}%",
                        )
                        att_db = str(WORK / f"att_sweep_{scheme}_{trial}_{j}.db")
                        apply_attack(wm_db, att_db, meta, spec, seed=attack_seed + 100 + j)
                        res = extract_database(att_db, meta, passphrase=DEFAULT_PASS)
                        data["round_sweep_2000"].append(
                            {
                                "trial": trial,
                                "rows": 2000,
                                "scheme": scheme,
                                "rate": rate,
                                "attack_key": spec.key(),
                                "extraction_rate": res["extraction_rate"],
                                "detected": bool(res["detected"]),
                                "repetition": meta["codec"]["repetition"],
                                "chips": meta["codec"]["chips"],
                            }
                        )
                        os.remove(att_db)
                os.remove(wm_db)
            os.remove(demo)
        print(f"trial {trial + 1}/{TRIALS} complete, elapsed {time.time() - t0:.1f}s", flush=True)
    data["meta"]["elapsed_seconds"] = round(time.time() - started, 1)
    OUT.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"WROTE {OUT}", flush=True)

    # Short console summary.
    for rows in ROWS:
        print(f"\nrows={rows}")
        for spec in MAIN_ATTACKS:
            vals = {}
            det = {}
            for scheme in (SCHEME_QIM, SCHEME_LSB):
                rs = [r for r in data["main"] if r["rows"] == rows and r["scheme"] == scheme and r["attack_key"] == spec.key()]
                vals[scheme] = statistics.mean(r["extraction_rate"] for r in rs) * 100
                det[scheme] = sum(r["detected"] for r in rs)
            print(f"  {spec.label:8s} QIM={vals[SCHEME_QIM]:6.2f}% det={det[SCHEME_QIM]}/{TRIALS}  LSB={vals[SCHEME_LSB]:6.2f}% det={det[SCHEME_LSB]}/{TRIALS}")
    print("\nround sweep at 2000 rows:")
    for rate in SWEEP_RATES:
        vals = {}
        for scheme in (SCHEME_QIM, SCHEME_LSB):
            rs = [r for r in data["round_sweep_2000"] if r["scheme"] == scheme and r["rate"] == rate]
            vals[scheme] = statistics.mean(r["extraction_rate"] for r in rs) * 100
        print(f"  round {int(rate * 100):2d}%  QIM={vals[SCHEME_QIM]:6.2f}%  LSB={vals[SCHEME_LSB]:6.2f}%")


if __name__ == "__main__":
    main()
