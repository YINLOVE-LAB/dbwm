# -*- coding: utf-8 -*-
"""水印嵌入 / 提取引擎。

一次完整的嵌入流程
------------------
1. 读取表结构，按保真度预算规划载体列（``plan_columns``）；
2. 依据行数自适应选择重复度 r，得到分组数 C = L·r；
3. 由口令 + 随机盐派生主密钥，再派生 5 个用途分离子密钥；
4. 由版权消息散列出水印比特 W，经重复码 / 交织 / 白化得到 C 个 chip；
5. 逐行：HMAC(主键) → 分组 g，HMAC(主键) → 载体列，把 chip[g] 用 QIM 写入；
6. 统计失真、记录元数据。

提取是嵌入的逆过程，但**不需要原库**，也不需要知道未受攻击的行集合：
逐行按同样的 HMAC 重新计算分组与载体列，读出比特并投票，即可恢复水印。
这正是"主键驱动的伪随机分组"带来的同步鲁棒性。
"""

from __future__ import annotations

import json
import math
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Optional

from .codec import CodecParams, RepetitionCodec
from .crypto import (
    DEFAULT_ITERATIONS,
    KeySet,
    b64d,
    b64e,
    bits_from_hex,
    bits_to_hex,
    derive_master,
    new_salt,
    wm_bits_from_message,
    wm_commitment,
)
from .metrics import detection_stats
from .qim import SCHEME_LSB, SCHEME_QIM, decode_value, embed_value
from .schema import ColumnSpec, copy_database, open_database, plan_columns

__all__ = [
    "EmbedConfig",
    "choose_repetition",
    "embed_database",
    "extract_database",
    "load_metadata",
    "save_metadata",
    "META_FORMAT",
]

META_FORMAT = "DBWM-META"


# ---------------------------------------------------------------------------
# 配置
# ---------------------------------------------------------------------------
@dataclass
class EmbedConfig:
    """嵌入参数（不影响提取的参数也会写入元数据，便于审计）。"""

    table: str = "sales"
    key_column: Optional[str] = None
    scheme: str = SCHEME_QIM

    columns: Optional[dict] = None          # 显式列参数 {"price": {"delta": 2.0}}
    protected: list[str] = field(default_factory=list)
    budget: float = 0.001                  # 平均相对失真预算（0.1%）
    max_ratio: float = 0.02                # 单值最大相对失真上限（2%）

    watermark_bits: int = 64
    repetition: Optional[int] = None       # None 表示按行数自适应
    min_rows_per_chip: int = 20
    max_repetition: int = 15

    kdf_iterations: int = 100_000
    tau: float = 0.15                      # 检测判决阈值

    def to_dict(self) -> dict:
        """转为可写入 JSON 的字典（dataclass 字段全部原样保存）。"""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "EmbedConfig":
        """从元数据/配置 dict 恢复；忽略旧版本中不认识的字段。"""
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in (data or {}).items() if k in known})


def choose_repetition(
    n_rows: int,
    length: int,
    min_rows_per_chip: int = 20,
    max_repetition: int = 15,
) -> int:
    """按行数自适应选择重复度。

    目标是让平均每个 chip 积累约 ``min_rows_per_chip`` 张选票：

        r = clip( ⌊ n / (L · min_rows_per_chip) ⌋ , 1, max_repetition )

    并向下取奇，使"可纠正 ⌊(r-1)/2⌋ 个 chip 错误"的结论成立。
    实际每个 chip 的行数由主键 HMAC 取模决定，服从近似均匀的多项分布，并不保证相等；
    这里只控制平均值。行数越多，可用的冗余越充足，提取越稳健；行数不足时退化为 r=1。
    """
    if n_rows <= 0 or length <= 0:
        return 1
    r = n_rows // (length * max(1, min_rows_per_chip))
    r = max(1, min(int(max_repetition), int(r)))
    if r % 2 == 0:
        # 向下取奇：虽然软判决也能处理偶数 r，但奇数使硬判决多数表决不会打平。
        r -= 1
    return max(1, r)


def _iso_now() -> str:
    """带本地时区的 ISO-8601 时间戳，仅用于元数据审计。"""
    return datetime.now().astimezone().isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# 元数据读写
# ---------------------------------------------------------------------------
def save_metadata(path: str, metadata: dict) -> str:
    """把元数据写成 UTF-8 JSON（自动创建父目录），返回实际路径。

    元数据含版权消息原文和期望水印比特，但不含口令/主密钥/子密钥；
    文件本身不加密，应与水印库一起妥善保存。
    """
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(metadata, fh, ensure_ascii=False, indent=2)
    return path


def load_metadata(path: str) -> dict:
    """读取元数据并校验 magic 字段 ``format``，避免误读其他 JSON。"""
    with open(path, "r", encoding="utf-8") as fh:
        meta = json.load(fh)
    if meta.get("format") != META_FORMAT:
        raise ValueError(f"元数据格式不正确：{meta.get('format')}")
    return meta


def _keys_from_metadata(metadata: dict, passphrase: str) -> KeySet:
    """用元数据中的盐和 KDF 迭代次数 + 口令重建 KeySet（不读取任何密钥字段）。

    这保证元数据本身不足以完成提取：没有口令就算不出 k_group/k_attr/...
    和 k_dither，所有权杖映射都只是猜测。
    """
    kdf = metadata["kdf"]
    master = derive_master(passphrase, b64d(kdf["salt"]), int(kdf.get("iterations", DEFAULT_ITERATIONS)))
    return KeySet(master)


# ---------------------------------------------------------------------------
# 嵌入
# ---------------------------------------------------------------------------
def embed_database(
    src: str,
    dst: Optional[str] = None,
    *,
    message: str,
    passphrase: str,
    config: Optional[EmbedConfig] = None,
    meta_path: Optional[str] = None,
    progress=None,
) -> dict:
    """把水印嵌入数据库，返回元数据字典（同时写入 ``meta_path``）。

    ``progress`` 可选，回调签名为 ``progress(stage, done, total)``，用于汇报进度。
    """
    cfg = config or EmbedConfig()
    dst = dst or src
    in_place = os.path.abspath(dst) == os.path.abspath(src)
    if progress:
        progress("读取表结构并规划载体列", 0, 1)

    # ---- 1. 读取表并规划载体列 -------------------------------------------
    # 只读源库：规划之后马上关闭；真正写入的是 dst（若 in_place 则先按原路径）。
    db = open_database(src)
    try:
        if cfg.table not in db.tables():
            raise ValueError(f"表 {cfg.table} 不存在，现有表：{db.tables()}")
        cols = db.columns(cfg.table)
        key_column = cfg.key_column
        if not key_column:
            # 未显式指定时优先使用表声明的主键；兼容没有 PK 的演示表则退到首列。
            pks = [c.name for c in cols if c.pk]
            key_column = pks[0] if pks else cols[0].name
        if key_column not in {c.name for c in cols}:
            raise ValueError(f"主键列 {key_column} 不存在")

        n_rows = db.count(cfg.table)
        specs, report = plan_columns(
            db,
            cfg.table,
            key_column,
            scheme=cfg.scheme,
            explicit=cfg.columns,
            protected=cfg.protected,
            budget=cfg.budget,
            max_ratio=cfg.max_ratio,
        )
        # report 记录所有候选列（包括被排除的）与理由，写入元数据供审计。
        if progress:
            progress("规划载体列", 0, 1)
    finally:
        db.close()

    length = int(cfg.watermark_bits)
    repetition = int(cfg.repetition) if cfg.repetition else choose_repetition(
        n_rows, length, cfg.min_rows_per_chip, cfg.max_repetition
    )
    params = CodecParams(length=length, repetition=repetition)

    # 每次嵌入都使用新的随机盐：即使口令相同，不同数据库也得到不同密钥；
    # salt 会写入元数据（明文），口令本身不落盘。
    salt = new_salt()
    keys = KeySet(derive_master(passphrase, salt, cfg.kdf_iterations))
    codec = RepetitionCodec(params, keys)

    bits = wm_bits_from_message(message, length)
    # bits 是长度为 L 的原始水印 W；chips 已经是“复制 r 份 + 交织 + 白化”后的目标 bit。
    chips = codec.encode(bits)

    # ---- 2. 复制 -----------------------------------------------------------
    if not in_place:
        if progress:
            progress("复制数据库副本", 0, 1)
        copy_database(src, dst)

    # ---- 3. 逐行嵌入 -------------------------------------------------------
    db = open_database(dst)
    per_col = {
        # votes: 实际参与投票的行数（包括无需改动仍投出正确票的行）
        # changed/sum_abs: 真正数值有改动的统计；sum_val: 参与行原值 |v| 之和
        s.name: {"votes": 0, "changed": 0, "sum_abs": 0.0, "max_abs": 0.0, "sum_val": 0.0}
        for s in specs
    }
    updates: list[tuple[str, object, object]] = []
    voted = 0
    skipped_null = 0
    skipped_bounds = 0
    try:
        names = [s.name for s in specs]
        for idx, row in enumerate(db.iter_rows(cfg.table, names, key_column), 1):
            if progress and (idx % 500 == 0 or idx == n_rows):
                progress("嵌入水印", min(idx, n_rows), n_rows)
            pk = row.get(key_column)
            if pk is None:
                skipped_null += 1
                continue
            pk_s = str(pk)
            # 三把定位密钥：g 决定投给哪个 chip，spec 决定写哪一列，d 决定格点相位。
            g = keys.group_index(pk_s, codec.C)
            spec = specs[keys.attr_index(pk_s, len(specs))]
            raw = row.get(spec.name)
            if raw is None:
                skipped_null += 1
                continue
            try:
                value = float(raw)
            except (TypeError, ValueError):
                skipped_null += 1
                continue
            if not math.isfinite(value):
                skipped_null += 1
                continue

            # 注意：这里的 bit 是 chips[g]（已交织白化），不是原始 W 的某一位。
            new_value = embed_value(
                value,
                chips[g],
                cfg.scheme,
                spec.units,
                spec.quantum,
                spec.decimals,
                dither=keys.cell_dither(pk_s, spec.name, spec.units),
                min_value=spec.min_value,
                max_value=spec.max_value,
            )
            if new_value is None:
                # 值域越界或舍入后无法保持目标 bit：跳过本格，不写入错误比特。
                skipped_bounds += 1
                continue

            voted += 1
            stat = per_col[spec.name]
            stat["votes"] += 1
            stat["sum_val"] += abs(value)
            if new_value != value:
                # 只有真正改动才累计失真；未改动的行仍算一票，MAE 的分母不变。
                stat["changed"] += 1
                diff = abs(new_value - value)
                stat["sum_abs"] += diff
                stat["max_abs"] = max(stat["max_abs"], diff)
                stored = int(round(new_value)) if spec.is_integer else new_value
                updates.append((spec.name, stored, pk))

        if updates:
            if progress:
                progress("写回数据库", n_rows, n_rows)
            db.update_many(cfg.table, key_column, updates)
    finally:
        db.close()

    # ---- 4. 生成自报统计与元数据 -----------------------------------------
    # 这里的相对 MAE 以实际参与投票行的原值绝对值均值为分母；
    # benchmark.measure_distortion() 会从原库/水印库独立测另一套全库统计。
    total_abs = sum(s["sum_abs"] for s in per_col.values())
    total_changed = sum(s["changed"] for s in per_col.values())
    per_column = {}
    for name, s in per_col.items():
        votes = max(1, s["votes"])
        mean_val = s["sum_val"] / votes
        per_column[name] = {
            "votes": s["votes"],
            "changed": s["changed"],
            "changed_ratio": s["changed"] / votes,
            "mae": s["sum_abs"] / votes,
            "max_abs_error": s["max_abs"],
            "mean_value": mean_val,
            "relative_mae": (s["sum_abs"] / votes) / abs(mean_val) if mean_val else 0.0,
        }

    metadata = {
        "format": META_FORMAT,
        "version": "1.0",
        "created_at": _iso_now(),
        "dialect": "sqlite" if dst.endswith((".db", ".sqlite", ".sqlite3")) else "auto",
        "table": cfg.table,
        "key_column": key_column,
        "scheme": cfg.scheme,
        "dither": cfg.scheme == SCHEME_QIM,
        "columns": [s.to_dict() for s in specs],
        "column_report": report,
        "codec": params.to_dict(),
        "watermark": {
            "length": length,
            # hex 是期望比特本身（提取默认读它）；message 用于展示和可选重算。
            "hex": bits_to_hex(bits),
            "sha256": wm_commitment(bits),
            "message": message,
        },
        "kdf": {
            "algo": "pbkdf2-hmac-sha256",
            "iterations": cfg.kdf_iterations,
            "salt": b64e(salt),
        },
        "params": {
            "budget": cfg.budget,
            "max_ratio": cfg.max_ratio,
            "protected": cfg.protected,
            "min_rows_per_chip": cfg.min_rows_per_chip,
            "max_repetition": cfg.max_repetition,
            "repetition_auto": cfg.repetition is None,
            "tau": cfg.tau,
        },
        "stats": {
            "rows": n_rows,
            "voted_rows": voted,
            "changed_rows": total_changed,
            "skipped_null": skipped_null,
            "skipped_bounds": skipped_bounds,
            "embedding_coverage": voted / n_rows if n_rows else 0.0,
            "groups": codec.C,
            "rows_per_chip": voted / codec.C if codec.C else 0.0,
            "mae": total_abs / max(1, voted),
            "changed_ratio": total_changed / max(1, voted),
        },
        "distortion": {"per_column": per_column},
    }

    if meta_path is None:
        # 优先与 dst 同名前缀；不同扩展名按原项目约定附加 .wm.json。
        meta_path = (dst if dst.endswith((".db", ".sqlite", ".sqlite3")) else dst + ".db") + ".wm.json"
    save_metadata(meta_path, metadata)
    metadata["meta_path"] = meta_path
    if progress:
        progress("完成", 1, 1)
    return metadata


# ---------------------------------------------------------------------------
# 提取
# ---------------------------------------------------------------------------
def extract_database(
    db_path: str,
    metadata: dict,
    *,
    passphrase: str,
    expected_bits: Optional[list[int]] = None,
    progress=None,
) -> dict:
    """从数据库提取水印并给出统计判决。

    ``progress`` 可选，回调签名为 ``progress(stage, done, total)``。
    """
    keys = _keys_from_metadata(metadata, passphrase)
    params = CodecParams.from_dict(metadata["codec"])
    codec = RepetitionCodec(params, keys)

    specs = [ColumnSpec.from_dict(d) for d in metadata["columns"]]
    scheme = metadata.get("scheme", SCHEME_QIM)
    table = metadata["table"]
    key_column = metadata["key_column"]
    length = params.length

    if expected_bits is None:
        # 默认从元数据读取 W 的十六进制形式；若验证者另外提供消息，
        # CLI 可用 --message 重算 expected_bits（不改变这里的默认行为）。
        expected_bits = bits_from_hex(metadata["watermark"]["hex"], length)
    if len(expected_bits) != length:
        raise ValueError("期望水印长度与元数据不一致")

    votes0 = [0] * codec.C
    votes1 = [0] * codec.C
    # scanned/voted/missing_cells 是诊断计数：被删的列、NULL、非数值都会被跳过。
    scanned = 0
    voted = 0
    missing_cells = 0

    db = open_database(db_path)
    try:
        if table not in db.tables():
            raise ValueError(f"表 {table} 不存在，数据库可能已被破坏")
        actual = {c.name for c in db.columns(table)}
        present = [s for s in specs if s.name in actual]
        if not present:
            raise ValueError("所有载体列均已丢失，无法提取")
        total_rows = db.count(table)
        for idx, row in enumerate(
            db.iter_rows(table, [s.name for s in present], key_column), 1
        ):
            if progress and (idx % 500 == 0 or idx == total_rows):
                progress("提取水印", min(idx, total_rows), total_rows)
            scanned += 1
            pk = row.get(key_column)
            if pk is None:
                continue
            pk_s = str(pk)
            # 与嵌入完全同一套定位：主键不变则 g/列/d 都不变，即使行被重排。
            g = keys.group_index(pk_s, codec.C)
            spec = specs[keys.attr_index(pk_s, len(specs))]
            if spec.name not in row:
                missing_cells += 1
                continue
            raw = row[spec.name]
            if raw is None:
                missing_cells += 1
                continue
            try:
                value = float(raw)
            except (TypeError, ValueError):
                missing_cells += 1
                continue
            if not math.isfinite(value):
                missing_cells += 1
                continue
            bit = decode_value(
                value, scheme, spec.units, spec.quantum,
                keys.cell_dither(pk_s, spec.name, spec.units),
            )
            if bit:
                votes1[g] += 1
            else:
                votes0[g] += 1
            voted += 1
    finally:
        db.close()

    signals: list[float] = []
    chip_evidence = 0
    for g in range(codec.C):
        total = votes0[g] + votes1[g]
        if total == 0:
            # 空组没有证据，给 0 信号；不能硬判成 0 或 1，否则会引入虚假票。
            signals.append(0.0)
        else:
            chip_evidence += 1
            # 归一化到 [-1,1]：票数差越大信号越强；软判决保留置信度。
            signals.append((votes1[g] - votes0[g]) / total)

    bits, conf = codec.decode_soft(signals)

    correct = sum(1 for a, b in zip(bits, expected_bits) if a == b)
    stats = detection_stats(correct, length, tau=float(metadata.get("params", {}).get("tau", 0.15)))

    # 诊断：按多数票独立判每个 chip 的准确率；与最终软判决 bit 准确率区分。
    truth = codec.chip_truth(expected_bits)
    chip_ok = 0
    chip_total = 0
    for g in range(codec.C):
        total = votes0[g] + votes1[g]
        if total == 0:
            continue
        chip_total += 1
        decision = 1 if votes1[g] > votes0[g] else 0
        if decision == truth[g]:
            chip_ok += 1

    return {
        **stats,
        # 以下字段用于诊断/展示；detected、ber、p_value 来自 detection_stats()
        "rows_scanned": scanned,
        "rows_voted": voted,
        "missing_cells": missing_cells,
        "groups": codec.C,
        "chips_with_evidence": chip_evidence,
        "chip_accuracy": (chip_ok / chip_total) if chip_total else 0.0,
        "avg_chip_votes": (voted / codec.C) if codec.C else 0.0,
        "mean_bit_confidence": (sum(conf) / len(conf)) if conf else 0.0,
        "bits": bits,
        "expected": expected_bits,
        "signals": signals,
    }
