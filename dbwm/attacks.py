# -*- coding: utf-8 -*-
"""攻击模型。

按"攻击者可做什么"分为三类，与赛题要求一一对应：

============  ================================================  ==================
攻击类型       具体手段                                           攻击者能力假设
============  ================================================  ==================
插入           批量新增记录（随机生成 / 模仿现有分布）              无需密钥
删除           随机按比例删除；只保留部分数据（子集泄露）            无需密钥
修改           均匀重写、微扰、取整、残差翻转（针对性攻击）          后者假设算法公开
其它           行重排、增列、删列、组合攻击                        无需密钥
============  ================================================  ==================

所有攻击都在数据库**副本**上进行，源库不被污染。
"""

from __future__ import annotations

import math
import random
from dataclasses import asdict, dataclass
from typing import Optional

from .qim import SCHEME_QIM, units_from_value, value_from_units
from .schema import ColumnInfo, ColumnSpec, copy_database, open_database

__all__ = ["AttackSpec", "apply_attack", "ATTACK_LIBRARY", "build_catalog"]


@dataclass
class AttackSpec:
    """一条攻击配置。

    kind 决定走哪个 _attack_* 处理函数；rate 为比例（相对行数或改动行比例）；
    mode 只在 kind="modify" 时使用（uniform/small/round/residue）。
    name 用于临时文件名与稳定实验键，label 用于报告展示。
    """

    kind: str                  # none/insert/delete/keep/modify/reorder/drop_column/add_column/combined
    rate: float = 0.0
    mode: str = "uniform"      # uniform / small / round / residue（仅 modify）
    name: str = ""
    label: str = ""

    def key(self) -> str:
        """生成结果表中的稳定攻击键，例如 modify:round:0.5。"""
        if self.kind == "modify":
            return f"modify:{self.mode}:{self.rate:g}"
        if self.kind in ("none", "reorder", "drop_column", "add_column"):
            return self.kind
        return f"{self.kind}:{self.rate:g}"

    def to_dict(self) -> dict:
        """保存攻击配置（用于记录到 benchmark 结果或页面历史）。"""
        return asdict(self)


def _rng(seed: int) -> random.Random:
    """每个攻击动作使用独立的普通 PRNG；固定 seed 可复现抽样结果。"""
    return random.Random(seed)


# ---------------------------------------------------------------------------
# 辅助
# ---------------------------------------------------------------------------
def _all_keys(db, table: str, key_column: str) -> list:
    """取出当前表的全部主键值，用于删除/保留子集等操作。"""
    return [r[0] for r in db.fetch_all(f"SELECT {db.q(key_column)} FROM {db.q(table)}")]


def _profile(db, table: str, cols: list[ColumnInfo]) -> dict:
    """统计列分布，供插入攻击模仿真实数据。"""
    prof = {}
    for c in cols:
        if c.numeric:
            st = db.column_stats(table, c.name)
            mn, mx = st.get("min"), st.get("max")
            if mn is None or mx is None:
                prof[c.name] = (c.affinity, 0.0, 1.0)
            else:
                prof[c.name] = (c.affinity, float(mn), float(mx))
        else:
            samples = [v for v in db.sample_values(table, c.name, 40) if v is not None]
            prof[c.name] = ("TEXT", samples or [""], None)
    return prof


def _gen_value(prof_entry, rng: random.Random):
    """按 _profile() 得到的分布生成一个值，用于插入新记录。"""
    kind = prof_entry[0]
    if kind == "INTEGER":
        _k, mn, mx = prof_entry
        return rng.randint(int(math.floor(mn)), int(math.ceil(mx)))
    if kind == "REAL":
        _k, mn, mx = prof_entry
        return round(rng.uniform(mn, mx), 2)
    _k, samples, _ = prof_entry
    return rng.choice(samples)


# ---------------------------------------------------------------------------
# 插入
# ---------------------------------------------------------------------------
def _attack_insert(db, table, cols, key_column, rate, seed, progress=None) -> dict:
    """插入 round(rate*n) 条新行；值从现有列的范围内随机生成。"""
    n = db.count(table)
    k = max(1, int(round(rate * n)))
    rng = _rng(seed)
    prof = _profile(db, table, cols)
    # 追加而不是插入到中间：新主键取当前最大值+1（文本主键时用 X 前缀）。
    row = db.fetch_one(f"SELECT MAX({db.q(key_column)}) FROM {db.q(table)}")
    try:
        next_key = int(row[0]) + 1 if row and row[0] is not None else 1
    except (TypeError, ValueError):
        next_key = 1

    columns = [c.name for c in cols]
    key_info = next((c for c in cols if c.name == key_column), None)
    key_is_int = key_info is not None and key_info.affinity == "INTEGER"

    if progress:
        progress("插入记录", 0, k)
    rows = []
    for i in range(k):
        if progress and (i + 1) % 2000 == 0:
            progress("插入记录", i + 1, k)
        values = []
        for c in cols:
            if c.name == key_column:
                # 整型主键逐一递增；文本主键给出唯一的新标识。
                values.append(next_key + i if key_is_int else f"X{next_key + i:09d}")
            else:
                values.append(_gen_value(prof[c.name], rng))
        rows.append(tuple(values))
    db.insert_many(table, columns, rows)
    if progress:
        progress("插入记录", k, k)
    return {"inserted": k, "rows_after": n + k}


# ---------------------------------------------------------------------------
# 删除 / 子集
# ---------------------------------------------------------------------------
def _attack_delete(db, table, key_column, rate, seed, progress=None) -> dict:
    """随机删除 round(rate*n) 行；rate=0 时仍按实现至少要删 1 行。"""
    n = db.count(table)
    keys = _all_keys(db, table, key_column)
    k = max(1, min(len(keys), int(round(rate * n))))
    rng = _rng(seed)
    victims = rng.sample(keys, k) if 0 < k < len(keys) else list(keys)
    if progress:
        progress("删除记录", 0, 1)
    db.delete_keys(table, key_column, victims)
    if progress:
        progress("删除记录", 1, 1)
    return {"deleted": len(victims), "rows_after": n - len(victims)}


def _attack_keep(db, table, key_column, rate, seed, progress=None) -> dict:
    """只保留 round(rate*n) 行的随机子集，其余全部删除（子集泄露场景）。"""
    n = db.count(table)
    keys = _all_keys(db, table, key_column)
    keep_n = max(1, int(round(rate * n)))
    rng = _rng(seed)
    keep = set(rng.sample(keys, min(keep_n, len(keys))))
    victims = [k for k in keys if k not in keep]
    if progress:
        progress("保留部分数据", 0, 1)
    db.delete_keys(table, key_column, victims)
    if progress:
        progress("保留部分数据", 1, 1)
    return {"kept": len(keep), "rows_after": len(keep)}


# ---------------------------------------------------------------------------
# 修改
# ---------------------------------------------------------------------------
def _flip_residue(value: float, spec: ColumnSpec, scheme: str, dither: int = 0) -> Optional[float]:
    """把残差镜像到零点另一侧，等价于"翻转"该单元承载的比特。

    需要知道密钥派生的抖动相位 ``dither``，因此该攻击模拟"密钥泄露 / 内部人"
    的最坏情况，用于刻画方案的安全下界。
    """
    u = units_from_value(value, spec.quantum)
    U = max(1, int(spec.units))
    if scheme == SCHEME_QIM:
        u2 = u - dither
        q = int(math.floor(u2 / U + 0.5))
        residue = u2 - q * U
        target_u = q * U + dither + (-residue if residue != 0 else U // 4)
    else:
        target_u = u ^ 1
    new_value = value_from_units(target_u, spec.quantum, spec.decimals)
    return None if new_value == value else new_value


def _attack_modify(db, table, key_column, rate, mode, seed, specs, scheme, keys=None,
                   progress=None) -> dict:
    """按 rate 随机选行，并对每个受害者的**所有数值列**（不含主键）做修改。

    mode：
      uniform —— 从该列的 [min,max] 值域均匀生成新值；
      small   —— 在原值上乘 (1 ± 0.05%~0.2%) 的随机相对扰动；
      round   —— 实数列四舍五入到整数；整数列取整到 10 的倍数；
      residue —— 用密钥 d 做镜像残差，精确翻转该单元承载的 bit（需 keys）。

    residue 以外不需要密钥。返回 modified_cells 是实际写入的列级更新数。
    """
    cols = db.columns(table)
    numeric = [c for c in cols if c.numeric and c.name != key_column]
    if not numeric:
        return {"modified_rows": 0, "modified_cells": 0, "rows_after": db.count(table)}

    select_cols = [key_column] + [c.name for c in numeric]
    sql = "SELECT " + ", ".join(db.q(c) for c in select_cols) + f" FROM {db.q(table)}"
    rows = db.fetch_all(sql)
    n = len(rows)
    k = max(1, min(n, int(round(rate * n))))
    rng = _rng(seed)
    victims = set(rng.sample([r[0] for r in rows], k))

    # 预先读取每列值域，uniform 模式用它在全值域里独立均匀抽样。
    bounds: dict[str, tuple[float, float]] = {}
    for i, c in enumerate(numeric):
        vals = [r[i + 1] for r in rows if isinstance(r[i + 1], (int, float))]
        bounds[c.name] = (float(min(vals)), float(max(vals))) if vals else (0.0, 1.0)

    # 载体列名 → 规划参数（U/q/decimals），residue 模式据此计算格点残差。
    spec_by_name = {s.name: s for s in specs}
    updates = []
    if progress:
        progress("修改数值", 0, n)
    for idx, row in enumerate(rows, 1):
        if progress and idx % 500 == 0:
            progress("修改数值", idx, n)
        pk = row[0]
        if pk not in victims:
            continue
        for i, c in enumerate(numeric):
            raw = row[i + 1]
            if not isinstance(raw, (int, float)):
                continue
            # 逐列修改：同一受害行被选中的所有数值列都会改，而不只改载体列。
            v = float(raw)
            new_v: Optional[float]
            if mode == "residue":
                spec = spec_by_name.get(c.name)
                if spec is None or keys is None:
                    # 非载体列或没有口令时不执行 residue（无权计算该列的 d）。
                    continue
                dither = keys.cell_dither(str(pk), spec.name, spec.units)
                new_v = _flip_residue(v, spec, scheme, dither)
            elif mode == "round":
                # INTEGER 列在 schema 中本为 1 格点单位，取整到 10 的倍数以产生可见变化。
                new_v = float(round(v)) if c.affinity == "REAL" else float(int(round(v / 10.0)) * 10)
            elif mode == "small":
                rel = rng.uniform(0.0005, 0.002) * rng.choice((-1, 1))
                new_v = round(v * (1 + rel), 6)
            else:  # uniform
                lo, hi = bounds[c.name]
                new_v = round(rng.uniform(lo, hi), 2) if c.affinity == "REAL" else float(
                    rng.randint(int(lo), int(hi))
                )
            if new_v is None or new_v == v:
                continue
            if c.affinity == "INTEGER":
                new_v = int(round(new_v))
            updates.append((c.name, new_v, pk))
    if updates:
        db.update_many(table, key_column, updates)
    if progress:
        progress("修改数值", n, n)
    return {"modified_rows": len(victims), "modified_cells": len(updates), "rows_after": n}


# ---------------------------------------------------------------------------
# 其它
# ---------------------------------------------------------------------------
def _attack_reorder(db, table, seed) -> dict:
    """按数据库随机函数重排物理行序（SQLite 用 RANDOM()，MySQL 用 RAND()）。"""
    n = db.count(table)
    tmp = f"{table}__shuffled"
    rand = "RANDOM()" if db.dialect == "sqlite" else "RAND()"
    # CREATE TABLE ... AS SELECT 不保留原约束，只用于攻击/提取评测副本。
    db.execute(f"DROP TABLE IF EXISTS {db.q(tmp)}")
    db.execute(f"CREATE TABLE {db.q(tmp)} AS SELECT * FROM {db.q(table)} ORDER BY {rand}")
    db.execute(f"DROP TABLE {db.q(table)}")
    db.execute(f"ALTER TABLE {db.q(tmp)} RENAME TO {db.q(table)}")
    return {"reordered": n, "rows_after": n}


def _attack_drop_column(db, table, specs, seed) -> dict:
    """删除一个载体列；由 seed 选中 specs 中的某列（不是随机抽样）。"""
    if not specs:
        return {"dropped": None, "rows_after": db.count(table)}
    victim = specs[seed % len(specs)].name
    db.drop_column(table, victim)
    return {"dropped": victim, "rows_after": db.count(table)}


def _attack_add_column(db, table, key_column, seed) -> dict:
    """新增一个无关键 audit_metric，并用随机值填充，考察“多列”是否干扰读取。"""
    rng = _rng(seed)
    existing = {c.name for c in db.columns(table)}
    name = "audit_metric"
    i = 1
    while name in existing:
        name = f"audit_metric_{i}"
        i += 1
    db.add_column(table, name, "REAL")
    keys = _all_keys(db, table, key_column)
    updates = [(name, round(rng.uniform(0, 1000), 3), pk) for pk in keys]
    if updates:
        db.update_many(table, key_column, updates)
    return {"added": name, "rows_after": len(keys)}


# ---------------------------------------------------------------------------
# 统一入口
# ---------------------------------------------------------------------------
def apply_attack(
    src: str,
    dst: str,
    metadata: dict,
    spec: AttackSpec,
    *,
    seed: int = 1,
    keys=None,
    progress=None,
) -> dict:
    """在副本上执行攻击并返回攻击统计。

    ``keys`` 仅在 ``mode="residue"``（密钥泄露的定向攻击）时需要；
    其它攻击均不需要任何密钥。``progress`` 可选，签名为 ``progress(stage, done, total)``。
    """
    table = metadata["table"]
    key_column = metadata["key_column"]
    specs = [ColumnSpec.from_dict(d) for d in metadata["columns"]]
    scheme = metadata.get("scheme", SCHEME_QIM)

    if progress:
        progress("准备攻击副本", 0, 1)
    # 所有攻击都只改副本：调用者传入的源库文件不会被修改。
    copy_database(src, dst)
    db = open_database(dst)
    try:
        cols = db.columns(table)
        if progress:
            progress("执行攻击", 0, 1)
        # 每个分支返回攻击统计；统一在末尾补上 spec 描述，方便结果表追踪。
        if spec.kind == "none":
            info = {"rows_after": db.count(table)}
        elif spec.kind == "insert":
            info = _attack_insert(db, table, cols, key_column, spec.rate, seed, progress)
        elif spec.kind == "delete":
            info = _attack_delete(db, table, key_column, spec.rate, seed, progress)
        elif spec.kind == "keep":
            info = _attack_keep(db, table, key_column, spec.rate, seed, progress)
        elif spec.kind == "modify":
            info = _attack_modify(
                db, table, key_column, spec.rate, spec.mode, seed, specs, scheme, keys,
                progress,
            )
        elif spec.kind == "reorder":
            info = _attack_reorder(db, table, seed)
        elif spec.kind == "drop_column":
            info = _attack_drop_column(db, table, specs, seed)
        elif spec.kind == "add_column":
            info = _attack_add_column(db, table, key_column, seed)
        elif spec.kind == "combined":
            info = _attack_combined(
                db, table, cols, key_column, specs, scheme, spec.rate, seed, keys, progress
            )
        else:
            raise ValueError(f"未知攻击类型：{spec.kind}")
        info["attack"] = spec.to_dict()
        if progress:
            progress("完成", 1, 1)
        return info
    finally:
        db.close()


def _attack_combined(db, table, cols, key_column, specs, scheme, rate, seed, keys=None,
                     progress=None) -> dict:
    """插入 + 删除 + 修改 的组合攻击（同一副本上顺序执行）。"""
    ins = _attack_insert(db, table, cols, key_column, rate, seed + 11, progress)
    dele = _attack_delete(db, table, key_column, rate, seed + 22, progress)
    mod = _attack_modify(db, table, key_column, rate, "uniform", seed + 33, specs, scheme,
                         keys, progress)
    return {
        "inserted": ins["inserted"],
        "deleted": dele["deleted"],
        "modified_cells": mod["modified_cells"],
        "rows_after": db.count(table),
    }


# ---------------------------------------------------------------------------
# 标准攻击库
# ---------------------------------------------------------------------------
ATTACK_LIBRARY: list[AttackSpec] = [
    AttackSpec("none", 0.0, name="baseline", label="无攻击"),
    # 插入
    AttackSpec("insert", 0.30, name="ins30", label="插入 30%"),
    AttackSpec("insert", 1.00, name="ins100", label="插入 100%"),
    AttackSpec("insert", 3.00, name="ins300", label="插入 300%"),
    # 删除
    AttackSpec("delete", 0.30, name="del30", label="删除 30%"),
    AttackSpec("delete", 0.50, name="del50", label="删除 50%"),
    AttackSpec("delete", 0.70, name="del70", label="删除 70%"),
    AttackSpec("delete", 0.90, name="del90", label="删除 90%"),
    # 修改
    AttackSpec("modify", 0.30, "uniform", name="mod_u30", label="重写数值 30%"),
    AttackSpec("modify", 0.60, "uniform", name="mod_u60", label="重写数值 60%"),
    AttackSpec("modify", 0.80, "uniform", name="mod_u80", label="重写数值 80%"),
    AttackSpec("modify", 0.90, "uniform", name="mod_u90", label="重写数值 90%"),
    AttackSpec("modify", 0.95, "uniform", name="mod_u95", label="重写数值 95%"),
    AttackSpec("modify", 1.00, "uniform", name="mod_u100", label="重写数值 100%"),
    AttackSpec("modify", 0.30, "small", name="mod_s30", label="微小扰动 30%"),
    AttackSpec("modify", 0.50, "small", name="mod_s50", label="微小扰动 50%"),
    AttackSpec("modify", 0.70, "small", name="mod_s70", label="微小扰动 70%"),
    AttackSpec("modify", 0.30, "round", name="mod_r30", label="取整 30%"),
    AttackSpec("modify", 0.50, "round", name="mod_r50", label="取整 50%"),
    # 组合
    AttackSpec("combined", 0.20, name="comb20", label="组合攻击 20%"),
    AttackSpec("combined", 0.30, name="comb30", label="组合攻击 30%"),
    # 结构 / 无关操作
    AttackSpec("reorder", 0.0, name="reorder", label="行顺序重排"),
    AttackSpec("add_column", 0.0, name="addcol", label="新增无关列"),
    AttackSpec("drop_column", 0.0, name="dropcol", label="删除 1 个载体列"),
    # 子集泄露
    AttackSpec("keep", 0.30, name="keep30", label="仅保留 30% 数据"),
    AttackSpec("keep", 0.10, name="keep10", label="仅保留 10% 数据"),
    AttackSpec("keep", 0.05, name="keep05", label="仅保留 5% 数据"),
    AttackSpec("keep", 0.02, name="keep02", label="仅保留 2% 数据"),
]

#: 密钥泄露后的定向攻击（最坏情况分析用，不属于常规评测）
KEY_AWARE_ATTACKS: list[AttackSpec] = [
    AttackSpec("modify", 0.20, "residue", name="x20", label="定向翻转 20%"),
    AttackSpec("modify", 0.40, "residue", name="x40", label="定向翻转 40%"),
    AttackSpec("modify", 0.60, "residue", name="x60", label="定向翻转 60%"),
]


def build_catalog(kinds: Optional[list[str]] = None) -> list[AttackSpec]:
    """按 kind 集合筛选 ATTACK_LIBRARY；kinds 为空时返回完整副本。"""
    if not kinds:
        return list(ATTACK_LIBRARY)
    wanted = set(kinds)
    return [a for a in ATTACK_LIBRARY if a.kind in wanted]
