# -*- coding: utf-8 -*-
"""数据库适配层与载体列规划。

设计目标：水印算法与具体数据库产品解耦。算法只依赖"关系表 + 主键 + 数值列"
这一抽象，因此同一套嵌入/提取代码可跑在 SQLite、MySQL、PostgreSQL 等任何
关系型数据库上。

适配层最小接口::

    tables() / columns(table) / count(table) / iter_rows(...)
    update_many(...) / insert_many(...) / delete_keys(...) / column_stats(...)
    sample_values(...) / add_column(...) / drop_column(...)

载体列规划（``plan_columns``）在"保真度预算"约束下自动挑选数值列，并分配
量化步长。未被选中的列会给出明确原因，便于审计与参数调优。

读代码时记住三个不变量：
  1. ``specs`` 返回前按列名排序，使映射不依赖数据库物理列序；
  2. 每列的 ``quantum``、``units(U)``、``decimals`` 各自独立；
  3. ``plan_columns`` 只规划、不改数据；数据改写由 watermark/attacks 完成。
"""

from __future__ import annotations

import math
import os
import shutil
import sqlite3
from dataclasses import asdict, dataclass
from typing import Any, Iterable, Iterator, Optional

__all__ = [
    "ColumnInfo",
    "ColumnSpec",
    "RelationalDatabase",
    "SQLiteDatabase",
    "MySQLDatabase",
    "open_database",
    "copy_database",
    "plan_columns",
    "INT_AFFINITY",
    "REAL_AFFINITY",
    "TEXT_AFFINITY",
]

INT_AFFINITY = "INTEGER"
REAL_AFFINITY = "REAL"
TEXT_AFFINITY = "TEXT"

#: QIM 每个符号可占用的格点数（必须为 4 的倍数，保证重建点为整格点）
UNIT_LADDER = [4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096]


# ---------------------------------------------------------------------------
# 列描述
# ---------------------------------------------------------------------------
@dataclass
class ColumnInfo:
    """数据库列的元信息（由适配器的 columns() 返回）。"""

    name: str
    decl_type: str
    affinity: str
    notnull: bool = False
    pk: bool = False

    @property
    def numeric(self) -> bool:
        """是否可按数值载体处理：仅 INTEGER / REAL 类型亲和性。"""
        return self.affinity in (INT_AFFINITY, REAL_AFFINITY)


@dataclass
class ColumnSpec:
    """一个被选作水印载体的列及其嵌入参数。

    ``quantum`` 是列的最小计量单位，``units`` 是一个水印符号占据的格点数，
    二者乘积即物理量化步长 Δ = units × quantum。
    """

    name: str
    affinity: str
    units: int = 256
    quantum: float = 0.01
    decimals: int = 2
    min_value: Optional[float] = None
    max_value: Optional[float] = None
    source: str = "auto"
    reason: str = ""

    @property
    def is_integer(self) -> bool:
        """整数列（决定写回时是否转换为 int）。"""
        return self.affinity == INT_AFFINITY

    @property
    def delta(self) -> float:
        """物理量化步长 Δ = U × q（元数据里也保存这一派生值）。"""
        return self.units * self.quantum

    def to_dict(self) -> dict:
        """序列化为元数据字典；额外附带 delta 便于人工阅读。"""
        d = asdict(self)
        d["delta"] = self.delta
        return d

    @classmethod
    def from_dict(cls, data: dict) -> "ColumnSpec":
        """从元数据恢复列参数；缺省字段使用 QIM 的默认参数。"""
        return cls(
            name=data["name"],
            affinity=data.get("affinity", REAL_AFFINITY),
            units=int(data.get("units", 256)),
            quantum=float(data.get("quantum", 0.01)),
            decimals=int(data.get("decimals", 2)),
            min_value=data.get("min_value"),
            max_value=data.get("max_value"),
            source=data.get("source", "auto"),
            reason=data.get("reason", ""),
        )


# ---------------------------------------------------------------------------
# 抽象基类
# ---------------------------------------------------------------------------
class RelationalDatabase:
    """关系型数据库抽象基类。

    约定：``iter_rows`` 只取传入的列，返回 dict；``update_many`` 接收
    ``(列名, 新值, 主键)`` 列表；``q`` 负责标识符转义；上下文管理器退出时关闭连接。
    所有写操作完成后应提交事务（由具体实现负责）。
    """

    placeholder = "?"
    quote_char = '"'
    dialect = "generic"

    def q(self, identifier: str) -> str:
        """安全引用表名/列名（双引号或反引号由方言决定）。"""
        qc = self.quote_char
        return qc + identifier.replace(qc, qc * 2) + qc

    # --- 元数据 -----------------------------------------------------------
    def tables(self) -> list[str]:
        """返回库内用户表名列表（由具体适配器实现）。"""
        raise NotImplementedError

    def columns(self, table: str) -> list[ColumnInfo]:
        """返回表的列元信息列表（ColumnInfo，含类型亲和性与 PK 标记）。"""
        raise NotImplementedError

    def count(self, table: str) -> int:
        """返回表的行数。"""
        raise NotImplementedError

    def column_stats(self, table: str, column: str) -> dict:
        """返回列统计：non_null/min/max/mean/mean_abs（mean_abs 供载体规划）。"""
        raise NotImplementedError

    def sample_values(self, table: str, column: str, limit: int = 400) -> list:
        """返回该列最多 limit 个非 NULL 值，用于小数位与分布推断。"""
        raise NotImplementedError

    def fetch_all(self, sql: str, params: Iterable = ()) -> list[tuple]:
        """执行 SELECT 并返回全部结果元组。"""
        raise NotImplementedError

    def fetch_one(self, sql: str, params: Iterable = ()) -> Optional[tuple]:
        """执行 SELECT 并返回首行，无结果返回 None。"""
        raise NotImplementedError

    # --- 数据 -------------------------------------------------------------
    def iter_rows(
        self, table: str, columns: list[str], key_column: str, batch: int = 5000
    ) -> Iterator[dict[str, Any]]:
        """按 key_column + columns 流式读取，逐行 yield dict；分批避免全表入内存。"""
        raise NotImplementedError

    def update_many(self, table: str, key_column: str, updates: list[tuple[str, Any, Any]]) -> int:
        """批量执行 (列名, 新值, 主键) 更新；具体实现返回更新条目数。"""
        raise NotImplementedError

    def insert_many(self, table: str, columns: list[str], rows: list[tuple]) -> int:
        """批量插入给定列的新行；具体实现返回插入行数。"""
        raise NotImplementedError

    def delete_keys(self, table: str, key_column: str, keys: list[Any]) -> int:
        """按主键列表删除行；具体实现返回受影响行数。"""
        raise NotImplementedError

    # --- DDL / 杂项 -------------------------------------------------------
    def execute(self, sql: str, params: Iterable = ()) -> None:
        """执行单条 SQL（DDL/DML）并提交。"""
        raise NotImplementedError

    def add_column(self, table: str, name: str, decl_type: str) -> None:
        """通过 ALTER TABLE 增加列（供 attacks 增列使用）。"""
        self.execute(f"ALTER TABLE {self.q(table)} ADD COLUMN {self.q(name)} {decl_type}")

    def drop_column(self, table: str, name: str) -> None:
        """通过 ALTER TABLE 删除列（删列攻击使用）。"""
        self.execute(f"ALTER TABLE {self.q(table)} DROP COLUMN {self.q(name)}")

    def rename_column(self, table: str, old: str, new: str) -> None:
        """通过 ALTER TABLE 重命名列。"""
        self.execute(f"ALTER TABLE {self.q(table)} RENAME COLUMN {self.q(old)} TO {self.q(new)}")

    def commit(self) -> None:
        """提交当前事务。"""
        raise NotImplementedError

    def close(self) -> None:
        """关闭数据库连接并释放资源。"""
        raise NotImplementedError

    def __enter__(self) -> "RelationalDatabase":
        """进入 with 上下文时返回自身。"""
        return self

    def __exit__(self, *exc) -> None:
        """退出 with 上下文时关闭连接。"""
        self.close()


# ---------------------------------------------------------------------------
# SQLite
# ---------------------------------------------------------------------------
class SQLiteDatabase(RelationalDatabase):
    """SQLite 适配器：基于标准库 sqlite3；默认演示和测试用此实现。"""

    placeholder = "?"
    quote_char = '"'
    dialect = "sqlite"

    def __init__(self, path: str) -> None:
        """打开 sqlite3 连接并设置 WAL/异步提交/内存临时表等本地实验 PRAGMA（生产环境需按耐久性要求调整）。"""
        self.path = path
        self.conn = sqlite3.connect(path)
        # WAL/异步提交/内存临时表是本地实验吞吐优化；生产环境应按事务耐久性要求调整。
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=OFF")
        self.conn.execute("PRAGMA temp_store=MEMORY")

    def tables(self) -> list[str]:
        """查询 sqlite_master 返回全部用户表（排除 sqlite_ 内部表）。"""
        cur = self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        )
        return [r[0] for r in cur.fetchall()]

    def columns(self, table: str) -> list[ColumnInfo]:
        """通过 PRAGMA table_info 读列，并按 SQLite 规则推断类型亲和性。"""
        cur = self.conn.execute(f"PRAGMA table_info({self.q(table)})")
        out = []
        for _cid, name, decl, notnull, _dflt, pk in cur.fetchall():
            out.append(
                ColumnInfo(
                    name=name,
                    decl_type=decl or "",
                    affinity=_sqlite_affinity(decl or ""),
                    notnull=bool(notnull),
                    pk=bool(pk),
                )
            )
        return out

    def count(self, table: str) -> int:
        """执行 SELECT COUNT(*) 返回表行数。"""
        cur = self.conn.execute(f"SELECT COUNT(*) FROM {self.q(table)}")
        return int(cur.fetchone()[0])

    def column_stats(self, table: str, column: str) -> dict:
        """读取非空数量、极值、均值和 mean_abs=AVG(ABS(col))（载体规划用）。"""
        sql = (
            f"SELECT COUNT({self.q(column)}), MIN({self.q(column)}), MAX({self.q(column)}), "
            f"AVG({self.q(column)}), AVG(ABS({self.q(column)})) FROM {self.q(table)}"
        )
        n, mn, mx, avg, avg_abs = self.conn.execute(sql).fetchone()
        return {"non_null": int(n or 0), "min": mn, "max": mx, "mean": avg, "mean_abs": avg_abs}

    def sample_values(self, table: str, column: str, limit: int = 400) -> list:
        """读取前 limit 个非 NULL 样本（不做排序，作为随机抽样近似）。"""
        sql = (
            f"SELECT {self.q(column)} FROM {self.q(table)} "
            f"WHERE {self.q(column)} IS NOT NULL LIMIT {int(limit)}"
        )
        return [r[0] for r in self.conn.execute(sql).fetchall()]

    def fetch_all(self, sql, params=()):
        """执行 SQL 并返回全部结果行。"""
        return self.conn.execute(sql, params).fetchall()

    def fetch_one(self, sql, params=()):
        """执行 SQL 并返回第一行。"""
        return self.conn.execute(sql, params).fetchone()

    def iter_rows(self, table, columns, key_column, batch=5000):
        """流式读取主键及指定列；每次 fetchmany(batch) 行，避免一次载入全表。"""
        cols = [key_column] + [c for c in columns if c != key_column]
        sql = "SELECT " + ", ".join(self.q(c) for c in cols) + f" FROM {self.q(table)}"
        cur = self.conn.execute(sql)
        names = [d[0] for d in cur.description]
        while True:
            rows = cur.fetchmany(batch)
            if not rows:
                break
            for row in rows:
                yield dict(zip(names, row))

    def update_many(self, table, key_column, updates):
        """批量更新 (col,value,key)：按列分组后 executemany，最后一次 commit。"""
        grouped: dict[str, list[tuple]] = {}
        for col, value, key in updates:
            grouped.setdefault(col, []).append((value, key))
        total = 0
        for col, pairs in grouped.items():
            sql = f"UPDATE {self.q(table)} SET {self.q(col)} = ? WHERE {self.q(key_column)} = ?"
            self.conn.executemany(sql, pairs)
            total += len(pairs)
        self.conn.commit()
        return total

    def insert_many(self, table, columns, rows):
        """按列清单以 executemany 批量插入，提交后返回插入行数。"""
        sql = (
            f"INSERT INTO {self.q(table)} ("
            + ", ".join(self.q(c) for c in columns)
            + ") VALUES ("
            + ", ".join("?" for _ in columns)
            + ")"
        )
        self.conn.executemany(sql, rows)
        self.conn.commit()
        return len(rows)

    def delete_keys(self, table, key_column, keys):
        """按主键列表分批删除，避免 SQLite 单条 SQL 参数个数过多。"""
        total = 0
        for i in range(0, len(keys), 500):
            chunk = keys[i : i + 500]
            marks = ", ".join("?" for _ in chunk)
            cur = self.conn.execute(
                f"DELETE FROM {self.q(table)} WHERE {self.q(key_column)} IN ({marks})", chunk
            )
            total += max(cur.rowcount or 0, 0)
        self.conn.commit()
        return total

    def execute(self, sql, params=()):
        """执行单条 SQL 并立即提交。"""
        self.conn.execute(sql, params)
        self.conn.commit()

    def commit(self):
        """提交当前 SQLite 事务。"""
        self.conn.commit()

    def close(self):
        """先提交未决事务，再关闭连接；用于 finally / with 退出。"""
        try:
            self.conn.commit()
        finally:
            self.conn.close()


def _sqlite_affinity(decl: str) -> str:
    """把 SQLite 声明类型映射为 INTEGER / REAL / TEXT / BLOB 类型亲和性。"""
    t = decl.upper()
    if "INT" in t:
        return INT_AFFINITY
    if any(k in t for k in ("REAL", "FLOA", "DOUB", "NUM", "DEC")):
        return REAL_AFFINITY
    if not t:
        return "BLOB"
    return TEXT_AFFINITY


# ---------------------------------------------------------------------------
# MySQL（可选，需安装 pymysql）
# ---------------------------------------------------------------------------
class MySQLDatabase(RelationalDatabase):
    """可选的 MySQL 适配器；需要 ``pymysql``，采用 %s 占位符与反引号引用。"""

    placeholder = "%s"
    quote_char = "`"
    dialect = "mysql"

    def __init__(self, host, user, password, database, port=3306) -> None:
        """延迟导入 pymysql 并建立连接；缺失依赖时给出明确错误。"""
        try:
            import pymysql  # type: ignore
        except ImportError as exc:  # pragma: no cover - 环境相关
            raise RuntimeError("连接 MySQL 需要 pymysql，请先执行 pip install pymysql") from exc
        self.conn = pymysql.connect(
            host=host, user=user, password=password, database=database,
            port=port, charset="utf8mb4", autocommit=False,
        )
        self.database = database

    def tables(self):
        """执行 SHOW TABLES 返回表名列表。"""
        with self.conn.cursor() as cur:
            cur.execute("SHOW TABLES")
            return [r[0] for r in cur.fetchall()]

    def columns(self, table):
        """SHOW COLUMNS 后将 MySQL 类型粗分为数值/文本亲和性，供规划使用。"""
        with self.conn.cursor() as cur:
            cur.execute(f"SHOW COLUMNS FROM {self.q(table)}")
            rows = cur.fetchall()
        out = []
        for name, decl, null, key, _default, extra in rows:
            t = str(decl).lower()
            if "int" in t or "year" in t:
                aff = INT_AFFINITY
            elif any(k in t for k in ("decimal", "float", "double", "numeric")):
                aff = REAL_AFFINITY
            else:
                aff = TEXT_AFFINITY
            out.append(
                ColumnInfo(
                    name=name, decl_type=str(decl), affinity=aff,
                    notnull=(null == "NO"), pk=(key == "PRI" or "auto_increment" in extra),
                )
            )
        return out

    def count(self, table):
        """查询并返回表行数。"""
        with self.conn.cursor() as cur:
            cur.execute(f"SELECT COUNT(*) FROM {self.q(table)}")
            return int(cur.fetchone()[0])

    def column_stats(self, table, column):
        """与 SQLite 版本同语义：统计 non_null/min/max/mean/mean_abs。"""
        sql = (
            f"SELECT COUNT({self.q(column)}), MIN({self.q(column)}), MAX({self.q(column)}), "
            f"AVG({self.q(column)}), AVG(ABS({self.q(column)})) FROM {self.q(table)}"
        )
        with self.conn.cursor() as cur:
            cur.execute(sql)
            n, mn, mx, avg, avg_abs = cur.fetchone()
        return {"non_null": int(n or 0), "min": mn, "max": mx, "mean": avg, "mean_abs": avg_abs}

    def sample_values(self, table, column, limit=400):
        """读取前 limit 个非 NULL 样本值。"""
        sql = (
            f"SELECT {self.q(column)} FROM {self.q(table)} "
            f"WHERE {self.q(column)} IS NOT NULL LIMIT {int(limit)}"
        )
        with self.conn.cursor() as cur:
            cur.execute(sql)
            return [r[0] for r in cur.fetchall()]

    def fetch_all(self, sql, params=()):
        """执行 SELECT 并返回全部结果行。"""
        with self.conn.cursor() as cur:
            cur.execute(sql, params)
            return list(cur.fetchall())

    def fetch_one(self, sql, params=()):
        """执行 SELECT 并返回第一行。"""
        with self.conn.cursor() as cur:
            cur.execute(sql, params)
            return cur.fetchone()

    def iter_rows(self, table, columns, key_column, batch=5000):
        """按批取结果集并返回 dict；列顺序与取列时一致。"""
        cols = [key_column] + [c for c in columns if c != key_column]
        sql = "SELECT " + ", ".join(self.q(c) for c in cols) + f" FROM {self.q(table)}"
        with self.conn.cursor() as cur:
            cur.execute(sql)
            while True:
                rows = cur.fetchmany(batch)
                if not rows:
                    break
                for row in rows:
                    yield dict(zip(cols, row))

    def update_many(self, table, key_column, updates):
        """按列分组后用 executemany 批量更新并提交，返回更新条目数。"""
        grouped: dict[str, list[tuple]] = {}
        for col, value, key in updates:
            grouped.setdefault(col, []).append((value, key))
        total = 0
        with self.conn.cursor() as cur:
            for col, pairs in grouped.items():
                cur.executemany(
                    f"UPDATE {self.q(table)} SET {self.q(col)}=%s WHERE {self.q(key_column)}=%s",
                    pairs,
                )
                total += len(pairs)
        self.conn.commit()
        return total

    def insert_many(self, table, columns, rows):
        """使用 %s 占位符批量插入并提交。"""
        sql = (
            f"INSERT INTO {self.q(table)} ("
            + ", ".join(self.q(c) for c in columns)
            + ") VALUES ("
            + ", ".join("%s" for _ in columns)
            + ")"
        )
        with self.conn.cursor() as cur:
            cur.executemany(sql, rows)
        self.conn.commit()
        return len(rows)

    def delete_keys(self, table, key_column, keys):
        """每 500 个主键一批执行 DELETE，提交后返回删除行数。"""
        total = 0
        with self.conn.cursor() as cur:
            for i in range(0, len(keys), 500):
                chunk = keys[i : i + 500]
                marks = ", ".join("%s" for _ in chunk)
                cur.execute(
                    f"DELETE FROM {self.q(table)} WHERE {self.q(key_column)} IN ({marks})", chunk
                )
                total += cur.rowcount
        self.conn.commit()
        return total

    def execute(self, sql, params=()):
        """执行单条 SQL 并提交。"""
        with self.conn.cursor() as cur:
            cur.execute(sql, params)
        self.conn.commit()

    def commit(self):
        """提交当前 MySQL 事务。"""
        self.conn.commit()

    def close(self):
        """关闭 MySQL 连接。"""
        self.conn.close()


# ---------------------------------------------------------------------------
# 工厂与工具
# ---------------------------------------------------------------------------
def open_database(dsn: str) -> RelationalDatabase:
    """根据 DSN 打开数据库。

    支持 ``sqlite:///路径``、直接文件路径，以及
    ``mysql://user:pass@host:3306/dbname``。
    """
    if dsn.startswith("mysql://"):
        from urllib.parse import urlparse

        u = urlparse(dsn)
        return MySQLDatabase(
            host=u.hostname or "127.0.0.1",
            user=u.username or "root",
            password=u.password or "",
            database=(u.path or "/").lstrip("/"),
            port=u.port or 3306,
        )
    if dsn.startswith("sqlite:///"):
        path = dsn[len("sqlite:///"):]
    elif dsn.startswith("sqlite://"):
        path = dsn[len("sqlite://"):]
    else:
        path = dsn
    return SQLiteDatabase(path)


def copy_database(src: str, dst: str) -> str:
    """复制数据库文件（评测时攻击在副本上进行，保证原库不被污染）。"""
    os.makedirs(os.path.dirname(os.path.abspath(dst)) or ".", exist_ok=True)
    if os.path.abspath(src) == os.path.abspath(dst):
        return dst
    # 删除 master 的 WAL/SHM 伴生文件，确保拷贝的是已落盘的完整数据库态。
    for suffix in ("-wal", "-shm"):
        side = src + suffix
        if os.path.exists(side):
            try:
                os.remove(side)
            except OSError:
                pass
    shutil.copy2(src, dst)
    return dst


# ---------------------------------------------------------------------------
# 载体列规划
# ---------------------------------------------------------------------------
def declared_decimals(values: list) -> int:
    """从样本推断实数列的小数位数（0..6）。"""
    best = 0
    # 对样本逐一尝试 0..6 位小数，取能让值在 1e-9 容差内还原的最大位数。
    for v in values:
        try:
            f = float(v)
        except (TypeError, ValueError):
            continue
        for d in range(0, 7):
            if abs(round(f, d) - f) <= 1e-9 * max(1.0, abs(f)):
                best = max(best, d)
                break
        else:
            best = 6
    return best


def plan_columns(
    db: RelationalDatabase,
    table: str,
    key_column: str,
    *,
    scheme: str = "qim",
    explicit: Optional[dict[str, dict]] = None,
    protected: Optional[Iterable[str]] = None,
    budget: float = 0.001,
    max_ratio: float = 0.02,
) -> tuple[list[ColumnSpec], list[dict]]:
    """规划载体列。

    参数
    ----
    explicit : ``{列名: {"delta": 0.5}}``，显式指定物理步长；``{"enabled": false}``
        表示显式排除。
    protected : 不允许改写的列（派生列、外键、校验列、业务约束列）。
    budget : 平均相对失真预算（默认 0.1%）。
    max_ratio : 单值最大相对失真上限（默认 2%）。

    返回 ``(specs, report)``：选中的载体列，以及全部数值列的规划报告。

    规划过程：
      1. 排除主键、protected、非数值列、显式 enabled=False 的列；
      2. 从 sample_values 推断小数位 → quantum = 10^-decimals（整数列 q=1）；
      3. 显式 delta 或 QIM 预算阶梯选 U（LSB 用 U=1）；
      4. 用单值最大相对失真的理论上界再次校验，超限的列只记录原因不选；
      5. 按列名排序后返回，报告中保留所有候选列及 mean_abs/selected/reason。

    注意：budget 是**列内平均相对失真**预算，max_ratio 是单值理论上界；
    不修改数据库，也不会自动降级 U 重试超出 max_ratio 的列（该列会被排除）。
    """
    explicit = explicit or {}
    protected_set = set(protected or [])
    cols = db.columns(table)
    key_set = {key_column} | {c.name for c in cols if c.pk}

    specs: list[ColumnSpec] = []
    report: list[dict] = []

    for info in cols:
        # 每个候选列先建立审计条目；后续每一步排除都写明确 reason。
        entry = {
            "name": info.name,
            "decl_type": info.decl_type,
            "affinity": info.affinity,
            "selected": False,
            "reason": "",
            "delta": None,
            "quantum": None,
            "units": None,
            "mean_abs": None,
            "max_relative": None,
        }
        if info.name in key_set:
            # 主键不可改：其值决定分组/列/相位，修改会同时破坏同步。
            entry["reason"] = "主键列，不可改写"
            report.append(entry)
            continue
        if info.name in protected_set:
            entry["reason"] = "受保护列（派生值或受约束）"
            report.append(entry)
            continue
        if not info.numeric:
            entry["reason"] = f"非数值列（{info.affinity}）"
            report.append(entry)
            continue

        manual = explicit.get(info.name)
        if manual is not None and manual.get("enabled") is False:
            entry["reason"] = "配置显式排除"
            report.append(entry)
            continue

        # mean_abs = AVG(ABS(col))：把平均相对失真预算换算为绝对尺度的基准。
        stats = db.column_stats(table, info.name)
        entry.update({"min": stats.get("min"), "max": stats.get("max"), "mean_abs": stats.get("mean_abs")})
        if stats.get("non_null", 0) == 0:
            entry["reason"] = "列内无非空值"
            report.append(entry)
            continue

        try:
            mean_abs = float(stats["mean_abs"])
        except (TypeError, ValueError, KeyError):
            mean_abs = 0.0
        if not math.isfinite(mean_abs) or mean_abs <= 0:
            mean_abs = 1.0

        is_int = info.affinity == INT_AFFINITY
        # quantum 是列的最小计量单位：整数列 1，两位小数列 0.01。
        decimals = 0 if is_int else declared_decimals(db.sample_values(table, info.name))
        quantum = 1.0 if is_int else 10.0 ** (-decimals)

        if manual is not None and manual.get("delta"):
            # 显式物理步长 → 格点单位 U；至少为 4，并四舍五入到 4 的倍数。
            U = max(4, int(round(float(manual["delta"]) / quantum)))
            U = int(round(U / 4.0)) * 4
            source = "explicit"
        elif scheme == "lsb":
            # LSB 只改最低位，不占用 QIM 的 U 格点阶梯。
            U = 1
            source = "auto"
        else:
            # 自动 QIM：budget 允许的平均格点失真 = budget*mean_abs/q；
            # 取 U ≤ 4×该值，再从 UNIT_LADDER 选最大的候选（更大的 U = 更大抗噪余量）。
            allowed_units = budget * mean_abs / quantum      # 允许的平均失真（格点）
            umax = int(4.0 * allowed_units)
            cand = [u for u in UNIT_LADDER if u <= umax]
            if not cand:
                # 连最小 U=4 都超过平均预算：该列不满足保真度要求，给出可审计原因。
                entry["reason"] = (
                    f"保真度预算不足：最小符号 4 格点（Δ={4 * quantum:g}）的平均失真 "
                    f"已超过预算 {budget:.2%}"
                )
                report.append(entry)
                continue
            U = cand[-1]
            source = "auto"

        delta = U * quantum
        # QIM 单值失真理论上界 3Uq/4；LSB 至多 1 个 q。
        max_dist = 0.75 * delta if scheme == "qim" else (quantum if is_int else quantum)
        rel = max_dist / mean_abs
        if rel > max_ratio + 1e-12:
            # 注意：这里直接排除该列；不会尝试更小的 U（若需保留应显式调小 delta）。
            entry["reason"] = f"单值失真上界 {rel:.2%} 超过上限 {max_ratio:.2%}"
            report.append(entry)
            continue

        spec = ColumnSpec(
            name=info.name,
            affinity=info.affinity,
            units=U,
            quantum=quantum,
            decimals=decimals,
            min_value=None,
            max_value=None,
            source=source,
            reason="",
        )
        specs.append(spec)
        # 成功入选：把量化参数与理论上界一并写入报告，供评审复算。
        entry.update(
            {
                "selected": True,
                "reason": "已选为载体列",
                "delta": delta,
                "quantum": quantum,
                "units": U,
                "decimals": decimals,
                "max_distortion": max_dist,
                "max_relative": rel,
            }
        )
        report.append(entry)

    if not specs:
        raise ValueError("没有可用作载体的数值列：请放宽失真预算，或在配置中显式指定 delta")

    # 排序使"声明式列集合"与数据库物理列顺序无关，保证跨环境可复现
    specs.sort(key=lambda s: s.name)
    return specs, report
