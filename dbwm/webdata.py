# -*- coding: utf-8 -*-
"""Web 控制台用到的数据库检查与差异对比工具。

这些都是"只读"操作：不修改被检查的数据库。
"""
from __future__ import annotations

import math
import os
import sqlite3
from datetime import datetime

__all__ = [
    "is_sqlite_file",
    "inspect_database",
    "diff_databases",
    "write_diff_report",
    "format_value",
]


def is_sqlite_file(path: str) -> bool:
    """SQLite 文件的魔数检查。"""
    try:
        with open(path, "rb") as fh:
            return fh.read(16) == b"SQLite format 3\x00"
    except OSError:
        return False


def _q(name) -> str:
    """SQLite 标识符双引号转义；与 schema.SQLiteDatabase.q 的语义相同。"""
    return '"' + str(name).replace('"', '""') + '"'


def _affinity(decl: str) -> str:
    """按 SQLite 类型亲和性规则，把声明类型粗分为 INTEGER/REAL/TEXT/BLOB。"""
    t = (decl or "").upper()
    if "INT" in t:
        return "INTEGER"
    if any(k in t for k in ("REAL", "FLOA", "DOUB", "NUM", "DEC")):
        return "REAL"
    if not t:
        return "BLOB"
    return "TEXT"


def _safe(value, max_text: int = 500):
    """把 SQLite 可能返回的值转成可 JSON 序列化的形式。"""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, str):
        return value if len(value) <= max_text else value[:max_text] + "…"
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        head = raw[:32].hex()
        return f"<BLOB {len(raw)} 字节: {head}{'…' if len(raw) > 32 else ''}>"
    return str(value)[:max_text]


def format_value(value) -> str:
    """差异报告里存文本用。"""
    if value is None:
        return "NULL"
    if isinstance(value, float):
        return repr(value)
    return str(value)


def _table_names(conn: sqlite3.Connection, schema: str = "main") -> list[str]:
    """列出指定 schema 下的用户表（过滤 sqlite_ 内部表）。"""
    rows = conn.execute(
        f"SELECT name FROM {schema}.sqlite_master WHERE type='table' "
        f"AND name NOT LIKE 'sqlite_%' ORDER BY name"
    ).fetchall()
    return [r[0] for r in rows]


def inspect_database(path: str) -> dict:
    """列出数据库里的表、列、主键与行数。"""
    if not os.path.exists(path):
        raise ValueError(f"文件不存在：{path}")
    if not is_sqlite_file(path):
        raise ValueError(f"不是有效的 SQLite 数据库文件：{path}")
    conn = sqlite3.connect(path)
    try:
        tables = _table_names(conn)
        out = []
        for t in tables:
            cols = []
            for _cid, name, decl, _notnull, _dflt, pk in conn.execute(
                f"PRAGMA table_info({_q(t)})"
            ):
                aff = _affinity(decl)
                cols.append(
                    {
                        "name": name,
                        "decl_type": decl or "",
                        "affinity": aff,
                        "pk": bool(pk),
                        "numeric": aff in ("INTEGER", "REAL"),
                    }
                )
            rows = conn.execute(f"SELECT COUNT(*) FROM {_q(t)}").fetchone()[0]
            out.append(
                {
                    "name": t,
                    "rows": int(rows),
                    "columns": cols,
                    "pk_columns": [c["name"] for c in cols if c["pk"]],
                }
            )
        return {"path": os.path.abspath(path), "tables": out}
    except sqlite3.DatabaseError as exc:
        raise ValueError(f"读取数据库失败：{exc}") from exc
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 差异对比
# ---------------------------------------------------------------------------
def _columns(conn: sqlite3.Connection, schema: str, table: str) -> list[str]:
    """返回指定 schema 中表的列名（PRAGMA table_info 的第 2 列）。"""
    return [r[1] for r in conn.execute(f"PRAGMA {schema}.table_info({_q(table)})")]


def _prepare(conn: sqlite3.Connection, table: str, key_column, target: str) -> dict:
    """在已 ATTACH 目标库（别名 other）的连接上，确定对比上下文。"""
    main_cols = _columns(conn, "main", table)
    if not main_cols:
        raise ValueError(f"原库中不存在表 {table}")
    other_cols = _columns(conn, "other", table)
    if not other_cols:
        raise ValueError(f"目标库中不存在表 {table}")
    pk = [
        r[1]
        for r in conn.execute(f"PRAGMA main.table_info({_q(table)})")
        if r[5]
    ]
    key = None
    if key_column and key_column in main_cols and key_column in other_cols:
        key = key_column
    elif pk and pk[0] in other_cols:
        key = pk[0]
    elif main_cols and main_cols[0] in other_cols:
        key = main_cols[0]
    if key is None:
        raise ValueError("两个数据库的表中没有共同列，无法按主键对齐")
    common = [c for c in main_cols if c != key and c in other_cols]
    dropped = [c for c in main_cols if c not in other_cols]
    added = [c for c in other_cols if c not in main_cols]
    return {
        "table": table,
        "key": key,
        "common": common,
        "dropped": dropped,
        "added": added,
    }


def _counts(conn: sqlite3.Connection, ctx: dict, progress=None) -> dict:
    """在已 ATTACH 的连接上统计：两侧行数、插入/删除行数、修改行/单元格数。

    left join + IS NULL 用主键对齐两边；修改判定用 SQL 的 ``IS NOT``，
    对 NULL 也按 SQLite 的“值不同即修改”语义比较。
    """
    table, key, common = ctx["table"], ctx["key"], ctx["common"]
    T = f"main.{_q(table)}"
    O = f"other.{_q(table)}"
    ka, kb = f"a.{_q(key)}", f"b.{_q(key)}"
    src_rows = conn.execute(f"SELECT COUNT(*) FROM {T}").fetchone()[0]
    tgt_rows = conn.execute(f"SELECT COUNT(*) FROM {O}").fetchone()[0]
    joined = conn.execute(
        f"SELECT COUNT(*) FROM {T} a JOIN {O} b ON {ka} = {kb}"
    ).fetchone()[0]
    # LEFT JOIN 计数：未匹配的键
    deleted = conn.execute(
        f"SELECT COUNT(*) FROM {T} a LEFT JOIN {O} b ON {ka} = {kb} WHERE {kb} IS NULL"
    ).fetchone()[0]
    inserted = conn.execute(
        f"SELECT COUNT(*) FROM {O} b LEFT JOIN {T} a ON {ka} = {kb} WHERE {ka} IS NULL"
    ).fetchone()[0]
    changed_cells = 0
    for i, col in enumerate(common):
        cond = f"a.{_q(col)} IS NOT b.{_q(col)}"
        changed_cells += conn.execute(
            f"SELECT COUNT(*) FROM {T} a JOIN {O} b ON {ka} = {kb} WHERE {cond}"
        ).fetchone()[0]
        if progress:
            progress("统计修改单元格", i + 1, len(common) + 2)
    if common:
        cond = " OR ".join(f"a.{_q(c)} IS NOT b.{_q(c)}" for c in common)
        changed_rows = conn.execute(
            f"SELECT COUNT(*) FROM {T} a JOIN {O} b ON {ka} = {kb} WHERE {cond}"
        ).fetchone()[0]
    else:
        changed_rows = 0
    if progress:
        progress("统计修改单元格", len(common) + 2, len(common) + 2)
    return {
        "source_rows": int(src_rows),
        "target_rows": int(tgt_rows),
        "joined_rows": int(joined),
        "inserted_rows": int(inserted),
        "deleted_rows": int(deleted),
        "changed_rows": int(changed_rows),
        "changed_cells": int(changed_cells),
    }


def diff_databases(
    orig: str,
    other: str,
    table: str,
    key_column=None,
    limit: int = 200,
    progress=None,
) -> dict:
    """对比原库与目标库，返回汇总与前若干条修改明细。

    只读打开两个数据库，通过 ``ATTACH`` 用主键连接；``limit`` 仅限制样本明细
    （changes / inserted_sample / deleted_sample）的条数，汇总计数是全量的。
    """
    conn = sqlite3.connect(orig)
    try:
        # 用别名 other 访问目标库；不复制表，所有 SQL 使用 main/other 限定名。
        conn.execute("ATTACH DATABASE ? AS other", (other,))
        ctx = _prepare(conn, table, key_column, other)
        counts = _counts(conn, ctx, progress=progress)
        table, key, common = ctx["table"], ctx["key"], ctx["common"]
        T = f"main.{_q(table)}"
        O = f"other.{_q(table)}"
        ka, kb = f"a.{_q(key)}", f"b.{_q(key)}"
        limit = max(0, int(limit))
        changes = []
        # 每列最多补足到 limit；同一条记录若有多个列改动会输出多条明细。
        for col in common:
            if len(changes) >= limit:
                break
            cond = f"a.{_q(col)} IS NOT b.{_q(col)}"
            need = limit - len(changes)
            rows = conn.execute(
                f"SELECT {ka}, a.{_q(col)}, b.{_q(col)} "
                f"FROM {T} a JOIN {O} b ON {ka} = {kb} WHERE {cond} LIMIT ?",
                (need,),
            ).fetchall()
            for pk, old, new in rows:
                changes.append(
                    {
                        "key": _safe(pk, 100),
                        "column": col,
                        "old": _safe(old),
                        "new": _safe(new),
                    }
                )
        inserted_sample = [
            r[0]
            for r in conn.execute(
                f"SELECT {kb} FROM {O} b LEFT JOIN {T} a ON {ka} = {kb} "
                f"WHERE {ka} IS NULL LIMIT ?",
                (min(limit, 50) if limit else 0,),
            ).fetchall()
        ]
        deleted_sample = [
            r[0]
            for r in conn.execute(
                f"SELECT {ka} FROM {T} a LEFT JOIN {O} b ON {ka} = {kb} "
                f"WHERE {kb} IS NULL LIMIT ?",
                (min(limit, 50) if limit else 0,),
            ).fetchall()
        ]
        result = {
            **ctx,
            **counts,
            "changes": changes,
            "inserted_sample": [_safe(v, 100) for v in inserted_sample],
            "deleted_sample": [_safe(v, 100) for v in deleted_sample],
            "changes_truncated": counts["changed_cells"] > len(changes),
            "compared_columns": common,
            "dropped_columns": ctx["dropped"],
            "added_columns": ctx["added"],
        }
        return result
    except sqlite3.DatabaseError as exc:
        raise ValueError(f"对比数据库失败：{exc}") from exc
    finally:
        conn.close()


def write_diff_report(
    orig: str,
    other: str,
    table: str,
    key_column=None,
    out_path: str | None = None,
    progress=None,
) -> dict:
    """生成一个独立的 SQLite 差异库，便于在 SQLite 查看器里浏览修改明细。"""
    if out_path is None:
        out_path = os.path.splitext(other)[0] + ".changes.db"
    if os.path.exists(out_path):
        try:
            os.remove(out_path)
        except PermissionError as exc:
            raise ValueError(
                f"差异库文件正被占用，请先在 SQLite 工具中关闭后再生成：{out_path}"
            ) from exc

    # 先算汇总（同时校验表/列）
    conn = sqlite3.connect(orig)
    try:
        conn.execute("ATTACH DATABASE ? AS other", (other,))
        ctx = _prepare(conn, table, key_column, other)
        counts = _counts(conn, ctx, progress=None)

        # 差异库含四张表：summary（元信息）、changes（列级变更）、inserted、deleted。
        conn.execute("ATTACH DATABASE ? AS rep", (out_path,))
        conn.executescript(
            """
            CREATE TABLE rep.summary(item TEXT, value TEXT);
            CREATE TABLE rep.changes(row_key TEXT, column_name TEXT, old_value TEXT, new_value TEXT);
            CREATE TABLE rep.inserted(row_key TEXT);
            CREATE TABLE rep.deleted(row_key TEXT);
            """
        )
        items = [
            ("源数据库", os.path.abspath(orig)),
            ("目标数据库", os.path.abspath(other)),
            ("表", ctx["table"]),
            ("主键列", ctx["key"]),
            ("生成时间", datetime.now().astimezone().isoformat(timespec="seconds")),
            ("源行数", counts["source_rows"]),
            ("目标行数", counts["target_rows"]),
            ("修改行数", counts["changed_rows"]),
            ("修改单元格数", counts["changed_cells"]),
            ("插入行数", counts["inserted_rows"]),
            ("删除行数", counts["deleted_rows"]),
            ("被删除的列", ", ".join(ctx["dropped"]) or "（无）"),
            ("新增的列", ", ".join(ctx["added"]) or "（无）"),
        ]
        conn.executemany(
            "INSERT INTO rep.summary VALUES (?, ?)", [(k, str(v)) for k, v in items]
        )

        table, key, common = ctx["table"], ctx["key"], ctx["common"]
        T = f"main.{_q(table)}"
        O = f"other.{_q(table)}"
        ka, kb = f"a.{_q(key)}", f"b.{_q(key)}"
        batch = []
        total_cols = len(common)
        for i, col in enumerate(common):
            cond = f"a.{_q(col)} IS NOT b.{_q(col)}"
            cur = conn.execute(
                f"SELECT {ka}, a.{_q(col)}, b.{_q(col)} "
                f"FROM {T} a JOIN {O} b ON {ka} = {kb} WHERE {cond}"
            )
            for pk, old, new in cur:
                # 值统一转成文本存储，保留 NULL 为字符串 "NULL"；每 2000 行 executemany 一次。
                batch.append((format_value(pk), col, format_value(old), format_value(new)))
                if len(batch) >= 2000:
                    conn.executemany(
                        "INSERT INTO rep.changes VALUES (?,?,?,?)", batch
                    )
                    batch.clear()
            if batch:
                conn.executemany("INSERT INTO rep.changes VALUES (?,?,?,?)", batch)
                batch.clear()
            if progress:
                progress("写入差异库（修改明细）", i + 1, total_cols + 3)

        cur = conn.execute(
            f"SELECT {kb} FROM {O} b LEFT JOIN {T} a ON {ka} = {kb} WHERE {ka} IS NULL"
        )
        batch = []
        for (pk,) in cur:
            batch.append((format_value(pk),))
            if len(batch) >= 2000:
                conn.executemany("INSERT INTO rep.inserted VALUES (?)", batch)
                batch.clear()
        if batch:
            conn.executemany("INSERT INTO rep.inserted VALUES (?)", batch)
        if progress:
            progress("写入差异库（插入行）", total_cols + 2, total_cols + 3)

        cur = conn.execute(
            f"SELECT {ka} FROM {T} a LEFT JOIN {O} b ON {ka} = {kb} WHERE {kb} IS NULL"
        )
        batch = []
        for (pk,) in cur:
            batch.append((format_value(pk),))
            if len(batch) >= 2000:
                conn.executemany("INSERT INTO rep.deleted VALUES (?)", batch)
                batch.clear()
        if batch:
            conn.executemany("INSERT INTO rep.deleted VALUES (?)", batch)
        if progress:
            progress("完成", total_cols + 3, total_cols + 3)
        conn.commit()
        return {
            "path": os.path.abspath(out_path),
            "summary": {
                **ctx,
                **counts,
                "compared_columns": common,
                "dropped_columns": ctx["dropped"],
                "added_columns": ctx["added"],
            },
        }
    except sqlite3.DatabaseError as exc:
        raise ValueError(f"生成差异库失败：{exc}") from exc
    finally:
        conn.close()
