# -*- coding: utf-8 -*-
"""查看演示数据库的小工具（只读，不改数据）。

用法::

    python scripts/view_db.py                                   # 看 data/demo.db
    python scripts/view_db.py data/wm.db                        # 看水印库
    python scripts/view_db.py data/wm.db --table sales --limit 8
    python scripts/view_db.py --diff data/demo.db data/wm.db --table sales --limit 5

只依赖 Python 标准库。
"""

from __future__ import annotations

import argparse
import os
import sqlite3
import sys


def _open(path: str) -> sqlite3.Connection:
    if not os.path.exists(path):
        raise SystemExit(f"文件不存在：{path}")
    # 只执行 SELECT，不会写入；不用 URI 形式是为了兼容 Windows 中文路径
    return sqlite3.connect(path)


def _tables(conn: sqlite3.Connection) -> list[str]:
    return [
        r[0]
        for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        )
    ]


def _fmt(value) -> str:
    if value is None:
        return "NULL"
    if isinstance(value, float):
        return f"{value:.6g}"
    return str(value)


def cmd_view(path: str, table: str | None, limit: int) -> int:
    with _open(path) as conn:
        tables = _tables(conn)
        print(f"数据库：{os.path.abspath(path)}")
        for t in tables:
            n = conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            print(f"  表 {t}：{n} 行")
        if not tables:
            return 0
        table = table or ("sales" if "sales" in tables else tables[0])
        cols = [r[1] for r in conn.execute(f"PRAGMA table_info({table})")]
        print(f"\n表 {table} 的列（{len(cols)} 个）：")
        print("  " + " | ".join(cols))
        rows = conn.execute(f"SELECT * FROM {table} LIMIT {int(limit)}").fetchall()
        print(f"\n前 {len(rows)} 行：")
        for row in rows:
            print("  " + " | ".join(_fmt(v) for v in row))
    return 0


def cmd_diff(orig: str, wm: str, table: str, limit: int) -> int:
    with _open(orig) as a, _open(wm) as b:
        info = list(a.execute(f"PRAGMA table_info({table})"))
        cols = [r[1] for r in info]
        if not cols:
            raise SystemExit(f"表 {table} 不存在于 {orig}")
        pk_cols = [r[1] for r in info if r[5]]
        key = pk_cols[0] if pk_cols else cols[0]
        idx = cols.index(key)

        n_orig = a.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        n_wm = b.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        cap = 20000
        sql = f"SELECT * FROM {table} ORDER BY {key} LIMIT {cap}"
        ra = {r[idx]: r for r in a.execute(sql)}
        rb = {r[idx]: r for r in b.execute(sql)}

        print(f"对比：{orig}  →  {wm}（表 {table}，按 {key} 对齐）")
        print(f"行数：原库 {n_orig} 行，水印库 {n_wm} 行；比较前 {len(ra)} 行")
        shown = 0
        changed_cells = 0
        changed_rows = 0
        for pk, old in ra.items():
            new = rb.get(pk)
            if new is None:
                continue
            diffs = []
            for j, c in enumerate(cols):
                if c == key:
                    continue
                ov, nv = old[j], new[j]
                same = ov == nv
                if not same and isinstance(ov, (int, float)) and isinstance(nv, (int, float)):
                    same = abs(float(ov) - float(nv)) <= 1e-12
                if not same:
                    diffs.append(f"{c}: {_fmt(ov)} → {_fmt(nv)}")
                    changed_cells += 1
            if diffs:
                changed_rows += 1
                if shown < limit:
                    print(f"  {key}={pk}   " + "；".join(diffs))
                    shown += 1
        print(f"\n共比较 {len(ra)} 行：改动 {changed_rows} 行、{changed_cells} 个单元格。")
        print("（只改动了载体列；其他列应保持不变。）")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="查看演示数据库（只读）")
    ap.add_argument("db", nargs="?", default=None,
                    help="SQLite 文件，默认 data/demo.db")
    ap.add_argument("--table", default=None, help="表名，默认 sales")
    ap.add_argument("--limit", type=int, default=5, help="显示行数，默认 5")
    ap.add_argument("--diff", nargs=2, metavar=("ORIG", "WM"),
                    help="对比两个数据库（如 --diff data/demo.db data/wm.db）")
    args = ap.parse_args(argv)
    if args.diff:
        return cmd_diff(args.diff[0], args.diff[1], args.table or "sales", args.limit)
    return cmd_view(args.db or os.path.join("data", "demo.db"), args.table, args.limit)


if __name__ == "__main__":
    sys.exit(main())
