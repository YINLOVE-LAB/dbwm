# -*- coding: utf-8 -*-
"""命令行入口。

示例::

    python -m dbwm init   --db data/demo.db --rows 20000
    python -m dbwm embed  --db data/demo.db --out data/wm.db --message "著作权人:XXX"
    python -m dbwm attack --db data/wm.db --meta data/wm.db.wm.json --type modify --rate 0.3
    python -m dbwm extract --db data/attacked.db --meta data/wm.db.wm.json

口令既可以用 ``--passphrase`` 直接给出（方便脚本），也可以省略后从标准输入
安全读取（避免留在命令历史中）。
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys

from . import __version__
from .attacks import AttackSpec, apply_attack
from .benchmark import run_experiments, summarize_main
from .crypto import bits_from_hex
from .dataset import build_demo_database
from .schema import open_database
from .watermark import EmbedConfig, embed_database, extract_database, load_metadata


# ---------------------------------------------------------------------------
def _read_passphrase(args) -> str:
    """按命令行参数 → 口令文件 → 交互输入 的顺序取口令。

    参数直接给出适合自动化脚本；交互式 getpass 可避免口令进入 shell 历史。
    """
    if getattr(args, "passphrase", None):
        return args.passphrase
    path = getattr(args, "passphrase_file", None)
    if path:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read().strip()
    if sys.stdin.isatty():
        return getpass.getpass("请输入水印口令：")
    raise SystemExit("缺少口令：请使用 --passphrase 或 --passphrase-file")


def _fmt_pct(x: float) -> str:
    """把 [0,1] 比例格式化为两位小数百分比（只用于终端展示）。"""
    return f"{x * 100:.2f}%"


def _print_extract(res: dict) -> None:
    """把 extract_database() 的统计结果按人类可读格式打印到终端。"""
    print("─" * 66)
    print(f"  水印提取率     : {_fmt_pct(res['extraction_rate'])}  "
          f"（{res['correct_bits']}/{res['total_bits']} 比特）")
    print(f"  比特错误率 BER : {_fmt_pct(res['ber'])}")
    print(f"  检测判决       : {'检测到水印' if res['detected'] else '未检测到水印'}"
          f"（阈值 τ = {res['tau']:.2f}，判据 BER ≤ τ）")
    print(f"  误检概率 p     : {res['p_value']:.3e}   (-log10 p = {res['neg_log10_p']:.2f})")
    print(f"  扫描行数       : {res['rows_scanned']}   参与投票: {res['rows_voted']}")
    print(f"  分组数         : {res['groups']}   有证据分组: {res['chips_with_evidence']}")
    print(f"  平均组内票数   : {res['avg_chip_votes']:.1f}   组判决正确率: "
          f"{_fmt_pct(res['chip_accuracy'])}")
    print("─" * 66)


# ---------------------------------------------------------------------------
def cmd_init(args) -> int:
    """init 子命令：生成确定性演示数据库。"""
    info = build_demo_database(args.db, rows=args.rows, customers=args.customers, seed=args.seed)
    print(f"已生成演示数据库：{info['path']}")
    print(f"  sales 表 {info['rows']} 行，customers 表 {info['customers']} 行，随机种子 {info['seed']}")
    return 0


def cmd_embed(args) -> int:
    """embed 子命令：解析参数 → EmbedConfig → embed_database()，不自行实现算法。"""
    # 把 CLI 字符串参数转换成核心层使用的 dataclass；--columns 的 JSON 覆盖列参数。
    cfg = EmbedConfig(
        table=args.table,
        key_column=args.key,
        scheme=args.scheme,
        protected=[s for s in (args.protected or "").split(",") if s],
        budget=args.budget,
        max_ratio=args.max_ratio,
        watermark_bits=args.bits,
        repetition=args.repetition,
        kdf_iterations=args.iterations,
    )
    if args.columns:
        cfg.columns = json.loads(args.columns)
    meta = embed_database(
        args.db,
        args.out or args.db,
        message=args.message,
        passphrase=_read_passphrase(args),
        config=cfg,
        meta_path=args.meta_out,
    )
    st = meta["stats"]
    print(f"[OK] 水印嵌入完成：{meta['meta_path']}")
    print(f"  水印长度       : {meta['watermark']['length']} bit，"
          f"重复度 r = {meta['codec']['repetition']}，分组数 C = {meta['codec']['chips']}")
    print(f"  载体列         : {', '.join(c['name'] for c in meta['columns'])}")
    print(f"  参与行数       : {st['voted_rows']} / {st['rows']}  "
          f"（覆盖率 {_fmt_pct(st['embedding_coverage'])}）")
    print(f"  改动行数       : {st['changed_rows']}  改动比例 {_fmt_pct(st['changed_ratio'])}")
    print(f"  平均绝对误差   : {st['mae']:.6f}")
    print(f"  水印指纹       : {meta['watermark']['sha256'][:32]}…")
    return 0


def cmd_extract(args) -> int:
    """extract 子命令：读元数据并调用 extract_database()。

    默认使用元数据中保存的 expected bits；若显式传 --message 或 --wm-hex，
    则用验证者提供的值覆盖。退出码 0=检出、2=未检出，便于脚本使用。
    """
    meta = load_metadata(args.meta)
    bits = None
    if args.wm_hex:
        bits = bits_from_hex(args.wm_hex, meta["watermark"]["length"])
    elif args.message is not None:
        from .crypto import wm_bits_from_message

        bits = wm_bits_from_message(args.message, meta["watermark"]["length"])
    res = extract_database(args.db, meta, passphrase=_read_passphrase(args), expected_bits=bits)
    if args.json:
        out = {k: v for k, v in res.items() if k not in ("signals", "bits", "expected")}
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(f"数据库：{args.db}")
        print(f"水印  ：{meta['watermark']['message']}  ({meta['watermark']['length']} bit)")
        _print_extract(res)
    return 0 if res["detected"] else 2


def cmd_attack(args) -> int:
    """attack 子命令：在输出副本上执行指定攻击。"""
    meta = load_metadata(args.meta)
    spec = AttackSpec(args.type, args.rate, args.mode, name=args.type, label=args.type)
    keys = None
    if args.mode == "residue":
        # residue 是密钥感知攻击，只有该模式需要再派生 KeySet 来算每格 d。
        from .crypto import KeySet, b64d, derive_master

        kdf = meta["kdf"]
        keys = KeySet(derive_master(_read_passphrase(args), b64d(kdf["salt"]), kdf["iterations"]))
    info = apply_attack(args.db, args.out, meta, spec, seed=args.seed, keys=keys)
    print(f"[OK] 攻击完成：{args.out}")
    for k, v in info.items():
        if k != "attack":
            print(f"  {k}: {v}")
    return 0


def cmd_inspect(args) -> int:
    """inspect 子命令：把元数据摘要以 JSON 打印（不改任何文件）。"""
    meta = load_metadata(args.meta)
    print(json.dumps(
        {
            "表": meta["table"],
            "主键": meta["key_column"],
            "方案": meta["scheme"],
            "水印": meta["watermark"],
            "编码": meta["codec"],
            "载体列": meta["columns"],
            "统计": meta["stats"],
            "列规划": meta["column_report"],
        },
        ensure_ascii=False,
        indent=2,
    ))
    return 0


def cmd_bench(args) -> int:
    """bench 子命令：运行批量实验并保存 benchmark.json，同时打印主实验汇总。"""
    report = run_experiments(
        args.out, trials=args.trials, rows=args.rows,
        watermark_bits=args.bits, quick=args.quick,
        log=lambda m: print(m, flush=True),
    )
    path = report.save(os.path.join(args.out, "benchmark.json"))
    print(f"\n结果已保存：{path}")
    rows = summarize_main(report.data)
    print(f"\n{'方案':<8}{'攻击':<24}{'BER':>8}{'提取率':>9}{'检出率':>8}{'组正确率':>9}")
    for r in rows:
        print(f"{r['scheme']:<8}{r['attack_key']:<24}{r['ber_mean']:>8.4f}"
              f"{r['extraction_mean']:>9.4f}{r['detect_rate']:>8.2f}{r['chip_accuracy_mean']:>9.4f}")
    return 0


def cmd_web(args) -> int:
    """web 子命令：启动本地演示控制台（本地 HTTP server）。"""
    from .webui import serve

    serve(host=args.host, port=args.port, db_path=args.db, meta_path=args.meta)
    return 0


def cmd_tables(args) -> int:
    """tables 子命令：列出数据库所有表、列、类型亲和性。"""
    db = open_database(args.db)
    try:
        for t in db.tables():
            cols = db.columns(t)
            print(f"[{t}] {db.count(t)} 行")
            for c in cols:
                mark = " (PK)" if c.pk else ""
                print(f"    - {c.name:<16} {c.decl_type:<10} {c.affinity}{mark}")
    finally:
        db.close()
    return 0


# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    """定义全部子命令、参数与默认值。

    默认值在此处只影响 CLI；Web 页面与 Python API 可能使用其它默认值。
    """
    p = argparse.ArgumentParser(
        prog="dbwm",
        description=f"DBWM 关系型数据库鲁棒水印系统 v{__version__}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("--version", action="version", version=f"dbwm {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    # init
    q = sub.add_parser("init", help="生成演示数据库")
    q.add_argument("--db", default="data/demo.db")
    q.add_argument("--rows", type=int, default=20000)
    q.add_argument("--customers", type=int, default=5000)
    q.add_argument("--seed", type=int, default=20261203)
    q.set_defaults(func=cmd_init)

    # embed
    q = sub.add_parser("embed", help="嵌入水印")
    q.add_argument("--db", required=True)
    q.add_argument("--out", help="输出数据库（缺省则在原库上就地嵌入）")
    q.add_argument("--table", default="sales")
    q.add_argument("--key", default=None, help="主键列名（缺省取表的主键）")
    q.add_argument("--message", required=True, help="版权消息，将散列成水印比特")
    q.add_argument("--passphrase", default=None)
    q.add_argument("--passphrase-file", default=None)
    q.add_argument("--bits", type=int, default=128)
    q.add_argument("--scheme", default="qim", choices=["qim", "lsb"])
    q.add_argument("--repetition", type=int, default=None)
    q.add_argument("--protected", default="amount")
    q.add_argument("--budget", type=float, default=0.001)
    q.add_argument("--max-ratio", type=float, default=0.02)
    q.add_argument("--iterations", type=int, default=100000)
    q.add_argument("--columns", default=None, help='JSON: {"price": {"delta": 2.0}}')
    q.add_argument("--meta-out", default=None)
    q.set_defaults(func=cmd_embed)

    # extract
    q = sub.add_parser("extract", help="提取水印")
    q.add_argument("--db", required=True)
    q.add_argument("--meta", required=True)
    q.add_argument("--passphrase", default=None)
    q.add_argument("--passphrase-file", default=None)
    q.add_argument("--wm-hex", default=None)
    q.add_argument("--message", default=None)
    q.add_argument("--json", action="store_true")
    q.set_defaults(func=cmd_extract)

    # attack
    q = sub.add_parser("attack", help="对数据库副本施加攻击")
    q.add_argument("--db", required=True)
    q.add_argument("--meta", required=True)
    q.add_argument("--out", required=True)
    q.add_argument("--type", required=True,
                   choices=["insert", "delete", "keep", "modify", "reorder",
                            "add_column", "drop_column", "combined", "none"])
    q.add_argument("--rate", type=float, default=0.3)
    q.add_argument("--mode", default="uniform", choices=["uniform", "small", "round", "residue"])
    q.add_argument("--seed", type=int, default=1)
    q.add_argument("--passphrase", default=None)
    q.add_argument("--passphrase-file", default=None)
    q.set_defaults(func=cmd_attack)

    # inspect
    q = sub.add_parser("inspect", help="查看水印元数据")
    q.add_argument("--meta", required=True)
    q.set_defaults(func=cmd_inspect)

    # tables
    q = sub.add_parser("tables", help="列出表与列")
    q.add_argument("--db", required=True)
    q.set_defaults(func=cmd_tables)

    # bench
    q = sub.add_parser("bench", help="运行完整实验")
    q.add_argument("--out", default="results")
    q.add_argument("--trials", type=int, default=8)
    q.add_argument("--rows", type=int, default=20000)
    q.add_argument("--bits", type=int, default=128)
    q.add_argument("--quick", action="store_true")
    q.set_defaults(func=cmd_bench)

    # web
    q = sub.add_parser("web", help="启动 Web 演示控制台")
    q.add_argument("--host", default="127.0.0.1")
    q.add_argument("--port", type=int, default=8770)
    q.add_argument("--db", default="data/demo.db")
    q.add_argument("--meta", default=None)
    q.set_defaults(func=cmd_web)

    return p


def main(argv=None) -> int:
    """解析命令行并执行对应 cmd_*；返回进程退出码。"""
    # Windows 终端编码可能无法显示某些中文/符号：将输出流设为可替换而不中断程序。
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except Exception:
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
