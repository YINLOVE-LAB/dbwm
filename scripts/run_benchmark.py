# -*- coding: utf-8 -*-
"""运行完整实验并保存结果。"""
import argparse
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from dbwm.benchmark import run_experiments, summarize_main


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(ROOT, "results"))
    ap.add_argument("--trials", type=int, default=8)
    ap.add_argument("--rows", type=int, default=20000)
    ap.add_argument("--bits", type=int, default=128)
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--only", default="", help="逗号分隔：main,size,repetition")
    args = ap.parse_args()

    t0 = time.time()
    report = run_experiments(
        args.out,
        trials=args.trials,
        rows=args.rows,
        watermark_bits=args.bits,
        quick=args.quick,
    )
    path = report.save(os.path.join(args.out, "benchmark.json"))
    print("saved", path, "in", round(time.time() - t0, 1), "s")

    print("\n=== 主实验汇总 ===")
    rows = summarize_main(report.data)
    print(f"{'scheme':<6}{'attack':<22}{'BER':>8}{'acc':>8}{'detect':>8}{'chip':>8}")
    for r in rows:
        print(f"{r['scheme']:<6}{r['attack_key']:<22}{r['ber_mean']:>8.4f}"
              f"{r['extraction_mean']:>8.4f}{r['detect_rate']:>8.2f}{r['chip_accuracy_mean']:>8.4f}")


if __name__ == "__main__":
    main()
