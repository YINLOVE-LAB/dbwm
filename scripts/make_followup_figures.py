# -*- coding: utf-8 -*-
"""生成 16/17 页重跑后的图表与汇总。"""
from __future__ import annotations

import collections
import json
import math
import statistics
from pathlib import Path

from dbwm import charts

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "results"
FIG = RES / "fig"
FIG.mkdir(parents=True, exist_ok=True)


def mean_by(records, key_fields, value_field="extraction_rate"):
    buckets = collections.defaultdict(list)
    for r in records:
        buckets[tuple(r[k] for k in key_fields)].append(r[value_field])
    return {k: statistics.mean(v) for k, v in buckets.items()}


def main():
    bench = json.loads((RES / "benchmark.json").read_text(encoding="utf-8"))
    follow = json.loads((RES / "followup_qim_vs_lsb.json").read_text(encoding="utf-8"))

    # 16-left: main 20k uniform rewrite, regenerate with a 0–100% y-axis.
    agg = mean_by(bench["main"], ["scheme", "attack_key"])
    rates = [0, 30, 60, 80, 90, 95, 100]
    keys = ["none"] + [f"modify:uniform:{r / 100:g}" for r in rates[1:]]
    series = []
    for scheme, name, color in (
        ("qim", "DM-QIM（本文）", charts.Palette.blue),
        ("lsb", "LSB 基线", charts.Palette.orange),
    ):
        series.append({"name": name, "values": [agg[(scheme, k)] for k in keys], "color": color})
    charts.line_chart(
        str(FIG / "followup_uniform_rewrite_20k.png"),
        rates, series,
        title="", xlabel="被重写的行比例（%）", ylabel="水印提取率",
        ylim=(0.0, 1.0), yfmt="{:.0%}", xfmt="{:g}", annotate=False,
    )

    # 16-right: repetition ablation, only rewrite-80 bars (delete/insert are all 100%).
    reps = sorted({r["repetition"] for r in bench["repetition"]})
    rep_vals = []
    for r in reps:
        vals = [x["extraction_rate"] for x in bench["repetition"]
                if x["repetition"] == r and x["attack_key"] == "modify:uniform:0.8"]
        rep_vals.append(statistics.mean(vals))
    charts.grouped_bar_chart(
        str(FIG / "followup_repetition_rewrite80.png"),
        [str(r) for r in reps],
        [{"name": "重写 80%", "values": rep_vals, "color": charts.Palette.orange}],
        title="", ylabel="水印提取率", xlabel="重复度 r",
        ylim=(0.0, 1.0), yfmt="{:.0%}", value_fmt="{:.1%}",
        width=950, height=520,
    )

    # 17: fair follow-up, round-rate sweep at 2000 rows, 20 new seeds.
    sweep = follow["round_sweep_2000"]
    by_rate = {}
    for r in sorted({x["rate"] for x in sweep}):
        by_rate[r] = {}
        for scheme in ("qim", "lsb"):
            rs = [x for x in sweep if x["rate"] == r and x["scheme"] == scheme]
            by_rate[r][scheme] = statistics.mean(x["extraction_rate"] for x in rs)
    xs = [int(round(r * 100)) for r in sorted(by_rate)]
    charts.line_chart(
        str(FIG / "followup_round_sweep_2000.png"), xs,
        [
            {"name": "DM-QIM", "values": [by_rate[r / 100]["qim"] for r in xs], "color": charts.Palette.blue},
            {"name": "LSB", "values": [by_rate[r / 100]["lsb"] for r in xs], "color": charts.Palette.orange},
        ],
        title="", xlabel="被取整的行比例（%）", ylabel="水印提取率",
        ylim=(0.0, 1.0), yfmt="{:.0%}", xfmt="{:g}", annotate=False,
        width=760, height=460,
    )

    # Summary for the answer and for the slide copy.
    summary = {"main": [], "sweep": []}
    for rows in (2000, 5000):
        for spec in ("modify:round:0.5", "modify:small:0.5", "modify:uniform:0.7"):
            q = {r["trial"]: r for r in follow["main"]
                 if r["rows"] == rows and r["scheme"] == "qim" and r["attack_key"] == spec}
            l = {r["trial"]: r for r in follow["main"]
                 if r["rows"] == rows and r["scheme"] == "lsb" and r["attack_key"] == spec}
            diffs = [(q[t]["extraction_rate"] - l[t]["extraction_rate"]) * 100 for t in sorted(q)]
            avg = statistics.mean(diffs)
            se = statistics.stdev(diffs) / math.sqrt(len(diffs))
            summary["main"].append({
                "rows": rows, "attack": spec, "trials": len(q),
                "qim_mean_pct": round(statistics.mean(x["extraction_rate"] for x in q.values()) * 100, 2),
                "lsb_mean_pct": round(statistics.mean(x["extraction_rate"] for x in l.values()) * 100, 2),
                "diff_pp": round(avg, 2),
                "diff_ci95": [round(avg - 2.093 * se, 2), round(avg + 2.093 * se, 2)],
                "qim_detected": sum(x["detected"] for x in q.values()),
                "lsb_detected": sum(x["detected"] for x in l.values()),
            })
    for r in xs:
        rate = r / 100
        entry = {"rate": rate}
        for scheme in ("qim", "lsb"):
            rr = [x for x in sweep if x["rate"] == rate and x["scheme"] == scheme]
            entry[scheme + "_pct"] = round(statistics.mean(x["extraction_rate"] for x in rr) * 100, 2)
            entry[scheme + "_detected"] = sum(x["detected"] for x in rr)
        summary["sweep"].append(entry)
    (RES / "followup_qim_vs_lsb_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(summary["main"], ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
