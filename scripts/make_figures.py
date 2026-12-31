# -*- coding: utf-8 -*-
"""由实验结果生成报告图表。"""

from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from dbwm import charts
from dbwm.attacks import ATTACK_LIBRARY

RESULTS = os.path.join(ROOT, "results")
FIG = os.path.join(RESULTS, "fig")


def load(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def aggregate(records):
    out = {}
    for r in records:
        key = (r["scheme"], r["attack_key"])
        out.setdefault(key, []).append(r)
    agg = {}
    for key, recs in out.items():
        n = len(recs)
        agg[key] = {
            "n": n,
            "ber": sum(x["ber"] for x in recs) / n,
            "acc": sum(x["extraction_rate"] for x in recs) / n,
            "detect": sum(1 for x in recs if x["detected"]) / n,
            "chip": sum(x["chip_accuracy"] for x in recs) / n,
            "logp": sum(x["neg_log10_p"] for x in recs) / n,
            "rows": sum(x["rows_after"] for x in recs) / n,
        }
    return agg


def make_all(data_path: str = os.path.join(RESULTS, "benchmark.json")) -> dict:
    data = load(data_path)
    os.makedirs(FIG, exist_ok=True)
    agg = aggregate(data["main"])
    out = {}

    # ---- 图：架构与流程 ------------------------------------------------
    out["arch"] = charts.architecture_diagram(os.path.join(FIG, "fig_arch.png"))
    out["flow"] = charts.flow_diagram(os.path.join(FIG, "fig_flow.png"))

    # ---- 图：失真分布 ----------------------------------------------
    fid = data["fidelity"][0]
    errs = [e for e in fid["distortion"]["error_sample"] if e > 0]
    out["dist"] = charts.histogram(
        os.path.join(FIG, "fig_dist.png"), errs, bins=34,
        title="", xlabel="被改动单元格的绝对误差 |Δ|", ylabel="单元格数量",
        color=charts.Palette.blue, height=460,
    )

    # ---- 图：修改攻击曲线 --------------------------------------------
    rates = [0.0, 0.3, 0.6, 0.8, 0.9, 0.95, 1.0]
    keys = ["none"] + [f"modify:uniform:{r:g}" for r in rates[1:]]
    series = []
    for scheme, name, color in (("qim", "DM-QIM（本文）", charts.Palette.blue),
                                ("lsb", "LSB 基线", charts.Palette.orange)):
        vals = [agg.get((scheme, k), {}).get("acc") for k in keys]
        series.append({"name": name, "values": vals, "color": color})
    out["modify"] = charts.line_chart(
        os.path.join(FIG, "fig_modify.png"),
        [r * 100 for r in rates], series,
        title="", xlabel="被重写的行比例（%）", ylabel="水印提取率",
        ylim=(0.0, 1.02), yfmt="{:.0%}", xfmt="{:g}", annotate=False,
    )

    # ---- 图：全部攻击的提取率（横向条形） ------------------------------
    labels, values, colors = [], [], []
    for spec in ATTACK_LIBRARY:
        key = spec.key()
        a = agg.get(("qim", key))
        if not a:
            continue
        labels.append(spec.label)
        values.append(a["acc"])
        colors.append(charts.Palette.green if a["detect"] >= 0.999 else charts.Palette.red)
    out["attacks"] = charts.hbar_chart(
        os.path.join(FIG, "fig_attacks.png"), labels, values,
        title="", xlabel="水印提取率", xlim=(0.0, 1.02), value_fmt="{:.0%}",
        color=charts.Palette.blue, bar_colors=colors, height=max(360, 80 + len(labels) * 24),
    )

    # ---- 图：数据规模（已移除） -----------------------------------------
    # 早期 size 实验未强制 LSB 使用与 QIM 相同的载体列，跨方案对比不公平，
    # 对应的 fig_size.png / fig_compare.png 不再生成；方案对比一律使用
    # scripts/make_followup_figures.py 生成的 followup_*.png（同源库、同载体列、
    # 同攻击种子，仅嵌入算子不同）。benchmark.json 中的原始 size 数据保留备查。

    # ---- 图：重复度消融 -----------------------------------------------
    reps = sorted({r["repetition"] for r in data["repetition"]})
    by_rep = {}
    for rec in data["repetition"]:
        by_rep.setdefault((rec["repetition"], rec["attack_key"]), []).append(rec["extraction_rate"])
    rep_series = [
        ("delete:0.5", "删除 50%", charts.Palette.blue),
        ("modify:uniform:0.8", "重写 80%", charts.Palette.orange),
        ("insert:2", "插入 200%", charts.Palette.green),
    ]
    series = []
    for key, name, color in rep_series:
        vals = [sum(by_rep[(r, key)]) / len(by_rep[(r, key)]) if (r, key) in by_rep else None
                for r in reps]
        series.append({"name": name, "values": vals, "color": color})
    out["repetition"] = charts.line_chart(
        os.path.join(FIG, "fig_rep.png"), reps, series,
        title="", xlabel="重复度 r", ylabel="水印提取率",
        ylim=(0.0, 1.02), yfmt="{:.0%}", xfmt="{:g}",
    )

    # ---- 图：最坏情况 --------------------------------------------------
    worst = data["key_aware"]
    xs = [w["attack"]["rate"] * 100 for w in worst]
    ys = [w["extraction_rate"] for w in worst]
    out["worst"] = charts.line_chart(
        os.path.join(FIG, "fig_worst.png"), xs,
        [{"name": "密钥泄露 · 定向翻转", "values": ys, "color": charts.Palette.red}],
        title="", xlabel="被定向翻转的行比例（%）", ylabel="水印提取率",
        ylim=(0.0, 1.10), yfmt="{:.0%}", xfmt="{:g}", annotate=True,
    )

    return out


if __name__ == "__main__":
    figs = make_all(sys.argv[1] if len(sys.argv) > 1 else os.path.join(RESULTS, "benchmark.json"))
    for k, v in figs.items():
        print(k, "->", v)
