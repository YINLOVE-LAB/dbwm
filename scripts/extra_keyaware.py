# -*- coding: utf-8 -*-
"""补充实验：密钥泄露后的定向翻转攻击（更细的比例点），并合并进 benchmark.json。"""

from __future__ import annotations

import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from dbwm.attacks import AttackSpec, apply_attack
from dbwm.crypto import KeySet, b64d, derive_master
from dbwm.dataset import build_demo_database
from dbwm.watermark import EmbedConfig, embed_database, extract_database

RESULTS = os.path.join(ROOT, "results", "benchmark.json")
RATES = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.85, 1.00]


def main():
    with open(RESULTS, "r", encoding="utf-8") as fh:
        data = json.load(fh)

    rows = data["meta"]["rows"]
    bits = data["meta"]["watermark_bits"]
    work = tempfile.mkdtemp(prefix="dbwm_extra_")
    demo = os.path.join(work, "demo.db")
    build_demo_database(demo, rows=rows, customers=max(200, rows // 4), seed=20261203 + 7)

    cfg = EmbedConfig(table="sales", protected=["amount"], scheme="qim", watermark_bits=bits)
    meta = embed_database(demo, os.path.join(work, "wm.db"),
                          message="DBWM-2026-DEMO-0001",
                          passphrase="correct horse battery staple", config=cfg)
    keys = KeySet(derive_master("correct horse battery staple",
                                b64d(meta["kdf"]["salt"]), meta["kdf"]["iterations"]))

    out = []
    for rate in RATES:
        spec = AttackSpec("modify", rate, "residue", name=f"x{rate:g}")
        att = os.path.join(work, f"att_{rate:g}.db")
        info = apply_attack(os.path.join(work, "wm.db"), att, meta, spec, seed=11, keys=keys)
        res = extract_database(att, meta, passphrase="correct horse battery staple")
        out.append({
            "attack": spec.to_dict(),
            "ber": res["ber"],
            "extraction_rate": res["extraction_rate"],
            "detected": bool(res["detected"]),
            "chip_accuracy": res["chip_accuracy"],
            "modified_cells": info.get("modified_cells"),
        })
        print(f"rate={rate:.2f} BER={res['ber']:.4f} acc={res['extraction_rate']:.4f} "
              f"chip={res['chip_accuracy']:.4f} cells={info.get('modified_cells')}")

    data["key_aware"] = out
    data["meta"]["key_aware_note"] = "补充实验：同配置、同一随机种子重新嵌入后逐比例测试"
    with open(RESULTS, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
    print("merged ->", RESULTS)


if __name__ == "__main__":
    main()
