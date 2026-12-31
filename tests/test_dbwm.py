# -*- coding: utf-8 -*-
"""DBWM 单元测试。

运行：``python -m unittest tests.test_dbwm -v``
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dbwm.attacks import AttackSpec, apply_attack
from dbwm.codec import CodecParams, RepetitionCodec
from dbwm.crypto import KeySet, derive_master, new_salt, wm_bits_from_message, wm_commitment
from dbwm.dataset import build_demo_database
from dbwm.metrics import binom_sf, detection_stats, wilson_interval
from dbwm.prng import CounterPRNG, keyed_permutation
from dbwm.qim import (
    SCHEME_LSB,
    SCHEME_QIM,
    decode_value,
    embed_value,
    max_distortion,
    units_from_value,
)
from dbwm.schema import open_database, plan_columns
from dbwm.watermark import EmbedConfig, embed_database, extract_database, load_metadata

PASS = "unit-test-passphrase"
MSG = "DBWM unit test watermark"


class TestPRNG(unittest.TestCase):
    def test_deterministic(self):
        a = CounterPRNG(b"seed", b"d")
        b = CounterPRNG(b"seed", b"d")
        self.assertEqual([a.getrandbits(64) for _ in range(5)],
                         [b.getrandbits(64) for _ in range(5)])

    def test_different_seed_differs(self):
        a = CounterPRNG(b"seed-a", b"d")
        b = CounterPRNG(b"seed-b", b"d")
        self.assertNotEqual([a.getrandbits(32) for _ in range(8)],
                            [b.getrandbits(32) for _ in range(8)])

    def test_randbelow_range(self):
        p = CounterPRNG(b"s", b"r")
        vals = [p.randbelow(7) for _ in range(2000)]
        self.assertTrue(all(0 <= v < 7 for v in vals))
        counts = {i: vals.count(i) for i in range(7)}
        for i in range(7):
            self.assertGreater(counts[i], 200, f"分布不均：{counts}")

    def test_permutation(self):
        perm = keyed_permutation(b"key", 128)
        self.assertEqual(sorted(perm), list(range(128)))


class TestCodec(unittest.TestCase):
    def setUp(self):
        # 固定盐值，使编解码测试完全可复现
        self.keys = KeySet(derive_master(PASS, b"\x02" * 16, 10_000))
        self.params = CodecParams(length=64, repetition=7)
        self.codec = RepetitionCodec(self.params, self.keys)
        self.bits = wm_bits_from_message(MSG, 64)

    def test_roundtrip(self):
        chips = self.codec.encode(self.bits)
        self.assertEqual(len(chips), 64 * 7)
        signals = [1.0 if c else -1.0 for c in chips]
        decoded, conf = self.codec.decode_soft(signals)
        self.assertEqual(decoded, self.bits)
        self.assertAlmostEqual(min(conf), 1.0)

    def test_noise_tolerance(self):
        """重复码 r=7 的理论纠错能力：每位最多 3 个 chip 翻转（⌊(7−1)/2⌋）仍可纠正。"""
        chips = self.codec.encode(self.bits)
        noise = list(chips)
        bit_of_chip = self.codec._bit_of_chip
        for j in range(self.codec.L):
            flipped = 0
            for g in range(self.codec.C):
                if bit_of_chip[g] == j:
                    noise[g] ^= 1
                    flipped += 1
                    if flipped == 3:
                        break
            self.assertEqual(flipped, 3, "每位应恰有 r=7 个 chip")
        signals = [1.0 if c else -1.0 for c in noise]
        decoded, _ = self.codec.decode_soft(signals)
        self.assertEqual(decoded, self.bits, "每位 3 个 chip 翻转应能被纠正")

    def test_wrong_key_fails(self):
        other = RepetitionCodec(self.params, KeySet(derive_master("other", new_salt(), 10_000)))
        chips = self.codec.encode(self.bits)
        signals = [1.0 if c else -1.0 for c in chips]
        decoded, _ = other.decode_soft(signals)
        errors = sum(1 for a, b in zip(decoded, self.bits) if a != b)
        self.assertGreater(errors, 15)


class TestQIM(unittest.TestCase):
    def test_roundtrip_real(self):
        for v in (0.0, 1.23, 685.63, -12.5, 99999.99):
            for bit in (0, 1):
                out = embed_value(v, bit, SCHEME_QIM, 256, 0.01, 2)
                self.assertIsNotNone(out)
                self.assertEqual(decode_value(out, SCHEME_QIM, 256, 0.01), bit)

    def test_roundtrip_int(self):
        for v in (0, 7, 1234, -99):
            for bit in (0, 1):
                out = embed_value(v, bit, SCHEME_QIM, 16, 1.0, 0)
                self.assertIsNotNone(out)
                self.assertEqual(decode_value(out, SCHEME_QIM, 16, 1.0), bit)
                self.assertEqual(out, int(out))

    def test_distortion_bound(self):
        delta = 256 * 0.01
        bound = max_distortion(256, 0.01)
        self.assertAlmostEqual(bound, 0.75 * delta)
        v = 685.63
        for bit in (0, 1):
            out = embed_value(v, bit, SCHEME_QIM, 256, 0.01, 2)
            self.assertLessEqual(abs(out - v), bound + 1e-9)

    def test_grid_preserved(self):
        v = 685.63
        out = embed_value(v, 1, SCHEME_QIM, 256, 0.01, 2)
        self.assertAlmostEqual(round(out, 2), out, places=9)
        self.assertEqual(len(f"{out:.2f}".split(".")[1]), 2)

    def test_noise_tolerance(self):
        v = 685.63
        out = embed_value(v, 1, SCHEME_QIM, 256, 0.01, 2)
        # 容忍 ±0.64（Δ/4）以内的扰动
        self.assertEqual(decode_value(out + 0.6, SCHEME_QIM, 256, 0.01), 1)
        self.assertEqual(decode_value(out - 0.6, SCHEME_QIM, 256, 0.01), 1)

    def test_dither_changes_lattice(self):
        v = 685.63
        a = embed_value(v, 1, SCHEME_QIM, 256, 0.01, 2, dither=0)
        b = embed_value(v, 1, SCHEME_QIM, 256, 0.01, 2, dither=64)
        self.assertNotEqual(a, b, "不同抖动相位应得到不同重建电平")
        self.assertEqual(decode_value(a, SCHEME_QIM, 256, 0.01, dither=0), 1)
        self.assertEqual(decode_value(b, SCHEME_QIM, 256, 0.01, dither=64), 1)
        # 用错误相位解码，比特被"打乱"
        decoded_wrong = decode_value(a, SCHEME_QIM, 256, 0.01, dither=64)
        self.assertIn(decoded_wrong, (0, 1))

    def test_lsb(self):
        out = embed_value(12, 1, SCHEME_LSB, 1, 1.0, 0)
        self.assertEqual(out % 2, 1)
        self.assertEqual(decode_value(out, SCHEME_LSB, 1, 1.0), 1)


class TestMetrics(unittest.TestCase):
    def test_binom(self):
        self.assertAlmostEqual(binom_sf(0, 64), 1.0)
        self.assertAlmostEqual(binom_sf(65, 64), 0.0)
        self.assertAlmostEqual(binom_sf(64, 64), 2.0 ** -64, places=18)
        # P(X≥32) 略大于 1/2，P(X≥33) 略小于 1/2（对称二项分布）
        self.assertGreater(binom_sf(32, 64), 0.5)
        self.assertLess(binom_sf(33, 64), 0.5)
        self.assertAlmostEqual(binom_sf(32, 64) + binom_sf(33, 64), 1.0, places=12)

    def test_detection(self):
        st = detection_stats(64, 64, tau=0.15)
        self.assertTrue(st["detected"])
        self.assertEqual(st["ber"], 0.0)
        st = detection_stats(30, 64, tau=0.15)
        self.assertFalse(st["detected"])

    def test_wilson(self):
        lo, hi = wilson_interval(10, 10)
        self.assertLess(lo, 1.0)
        self.assertGreater(lo, 0.6)
        self.assertEqual(hi, 1.0)


class TestPlanning(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="dbwm_plan_")
        cls.db = os.path.join(cls.tmp, "plan.db")
        build_demo_database(cls.db, rows=600, customers=50)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_protected_and_low_precision_excluded(self):
        db = open_database(self.db)
        try:
            specs, report = plan_columns(
                db, "sales", "id",
                explicit=None, protected=["amount"], budget=0.001, max_ratio=0.02,
            )
        finally:
            db.close()
        names = [s.name for s in specs]
        self.assertIn("price", names)
        self.assertNotIn("amount", names)      # 派生列受保护
        self.assertNotIn("quantity", names)    # 低精度列失真超预算
        for s in specs:
            self.assertGreaterEqual(s.units, 4)
            self.assertEqual(s.units % 4, 0)
        reasons = {r["name"]: r["reason"] for r in report}
        self.assertIn("受保护", reasons["amount"])
        self.assertIn("预算", reasons["quantity"])


class TestEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="dbwm_e2e_")
        cls.demo = os.path.join(cls.tmp, "demo.db")
        build_demo_database(cls.demo, rows=3000, customers=200)
        cls.meta = embed_database(
            cls.demo, os.path.join(cls.tmp, "wm.db"),
            message=MSG, passphrase=PASS,
            config=EmbedConfig(table="sales", protected=["amount"], watermark_bits=64),
        )

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_roundtrip(self):
        res = extract_database(os.path.join(self.tmp, "wm.db"), self.meta, passphrase=PASS)
        self.assertEqual(res["ber"], 0.0)
        self.assertTrue(res["detected"])
        self.assertLess(res["p_value"], 1e-12)

    def test_wrong_passphrase(self):
        res = extract_database(os.path.join(self.tmp, "wm.db"), self.meta, passphrase="nope")
        self.assertGreater(res["ber"], 0.25)
        self.assertFalse(res["detected"])

    def test_metadata_persisted(self):
        path = self.meta["meta_path"]
        self.assertTrue(os.path.exists(path))
        meta2 = load_metadata(path)
        self.assertEqual(meta2["codec"], self.meta["codec"])
        self.assertEqual(meta2["watermark"]["sha256"], self.meta["watermark"]["sha256"])
        json.dumps(meta2, ensure_ascii=False)

    def test_commitment(self):
        bits = wm_bits_from_message(MSG, 64)
        self.assertEqual(wm_commitment(bits), self.meta["watermark"]["sha256"])

    def test_distortion_bounded(self):
        for col, stat in self.meta["distortion"]["per_column"].items():
            self.assertLess(stat["relative_mae"], 0.01, col)
            self.assertLess(stat["max_abs_error"], 3.0, col)

    def _attack_and_extract(self, spec, seed=1):
        dst = os.path.join(self.tmp, f"att_{spec.name}.db")
        apply_attack(os.path.join(self.tmp, "wm.db"), dst, self.meta, spec, seed=seed)
        res = extract_database(dst, self.meta, passphrase=PASS)
        os.remove(dst)
        return res

    def test_insert_attack(self):
        res = self._attack_and_extract(AttackSpec("insert", 0.5, name="i50"))
        self.assertLess(res["ber"], 0.1)
        self.assertTrue(res["detected"])

    def test_delete_attack(self):
        res = self._attack_and_extract(AttackSpec("delete", 0.5, name="d50"))
        self.assertLess(res["ber"], 0.1)
        self.assertTrue(res["detected"])

    def test_modify_attack(self):
        res = self._attack_and_extract(AttackSpec("modify", 0.3, "uniform", name="m30"))
        self.assertLess(res["ber"], 0.15)
        self.assertTrue(res["detected"])

    def test_reorder_attack(self):
        res = self._attack_and_extract(AttackSpec("reorder", 0.0, name="r"))
        self.assertEqual(res["ber"], 0.0)

    def test_drop_column_attack(self):
        res = self._attack_and_extract(AttackSpec("drop_column", 0.0, name="dc"))
        self.assertLess(res["ber"], 0.2)


class TestUnits(unittest.TestCase):
    def test_units_from_value(self):
        self.assertEqual(units_from_value(685.63, 0.01), 68563)
        self.assertEqual(units_from_value(12, 1.0), 12)


if __name__ == "__main__":
    unittest.main(verbosity=2)
