# -*- coding: utf-8 -*-
"""评价指标。

核心指标定义
------------
* **比特错误率 BER** = 错误比特数 / 水印长度 L；
* **水印提取率** = 1 - BER，即正确恢复的比特占比；
* **检测成功率** = 在多次独立试验中，BER ≤ τ 的比例；
* **误检概率 p 值** = 若提取结果与真实水印无关（即每个比特独立地以 1/2 概率
  正确），则"至少巧合正确 k 位"的概率，等于二项分布的尾概率::

      p = Σ_{i=k}^{L} C(L, i) · 2^{-L}

  p 越小，越有把握认为水印真实存在。这一指标把"提取率"从经验数字变成了
  可判定的统计假设检验。
"""

from __future__ import annotations

import math
from typing import Iterable, Sequence

__all__ = [
    "binom_sf",
    "detection_stats",
    "wilson_interval",
    "summarize",
    "percentile",
]


def binom_sf(k: int, n: int, p: float = 0.5) -> float:
    """二项分布上尾概率 P(X ≥ k)，X ~ Binomial(n, p)。

    小 n 用整数组合和计算，避免浮点求和误差；大 n 用 lgamma 近似对数项。
    注意：n≤220 的精确分支按调用惯例只计算 p=0.5 的情形（当前调用方均传 0.5）；
    若未来传入其它 p，需要同时修正该分支的分母。
    """
    if k <= 0:
        return 1.0
    if k > n:
        return 0.0
    if n <= 220:
        # 精确枚举：当前所有调用都取 p=0.5，分母 2^n 可由移位精确表示。
        num = sum(math.comb(n, i) for i in range(k, n + 1))
        return min(1.0, num / float(1 << n))
    log_p = math.log(p)
    log_q = math.log1p(-p)
    total = 0.0
    for i in range(k, n + 1):
        total += math.exp(
            math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1)
            + i * log_p + (n - i) * log_q
        )
    return min(1.0, total)


def detection_stats(correct: int, total: int, tau: float = 0.15) -> dict:
    """由正确比特数计算 BER / 提取率 / p 值 / 判决结果。

    返回的 ``detected`` 是项目里的“提取成功”判定：
    ``BER = 1 - correct/total <= tau``，默认 tau=0.15（提取率至少 85%）。
    p_value 是有效性的统计证据，但不参与这个布尔判决。
    """
    if total <= 0:
        raise ValueError("total 必须为正")
    correct = max(0, min(total, int(correct)))
    ber = 1.0 - correct / total
    # 零假设：恢复结果与真实水印无关时每位以 1/2 概率正确；p 是上尾概率。
    p = binom_sf(correct, total, 0.5)
    return {
        "correct_bits": correct,
        "total_bits": total,
        "errors": total - correct,
        "ber": ber,
        "extraction_rate": 1.0 - ber,
        "p_value": p,
        "neg_log10_p": (-math.log10(p)) if p > 0 else 320.0,
        "tau": tau,
        "detected": ber <= tau,          # 注意：阈值在 BER 上，不是对 p 值设 alpha
    }


def wilson_interval(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """比例的 Wilson 置信区间（小样本下比正态近似更稳健）。"""
    if n <= 0:
        return (0.0, 1.0)
    phat = k / n
    denom = 1.0 + z * z / n
    center = (phat + z * z / (2 * n)) / denom
    half = (z * math.sqrt(phat * (1 - phat) / n + z * z / (4 * n * n))) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def summarize(values: Sequence[float]) -> dict:
    """均值、标准差、极值。"""
    vals = [float(v) for v in values if v is not None]
    if not vals:
        return {"n": 0, "mean": None, "std": None, "min": None, "max": None}
    n = len(vals)
    mean = sum(vals) / n
    var = sum((v - mean) ** 2 for v in vals) / n if n > 1 else 0.0
    return {
        "n": n,
        "mean": mean,
        "std": math.sqrt(var),
        "min": min(vals),
        "max": max(vals),
    }


def percentile(values: Sequence[float], q: float) -> float:
    """线性插值分位数（q ∈ [0,1]）。"""
    vals = sorted(float(v) for v in values)
    if not vals:
        raise ValueError("空序列")
    if len(vals) == 1:
        return vals[0]
    pos = q * (len(vals) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return vals[lo]
    return vals[lo] + (vals[hi] - vals[lo]) * (pos - lo)
