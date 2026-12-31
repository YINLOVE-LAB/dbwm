# -*- coding: utf-8 -*-
"""数值载体的比特嵌入算子（整数格点空间 + 抖动量化）。

一、为什么在格点上运算
----------------------
设某一列的最小计量单位为 ``quantum``（整数列为 1；保留 2 位小数的实数列为 0.01），
任何合法取值都可写成 ``u · quantum``，``u`` 为整数。嵌入/提取只在整数 ``u`` 上
进行：

* 避免浮点误差累积；
* 重建值天然落在原列的小数网格上，不会凭空产生"多余精度"
  （若把 0.05 改成 0.050025，审计者一眼就能看出数据被动过）；
* 整数列与实数列共用同一套代码，只是 ``quantum`` 不同。

二、DM-QIM（Dither Modulation QIM，抖动量化索引调制）
---------------------------------------------------
标准 QIM 用步长 ``U`` 划分格点，并在每个格点 ±U/4 处放两个重建电平::

    q = round(u / U),  r = u - qU ∈ [-U/2, U/2)
    bit = 1 (r > 0) / 0 (r ≤ 0)
    嵌入：bit 不符时 u ← qU ± U/4

解码只依赖残差符号，因此加性扰动小于 ``U/4`` 格点时判决不变。

但标准 QIM 有一个致命弱点：所有单元格共用同一套格点相位，残差会堆在 ±U/4
附近，攻击者用直方图即可估计出 U，再用"镜像残差"的盲操作把所有比特翻转。
DM-QIM 因此为**每个单元格**引入一个由密钥派生的整数抖动 ``d ∈ [0, U)``，
把格点整体平移::

    q = round((u-d) / U),  r = u - d - qU
    bit = 1 (r > 0) / 0 (r ≤ 0)
    嵌入：u ← qU + d ± U/4

效果：
* 单元格外表上残差呈均匀分布，不泄露 U，也没有可供统计检测的"水印指纹"；
* d 由 HMAC(主键, 列名) 决定，不知道密钥就无法还原格点原点，
  "镜像残差"式盲攻击退化为随机扰动；
* 解码端同样按密钥计算 d，因此完全无损地照常判决。

三、LSB 基线
------------
``U = 1``，直接改写最低位。失真最小，但任意 1 个格点的扰动都会使单元失效，
用于在实验中与 DM-QIM 形成对照。
"""

from __future__ import annotations

import math
from typing import Optional

__all__ = [
    "SCHEME_QIM",
    "SCHEME_LSB",
    "round_half_up",
    "units_from_value",
    "value_from_units",
    "decode_units",
    "embed_units",
    "decode_value",
    "embed_value",
    "max_distortion",
    "units_per_symbol",
]

SCHEME_QIM = "qim"
SCHEME_LSB = "lsb"


def round_half_up(x: float) -> int:
    """四舍五入（.5 向上），避免 Python 银行家舍入造成的编解码不一致。"""
    return int(math.floor(x + 0.5))


# ---------------------------------------------------------------------------
# 值 <-> 格点
# ---------------------------------------------------------------------------
def units_from_value(value: float, quantum: float) -> int:
    """物理值 → 整数格点：u = round_half_up(value / q)。

    先除 q 再四舍五入，而不是直接对浮点值取整，是为了让所有操作都落在
    同一套整数格点上；quantum 必须为正。
    """
    if quantum <= 0:
        raise ValueError("quantum 必须为正")
    return round_half_up(float(value) / quantum)


def value_from_units(u: int, quantum: float, decimals: int) -> float:
    """把格点整数还原为列值；实数列再按原列精度取整，保证数值"看起来正常"。"""
    v = u * quantum
    if decimals <= 0:
        return float(round(v)) if quantum >= 1 else float(v)
    return float(round(v, decimals))


# ---------------------------------------------------------------------------
# 格点上的嵌入 / 提取
# ---------------------------------------------------------------------------
def decode_units(u: int, scheme: str, U: int, dither: int = 0) -> int:
    """从整数格点 u 读出一个目标比特（不修改数据库中的值）。

    QIM：把坐标平移到 d 之后，取它到最近 U 的倍数（q·U）的残差符号；
         残差 > 0 读 1，否则读 0。符号为 0 的边界点按 0 处理。
    LSB：直接取 u 的最低位（u & 1）。
    """
    if scheme == SCHEME_QIM:
        if U < 4:
            raise ValueError("QIM 的 U 至少为 4")
        # 用 dither 平移格点后找最近的量化单元中心 q·U；残差落在 (-U/2, U/2] 内
        u2 = u - dither
        q = round_half_up(u2 / U)
        return 1 if (u2 - q * U) > 0 else 0
    if scheme == SCHEME_LSB:
        return u & 1
    raise ValueError(f"未知嵌入方案：{scheme}")


def embed_units(u: int, bit: int, scheme: str, U: int, dither: int = 0) -> int:
    """把整数格点 u 改成承载目标 bit 的新格点（纯函数）。

    如果当前已经能读出目标 bit，刻意保持原值不动，以减少失真并避免写出
    “改变但没有必要”的数值。若需要翻转：
      * QIM：写到离判决边界（q·U+d）±U/4 的位置；U/4 的抗噪余量来自这里。
      * LSB：只改最低位 u&1。
    """
    bit = 1 if bit else 0
    if decode_units(u, scheme, U, dither) == bit:
        # 已符合目标：不动原值，保留原值在格点内的位置；这是减少失真的优化。
        return u
    if scheme == SCHEME_QIM:
        u2 = u - dither
        q = round_half_up(u2 / U)
        # 规划器保证 U 为 4 的倍数；±U/4 是判决边界两侧的重建电平。
        quarter = U // 4
        return q * U + dither + (quarter if bit else -quarter)
    if scheme == SCHEME_LSB:
        # 清掉末位后写入目标 bit，保证结果在 [0,∞) 非负整数范围内。
        return u - (u & 1) + bit
    raise ValueError(f"未知嵌入方案：{scheme}")


def units_per_symbol(delta: float, quantum: float) -> int:
    """由物理步长 Δ 与计量单位换算"每符号格点数" U。"""
    return max(int(round(float(delta) / float(quantum))), 1)


# ---------------------------------------------------------------------------
# 值层面的封装
# ---------------------------------------------------------------------------
def decode_value(value: float, scheme: str, U: int, quantum: float, dither: int = 0) -> int:
    """物理值 → 格点 → 一个比特的便捷封装；不修改数据库。"""
    return decode_units(units_from_value(value, quantum), scheme, U, dither)


def embed_value(
    value: float,
    bit: int,
    scheme: str,
    U: int,
    quantum: float,
    decimals: int,
    *,
    dither: int = 0,
    min_value: Optional[float] = None,
    max_value: Optional[float] = None,
) -> Optional[float]:
    """把比特写入数值；超出取值约束或精度不可表示时返回 ``None``。"""
    u = units_from_value(value, quantum)
    target_u = embed_units(u, bit, scheme, U, dither)
    if target_u == u:
        return value
    # 如果值域边界指定了上下限，候选新值不能越界（sqlite 的 CHECK/业务语义）。
    if min_value is not None and target_u * quantum < min_value - 1e-12:
        return None
    if max_value is not None and target_u * quantum > max_value + 1e-12:
        return None
    new_value = value_from_units(target_u, quantum, decimals)
    # 以最终写回的小数位再做一次往返解码：若精度舍入把目标 bit 冲掉，
    # 宁可跳过这一格，也不能写入一个与目标 bit 不一致的值。
    if decode_value(new_value, scheme, U, quantum, dither) != (1 if bit else 0):
        return None  # 精度不足导致编码失败，宁可跳过也不写入错误比特
    return new_value


def max_distortion(U: int, quantum: float, scheme: str = SCHEME_QIM) -> float:
    """单值失真上界。

    QIM：原值落在以 ``qU+d`` 为中心、半宽 ``U/2`` 的区间内，重建电平在 ``±U/4``，
    故格点距离 ≤ ``3U/4``。LSB：至多改动 1 个格点。
    """
    if scheme == SCHEME_QIM:
        return 0.75 * U * quantum
    return 1.0 * quantum
