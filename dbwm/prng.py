# -*- coding: utf-8 -*-
"""确定性伪随机发生器。

水印系统要求：同一密钥、同一主键必须得到同一随机结果，且与 Python 版本、
平台、随机数库实现无关。因此这里不使用 ``random`` 模块，而是用
``SHA-256(seed || counter)`` 构造计数器模式字节流，再经拒绝采样得到无偏整数。

安全性：输出在计算上不可与真随机区分（基于 SHA-256 的 PRF 假设）；在不知道
密钥的情况下无法预测任何一行的分组位置。
"""

from __future__ import annotations

import hashlib

__all__ = ["CounterPRNG", "keyed_permutation", "keyed_bits"]


class CounterPRNG:
    """基于 SHA-256 计数器模式的伪随机比特流。"""

    __slots__ = ("_seed", "_counter", "_buf")

    def __init__(self, seed: bytes, domain: bytes = b"") -> None:
        """用 (domain, seed) 初始化哈希状态，而不是直接使用原始 seed。

        多一次 domain 混淆可避免同一 seed 在不同用途下产生相同随机流；
        ``0x1f`` 是域字符串与 seed 之间的非歧义分隔字节。
        """
        self._seed = hashlib.sha256(domain + b"\x1f" + seed).digest()
        self._counter = 0
        self._buf = b""

    # --- 底层 -------------------------------------------------------------
    def _refill(self) -> None:
        """生成下一个 32 字节块并追加到内部缓冲区；计数器单调递增。"""
        # 计数器模式：第 i 个字节块 = SHA-256(seed || i)，计数器用大端 8 字节编码
        block = hashlib.sha256(self._seed + self._counter.to_bytes(8, "big")).digest()
        self._counter += 1
        self._buf += block

    def getrandbits(self, k: int) -> int:
        """返回 k 个随机比特组成的无符号整数。"""
        if k <= 0:
            return 0
        nbytes = (k + 7) // 8
        while len(self._buf) < nbytes:
            self._refill()
        # 取走 nbytes 个字节后，右移丢弃多出来的高位比特，保证恰好 k 位
        chunk, self._buf = self._buf[:nbytes], self._buf[nbytes:]
        value = int.from_bytes(chunk, "big")
        return value >> (nbytes * 8 - k)

    def randbelow(self, n: int) -> int:
        """返回 [0, n) 上的均匀整数（拒绝采样，无模偏差）。"""
        if n <= 0:
            raise ValueError("n 必须为正整数")
        if n == 1:
            return 0
        # 拒绝采样：2^k 未必被 n 整除，直接取模会有偏差，故丢弃 >= n 的结果
        k = (n - 1).bit_length()
        while True:
            x = self.getrandbits(k)
            if x < n:
                return x

    def random(self) -> float:
        """返回 [0, 1) 上的均匀浮点数（53 位精度）。"""
        # 53 位是 IEEE-754 双精度尾数宽度，1/2^53 步长可被精确表示
        return self.getrandbits(53) / float(1 << 53)

    def randint(self, a: int, b: int) -> int:
        """返回 [a, b] 上的均匀整数。"""
        if b < a:
            raise ValueError("b 必须不小于 a")
        return a + self.randbelow(b - a + 1)


def keyed_permutation(seed: bytes, n: int, domain: bytes = b"perm") -> list[int]:
    """生成 [0, n) 的密钥化随机置换（Fisher–Yates）。

    返回值 ``order`` 满足：``order`` 是 0..n-1 的排列。codec 用它来构造
    ``bit_of_chip[g] = order[g] % L``。相同 seed/domain 必须得到相同结果，
    这是嵌入端与提取端不需要保存 perm 就能重新同步的前提。
    """
    prng = CounterPRNG(seed, domain)
    order = list(range(n))
    # Fisher–Yates 洗牌：从后往前，每一步在 [0, i] 内取随机下标交换
    for i in range(n - 1, 0, -1):
        j = prng.randbelow(i + 1)
        order[i], order[j] = order[j], order[i]
    return order


def keyed_bits(seed: bytes, n: int, domain: bytes = b"bits") -> list[int]:
    """生成长度为 n 的密钥化随机比特序列（0/1）。"""
    prng = CounterPRNG(seed, domain)
    return [prng.getrandbits(1) for _ in range(n)]
