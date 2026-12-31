# -*- coding: utf-8 -*-
"""纠错编码层：重复码 + 密钥交织 + 比特白化。

为什么需要编码层？
------------------
数据库水印的载体单元（一行中的一个属性值）是"一次性"的：插入、删除、修改
都会让部分单元失效或翻转。若直接把 64 位水印逐位写入 64 个位置，任意一行的
损坏都会造成固定位置的比特错误。编码层通过三重手段解决：

1. **重复码（Repetition Code）**：每个水印比特复制 ``r`` 份，写入 ``r`` 个
   不同分组（chip），形成 ``(L, 1, r)`` 重复码，可纠正 ``⌊(r-1)/2⌋`` 个整块
   错误，并支持软判决合并。
2. **密钥交织（Interleaving）**：用密钥控制的置换打乱 chip 的物理顺序，使
   攻击者无论按主键顺序、还是按行号顺序删除/插入，都无法造成局部突发错误。
3. **比特白化（Whitening）**：chip 比特与密钥流异或，使嵌入的比特序列在统计
   上与随机序列不可区分；攻击者即使拿到部分明文-水印对，也无法归纳出规律。

记 ``C = L * r`` 为 chip 总数。发送顺序（分组编号） ``g ∈ [0, C)`` 上承载的
比特为::

    chip[g] = wm[ idx(g) ] XOR mask[g],   idx(g) = perm[g] mod L

其中 ``perm`` 是由 ``k_perm`` 生成的 ``[0, C)`` 随机置换。注意实现中用的是
``perm[g]``，不是它的逆；因为 ``perm`` 本身是一个完整排列，直接把
``perm[g] % L`` 当作第 g 个 chip 的比特下标即可。每个比特恰好收到 r 个 chip。
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .crypto import KeySet
from .prng import CounterPRNG, keyed_bits, keyed_permutation

__all__ = ["RepetitionCodec", "CodecParams"]


@dataclass
class CodecParams:
    """纠错编码参数（随元数据一起持久化）。"""

    length: int = 64          # 水印比特数 L
    repetition: int = 7       # 重复度 r
    scheme: str = "repetition"

    @property
    def chips(self) -> int:
        """总 chip 数 C = L × r。"""
        return self.length * self.repetition

    def to_dict(self) -> dict:
        """序列化到元数据；chips 为派生值，读写两端保持一致。"""
        return {
            "scheme": self.scheme,
            "length": self.length,
            "repetition": self.repetition,
            "chips": self.chips,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "CodecParams":
        """从元数据恢复编码参数；旧元数据缺省字段时使用默认值。"""
        return cls(
            length=int(data.get("length", 64)),
            repetition=int(data.get("repetition", 7)),
            scheme=str(data.get("scheme", "repetition")),
        )


class RepetitionCodec:
    """重复码编解码器（含交织与白化）。"""

    def __init__(self, params: CodecParams, keys: KeySet) -> None:
        """建立“发送序号 g → 水印比特 j”的映射。

        这一步只依赖 L、r 与两把密钥，不接触数据库：
          * k_perm → Fisher–Yates 置换，打散 chip 与比特的对应关系；
          * k_white → C 位掩码，决定每个 chip 是否做比特翻转（异或）。

        ``_bit_of_chip[g]`` 是第 g 个 chip 对应的 W 下标；因为 _perm 是完整
        排列，每个下标恰出现 r 次，即每位水印正好有 r 个副本。
        """
        if params.length <= 0:
            raise ValueError("水印长度必须为正")
        if params.repetition <= 0:
            raise ValueError("重复度必须为正")
        self.params = params
        self.L = params.length
        self.r = params.repetition
        self.C = params.chips

        # 发送顺序 g → 逻辑 chip 序号 c = _perm[g]（0..C-1 的一个排列）
        self._perm = keyed_permutation(keys.k_perm, self.C, b"dbwm/perm")
        # 每个 chip 是否白化翻转：独立的密钥化 0/1 掩码
        self._mask = keyed_bits(keys.k_white, self.C, b"dbwm/white")
        # 把逻辑 chip 序号 mod L 映射到水印比特下标；每个下标恰好 r 次
        self._bit_of_chip = [c % self.L for c in self._perm]

    # ------------------------------------------------------------------
    def encode(self, bits: list[int]) -> list[int]:
        """水印比特 → 发送序 chip 序列（长度 C = L×r）。

        先按 ``_bit_of_chip`` 复制同一比特到 r 个发送位置，再与白化掩码异或。
        这里的结果只决定每行最终要写入的目标 bit；具体写到哪一行哪个列，
        由 watermark.py 中的 k_group / k_attr / k_dither 决定。
        """
        if len(bits) != self.L:
            raise ValueError(f"水印长度不匹配：期望 {self.L}，实际 {len(bits)}")
        chips = [0] * self.C
        for g in range(self.C):
            chips[g] = (bits[self._bit_of_chip[g]] ^ self._mask[g]) & 1
        return chips

    # ------------------------------------------------------------------
    def decode_soft(self, signals: list[float]) -> tuple[list[int], list[float]]:
        """软判决译码。

        参数
        ----
        signals : 长度 C 的实数序列，``signals[g] > 0`` 倾向于比特 1，
            ``< 0`` 倾向于比特 0，绝对值表示置信度（建议归一化到 [-1, 1]）。

        返回
        ----
        (bits, conf) : 译出的 L 比特水印，以及每个比特的归一化置信度。
        """
        if len(signals) != self.C:
            raise ValueError(f"信号长度不匹配：期望 {self.C}，实际 {len(signals)}")
        evidence = [0.0] * self.L
        for g in range(self.C):
            s = signals[g]
            if s == 0.0:
                continue
            # 白化时做了异或，收到信号后做逆变换：mask=1 则取相反号
            if self._mask[g]:
                s = -s
            # 同一个比特的 r 个 chip 证据直接相加；正负强度都保留，不先硬判
            evidence[self._bit_of_chip[g]] += s

        bits: list[int] = []
        conf: list[float] = []
        for j in range(self.L):
            e = evidence[j]
            bits.append(1 if e > 0 else 0)
            # r 个 chip 每个最多贡献 1，故 |e|/r ∈ [0,1]；截断只是防浮点误差
            conf.append(min(1.0, abs(e) / float(self.r)))
        return bits, conf

    # ------------------------------------------------------------------
    def chip_truth(self, bits: list[int]) -> list[int]:
        """给定水印比特，返回每个分组应承载的真实 chip 值（用于诊断）。"""
        return self.encode(bits)

    def describe(self) -> str:
        """用于日志/网页显示的重复码摘要（非协议数据）。"""
        return (
            f"重复码 (L={self.L}, r={self.r}, C={self.C})"
            f"，可纠正约 {self.r // 2} 个 chip 错误"
        )
