# -*- coding: utf-8 -*-
"""密钥管理与伪随机函数。

密钥体系采用"一个主密钥 + 多个用途分离子密钥"的结构：

    passphrase ──PBKDF2-HMAC-SHA256(salt, iter)──► masterKey (256 bit)
                                                     │
        ┌──────────┬──────────┬──────────┬──────────┬──────────┐
        ▼          ▼          ▼          ▼          ▼
     k_group     k_attr     k_perm     k_white    k_dither
   (行→分组)   (行→载体列) (交织置换)  (比特白化)  (格点相位)

用途分离（domain separation）保证：即使某一用途的子密钥在某种攻击下泄露，
也无法推出其它用途的子密钥，从而不能反向定位全部嵌入位置。

当前主流程实际使用上述五把子密钥；``k_auth`` 仅作为预留属性保留，尚未被
嵌入/提取代码调用。不要把 HMAC 子密钥与本文件末尾的“水印比特散列”混为一谈：
前者保护位置与相位，后者只把版权消息映射成待写入的比特串。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
from dataclasses import dataclass

__all__ = [
    "SALT_LEN",
    "DEFAULT_ITERATIONS",
    "derive_master",
    "new_salt",
    "KeySet",
    "b64e",
    "b64d",
    "wm_bits_from_message",
    "wm_commitment",
]

SALT_LEN = 16
DEFAULT_ITERATIONS = 200_000

_SEP = b"\x1f"


def b64e(raw: bytes) -> str:
    """bytes → Base64 文本（写入元数据 JSON 用）。"""
    return base64.b64encode(raw).decode("ascii")


def b64d(text: str) -> bytes:
    """Base64 文本 → bytes。"""
    return base64.b64decode(text.encode("ascii"))


def new_salt() -> bytes:
    """生成随机盐值。"""
    return os.urandom(SALT_LEN)


def derive_master(passphrase: str, salt: bytes, iterations: int = DEFAULT_ITERATIONS) -> bytes:
    """由口令与盐值派生 256 位主密钥（PBKDF2-HMAC-SHA256）。"""
    if not isinstance(passphrase, str) or not passphrase:
        raise ValueError("口令不能为空")
    if len(salt) < 8:
        raise ValueError("盐值过短")
    if iterations < 10_000:
        raise ValueError("迭代次数过低，建议不低于 100000")
    # dklen=32 即 256 位主密钥；随机盐使彩虹表/预计算失效
    return hashlib.pbkdf2_hmac(
        "sha256", passphrase.encode("utf-8"), salt, iterations, dklen=32
    )


@dataclass(frozen=True)
class KeySet:
    """由主密钥派生出的用途分离子密钥集合。"""

    master: bytes

    @property
    def k_group(self) -> bytes:
        """行级 HMAC 分组密钥：HMAC(主键) → chip 分组号。"""
        return hmac.new(self.master, b"dbwm/v1/group", hashlib.sha256).digest()

    @property
    def k_attr(self) -> bytes:
        """行级 HMAC 选列密钥：HMAC(主键) → 载体列下标。"""
        return hmac.new(self.master, b"dbwm/v1/attr", hashlib.sha256).digest()

    @property
    def k_perm(self) -> bytes:
        """码字层交织密钥：作为 keyed_permutation() 的 seed。"""
        return hmac.new(self.master, b"dbwm/v1/perm", hashlib.sha256).digest()

    @property
    def k_white(self) -> bytes:
        """码字层白化密钥：作为 keyed_bits() 的 seed。"""
        return hmac.new(self.master, b"dbwm/v1/white", hashlib.sha256).digest()

    @property
    def k_auth(self) -> bytes:
        """预留的校验子密钥；当前主流程没有调用点。"""
        return hmac.new(self.master, b"dbwm/v1/auth", hashlib.sha256).digest()

    @property
    def k_dither(self) -> bytes:
        """单元格格点相位密钥：HMAC(主键, 列名) → d ∈ [0, U)。"""
        return hmac.new(self.master, b"dbwm/v1/dither", hashlib.sha256).digest()

    # --- 行级伪随机函数 ---------------------------------------------------
    def _row_int(self, key: bytes, tag: bytes, pk: str, modulus: int) -> int:
        """把 (用途标签, 主键) 映射为 [0, modulus) 内的确定性整数。

        tag 用于区分同一把子密钥在不同调用语境下的用途。这里只取 HMAC 输出
        前 8 字节（64 位）再取模；modulus 通常为 C（最大几百）或载体列数，
        该范围远小于 2^64，取模偏差可以忽略。
        """
        # 每个用途用不同 tag 做域分离；取 HMAC 输出前 8 字节转整数后取模
        digest = hmac.new(key, tag + _SEP + pk.encode("utf-8"), hashlib.sha256).digest()
        return int.from_bytes(digest[:8], "big") % modulus

    def group_index(self, pk: str, groups: int) -> int:
        """主键 → 分组编号。分组与行在表中的物理顺序完全无关。"""
        return self._row_int(self.k_group, b"g", pk, groups)

    def attr_index(self, pk: str, n_columns: int) -> int:
        """主键 → 载体列下标（声明式列集合中的序号）。"""
        return self._row_int(self.k_attr, b"a", pk, n_columns)

    def cell_dither(self, pk: str, column: str, units: int) -> int:
        """主键 × 列名 → 量化抖动 d ∈ [0, U)。

        为每个单元格单独平移量化格，使"格点相位"成为密钥的一部分：
        攻击者即便通过统计估计出步长 Δ，也无法还原每个单元格的格点原点，
        因而无法用"镜像残差"的盲攻击翻转比特。
        """
        if units <= 1:
            # U=1（LSB 或显式退化步长）没有格点平移空间，统一取 0。
            return 0
        # 输入加入列名：同一主键在不同载体列上的格点相位也彼此独立。
        digest = hmac.new(
            self.k_dither, b"d" + _SEP + pk.encode("utf-8") + _SEP + column.encode("utf-8"),
            hashlib.sha256,
        ).digest()
        return int.from_bytes(digest[:8], "big") % units


def wm_bits_from_message(message: str, length: int) -> list[int]:
    """把任意长度的版权信息（消息）映射为 ``length`` 比特水印。

    实际输入是带版本域分隔的前缀 ``b"dbwm/wm/v1" + message``，再做 SHA-256；
    当前 L=128/256，分别取摘要的前 128/256 位。同一消息恒定生成同一水印，
    不同消息之间近似独立（碰撞概率约 2^-length）。
    """
    if length <= 0 or length > 1024:
        raise ValueError("水印长度需在 1..1024 之间")
    if message is None:
        message = ""
    digest = hashlib.sha256(b"dbwm/wm/v1" + message.encode("utf-8")).digest()
    # 将 N 位水印看作大端整数，左对齐到整字节；末尾不足 8 位时用右移裁掉填充。
    # 若 L>256 会重复摘要字节以补足（当前实验只用到 128/256）。
    nbytes = (length + 7) // 8
    raw = (digest * ((nbytes + 31) // 32))[:nbytes]
    value = int.from_bytes(raw, "big")
    shift = nbytes * 8 - length
    value >>= shift
    return [(value >> (length - 1 - i)) & 1 for i in range(length)]


def wm_commitment(bits: list[int]) -> str:
    """水印比特串的 SHA-256 承诺值，用于核验元数据未被替换。"""
    nbytes = (len(bits) + 7) // 8
    value = 0
    for b in bits:
        value = (value << 1) | (b & 1)
    value <<= nbytes * 8 - len(bits)
    return hashlib.sha256(value.to_bytes(nbytes, "big")).hexdigest()


def bits_to_hex(bits: list[int]) -> str:
    """把 bit 列表按 msb-first 打包成十六进制字符串（用于元数据）。"""
    nbytes = (len(bits) + 7) // 8
    value = 0
    for b in bits:
        value = (value << 1) | (b & 1)
    value <<= nbytes * 8 - len(bits)
    return value.to_bytes(nbytes, "big").hex()


def bits_from_hex(text: str, length: int) -> list[int]:
    """bits_to_hex() 的逆操作；读取历史元数据时也兼容前导零不足的短字段。"""
    raw = bytes.fromhex(text)
    nbytes = (length + 7) // 8
    if len(raw) < nbytes:
        raw = raw.rjust(nbytes, b"\x00")
    value = int.from_bytes(raw[:nbytes], "big")
    value >>= nbytes * 8 - length
    return [(value >> (length - 1 - i)) & 1 for i in range(length)]
