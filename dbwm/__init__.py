# -*- coding: utf-8 -*-
"""DBWM —— 面向关系型数据库的鲁棒数字水印系统。

模块概览
--------
- ``prng``      : 基于 SHA-256 计数器的确定性伪随机发生器（跨版本可复现）
- ``crypto``    : 口令 KDF、子密钥派生、HMAC 伪随机函数
- ``codec``     : 重复码 + 密钥交织 + 白化，含软判决译码
- ``qim``       : 量化索引调制（QIM）与 LSB 两种嵌入算子
- ``schema``    : 数据库适配层（SQLite / MySQL）与列类型、量化步长规划
- ``dataset``   : 演示数据集生成器
- ``watermark`` : 嵌入 / 提取引擎与元数据管理
- ``attacks``   : 攻击模型（插入、删除、修改、组合、抽样、删列等）
- ``metrics``   : 提取率、误检率、二项尾概率等评价指标
- ``benchmark`` : 批量实验与结果汇总
- ``charts``    : 纯 Pillow 图表绘制（无 matplotlib 依赖）
- ``webui``     : 本地 Web 演示控制台
- ``webdata``   : Web 控制台的数据库检查、预览与差异对比
"""

__version__ = "1.0.0"          # 与 CLI `dbwm --version`、元数据中的算法版本相互独立
# 公开的模块级 API；不在这里 import 实现，避免 import dbwm 时触发重型依赖（如 Pillow）。
__all__ = [
    "prng",
    "crypto",
    "codec",
    "qim",
    "schema",
    "dataset",
    "watermark",
    "attacks",
    "metrics",
    "benchmark",
    "charts",
    "webdata",
]
