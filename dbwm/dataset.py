# -*- coding: utf-8 -*-
"""演示数据集生成器。

生成具有真实统计特征的销售明细表（对数正态价格、偏态销量、折扣分布、派生金额列），
用于承载水印并接受攻击评测。数据中刻意保留几类"不应被改写"的列：

* ``amount``  —— 由 price×quantity×(1-discount) 派生，改写会破坏业务约束；
* ``quantity``、``rating`` —— 精度低、量级小，改写会带来肉眼可见的偏差；
* 若在配置中把它们列入 ``protected`` 或交给保真度预算自动排除，
  即可检验载体列规划的取舍逻辑。
"""

from __future__ import annotations

import os
import random
import sqlite3
from datetime import date, timedelta

__all__ = ["build_demo_database", "SALES_SCHEMA", "CUSTOMERS_SCHEMA"]

REGIONS = ["华北", "华东", "华南", "华中", "西南", "西北", "东北"]
CHANNELS = ["线上直营", "线下门店", "经销商", "大客户", "跨境电商"]
PRODUCTS = [
    "智能路由器", "光纤交换机", "工业网关", "边缘服务器", "网络安全一体机",
    "无线AP", "光模块", "机柜配电单元", "录像存储阵列", "防火墙板卡",
    "PoE供电模块", "万兆网卡", "数据中心交换机", "物联网关", "备份一体机",
]
LEVELS = ["普通", "银卡", "金卡", "铂金", "钻石"]
CITIES = ["北京", "上海", "广州", "深圳", "杭州", "成都", "武汉", "西安", "南京", "沈阳"]
REMARKS = [None, None, "加急", "含安装", "促销", "老客户", "整单优惠"]

SALES_SCHEMA = """
CREATE TABLE IF NOT EXISTS sales (
    id          INTEGER PRIMARY KEY,
    order_no    TEXT NOT NULL,
    region      TEXT NOT NULL,
    product     TEXT NOT NULL,
    channel     TEXT NOT NULL,
    price       REAL NOT NULL,
    freight     REAL NOT NULL,
    distance    REAL NOT NULL,
    quantity    INTEGER NOT NULL,
    discount    REAL NOT NULL,
    amount      REAL NOT NULL,
    rating      REAL NOT NULL,
    order_date  TEXT NOT NULL,
    remark      TEXT
);
"""

CUSTOMERS_SCHEMA = """
CREATE TABLE IF NOT EXISTS customers (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL,
    city        TEXT NOT NULL,
    level       TEXT NOT NULL,
    credit      REAL NOT NULL,
    points      INTEGER NOT NULL,
    signup_date TEXT NOT NULL
);
"""

SALES_COLUMNS = [
    "id", "order_no", "region", "product", "channel", "price", "freight",
    "distance", "quantity", "discount", "amount", "rating", "order_date", "remark",
]
CUSTOMER_COLUMNS = ["id", "name", "city", "level", "credit", "points", "signup_date"]


def _round2(x: float) -> float:
    """保留 2 位小数并返回浮点数（用于金额/价格类字段）。"""
    return float(f"{x:.2f}")


def build_demo_database(
    path: str,
    rows: int = 20000,
    customers: int = 5000,
    seed: int = 20261203,
    progress=None,
) -> dict:
    """创建演示数据库（若已存在则先删除）。

    ``progress`` 可选，回调签名为 ``progress(stage, done, total)``。
    生成顺序固定由 ``seed`` 控制，因此实验中的 8 轮可复现地对应 8 个数据集。
    """
    if os.path.exists(path):
        os.remove(path)
    for suffix in ("-wal", "-shm"):
        if os.path.exists(path + suffix):
            os.remove(path + suffix)
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)

    # 数据生成使用普通 PRNG 即可（可复现性优先于密码学属性）；水印密钥另由 crypto 派生。
    rng = random.Random(seed)
    conn = sqlite3.connect(path)
    conn.executescript(SALES_SCHEMA)
    conn.executescript(CUSTOMERS_SCHEMA)

    base_day = date(2024, 1, 1)
    batch: list[tuple] = []
    for i in range(1, rows + 1):
        if progress and (i % 500 == 0 or i == rows):
            progress("生成销售数据", i, rows)
        # 价格用对数正态分布，贴近真实销售数据的长尾；四舍五入保两位小数。
        price = _round2(min(3800.0, max(18.0, rng.lognormvariate(6.35, 0.62))))
        qty = max(1, min(60, int(rng.gauss(14, 11))))
        discount = _round2(rng.choice([0, 0, 0.01, 0.02, 0.03, 0.05, 0.08, 0.1, 0.15, 0.2, 0.25, 0.3]))
        freight = _round2(rng.uniform(0, 45) + price * 0.004)
        distance = round(rng.uniform(8, 2800), 1)
        # amount 是派生列：默认 protected，避免嵌入破坏 price×quantity×(1−discount) 的约束。
        amount = _round2(price * qty * (1 - discount))
        rating = _round2(max(1.0, min(5.0, rng.gauss(4.1, 0.62))))
        day = base_day + timedelta(days=rng.randrange(0, 700))
        batch.append(
            (
                i,
                f"SO{day.year}{i:08d}",
                rng.choice(REGIONS),
                rng.choice(PRODUCTS),
                rng.choice(CHANNELS),
                price,
                freight,
                distance,
                qty,
                discount,
                amount,
                rating,
                day.isoformat(),
                rng.choice(REMARKS),
            )
        )
        if len(batch) >= 5000:
            _flush_sales(conn, batch)
            batch.clear()
    if batch:
        _flush_sales(conn, batch)

    cbatch: list[tuple] = []
    for i in range(1, customers + 1):
        if progress and (i % 500 == 0 or i == customers):
            progress("生成客户数据", i, customers)
        day = base_day + timedelta(days=rng.randrange(0, 700))
        cbatch.append(
            (
                i,
                f"客户{i:05d}",
                rng.choice(CITIES),
                rng.choice(LEVELS),
                _round2(rng.uniform(0, 500000)),
                rng.randrange(0, 200000),
                day.isoformat(),
            )
        )
        if len(cbatch) >= 5000:
            _flush_customers(conn, cbatch)
            cbatch.clear()
    if cbatch:
        _flush_customers(conn, cbatch)

    conn.commit()
    conn.close()
    return {"path": path, "rows": rows, "customers": customers, "seed": seed}


def _flush_sales(conn: sqlite3.Connection, batch: list[tuple]) -> None:
    """批量插入 sales 记录；调用方每 5000 行清空一次 batch。"""
    marks = ",".join("?" for _ in SALES_COLUMNS)
    conn.executemany(
        f"INSERT INTO sales ({', '.join(SALES_COLUMNS)}) VALUES ({marks})", batch
    )


def _flush_customers(conn: sqlite3.Connection, batch: list[tuple]) -> None:
    """批量插入 customers 记录。"""
    marks = ",".join("?" for _ in CUSTOMER_COLUMNS)
    conn.executemany(
        f"INSERT INTO customers ({', '.join(CUSTOMER_COLUMNS)}) VALUES ({marks})", batch
    )


if __name__ == "__main__":  # pragma: no cover
    import argparse

    ap = argparse.ArgumentParser(description="生成演示数据库")
    ap.add_argument("--db", default="data/demo.db")
    ap.add_argument("--rows", type=int, default=20000)
    ap.add_argument("--customers", type=int, default=5000)
    ap.add_argument("--seed", type=int, default=20261203)
    args = ap.parse_args()
    print(build_demo_database(args.db, args.rows, args.customers, args.seed))
