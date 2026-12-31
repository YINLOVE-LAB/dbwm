# DBWM · 面向关系型数据库的鲁棒数字水印系统

[![tests](https://github.com/YINLOVE-LAB/dbwm/actions/workflows/ci.yml/badge.svg)](https://github.com/YINLOVE-LAB/dbwm/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> 网络安全课程设计 · 题目五「一种数据库水印系统」
>
> 算法设计 + 工程实现 + 攻击鲁棒性评测，全部实验一条命令复现。

## 一、简介

数据在外包运维、共享交换、测试脱敏与二次分发中极易被复制和转售。传统的访问控制、加密与审计
只能在事前或事中设防，无法回答“这份数据究竟由谁泄露”。

DBWM 把版权标识直接嵌入关系表的数值属性中：**不影响表结构、不改变数据类型、平均相对失真
0.048%**，却能在数据被插入、删除、修改、重排、裁剪之后仍然提取出原始水印，并给出可判定的
统计结论（128 位水印、τ=0.15 时理论误检率约 7.8×10⁻¹⁷）。

系统以纯 Python 标准库实现，同时支持 SQLite 与 MySQL，提供命令行、Python API、Web 演示
控制台三种使用方式。

![嵌入与提取流程](results/fig/fig_flow.png)

## 二、核心特性

| 特性 | 说明 |
|---|---|
| **三层解耦架构** | 编码层（纠错/扩散）· 分组层（位置伪随机化）· 嵌入层（数值调制） |
| **主键驱动的分组** | `g = HMAC(K, 主键) mod C`，水印位置与行序无关，天然抗插入/删除/重排 |
| **DM-QIM 算子** | 抖动量化索引调制，重建单元抗噪半径 = 步长 1/4，逐单元格密钥抖动消除量化指纹 |
| **精度保持** | 在“整数格点”上演算，重建值仍落在原列小数网格，不产生多余小数位 |
| **保真度预算** | 自动规划载体列与步长，平均相对失真 ≤ 0.1%、单值 ≤ 2%，不适用列给出排除理由 |
| **可判定检测** | BER + 二项尾概率 p 值 + 阈值判决，误检率有闭式上界 |
| **零依赖** | 核心仅用 `sqlite3` / `hashlib` / `hmac` / `http.server`；仅重建图表时需要 Pillow |

## 三、快速开始

### 环境

Python 3.10+（开发与 CI 环境为 3.12 / 3.13）。核心库、命令行、Web、评测与单元测试**只依赖
标准库**。可选依赖见 `requirements.txt`：

- `Pillow`：重新生成图表时需要；
- `python-docx`：重新生成 DOCX 报告时需要；
- `pymysql`：连接 MySQL 时需要。

### 五条命令跑通全流程

```bash
# 1. 生成 20000 行演示数据库（sales 销售明细表）
python -m dbwm init --db data/demo.db --rows 20000

# 2. 嵌入 128 位口令保护的水印
python -m dbwm embed --db data/demo.db --out data/wm.db \
    --message "著作权人：某某科技有限公司 / 授权编号 LIC-2026-0001" \
    --passphrase "correct horse battery staple" --bits 128 --protected amount

# 3. 在副本上施加攻击（重写 80% 数值）
python -m dbwm attack --db data/wm.db --meta data/wm.db.wm.json \
    --out data/att.db --type modify --rate 0.8 --mode uniform

# 4. 提取并判决
python -m dbwm extract --db data/att.db --meta data/wm.db.wm.json

# 5. 一键复现全部实验（28 组攻击配置 × 8 轮，约半小时）
python -m dbwm bench --out results --trials 8 --rows 20000
```

### Web 演示控制台

```bash
python -m dbwm web --port 8770
# 浏览器打开 http://127.0.0.1:8770
```

本地单页应用，无需联网：生成/上传/选择数据库 → 选表、主键与保护列 → 嵌入 → 攻击 → 提取，
全程显示进度；每次攻击从水印库重新复制副本，历史记录写入 `*.history.json`；可生成独立的
“差异库”（含 summary / changes / inserted / deleted 四张表），用任意 SQLite 工具查看全部改动。

### 作为库调用

```python
from dbwm.watermark import EmbedConfig, embed_database, extract_database

meta = embed_database("data/demo.db", "data/wm.db",
                      message="LIC-2026-0001", passphrase="secret",
                      config=EmbedConfig(table="sales", protected=["amount"],
                                         watermark_bits=128))
res = extract_database("data/wm.db", meta, passphrase="secret")
print(res["extraction_rate"], res["detected"], res["p_value"])
```

## 四、算法速览

```
版权消息 M ──SHA-256──► W(128 bit) ──重复码 r=7──► 896 chip ──交织+白化──► 分组信号
                                                                          │
每一行:  g = HMAC(k_group, 主键) mod 896        ──► 该行承载 chip[g]
         a = HMAC(k_attr, 主键) mod 3           ──► 选中 price/freight/distance
         u = round(v / q)                       ──► 整数格点
         n = round((u-d)/U),  ρ = u-d-nU        ──► 残差符号即比特
         写入: u' = nU + d ± U/4                ──► 失真 ≤ 3Uq/4
```

提取端完全对称，且**不需要原始数据库、不需要知道哪些行被攻击过**。

- `U`：每符号占用的格点数（4 的倍数，保证重建点仍是整格点）；
- `q`：列的最小计量单位（整数列 1，两位小数列 0.01）；
- `d`：逐单元格密钥抖动，抹平量化指纹，使“镜像残差”式盲攻击失效。

## 五、实验结果摘要

**配置**：20 000 行 × 14 列 · 水印 128 bit · 重复度 r=7 · 分组数 C=896 · 每比特约 156 票 · 8 轮独立重复

### 保真度（独立测量，非嵌入器自报）

| 载体列 | 步长 Δ | MAE | 最大误差 | 相对 MAE |
|---|---|---|---|---|
| price | 2.56 | 0.2121 | 1.92 | 0.045% |
| freight | 0.08 | 0.0066 | 0.06 | 0.045% |
| distance | 3.2 | 0.2678 | 2.40 | 0.054% |
| **合计** | — | **0.1622** | **2.40** | **0.048%** |

### 鲁棒性（DM-QIM，8 轮）

| 攻击 | 提取率 | 攻击 | 提取率 |
|---|---|---|---|
| 无攻击 | 100% | 重写数值 80% | 98.9% |
| 插入 300% | 100% | 重写数值 90% | 88.3%（8 轮中 7 轮检出） |
| 删除 90% | 100% | 重写数值 95% | 72.0%（未检出） |
| 仅保留 5% 数据 | 100% | 取整 50% | 100% |
| 组合攻击 30% | 100% | 行重排 / 增列 / 删列 | 100% |

28 组攻击配置中 25 组 8 轮全部检出；失效是“断崖式”的——重写 100% 时提取率 49.0%，
与随机猜测无异，不存在“部分损坏却被误判有效”的中间状态。

### 与 LSB 基线的公平对比（20 个新种子，同一源库/载体列/攻击种子）

| 攻击 | 规模 | DM-QIM | LSB | 检出 |
|---|---|---|---|---|
| 取整 50% | 2 000 行 | **99.92%** | 74.77% | 20/20 vs 0/20 |
| 取整 50% | 5 000 行 | **100.00%** | 75.00% | 20/20 vs 0/20 |
| 微扰 50% | 2 000 行 | 97.46% | 97.62% | 20/20 vs 20/20 |
| 重写 70% | 2 000 行 | 87.62% | 87.34% | 18/20 vs 17/20 |
| 重写 70% | 5 000 行 | 95.82% | 96.88% | 20/20 vs 20/20 |

![取整比例扫描](results/fig/followup_round_sweep_2000.png)

> 关键结论：鲁棒性 = 冗余度 × 单点可靠性。2 万行的大库上冗余足以掩盖算子差异；
> 冗余受限（r=1）时，DM-QIM 重建单元的抗噪半径（U/4）与 LSB 的 0（任何改动即翻转）
> 之差直接转化为取整攻击下约 25 个百分点的提取率差距。微扰与随机重写下两者接近，
> 个别场景 LSB 略高——优势是有条件的，不能说全面领先。

### 误检与安全边界

- 错误口令 100 次 + 错误期望水印 50 次，误检 **0/150**；
- 128 bit 水印在 τ=0.15 下的理论误检率约 **7.8×10⁻¹⁷**；
- 密钥泄露（定向翻转）实验：翻转 10%~40% 单元仍 100% 检出，**50% 即失效**（59.4%），
  口令是系统真正的安全边界。

完整数据：`results/benchmark.json`（主攻击/保真度/重复度消融/密钥泄露/误检六组实验）、
`results/followup_qim_vs_lsb.json`（公平复跑原始记录）。注意：早期 `benchmark.json` 中的
`size` 规模实验未强制 LSB 与 QIM 使用相同载体列，方案对比请以 follow-up 复跑数据为准。

## 六、项目结构

```
dbwm/                    核心库（16 个模块文件，零第三方依赖）
├── prng.py              SHA-256 计数器伪随机流、密钥化置换
├── crypto.py            口令 KDF、五用途子密钥、行级 HMAC、水印散列
├── codec.py             重复码 + 交织 + 白化，软判决译码
├── qim.py               格点空间 DM-QIM / LSB 算子
├── schema.py            数据库适配层（SQLite/MySQL）、载体列规划
├── watermark.py         嵌入 / 提取引擎与元数据
├── attacks.py           攻击模型与攻击库
├── metrics.py           BER、二项尾概率、Wilson 区间
├── benchmark.py         六组实验编排
├── charts.py            纯 Pillow 图表绘制
├── dataset.py           演示数据生成
├── webui.py             本地 Web 控制台
├── webdata.py           Web 控制台的数据库检查与差异对比
├── cli.py               命令行入口
└── __main__.py          python -m dbwm 入口

tests/test_dbwm.py       29 个单元测试
scripts/                 一键复现实验、公平对比复跑、图表生成、Web 自检等
results/                 实验数据（JSON）与全部图表（PNG）
docs/                    设计报告、实验报告、答辩 PPT、代码导读、前置知识导读
```

## 七、主要参数

| 参数 | 默认 | 说明 |
|---|---|---|
| `--bits` | 128 | 水印长度，可选 64/256 |
| `--scheme` | qim | 嵌入算子，`lsb` 为对照基线 |
| `--protected` | amount | 禁止改写的列（派生列、外键、校验列） |
| `--budget` | 0.001 | 平均相对失真预算 |
| `--repetition` | 自适应 | 重复度，默认按行数自动取 1–15 的奇数 |
| `--tau` | 0.15 | 检测门限，对应误检概率约 7.8×10⁻¹⁷ |

## 八、测试

```bash
python -m unittest tests.test_dbwm -v     # 29 个用例
python scripts/verify_webui.py            # Web 控制台端到端自检（临时目录，51 项检查）
```

覆盖：伪随机流确定性、编解码往返、每位 3 个 chip 翻转的纠错能力、QIM 失真上界、网格保持、
载体列规划、端到端嵌入提取、错误口令、五类攻击。push / PR 时 GitHub Actions 自动运行
（`.github/workflows/ci.yml`）。

## 九、文档

| 文档 | 说明 |
|---|---|
| [docs/设计报告.pdf](docs/设计报告.pdf) | 50 页设计报告：算法推导、系统设计、实验分析（9 图 27 表） |
| [docs/课程设计实验报告.pdf](docs/课程设计实验报告.pdf) | 19 页实验报告：分工、实验设计、步骤与结果分析 |
| [docs/答辩PPT.pptx](docs/答辩PPT.pptx) | 21 页答辩幻灯片（最终版） |
| [docs/核心代码说明文档.md](docs/核心代码说明文档.md) | 16 个核心模块的代码导读，按函数名检索 |
| [docs/前置知识导读.pdf](docs/前置知识导读.pdf) | 42 页零基础向：水印、纠错编码、QIM 基础 |

## 十、常见问题

**换成一个完全不同的 .db，系统怎么知道改哪些属性？**

系统不写死任何列名。载入后由你选择表与主键列，`schema.plan_columns` 读取列类型和统计量：
主键与保护列不参与；TEXT/BLOB 自动忽略；剩余数值列按列均值与精度选择量化步长，满足
“平均相对失真 ≤ 0.1%、单值 ≤ 2%”预算的列成为载体列，每列的入选/排除原因记录在元数据
`column_report` 中，可审计。

**HMAC 再取模不是随机的吗，会不会有的比特分到很多行、有的比特很少？**

先分清两个概念：**chip** 是纠错编码后的“投票箱”，共 `C = L·r` 个，编码层保证每个水印比特
恰好对应 r 个 chip；**分组**是每一行经 `g = HMAC(k_group, 主键) mod C` 落到的 chip。HMAC
只决定行进哪个投票箱，不保证各箱行数相等——若某 chip 的行数为 n_g，它近似服从二项分布，
均值 n/C、标准差约 √(n/C)。某 chip 行少只是信号弱；同一比特的其它 chip 仍提供证据，
组内票数统计与组间软合并都不要求 chip 等大。程序选择 r 时尽量保证 `n/C ≥ 20`。

**为什么重复度 r 向下取奇数？**

r 不改变每比特总票数，只决定把它拆成几个投票箱：r=2 只是拆成两个约一半票数的 chip，
每 chip 更接近 20 票下限，且偶数 r 失去“纠正 ⌊(r−1)/2⌋ 个 chip 错误”的多数保证。
1 万行的重复度消融（r=1…15，重写 80%）显示提取率在 91.1%~95.8% 间小幅波动、
并非单调上升，说明“冗余有用但不是越大越好”。想强制指定时命令行支持 `--repetition 2`。

**删除和修改哪个更致命？**

删除只是让一部分原始票消失，剩下的仍是原来的子样，各分组内正确票比例基本不变，所以
删除 90% 仍能检出；重写则把被改的票换成随机值，直接稀释正确票，重写 95% 即失效。
插入最弱——新行投出的是近似随机噪声票，原始票一张没少，插入 300%（行数变 4 倍）
提取率仍为 100%。

## 十一、声明

本作品用于教学与安全研究。对真实数据嵌入水印涉及数据修改，请在数据交易合同或内部制度中
明确约定；涉及个人信息的字段应评估修改对数据主体权益的影响。

密钥（口令）是水印系统安全的真正短板：口令一旦泄露，掌握算法的攻击者可对超过半数的载体
单元实施定向翻转使水印失效。工程上应使用硬件加密模块、双人授权与密钥轮换。

## 许可证

[MIT](LICENSE)
