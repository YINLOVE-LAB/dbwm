# -*- coding: utf-8 -*-
"""纯 Pillow 图表绘制。

运行环境未安装 matplotlib，因此这里用 Pillow 直接绘制报告级图表。
所有画布统一按 950 px 宽设计并插入 Word 的 15 cm 栏宽，图内 16 px 字对应约
7 pt 印刷字号，符合技术报告的图注可读性要求。

* ``architecture_diagram``  系统总体架构图
* ``flow_diagram``          嵌入 / 提取流程图
* ``grouped_bar_chart``     分组柱状图（方案对比）
* ``line_chart``            折线图（随攻击强度变化）
* ``histogram``             失真分布直方图
* ``hbar_chart``            横向条形图（攻击排行）
"""

from __future__ import annotations

import math
import os
from dataclasses import dataclass
from typing import Optional, Sequence

from PIL import Image, ImageDraw, ImageFont

__all__ = [
    "Palette",
    "FontBook",
    "architecture_diagram",
    "flow_diagram",
    "grouped_bar_chart",
    "line_chart",
    "histogram",
    "hbar_chart",
]

FIG_W = 950
FS_MAIN = 16
FS_TICK = 14
FS_SMALL = 13

_FONT_CANDIDATES = [
    (r"C:\Windows\Fonts\msyhbd.ttc", r"C:\Windows\Fonts\msyh.ttc"),
    (r"C:\Windows\Fonts\msyhbd.ttf", r"C:\Windows\Fonts\msyh.ttf"),
    ("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
     "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
]


class Palette:
    """报告图表统一配色（白底、深蓝/橙/绿主色，语义色用于红绿告警）。"""

    bg = "#FFFFFF"
    ink = "#1B2430"
    sub = "#4E5A69"
    grid = "#E4E8F0"
    axis = "#8C97A6"
    blue = "#2F6BFF"
    orange = "#E8792F"
    green = "#1B8F60"
    red = "#CC3B41"
    purple = "#6446D9"
    cyan = "#128496"
    gray = "#B7C0CE"
    card = "#F6F8FC"
    border = "#D6DDE9"


class FontBook:
    """按 (size,bold) 缓存中文字体的 FreeType 对象；找不到时退回 Pillow 默认字体。"""

    def __init__(self) -> None:
        """按候选路径查找可用的粗体/常规字体路径并初始化字体缓存。"""
        self._bold_path = None
        self._regular_path = None
        for bold, regular in _FONT_CANDIDATES:
            if os.path.exists(bold) and os.path.exists(regular):
                self._bold_path, self._regular_path = bold, regular
                break
        self._cache: dict[tuple[int, bool], ImageFont.FreeTypeFont] = {}

    def get(self, size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
        """按字号与粗细获取字体对象，并缓存结果；找不到 TrueType 时回退默认字体。"""
        key = (size, bold)
        if key in self._cache:
            return self._cache[key]
        path = self._bold_path if bold else self._regular_path
        try:
            font = ImageFont.truetype(path, size) if path else ImageFont.load_default()
        except OSError:
            font = ImageFont.load_default()
        self._cache[key] = font
        return font


FONTS = FontBook()


@dataclass
class Box:
    """轴对齐矩形（像素坐标）；供 Canvas 与画图函数共享。"""

    x0: float
    y0: float
    x1: float
    y1: float

    @property
    def cx(self) -> float:
        """矩形中心的 x 坐标。"""
        return (self.x0 + self.x1) / 2

    @property
    def cy(self) -> float:
        """矩形中心的 y 坐标。"""
        return (self.y0 + self.y1) / 2

    @property
    def w(self) -> float:
        """矩形宽度（像素）。"""
        return self.x1 - self.x0

    @property
    def h(self) -> float:
        """矩形高度（像素）。"""
        return self.y1 - self.y0


class Canvas:
    """Pillow 画布薄封装：文本、圆角框、线、箭头与 PNG 保存。"""

    def __init__(self, width: int = FIG_W, height: int = 540, bg: str = Palette.bg) -> None:
        """创建指定尺寸与背景色的 RGB 画布及 ImageDraw 对象。"""
        self.width = width
        self.height = height
        self.img = Image.new("RGB", (width, height), bg)
        self.draw = ImageDraw.Draw(self.img)

    def text(self, x, y, s, size=FS_MAIN, bold=False, color=Palette.ink, anchor="la"):
        """在 (x,y) 用 Pillow 的 anchor 语法绘制文字。"""
        self.draw.text((x, y), s, font=FONTS.get(size, bold), fill=color, anchor=anchor)

    def text_size(self, s, size=FS_MAIN, bold=False):
        """用 textbbox 返回文本的像素宽高。"""
        bbox = self.draw.textbbox((0, 0), s, font=FONTS.get(size, bold))
        return bbox[2] - bbox[0], bbox[3] - bbox[1]

    def rounded(self, box: Box, radius=10, fill=Palette.card, outline=Palette.border, width=2):
        """绘制圆角矩形卡片。"""
        self.draw.rounded_rectangle(
            [box.x0, box.y0, box.x1, box.y1], radius=radius, fill=fill, outline=outline, width=width
        )

    def rect(self, box: Box, fill=None, outline=None, width=2):
        """绘制直角矩形。"""
        self.draw.rectangle([box.x0, box.y0, box.x1, box.y1], fill=fill, outline=outline, width=width)

    def line(self, x0, y0, x1, y1, color=Palette.axis, width=2, dash: Optional[int] = None):
        """画直线；dash>0 时沿方向切成等长短线段。"""
        if dash:
            length = math.hypot(x1 - x0, y1 - y0)
            if length <= 0:
                return
            ux, uy = (x1 - x0) / length, (y1 - y0) / length
            pos = 0.0
            while pos < length:
                end = min(pos + dash, length)
                self.draw.line(
                    [x0 + ux * pos, y0 + uy * pos, x0 + ux * end, y0 + uy * end],
                    fill=color, width=width,
                )
                pos += dash * 2
        else:
            self.draw.line([x0, y0, x1, y1], fill=color, width=width)

    def arrow(self, x0, y0, x1, y1, color=Palette.axis, width=2, head=8):
        """绘制带三角箭头的有向线段。"""
        self.line(x0, y0, x1, y1, color=color, width=width)
        angle = math.atan2(y1 - y0, x1 - x0)
        p1 = (x1 - head * math.cos(angle - 0.42), y1 - head * math.sin(angle - 0.42))
        p2 = (x1 - head * math.cos(angle + 0.42), y1 - head * math.sin(angle + 0.42))
        self.draw.polygon([(x1, y1), p1, p2], fill=color)

    def save(self, path: str) -> str:
        """自动创建父目录并保存为 PNG，返回路径。"""
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
        self.img.save(path, "PNG")
        return path


# ---------------------------------------------------------------------------
def _axis_frame(c: Canvas, box: Box, ylim=(0.0, 1.0), yticks: int = 5,
                yfmt: str = "{:.1f}", ylabel: str = "", xlabel: str = ""):
    """绘制网格、y 轴刻度和轴标签；各图表函数共用的坐标框架。"""
    x0, y0, x1, y1 = box.x0, box.y0, box.x1, box.y1
    lo, hi = ylim
    if hi == lo:
        hi = lo + 1
    for i in range(yticks + 1):
        v = lo + (hi - lo) * i / yticks
        y = y1 - (y1 - y0) * i / yticks
        c.line(x0, y, x1, y, color=Palette.grid, width=1)
        c.text(x0 - 10, y, yfmt.format(v), size=FS_TICK, color=Palette.sub, anchor="rm")
    c.line(x0, y0, x0, y1, color=Palette.axis, width=1)
    c.line(x0, y1, x1, y1, color=Palette.axis, width=1)
    if ylabel:
        c.text(x0 - 58, (y0 + y1) / 2, ylabel, size=FS_MAIN, color=Palette.sub, anchor="mm")
    if xlabel:
        c.text((x0 + x1) / 2, y1 + 40, xlabel, size=FS_MAIN, color=Palette.sub, anchor="mm")


# ---------------------------------------------------------------------------
# 架构图
# ---------------------------------------------------------------------------
def architecture_diagram(path: str, title: str = "") -> str:
    """生成三层系统架构图（应用层/水印核心层/数据访问层），返回 PNG 路径。"""
    W, H = 950, 536
    c = Canvas(W, H)
    top = 18
    if title:
        c.text(24, 12, title, size=18, bold=True)
        top = 48

    layers = [
        ("应用层", "#EEF3FF", Palette.blue, 96, 1),
        ("水印核心层", "#FFF4EC", Palette.orange, 210, 2),
        ("数据访问层", "#EFF9F4", Palette.green, 96, 1),
    ]
    gap = 24
    y = top
    boxes = []
    for name, bg, accent, h, _rows in layers:
        c.rounded(Box(22, y, W - 22, y + h), radius=12, fill=bg, outline=accent, width=2)
        c.text(36, y + 10, name, size=17, bold=True, color=accent)
        boxes.append(Box(22, y, W - 22, y + h))
        y += h + gap

    contents = [
        ["命令行工具", "Web 演示控制台", "Python API"],
        ["密钥管理", "水印编码", "分组调度",
         "DM-QIM 嵌入", "软判决提取", "元数据与审计"],
        ["SQLite 适配器", "MySQL 适配器", "关系表抽象"],
    ]
    accents = [Palette.blue, Palette.orange, Palette.green]

    for idx, (layer, items) in enumerate(zip(boxes, contents)):
        cols = 3
        rows = (len(items) + cols - 1) // cols
        pad_x, pad_top = 14, 40
        bw = (layer.w - pad_x * 2 - (cols - 1) * 14) / cols
        bh = 44 if rows == 1 else 56
        row_gap = 14
        for i, label in enumerate(items):
            r, col = divmod(i, cols)
            x = layer.x0 + pad_x + col * (bw + 14)
            yy = layer.y0 + pad_top + r * (bh + row_gap)
            c.rounded(Box(x, yy, x + bw, yy + bh), radius=8, fill="#FFFFFF",
                      outline=accents[idx], width=2)
            c.text(x + bw / 2, yy + bh / 2, label, size=16, color=Palette.ink, anchor="mm")

    for a, b in zip(boxes, boxes[1:]):
        c.arrow(a.cx - 110, a.y1 + 2, a.cx - 110, b.y0 - 2, color=Palette.axis, width=2)
        c.arrow(a.cx + 110, b.y0 - 2, a.cx + 110, a.y1 + 2, color=Palette.axis, width=2)
        c.text(a.cx - 118, (a.y1 + b.y0) / 2, "调用", size=12, color=Palette.sub, anchor="rm")
        c.text(a.cx + 118, (a.y1 + b.y0) / 2, "结果", size=12, color=Palette.sub, anchor="lm")

    c.text(22, H - 26, "核心层不依赖具体数据库产品，只通过数据访问层的抽象接口读写关系表。",
           size=13, color=Palette.sub)
    return c.save(path)


# ---------------------------------------------------------------------------
# 流程图
# ---------------------------------------------------------------------------
def flow_diagram(path: str, title: str = "") -> str:
    """生成嵌入与提取左右两栏的流程图，返回 PNG 路径。"""
    W, H = 950, 720
    c = Canvas(W, H)
    top = 14
    if title:
        c.text(24, 10, title, size=18, bold=True)
        top = 42

    embed_steps = [
        ("① 读取表结构与统计信息", Palette.blue),
        ("② 规划载体列与量化步长", Palette.blue),
        ("③ 自适应确定重复度 r", Palette.blue),
        ("④ 口令派生密钥、构造重复码", Palette.purple),
        ("⑤ HMAC(主键) → 分组与载体列", Palette.cyan),
        ("⑥ DM-QIM 写入 chip，统计失真", Palette.orange),
        ("⑦ 写回数据库并保存元数据", Palette.green),
    ]
    extract_steps = [
        ("① 载入元数据，重建密钥", Palette.blue),
        ("② 打开待检测数据库", Palette.blue),
        ("③ HMAC(主键) → 同一分组", Palette.cyan),
        ("④ 读残差符号，每单元一票", Palette.orange),
        ("⑤ 组内票差统计 → chip 软信号", Palette.orange),
        ("⑥ 解交织、去白化、软判决", Palette.purple),
        ("⑦ 比对水印：BER 与 p 值", Palette.green),
    ]

    col_w = 384
    left = 20
    right = W - 20 - col_w
    box_h = 44
    step = 84
    head_y = top

    for head, x in (("嵌入端（数据所有者）", left), ("提取端（验证者）", right)):
        c.rounded(Box(x, head_y, x + col_w, head_y + 30), radius=8, fill="#F2F5FB",
                  outline=Palette.border, width=2)
        c.text(x + col_w / 2, head_y + 15, head, size=15, bold=True,
               color=Palette.ink, anchor="mm")

    first_y = head_y + 44
    for steps, x in ((embed_steps, left), (extract_steps, right)):
        for i, (label, color) in enumerate(steps):
            y = first_y + i * step
            box = Box(x, y, x + col_w, y + box_h)
            c.rounded(box, radius=8, fill="#FFFFFF", outline=color, width=2)
            c.text(box.x0 + 10, box.cy, label, size=15, color=Palette.ink, anchor="lm")
            if i < len(steps) - 1:
                c.arrow(box.cx, box.y1 + 1, box.cx, box.y1 + step - box_h - 1,
                        color=Palette.axis, width=2)

    y_from = first_y + 6 * step + box_h / 2
    y_to = first_y + box_h / 2          # 指向提取端第①步（载入元数据），即提取流程的起点
    mid_x = (left + col_w + right) / 2
    c.line(left + col_w + 2, y_from, mid_x, y_from, color=Palette.red, width=2)
    c.line(mid_x, y_from, mid_x, y_to, color=Palette.red, width=2)
    c.arrow(mid_x, y_to, right - 2, y_to, color=Palette.red, width=2)
    c.text(mid_x + 8, (y_from + y_to) / 2 - 12, "水印数据库", size=12, color=Palette.red, anchor="lm")
    c.text(mid_x + 8, (y_from + y_to) / 2 + 6, "（可被攻击）", size=12, color=Palette.sub, anchor="lm")

    c.text(20, H - 26, "提取端不需要原始数据库，也不需要知道哪些行被攻击过："
                       "主键驱动的伪随机分组保证嵌入与提取同步。",
           size=13, color=Palette.sub)
    return c.save(path)


# ---------------------------------------------------------------------------
# 柱状图
# ---------------------------------------------------------------------------
def grouped_bar_chart(path: str, labels: Sequence[str], series: Sequence[dict], *,
                      title: str = "", ylabel: str = "", xlabel: str = "",
                      ylim=(0.0, 1.0), yfmt: str = "{:.0%}", value_fmt: str = "{:.0%}",
    width: int = FIG_W, height: int = 520, rotate_labels: int = 0) -> str:
    """画分组柱状图；series 每项为 {name, values, color}，value_fmt 控制柱顶数值格式。"""
    c = Canvas(width, height)
    if title:
        c.text(24, 10, title, size=18, bold=True)

    box = Box(114, 88 if title else 64, width - 28, height - 86)
    _axis_frame(c, box, ylim=ylim, yfmt=yfmt, ylabel=ylabel, xlabel=xlabel)

    n, m = len(labels), len(series)
    slot = box.w / max(1, n)
    bar_w = min(56.0, slot * 0.66 / max(1, m))
    lo, hi = ylim

    for si, s in enumerate(series):
        color = s.get("color", Palette.blue)
        for i, v in enumerate(s["values"]):
            if v is None:
                continue
            x_center = box.x0 + slot * (i + 0.5)
            offset = (si - (m - 1) / 2) * (bar_w + 8)
            x0 = x_center + offset - bar_w / 2
            h = max(0.0, min(box.h, (v - lo) / (hi - lo) * box.h if hi != lo else 0))
            y0 = box.y1 - h
            c.rounded(Box(x0, y0, x0 + bar_w, box.y1), radius=3, fill=color, outline=color, width=1)
            if value_fmt:
                c.text(x_center + offset, y0 - 6, value_fmt.format(v), size=FS_SMALL,
                       color=Palette.sub, anchor="mb")

    for i, label in enumerate(labels):
        x = box.x0 + slot * (i + 0.5)
        if rotate_labels:
            _rotated_text(c, x, box.y1 + 12, label, FS_TICK, Palette.sub, rotate_labels)
        else:
            c.text(x, box.y1 + 8, label, size=FS_TICK, color=Palette.sub, anchor="ma")

    ly = (66 if title else 42)
    widths = [c.text_size(s["name"], FS_TICK)[0] for s in series]
    total = sum(38 + w for w in widths) - 16
    lx = box.x1 - total
    for s, w in zip(series, widths):
        color = s.get("color", Palette.blue)
        c.rect(Box(lx, ly - 6, lx + 16, ly + 6), fill=color, outline=color)
        c.text(lx + 22, ly, s["name"], size=FS_TICK, color=Palette.ink, anchor="lm")
        lx += 38 + w
    return c.save(path)


def _rotated_text(c: Canvas, x, y, text, size, color, angle):
    """在透明 RGBA 图层渲染旋转文字，再粘贴回画布（用于旋转的横轴标签）。"""
    font = FONTS.get(size)
    bbox = c.draw.textbbox((0, 0), text, font=font)
    w, h = bbox[2] - bbox[0], bbox[3] - bbox[1]
    layer = Image.new("RGBA", (w + 8, h + 12), (255, 255, 255, 0))
    d = ImageDraw.Draw(layer)
    d.text((4, 0), text, font=font, fill=color)
    rotated = layer.rotate(angle, expand=True, resample=Image.BICUBIC)
    c.img.paste(rotated, (int(x - rotated.width / 2), int(y)), rotated)


# ---------------------------------------------------------------------------
# 折线图
# ---------------------------------------------------------------------------
def line_chart(path: str, xs: Sequence[float], series: Sequence[dict], *,
               title: str = "", xlabel: str = "", ylabel: str = "", ylim=(0.0, 1.0),
               yfmt: str = "{:.0%}", xfmt: str = "{:g}", width: int = FIG_W, height: int = 520,
    annotate: bool = False) -> str:
    """画折线图；series 每项为 {name, values, color}，annotate=True 时在点旁标值。"""
    c = Canvas(width, height)
    if title:
        c.text(24, 10, title, size=18, bold=True)
    box = Box(114, 88 if title else 64, width - 28, height - 88)
    _axis_frame(c, box, ylim=ylim, yfmt=yfmt, ylabel=ylabel, xlabel=xlabel)

    lo, hi = ylim
    n = len(xs)
    dx = box.w / max(1, n - 1)

    def px(i):
        """第 i 个 x 坐标的像素位置（n=1 时居中）。"""
        return box.x0 + dx * i if n > 1 else box.cx

    def py(v):
        """y 数据值映射为像素纵坐标（反转画布 y 轴）。"""
        return box.y1 - (v - lo) / (hi - lo) * box.h if hi != lo else box.y1

    for i, xv in enumerate(xs):
        c.text(px(i), box.y1 + 8, xfmt.format(xv), size=FS_TICK, color=Palette.sub, anchor="ma")

    for s in series:
        color = s.get("color", Palette.blue)
        vals = list(s["values"])
        pts = [(px(i), py(v)) for i, v in enumerate(vals) if v is not None]
        if len(pts) >= 2:
            c.draw.line(pts, fill=color, width=3, joint="curve")
        for i, v in enumerate(vals):
            if v is None:
                continue
            r = 5
            c.draw.ellipse([px(i) - r, py(v) - r, px(i) + r, py(v) + r],
                           fill="#FFFFFF", outline=color, width=2)
            if annotate:
                c.text(px(i), py(v) - 10, f"{v:.2f}", size=FS_SMALL, color=Palette.sub, anchor="mb")

    ly = (66 if title else 42)
    widths = [c.text_size(s["name"], FS_TICK)[0] for s in series]
    total = sum(46 + w for w in widths) - 16
    lx = box.x1 - total
    for s, w in zip(series, widths):
        color = s.get("color", Palette.blue)
        c.line(lx, ly, lx + 24, ly, color=color, width=3)
        c.draw.ellipse([lx + 8, ly - 4, lx + 16, ly + 4], fill="#FFFFFF", outline=color, width=2)
        c.text(lx + 30, ly, s["name"], size=FS_TICK, color=Palette.ink, anchor="lm")
        lx += 46 + w
    return c.save(path)


# ---------------------------------------------------------------------------
# 直方图
# ---------------------------------------------------------------------------
def histogram(path: str, values: Sequence[float], *, bins: int = 40, title: str = "",
              xlabel: str = "", ylabel: str = "", width: int = FIG_W, height: int = 470,
              color: str = Palette.blue, xlim: Optional[tuple] = None) -> str:
    """画频数直方图；xlim 可固定横轴，bins 为分箱数。"""
    c = Canvas(width, height)
    if title:
        c.text(24, 10, title, size=18, bold=True)
    box = Box(116, 84 if title else 60, width - 28, height - 78)

    vals = [float(v) for v in values if v is not None]
    if not vals:
        return c.save(path)
    lo = min(vals) if xlim is None else xlim[0]
    hi = max(vals) if xlim is None else xlim[1]
    if hi <= lo:
        hi = lo + 1e-9
    counts = [0] * bins
    bw = (hi - lo) / bins
    for v in vals:
        idx = int((v - lo) / bw)
        counts[max(0, min(bins - 1, idx))] += 1
    ymax = max(1, max(counts))

    _axis_frame(c, box, ylim=(0, ymax), yfmt="{:.0f}", ylabel=ylabel, xlabel=xlabel)

    bar_w = box.w / bins
    for i, cnt in enumerate(counts):
        if cnt == 0:
            continue
        h = cnt / ymax * box.h
        x0 = box.x0 + i * bar_w
        c.rect(Box(x0 + 0.5, box.y1 - h, x0 + bar_w - 0.5, box.y1), fill=color, outline=color)

    for i in range(6):
        v = lo + (hi - lo) * i / 5
        c.text(box.x0 + box.w * i / 5, box.y1 + 8, f"{v:.3g}", size=FS_TICK,
               color=Palette.sub, anchor="ma")

    mean = sum(vals) / len(vals)
    mx = box.x0 + (mean - lo) / (hi - lo) * box.w
    c.line(mx, box.y0, mx, box.y1, color=Palette.orange, width=2, dash=6)
    c.text(mx + 6, box.y0 + 10, f"均值 {mean:.3f}", size=FS_SMALL,
           color=Palette.orange, anchor="lm")
    return c.save(path)


# ---------------------------------------------------------------------------
# 横向条形图
# ---------------------------------------------------------------------------
def hbar_chart(path: str, labels: Sequence[str], values: Sequence[float], *,
               title: str = "", xlabel: str = "", xlim=(0.0, 1.0), value_fmt: str = "{:.0%}",
               width: int = FIG_W, height: Optional[int] = None, color: str = Palette.blue,
               bar_colors: Optional[Sequence[str]] = None) -> str:
    """画横向条形图；bar_colors 可为每个条目单独指定颜色（如攻击总览的红绿）。"""
    n = len(labels)
    height = height or max(300, 84 + n * 24)
    c = Canvas(width, height)
    if title:
        c.text(24, 8, title, size=18, bold=True)

    left = 196
    right = width - 66
    top = 66 if title else 34
    row_h = (height - top - 30) / max(1, n)
    lo, hi = xlim
    for i, (label, v) in enumerate(zip(labels, values)):
        y = top + i * row_h
        c.text(left - 10, y + row_h / 2, label, size=FS_TICK, color=Palette.ink, anchor="rm")
        w = (v - lo) / (hi - lo) * (right - left) if hi != lo else 0
        w = max(0.0, w)
        col = bar_colors[i] if bar_colors else color
        c.rounded(Box(left, y + row_h * 0.14, left + w, y + row_h * 0.86), radius=3,
                  fill=col, outline=col)
        c.text(left + w + 8, y + row_h / 2, value_fmt.format(v), size=FS_SMALL,
               color=Palette.sub, anchor="lm")
    c.line(left, top - 4, left, height - 28, color=Palette.axis, width=1)
    if xlabel:
        c.text((left + right) / 2, height - 18, xlabel, size=FS_MAIN, color=Palette.sub, anchor="mm")
    return c.save(path)
