# -*- coding: utf-8 -*-
"""本地 Web 演示控制台（仅用标准库）。

启动::

    python -m dbwm web --port 8770

浏览器打开 http://127.0.0.1:8770 即可完成"生成/选择数据 → 嵌入 → 攻击 → 提取"。
页面只做参数设置、进度与提取结果显示；水印库、攻击库与差异库都可以在磁盘上找到后自行用 SQLite 工具打开。
"""

from __future__ import annotations

import json
import os
import random
import sys
import threading
import time
import traceback
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

from . import webdata
from .attacks import AttackSpec, apply_attack
from .crypto import KeySet, b64d, derive_master
from .dataset import build_demo_database
from .watermark import EmbedConfig, embed_database, extract_database, load_metadata

__all__ = ["serve", "AppState", "Handler"]

DEFAULT_DB = os.path.join("data", "demo.db")
UPLOAD_DIR = os.path.join("data", "uploads")
DEFAULT_PASS = "demo-passphrase-2026"
DEFAULT_MSG = "DBWM-2026-DEMO-0001"
MAX_UPLOAD_BYTES = 1024 * 1024 * 1024  # 1 GB
HISTORY_FORMAT = "DBWM-HISTORY"


# ---------------------------------------------------------------------------
# 路径与进度
# ---------------------------------------------------------------------------
def _paths_for(db_path: str) -> dict:
    """由源数据库路径推导水印库、攻击库、元数据与差异库的路径。"""
    db = os.path.abspath(db_path)
    if os.path.abspath(DEFAULT_DB) == db:
        d = os.path.dirname(db)
        wm = os.path.join(d, "wm.db")
        att = os.path.join(d, "attacked.db")
    else:
        base, _ = os.path.splitext(db)
        wm = base + ".wm.db"
        att = base + ".attacked.db"
    meta = wm + ".wm.json"
    return {
        "wm": wm,
        "attacked": att,
        "meta": meta,
        "wm_changes": os.path.splitext(wm)[0] + ".changes.db",
        "att_changes": os.path.splitext(att)[0] + ".changes.db",
        "history": wm + ".history.json",
    }


def _idle_progress() -> dict:
    """返回“未运行”的进度快照初始值。"""
    return {
        "running": False,
        "stage": "",
        "done": 0,
        "total": 0,
        "percent": 0.0,
        "started": 0.0,
    }


def _new_progress():
    """返回一个进度回调，并把 STATE.progress 置为"运行中"。"""
    started = time.time()

    def progress(stage, done=0, total=1):
        """供核心函数回调的进度更新：写入全局 STATE.progress，供 /api/progress 轮询。"""
        try:
            total = int(total or 0)
            done = int(done or 0)
        except (TypeError, ValueError):
            total, done = 1, 0
        STATE.progress = {
            "running": True,
            "stage": str(stage),
            "done": done,
            "total": total,
            "percent": (100.0 * done / total) if total else 0.0,
            "started": started,
        }

    progress("开始", 0, 1)
    return progress


def _remove_quiet(*paths: str) -> None:
    """尝试删除临时/失效文件；文件被 SQLite 占用时静默忽略（后续用 att_stale 等标记）。"""
    for p in paths:
        try:
            if os.path.exists(p):
                os.remove(p)
        except OSError:
            pass


def _parse_list(value):
    """把逗号分隔的字符串（或列表）解析成列名列表；None 表示未提供。"""
    if value is None:
        return None
    if isinstance(value, (list, tuple)):
        return [str(x).strip() for x in value if str(x).strip()]
    text = str(value).replace("，", ",").replace("；", ",").replace(";", ",")
    return [p.strip() for p in text.split(",") if p.strip()]


def _keys_from_meta(meta: dict, passphrase: str) -> KeySet:
    """Web 端为 residue 攻击按元数据盐重建 KeySet；其它攻击不需要调用。"""
    kdf = meta["kdf"]
    master = derive_master(
        passphrase, b64d(kdf["salt"]), int(kdf.get("iterations", 100_000))
    )
    return KeySet(master)


def _safe_name(name: str) -> str:
    """上传文件名的清洗。"""
    name = os.path.basename(str(name).replace("\\", "/"))
    for ch in '<>:"|?*':
        name = name.replace(ch, "_")
    name = "".join(ch for ch in name if ch.isprintable()).strip() or "uploaded.db"
    root, ext = os.path.splitext(name)
    if ext.lower() not in (".db", ".sqlite", ".sqlite3"):
        name = name + ".db"
    return name


# ---------------------------------------------------------------------------
# 状态
# ---------------------------------------------------------------------------
class AppState:
    """单进程内保存的演示状态。

    ``STATE`` 是进程级全局实例，所有 /api 请求在 ``STATE.lock`` 下串行执行。
    状态包含当前库及派生路径、元数据、口令（仅进程内存）、进度和攻击历史。
    这是本地演示控制台，不是多用户生产服务。
    """

    def __init__(self, db_path: str, meta_path: str | None = None) -> None:
        """初始化路径与状态，加载已有元数据/历史；不存在时使用空状态。"""
        self.lock = threading.Lock()
        self.db_path = os.path.abspath(db_path)
        self.meta = None
        self.history: list[dict] = []
        self.passphrase = DEFAULT_PASS
        self.progress = _idle_progress()
        self.version = 0
        self.att_stale = False
        self.db_info = {"path": self.db_path, "tables": []}
        self.table = None
        self.key_column = None
        self.protected: list[str] = []

        base = _paths_for(self.db_path)
        self.wm_path = base["wm"]
        self.att_path = base["attacked"]
        self.meta_path = base["meta"]
        self.wm_changes_path = base["wm_changes"]
        self.att_changes_path = base["att_changes"]
        self.history_path = base["history"]

        self._inspect()
        if meta_path and os.path.exists(meta_path):
            self.meta_path = os.path.abspath(meta_path)
            try:
                self.meta = load_metadata(self.meta_path)
                self._apply_meta_selection()
            except Exception:
                self.meta = None
        else:
            self._auto_load_meta()
        self._load_history()

    # --- 路径与检查 --------------------------------------------------------
    def _refresh_paths(self) -> None:
        """根据当前 db_path 重算水印库、攻击库、元数据、差异库和历史文件路径。"""
        base = _paths_for(self.db_path)
        self.wm_path = base["wm"]
        self.att_path = base["attacked"]
        self.meta_path = base["meta"]
        self.wm_changes_path = base["wm_changes"]
        self.att_changes_path = base["att_changes"]
        self.history_path = base["history"]

    def _inspect(self, info=None) -> None:
        """读取（或采用传入的）数据库结构并刷新 db_info，随后选默认表和主键。"""
        if info is None:
            if not os.path.exists(self.db_path):
                self.db_info = {"path": self.db_path, "tables": []}
                self.table = None
                self.key_column = None
                return
            try:
                info = webdata.inspect_database(self.db_path)
            except Exception as exc:
                self.db_info = {"path": self.db_path, "tables": [], "error": str(exc)}
                return
        self.db_info = info
        self._choose_default_table()
        self._ensure_key()

    def _choose_default_table(self) -> None:
        """当前表不存在时：优先 sales，其次含非主键数值列的表，最后第一张表。"""
        tables = self.db_info.get("tables", [])
        names = [t["name"] for t in tables]
        if self.table in names:
            return
        self.table = None
        for t in tables:
            if t["name"] == "sales":
                self.table = "sales"
                return
        for t in tables:
            if any(c["numeric"] and not c["pk"] for c in t["columns"]):
                self.table = t["name"]
                return
        if tables:
            self.table = tables[0]["name"]

    def _ensure_key(self) -> None:
        """若当前主键列不在表里，则取表声明的主键列，否则退到第一列。"""
        t = next((x for x in self.db_info.get("tables", []) if x["name"] == self.table), None)
        if not t:
            self.key_column = None
            return
        names = [c["name"] for c in t["columns"]]
        if self.key_column in names:
            return
        pks = t.get("pk_columns") or []
        self.key_column = pks[0] if pks else (names[0] if names else None)

    def _apply_meta_selection(self) -> None:
        """用已加载的元数据恢复选中的表、主键列与 protected 列。"""
        if not self.meta:
            return
        table = self.meta.get("table")
        names = [t["name"] for t in self.db_info.get("tables", [])]
        if table in names:
            self.table = table
        self.key_column = self.meta.get("key_column") or self.key_column
        self.protected = list(
            self.meta.get("params", {}).get("protected", []) or []
        )
        self._ensure_key()

    def _auto_load_meta(self) -> None:
        """若水印库与元数据同时存在则自动加载并应用；加载失败时保持 meta=None。"""
        if os.path.exists(self.meta_path) and os.path.exists(self.wm_path):
            try:
                self.meta = load_metadata(self.meta_path)
                self._apply_meta_selection()
            except Exception:
                self.meta = None

    # --- 攻击历史持久化 ----------------------------------------------------
    def _load_history(self) -> None:
        """从磁盘读取当前水印对应的攻击历史（水印不一致时忽略）。"""
        self.history = []
        if not self.meta or not os.path.exists(self.history_path):
            return
        try:
            with open(self.history_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if not isinstance(data, dict) or data.get("format") != HISTORY_FORMAT:
                return
            if data.get("salt") != self.meta.get("kdf", {}).get("salt"):
                return
            if data.get("watermark_hex") != self.meta.get("watermark", {}).get("hex"):
                return
            entries = data.get("entries")
            if isinstance(entries, list):
                self.history = [dict(e) for e in entries if isinstance(e, dict)]
        except (OSError, ValueError, TypeError):
            self.history = []

    def save_history(self) -> bool:
        """把攻击历史以 JSON 原子写入磁盘；成功返回 True。"""
        if not self.meta:
            return False
        payload = {
            "format": HISTORY_FORMAT,
            "version": 1,
            "saved_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "salt": self.meta.get("kdf", {}).get("salt"),
            "watermark_hex": self.meta.get("watermark", {}).get("hex"),
            "table": self.meta.get("table"),
            "key_column": self.meta.get("key_column"),
            "entries": self.history,
        }
        tmp = self.history_path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, ensure_ascii=False, indent=2)
            os.replace(tmp, self.history_path)
            return True
        except OSError:
            _remove_quiet(tmp)
            return False

    def clear_history(self) -> None:
        """清空内存中的攻击历史并删除对应的历史文件。"""
        self.history = []
        _remove_quiet(self.history_path)

    # --- 状态变更 ----------------------------------------------------------
    def set_database(self, path: str, *, load_meta: bool = True, info=None,
                     clean_outputs: bool = False) -> None:
        """切换活动数据库：刷新派生路径、重置状态；可选择清理旧输出并加载元数据。"""
        self.db_path = os.path.abspath(path)
        self._refresh_paths()
        self.version += 1
        self.meta = None
        self.history = []
        self.table = None
        self.key_column = None
        self.protected = []
        self.att_stale = False
        if clean_outputs:
            self.remove_outputs()
        self._inspect(info)
        if load_meta:
            self._auto_load_meta()
        self._load_history()

    def remove_outputs(self) -> None:
        """删除当前库的全部派生输出：水印库、攻击库、元数据、差异库、历史。"""
        _remove_quiet(
            self.wm_path, self.att_path, self.meta_path,
            self.wm_changes_path, self.att_changes_path,
            self.history_path,
        )

    def remove_attacked(self) -> bool:
        """删除攻击库及攻击差异库；返回它们是否都已不存在（被占用时 False）。"""
        _remove_quiet(self.att_path, self.att_changes_path)
        return not (os.path.exists(self.att_path) or os.path.exists(self.att_changes_path))

    def remove_changes(self, which: str) -> None:
        """按 which='wm'/'attacked' 删除对应差异库。"""
        _remove_quiet(self.wm_changes_path if which == "wm" else self.att_changes_path)

    # --- 快照 --------------------------------------------------------------
    def snapshot(self) -> dict:
        """生成页面前端轮询用的状态 JSON（包含路径、存在标志、元数据摘要、历史）。"""
        tables = self.db_info.get("tables", [])
        t = next((x for x in tables if x["name"] == self.table), None)
        meta = self.meta
        state = {
            "db_path": self.db_path,
            "db_name": os.path.basename(self.db_path),
            "wm_path": self.wm_path,
            "att_path": self.att_path,
            "meta_path": self.meta_path,
            "wm_changes_path": self.wm_changes_path,
            "att_changes_path": self.att_changes_path,
            "history_path": self.history_path,
            "exists": {
                "source": os.path.exists(self.db_path),
                "wm": os.path.exists(self.wm_path),
                "attacked": os.path.exists(self.att_path),
                "meta": os.path.exists(self.meta_path),
                "wm_changes": os.path.exists(self.wm_changes_path),
                "att_changes": os.path.exists(self.att_changes_path),
            },
            "tables": tables,
            "table": self.table,
            "key_column": self.key_column,
            "protected": self.protected,
            "rows": t["rows"] if t else 0,
            "db_error": self.db_info.get("error"),
            "history": self.history,
            "passphrase": self.passphrase,
            "meta": bool(meta),
            "version": self.version,
            "att_stale": self.att_stale,
        }
        if meta:
            state.update(
                {
                    "columns": [c["name"] for c in meta["columns"]],
                    "codec": meta["codec"],
                    "watermark": {
                        "length": meta["watermark"]["length"],
                        "message": meta["watermark"]["message"],
                        "sha256": meta["watermark"]["sha256"][:16],
                    },
                    "stats": meta["stats"],
                    "distortion": meta["distortion"]["per_column"],
                    "scheme": meta.get("scheme"),
                    "meta_table": meta.get("table"),
                    "column_report": meta.get("column_report", []),
                }
            )
        else:
            state.update(
                {
                    "columns": [],
                    "codec": None,
                    "watermark": None,
                    "stats": None,
                    "distortion": None,
                    "scheme": None,
                    "meta_table": None,
                    "column_report": [],
                }
            )
        return state


STATE: AppState | None = None


# ---------------------------------------------------------------------------
# 动作
# ---------------------------------------------------------------------------
def _action_init(payload: dict) -> dict:
    """POST /api/init：生成默认演示库，清空旧水印/攻击结果，并重置当前页面状态。"""
    rows = int(payload.get("rows", 20000))
    rows = max(200, min(200000, rows))
    progress = _new_progress()
    progress("准备生成演示数据", 0, 1)
    try:
        build_demo_database(
            DEFAULT_DB, rows=rows, customers=max(200, rows // 4), progress=progress
        )
    except PermissionError as exc:
        raise RuntimeError("无法覆盖 data/demo.db：请先关闭正在打开它的 SQLite 窗口再试") from exc
    STATE.set_database(DEFAULT_DB, load_meta=False, clean_outputs=True)
    # 演示表的默认参数
    if any(t["name"] == "sales" for t in STATE.db_info.get("tables", [])):
        STATE.table = "sales"
        STATE._ensure_key()
    STATE.protected = ["amount"]
    message = f"已生成 {rows} 行演示数据，并清空旧的水印/攻击结果"
    leftover = [
        os.path.basename(p)
        for p in (STATE.wm_path, STATE.att_path, STATE.meta_path)
        if os.path.exists(p)
    ]
    if leftover:
        message += f"；但旧文件正被占用未能删除：{', '.join(leftover)}（请关闭 SQLite 后重试）"
    return {"ok": True, "message": message}


def _action_select_db(payload: dict) -> dict:
    """POST /api/select_db：校验给定 SQLite 路径并切换工作库（只读检查，不改原库）。"""
    raw = str(payload.get("path") or "").strip().strip('"').strip("'")
    if not raw:
        raise ValueError("请填写 SQLite 数据库文件路径")
    path = os.path.abspath(os.path.expandvars(os.path.expanduser(raw)))
    if not os.path.exists(path):
        raise ValueError(f"文件不存在：{path}")
    if os.path.isdir(path):
        raise ValueError("这是文件夹，请填写 .db/.sqlite 数据库文件")
    if not webdata.is_sqlite_file(path):
        raise ValueError("不是有效的 SQLite 数据库文件（需要 .db / .sqlite / .sqlite3）")
    info = webdata.inspect_database(path)
    if not info["tables"]:
        raise ValueError("数据库里没有表，无法使用")
    STATE.set_database(path, load_meta=True, info=info)
    message = f"已载入数据库：{os.path.basename(path)}（{len(info['tables'])} 张表）"
    if STATE.meta:
        message += "，已载入已有水印元数据"
        if STATE.history:
            message += f"与 {len(STATE.history)} 条攻击历史"
    warning = ""
    parent = os.path.dirname(path) or "."
    if not os.access(parent, os.W_OK):
        warning = f"该目录可能不可写：{parent}（嵌入时输出文件会写在该目录）"
    return {"ok": True, "message": message, "path": path, "warning": warning}


def _action_embed(payload: dict) -> dict:
    """POST /api/embed：从页面参数构建 EmbedConfig，调用 embed_database() 并更新状态。

    嵌入成功后：旧攻击库/差异库历史被清空或标记 att_stale；页面下次刷新看到新 meta。
    注意此处 KDF 迭代数固定为 50,000，与 CLI 默认 100,000 不同（以元数据为准）。
    """
    if not os.path.exists(STATE.db_path):
        raise RuntimeError("请先生成演示数据库或选择数据库文件")
    table = str(payload.get("table") or STATE.table or "").strip()
    if not table:
        raise ValueError("请选择要嵌入水印的表")
    key = str(payload.get("key_column") or STATE.key_column or "").strip() or None
    protected = _parse_list(payload.get("protected"))
    if protected is None:
        protected = list(STATE.protected or [])
    message = (payload.get("message") or DEFAULT_MSG).strip() or DEFAULT_MSG
    passphrase = (payload.get("passphrase") or DEFAULT_PASS).strip() or DEFAULT_PASS
    bits = int(payload.get("bits", 128))
    if bits < 16 or bits > 512:
        raise ValueError("水印长度需在 16..512 之间")
    scheme = str(payload.get("scheme") or "qim")
    if scheme not in ("qim", "lsb"):
        raise ValueError("不支持的嵌入算子")

    progress = _new_progress()
    progress("规划载体列", 0, 1)
    cfg = EmbedConfig(
        table=table,
        key_column=key,
        protected=list(protected),
        scheme=scheme,
        watermark_bits=bits,
        kdf_iterations=50_000,
    )
    try:
        meta = embed_database(
            STATE.db_path, STATE.wm_path, message=message, passphrase=passphrase,
            config=cfg, meta_path=STATE.meta_path, progress=progress,
        )
    except PermissionError as exc:
        raise RuntimeError(
            f"无法写入水印库 {STATE.wm_path}：请先在 SQLite 中关闭正在打开它的窗口再试"
        ) from exc
    STATE.meta = meta
    STATE.passphrase = passphrase
    STATE.table = meta["table"]
    STATE.key_column = meta["key_column"]
    STATE.protected = list(protected)
    STATE.version += 1
    STATE.clear_history()
    removed_att = STATE.remove_attacked()
    STATE.att_stale = not removed_att
    STATE.remove_changes("wm")
    message_out = "水印嵌入完成"
    if STATE.att_stale:
        message_out += "；旧攻击库正被占用，已作废，请关闭 SQLite 后重新施加攻击"
    return {
        "ok": True,
        "message": message_out,
        "meta": {
            "columns": [c["name"] for c in meta["columns"]],
            "codec": meta["codec"],
            "stats": meta["stats"],
            "distortion": meta["distortion"]["per_column"],
            "watermark": {
                "length": meta["watermark"]["length"],
                "hex": meta["watermark"]["hex"],
                "sha256": meta["watermark"]["sha256"],
                "message": meta["watermark"]["message"],
            },
            "wm_path": STATE.wm_path,
        },
    }


def _attack_label(kind: str, rate: float, mode: str) -> str:
    """页面/历史显示用的中文攻击名（仅展示，不参与协议或提取）。"""
    names = {
        "insert": "插入", "delete": "删除", "keep": "仅保留", "modify": "修改",
        "combined": "组合", "reorder": "行重排", "add_column": "增列",
        "drop_column": "删列", "none": "无攻击",
    }
    base = names.get(kind, kind)
    mode_names = {"uniform": "重写", "small": "微扰", "round": "取整", "residue": "翻转"}
    if kind == "modify":
        return f"{mode_names.get(mode, mode)}{rate:.0%}"
    if kind in ("none", "reorder", "add_column", "drop_column"):
        return base
    return f"{base}{rate:.0%}"


def _action_attack(payload: dict) -> dict:
    """POST /api/attack：在水印库副本上施加攻击，随后立即提取并追加一行历史。"""
    if not STATE.meta:
        raise RuntimeError("请先嵌入水印")
    if not os.path.exists(STATE.wm_path):
        raise RuntimeError("水印数据库不存在，请重新嵌入水印")
    kind = str(payload.get("type", "modify"))
    rate = float(payload.get("rate", 0.3))
    rate = max(0.0, min(5.0, rate))
    mode = str(payload.get("mode", "uniform"))
    if kind == "modify" and mode not in ("uniform", "small", "round", "residue"):
        raise ValueError("不支持的修改方式")
    passphrase = (payload.get("passphrase") or STATE.passphrase or DEFAULT_PASS).strip()
    STATE.passphrase = passphrase
    seed = int(payload.get("seed") or random.randrange(1, 2**31))
    keys = None
    if kind == "modify" and mode == "residue":
        # 只有 residue 模式需要密钥相位；其余攻击是“无密钥攻击”。
        keys = _keys_from_meta(STATE.meta, passphrase)

    spec = AttackSpec(kind, rate, mode, name=kind, label=_attack_label(kind, rate, mode))
    progress = _new_progress()
    progress("准备攻击副本", 0, 1)
    try:
        info = apply_attack(
            STATE.wm_path, STATE.att_path, STATE.meta, spec,
            seed=seed, keys=keys, progress=progress,
        )
    except PermissionError as exc:
        raise RuntimeError(
            f"无法写入攻击库 {STATE.att_path}：请先在 SQLite 中关闭正在打开它的窗口再试"
        ) from exc
    res = extract_database(
        STATE.att_path, STATE.meta, passphrase=passphrase, progress=progress
    )
    STATE.att_stale = False
    STATE.remove_changes("attacked")
    entry = {
        "label": _attack_label(kind, rate, mode),
        "kind": kind,
        "rate": rate,
        "mode": mode,
        "seed": seed,
        "ber": res["ber"],
        "extraction_rate": res["extraction_rate"],
        "detected": bool(res["detected"]),
        "neg_log10_p": res["neg_log10_p"],
        "chip_accuracy": res["chip_accuracy"],
        "rows_after": info.get("rows_after", 0),
        "correct_bits": res["correct_bits"],
        "total_bits": res["total_bits"],
        "time": datetime.now().astimezone().isoformat(timespec="seconds"),
    }
    STATE.history.append(entry)
    saved = STATE.save_history()
    return {
        "ok": True,
        "result": _slim(res),
        "entry": entry,
        "attack": info.get("attack"),
        "history_saved": saved,
    }


def _action_extract(payload: dict) -> dict:
    """POST /api/extract：优先读取未过期的攻击库；没有攻击时读取水印库。"""
    if not STATE.meta:
        raise RuntimeError("请先嵌入水印")
    passphrase = (payload.get("passphrase") or STATE.passphrase or DEFAULT_PASS).strip()
    source = STATE.att_path if (
        os.path.exists(STATE.att_path) and not STATE.att_stale
    ) else STATE.wm_path
    if not os.path.exists(source):
        raise RuntimeError("水印数据库不存在，请先嵌入水印")
    progress = _new_progress()
    progress("准备提取水印", 0, 1)
    res = extract_database(source, STATE.meta, passphrase=passphrase, progress=progress)
    return {
        "ok": True,
        "result": _slim(res),
        "source": os.path.basename(source),
        "source_path": source,
    }


def _slim(res: dict) -> dict:
    """去掉 signals/expected 等大字段，只保留页面展示需要的提取结果。"""
    return {
        "ber": res["ber"],
        "extraction_rate": res["extraction_rate"],
        "correct_bits": res["correct_bits"],
        "total_bits": res["total_bits"],
        "detected": bool(res["detected"]),
        "p_value": res["p_value"],
        "neg_log10_p": res["neg_log10_p"],
        "tau": res["tau"],
        "rows_scanned": res["rows_scanned"],
        "rows_voted": res["rows_voted"],
        "chip_accuracy": res["chip_accuracy"],
        "avg_chip_votes": res["avg_chip_votes"],
        "groups": res["groups"],
        "bits": res["bits"],
        "expected": res["expected"],
    }


def _action_diff_report(payload: dict) -> dict:
    """POST /api/diff_report：为水印库或攻击库生成四表差异库，并返回路径与汇总。"""
    which = str(payload.get("which") or "wm")
    if which not in ("wm", "attacked"):
        raise ValueError("which 只能是 wm 或 attacked")
    if not STATE.meta:
        raise RuntimeError("请先嵌入水印")
    target = STATE.wm_path if which == "wm" else STATE.att_path
    if not os.path.exists(target):
        raise RuntimeError("水印库还不存在，请先嵌入水印" if which == "wm" else "攻击库还不存在，请先施加攻击")
    if which == "attacked" and STATE.att_stale:
        raise RuntimeError("旧的攻击库已被新水印作废，请重新施加攻击")
    out = STATE.wm_changes_path if which == "wm" else STATE.att_changes_path
    progress = _new_progress()
    progress("生成差异库", 0, 1)
    rep = webdata.write_diff_report(
        STATE.db_path, target, STATE.meta["table"],
        STATE.meta.get("key_column"), out_path=out, progress=progress,
    )
    return {"ok": True, "path": rep["path"], "which": which, "summary": rep["summary"]}


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    """本地 HTTP 处理器：静态首页、状态/进度 JSON、动作 POST 与上传。"""

    server_version = "DBWM-Web/2.0"

    def log_message(self, fmt, *args):  # 静默
        """覆盖 BaseHTTPRequestHandler 的默认访问日志，保持服务端输出安静。"""
        pass

    def _send(self, code: int, body: bytes, content_type: str) -> None:
        """发送完整响应并设置 no-store（本地状态随时变化，不能缓存）。"""
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code=200):
        """把 Python 对象序列化为 UTF-8 JSON 响应。"""
        self._send(
            code,
            json.dumps(obj, ensure_ascii=False).encode("utf-8"),
            "application/json; charset=utf-8",
        )

    def do_GET(self):  # noqa: N802
        """GET / 返回单页 HTML；/api/state 返回快照；/api/progress 返回进度。"""
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            self._send(200, INDEX_HTML.encode("utf-8"), "text/html; charset=utf-8")
            return
        if parsed.path == "/api/state":
            with STATE.lock:
                self._json(STATE.snapshot())
            return
        if parsed.path == "/api/progress":
            p = dict(STATE.progress)
            if p.get("running"):
                p["elapsed"] = max(0.0, time.time() - float(p.get("started") or time.time()))
            else:
                p["elapsed"] = 0.0
            self._json(p)
            return
        self._json({"ok": False, "error": "not found"}, 404)

    def do_POST(self):  # noqa: N802
        """把 /api/* 路由到对应的 action；在锁内执行，错误统一转 400 JSON。"""
        parsed = urlparse(self.path)
        if parsed.path == "/api/upload":
            self._handle_upload(parsed)
            return
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8") or "{}")
        except json.JSONDecodeError:
            self._json({"ok": False, "error": "请求体不是合法 JSON"}, 400)
            return

        routes = {
            "/api/init": _action_init,
            "/api/select_db": _action_select_db,
            "/api/embed": _action_embed,
            "/api/extract": _action_extract,
            "/api/attack": _action_attack,
            "/api/diff_report": _action_diff_report,
        }
        fn = routes.get(parsed.path)
        if fn is None:
            self._json({"ok": False, "error": "not found"}, 404)
            return
        try:
            with STATE.lock:
                result = fn(payload)
            self._json(result)
        except Exception as exc:  # pragma: no cover - 交互式容错
            if isinstance(exc, (ValueError, RuntimeError, FileNotFoundError, PermissionError)):
                print(f"[DBWM] {type(exc).__name__}: {exc}", file=sys.stderr)
            else:
                traceback.print_exc()
            self._json({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 400)
        finally:
            try:
                if STATE is not None:
                    STATE.progress = {**STATE.progress, "running": False}
            except Exception:
                pass

    # --- 上传文件 ---------------------------------------------------------
    def _handle_upload(self, parsed):
        """接收上传的 SQLite 字节流（文件名经 query 参数传入）；限制 1GB，校验魔数后载入。"""
        try:
            qs = parse_qs(parsed.query)
            name = unquote((qs.get("name") or ["uploaded.db"])[0])
            name = _safe_name(name)
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0:
                self._json({"ok": False, "error": "上传内容为空"}, 400)
                return
            if length > MAX_UPLOAD_BYTES:
                self._json(
                    {"ok": False, "error": f"文件过大（上限 {MAX_UPLOAD_BYTES // (1024 * 1024)} MB）"},
                    413,
                )
                self.close_connection = True
                return
            os.makedirs(UPLOAD_DIR, exist_ok=True)
            dst = os.path.join(os.path.abspath(UPLOAD_DIR), name)
            tmp = dst + ".part"
            remaining = length
            try:
                with open(tmp, "wb") as fh:
                    while remaining > 0:
                        chunk = self.rfile.read(min(65536, remaining))
                        if not chunk:
                            break
                        fh.write(chunk)
                        remaining -= len(chunk)
                if remaining > 0:
                    raise RuntimeError("上传中断：连接提前关闭")
                os.replace(tmp, dst)
            except Exception:
                _remove_quiet(tmp)
                raise

            if not webdata.is_sqlite_file(dst):
                _remove_quiet(dst)
                raise ValueError("上传的文件不是有效的 SQLite 数据库")
            info = webdata.inspect_database(dst)
            if not info["tables"]:
                _remove_quiet(dst)
                raise ValueError("数据库里没有表，无法使用")
            with STATE.lock:
                STATE.set_database(dst, load_meta=False, info=info, clean_outputs=True)
            self._json(
                {
                    "ok": True,
                    "message": f"已上传并载入：{name}（{len(info['tables'])} 张表）",
                    "path": dst,
                }
            )
        except Exception as exc:
            if isinstance(exc, (ValueError, RuntimeError, FileNotFoundError, PermissionError)):
                print(f"[DBWM] {type(exc).__name__}: {exc}", file=sys.stderr)
            else:
                traceback.print_exc()
            self._json({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 400)
        finally:
            try:
                if STATE is not None:
                    STATE.progress = {**STATE.progress, "running": False}
            except Exception:
                pass


# ---------------------------------------------------------------------------
# 单页应用
# ---------------------------------------------------------------------------
INDEX_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>DBWM · 数据库水印演示控制台</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
  :root{
    --bg:#0d1117; --panel:#161b22; --panel2:#1c2330; --line:#2a3441;
    --ink:#e6edf3; --sub:#8b98a9; --blue:#4c8dff; --green:#2ecc8f;
    --orange:#f0883e; --red:#f85149;
  }
  *{box-sizing:border-box}
  html,body{max-width:100%}
  body{margin:0;background:var(--bg);color:var(--ink);
       font-family:"Microsoft YaHei","PingFang SC",system-ui,sans-serif;}
  header{padding:16px 24px;border-bottom:1px solid var(--line);display:flex;
         align-items:center;gap:14px;flex-wrap:wrap;background:#0f1620;}
  header h1{font-size:18px;margin:0;letter-spacing:.5px;min-width:0}
  .badge{font-size:12px;color:var(--sub);border:1px solid var(--line);
         padding:3px 9px;border-radius:20px;background:var(--panel)}
  .badge b{color:var(--blue);font-weight:600}
  .taskbar{display:none;align-items:center;gap:12px;padding:10px 24px;
           background:#111a26;border-bottom:1px solid var(--line);
           position:sticky;top:0;z-index:30;}
  .taskbar.show{display:flex}
  .spinner{width:16px;height:16px;border:2px solid var(--line);border-top-color:var(--blue);
           border-radius:50%;animation:spin .8s linear infinite;flex:0 0 auto}
  @keyframes spin{to{transform:rotate(360deg)}}
  .progress{flex:1 1 140px;height:10px;background:var(--panel2);border:1px solid var(--line);
            border-radius:6px;overflow:hidden;min-width:80px}
  #task-fill{display:block;height:100%;width:0%;background:linear-gradient(90deg,#1f6feb,#4c8dff);
             transition:width .25s}
  #task-text{font-size:13px;white-space:nowrap}
  #task-pct,#task-time{font-size:12px;color:var(--sub);white-space:nowrap}
  main{display:grid;grid-template-columns:minmax(0,1fr);
       gap:16px;padding:16px 24px 40px;align-items:stretch;}
  main > div{display:contents}
  main.wide-cols{display:flex;align-items:stretch}
  main.wide-cols > .board-col{flex:1 1 0;min-width:0;display:flex;flex-direction:column;
                              justify-content:space-between;gap:16px}
  .panel{background:var(--panel);border:1px solid var(--line);border-radius:12px;
         padding:16px;min-width:0}
  .panel h2{font-size:14px;margin:0 0 12px;color:var(--sub);font-weight:600;
            letter-spacing:1px;text-transform:uppercase}
  label{display:block;font-size:12.5px;color:var(--sub);margin:10px 0 5px}
  input,select{width:100%;min-width:0;background:var(--panel2);border:1px solid var(--line);
               color:var(--ink);border-radius:8px;padding:8px 10px;font-size:13px;
               font-family:inherit;outline:none}
  input[type=file]{padding:5px;font-size:12px}
  input:focus,select:focus{border-color:var(--blue)}
  button{width:100%;margin-top:10px;padding:9px 12px;border-radius:8px;border:1px solid var(--line);
         background:var(--panel2);color:var(--ink);font-size:13.5px;cursor:pointer;
         font-family:inherit;transition:.15s}
  button:hover{border-color:var(--blue);color:#fff}
  button.primary{background:linear-gradient(135deg,#1f6feb,#4c8dff);border-color:transparent;font-weight:600}
  button.danger{background:linear-gradient(135deg,#a4262c,#f85149);border-color:transparent}
  button:disabled{opacity:.45;cursor:not-allowed}
  .row{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:8px;align-items:end}
  .btnrow{display:flex;gap:8px;margin-top:8px;flex-wrap:wrap}
  .btnrow button{width:auto;flex:1 1 150px;margin-top:0;font-size:12.5px;padding:7px 8px}
  .divider{margin:14px 0 4px;font-size:12px;color:var(--sub);
           border-top:1px dashed var(--line);padding-top:10px}
  .pathbox{font-size:12px;color:var(--sub);margin-top:8px;word-break:break-all;line-height:1.6}
  .metrics{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin-bottom:12px}
  .metric{background:var(--panel2);border:1px solid var(--line);border-radius:10px;padding:11px 13px}
  .metric .k{font-size:11.5px;color:var(--sub);letter-spacing:.5px}
  .metric .v{font-size:22px;font-weight:700;margin-top:4px}
  .metric .v.good{color:var(--green)} .metric .v.bad{color:var(--red)}
  .metric .s{font-size:11.5px;color:var(--sub);margin-top:2px}
  .section-title{font-size:12px;color:var(--sub);letter-spacing:1px;margin:14px 0 6px;
                 text-transform:uppercase}
  #bitviz{font-family:Consolas,monospace;font-size:13px;line-height:1.7;
          word-break:break-all;color:var(--sub)}
  .hint{font-size:12px;color:var(--sub);line-height:1.6;margin-top:8px}
  canvas{width:100%;height:210px;display:block}
  .chips{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px}
  .chip{font-size:11.5px;background:var(--panel2);border:1px solid var(--line);
        padding:3px 9px;border-radius:20px;color:var(--sub)}
  details{margin-top:8px}
  summary{cursor:pointer;color:var(--blue);font-size:12px;user-select:none}
  .planlist{max-height:220px;overflow:auto;margin-top:6px}
  .tablebox{max-height:340px;overflow:auto;border:1px solid var(--line);border-radius:8px;
            margin-top:8px;background:#11161d;max-width:100%}
  #hist{width:100%;border-collapse:collapse;font-size:12.5px}
  #hist th,#hist td{text-align:left;padding:5px 8px;border-bottom:1px solid var(--line);
                    white-space:nowrap}
  #hist th{color:var(--sub);font-weight:500;position:sticky;top:0;background:var(--panel)}
  .legacy{font-size:10.5px;color:var(--orange);margin-left:4px}
  .ok{color:var(--green)} .no{color:var(--red)}
  .toast{position:fixed;right:22px;bottom:22px;background:var(--panel2);border:1px solid var(--line);
         border-left:3px solid var(--blue);padding:11px 16px;border-radius:8px;font-size:13px;
         opacity:0;transform:translateY(8px);transition:.25s;pointer-events:none;
         max-width:calc(100vw - 44px);}
  .toast.show{opacity:1;transform:none}
  .toast.err{border-left-color:var(--red)}
  @media(min-width:1000px){
    main{grid-template-columns:repeat(2,minmax(0,1fr))}
  }
  @media(max-width:720px){
    header{padding:12px 14px;gap:9px}
    main{padding:12px 14px 32px;gap:12px}
    .panel{padding:12px}
    .row{grid-template-columns:minmax(0,1fr)}
    .taskbar{flex-wrap:wrap;padding:8px 14px}
    .toast{left:12px;right:12px;bottom:12px;max-width:none}
  }
</style>
</head>
<body>
<header>
  <h1>DBWM · 关系型数据库鲁棒水印系统</h1>
  <span class="badge">当前库 <b id="chip-db">—</b></span>
  <span class="badge">表 <b id="chip-table">—</b></span>
  <span class="badge">行数 <b id="chip-rows">—</b></span>
  <span class="badge">载体列 <b id="chip-cols">—</b></span>
  <span class="badge">重复度 r <b id="chip-r">—</b></span>
  <span class="badge">分组数 C <b id="chip-c">—</b></span>
  <span class="badge">水印 <b id="chip-bits">—</b></span>
</header>

<div id="taskbar" class="taskbar">
  <span class="spinner"></span>
  <span id="task-text">处理中…</span>
  <span class="progress"><span id="task-fill"></span></span>
  <span id="task-pct"></span>
  <span id="task-time">0.0s</span>
</div>

<main>
  <div>
    <div class="panel">
      <h2>① 数据源</h2>
      <label>演示数据行数</label>
      <div class="row">
        <input id="rows" type="number" value="5000" min="200" max="200000" step="500">
        <button class="primary" onclick="runTask('生成演示数据库', initDemo)">生成演示数据库</button>
      </div>
      <div class="pathbox" id="db-path-text">当前数据库：—</div>

      <div class="divider">或者使用自己的数据库文件（仅限 SQLite：.db / .sqlite）</div>
      <label>选择文件并上传到 data/uploads/</label>
      <div class="row">
        <input id="dbfile" type="file" accept=".db,.sqlite,.sqlite3">
        <button onclick="runTask('上传并载入数据库', uploadDb)">上传并载入</button>
      </div>
      <label>或填写本机数据库路径（直接读取，不复制）</label>
      <div class="row">
        <input id="dbpath" placeholder="例如 E:\数据\orders.db">
        <button onclick="runTask('载入数据库', loadDbPath)">载入路径</button>
      </div>

      <label>表</label>
      <select id="table" onchange="onTableChange()"></select>
      <div class="row">
        <div>
          <label>主键列（用于分组与对齐）</label>
          <select id="keycol"></select>
        </div>
        <div>
          <label>保护列（逗号分隔，可留空）</label>
          <input id="protected" placeholder="如 amount">
        </div>
      </div>
      <div class="hint">只处理选中的表。系统会自动从数值列中挑选载体列：主键、保护列、文本列以及
        不满足失真预算的数值列会被排除；嵌入后可在“② 嵌入水印”里展开规划详情。水印库/攻击库默认
        生成在源数据库所在目录。</div>
    </div>

    <div class="panel">
      <h2>② 嵌入水印</h2>
      <label>版权消息（将散列为水印比特）</label>
      <input id="message" value="DBWM-2026-DEMO-0001">
      <div class="row">
        <div>
          <label>水印长度</label>
          <select id="bits"><option>64</option><option selected>128</option><option>256</option></select>
        </div>
        <div>
          <label>嵌入算子</label>
          <select id="scheme">
            <option value="qim" selected>DM-QIM</option>
            <option value="lsb">LSB 基线</option>
          </select>
        </div>
      </div>
      <label>口令</label>
      <input id="passphrase" value="demo-passphrase-2026">
      <div class="hint">提取/攻击使用这里的口令；如果自动载入了旧的水印元数据，需要填回当时嵌入用的口令。</div>
      <button class="primary" onclick="runTask('嵌入水印', doEmbed)">嵌入水印</button>
      <div class="chips" id="colchips"></div>
      <div class="hint" id="disttext"></div>
      <div class="pathbox" id="wm-path-text">水印库：—</div>
      <details id="plan-details" style="display:none">
        <summary>载体列规划详情（哪些列被选/为什么）</summary>
        <div id="plan-list" class="hint planlist"></div>
      </details>
    </div>

    <div class="panel">
      <h2>③ 攻击与提取</h2>
      <label>攻击类型</label>
      <select id="atype">
        <option value="modify">修改内容</option>
        <option value="insert">插入记录</option>
        <option value="delete">删除记录</option>
        <option value="keep">仅保留部分数据</option>
        <option value="combined">组合攻击</option>
        <option value="reorder">行顺序重排</option>
        <option value="add_column">新增无关列</option>
        <option value="drop_column">删除载体列</option>
      </select>
      <div id="modewrap">
        <label>修改方式</label>
        <select id="amode">
          <option value="uniform">均匀重写（大幅）</option>
          <option value="small">微小扰动（±0.05%~0.2%）</option>
          <option value="round">取整</option>
          <option value="residue">残差翻转（需密钥，模拟密钥泄露）</option>
        </select>
      </div>
      <label>攻击强度 <span id="rateval">30%</span></label>
      <input id="rate" type="range" min="0.02" max="1" step="0.02" value="0.3">
      <button class="danger" onclick="runTask('施加攻击并提取', doAttack)">施加攻击并提取</button>
      <button onclick="runTask('提取水印', doExtract)">直接提取水印</button>
      <div class="pathbox" id="att-path-text">攻击库：—</div>
      <div class="hint">每次攻击都从水印库重新复制，不叠加；每次攻击记录都会追加并保存到磁盘。
        “直接提取”优先读取攻击库（若存在），否则读取水印库。</div>
      <details>
        <summary>攻击方式说明</summary>
        <div class="hint">“均匀重写”会随机选 rate 比例的行，把这些行的所有数值列（不含主键）分别替换成
          该列最小~最大范围内的随机值；每次点击都会用新的随机种子，所以同样强度重复点击也会有轻微差异。
          插入/删除/保留比例、行重排、增删列、组合攻击都按所选类型执行；组合攻击是在同一次副本上依次
          施加插入、删除和重写。</div>
      </details>
    </div>
  </div>

  <div>
    <div class="panel">
      <h2>提取结果</h2>
      <div class="metrics">
        <div class="metric"><div class="k">水印提取率</div>
          <div class="v" id="m-acc">—</div><div class="s" id="m-acc-s">correct / total bits</div></div>
        <div class="metric"><div class="k">比特错误率 BER</div>
          <div class="v" id="m-ber">—</div><div class="s" id="m-ber-s">阈值 τ = 0.15</div></div>
        <div class="metric"><div class="k">误检概率 p</div>
          <div class="v" id="m-p">—</div><div class="s" id="m-p-s">二项尾概率</div></div>
        <div class="metric"><div class="k">检测判决</div>
          <div class="v" id="m-det">—</div><div class="s" id="m-det-s">BER ≤ τ 判定</div></div>
      </div>
      <div class="section-title">比特比对（上方为目标比特，下方为提取比特）</div>
      <div id="bitviz">—</div>
    </div>

    <div class="panel">
      <h2>生成差异库</h2>
      <div class="hint">这里不显示对比表格。点击按钮会在源数据库所在目录生成一份独立的 SQLite
        差异库（.db），你自己用 SQLite 工具打开即可。库内包含 summary、changes、inserted、deleted
        四张表，分别记录汇总、逐单元格修改、插入行和删除行。</div>
      <div class="btnrow">
        <button id="diff-wm-btn" onclick="runTask('生成水印库差异库', () => makeReport('wm'))">生成水印库差异库</button>
        <button id="diff-att-btn" onclick="runTask('生成攻击库差异库', () => makeReport('attacked'))">生成攻击库差异库</button>
      </div>
      <div class="pathbox" id="diff-paths">—</div>
    </div>

    <div class="panel">
      <h2>攻击历史</h2>
      <div class="hint">每次攻击记录都会追加并保存到磁盘，刷新页面或重启服务后仍然保留。</div>
      <div class="pathbox" id="history-path-text">攻击历史文件：—</div>
      <canvas id="chart" width="1200" height="260"></canvas>
      <div class="tablebox">
        <table id="hist"><thead><tr>
          <th>时间</th><th>攻击</th><th>BER</th><th>提取率</th><th>−log₁₀p</th><th>行数</th><th>判决</th>
        </tr></thead><tbody></tbody></table>
      </div>
      <div class="hint">标有“旧版累计”的记录来自旧版本（当时攻击会叠加在上一次攻击结果上）；
        本版每次攻击都从水印库重新开始。</div>
    </div>
  </div>
</main>

<div class="toast" id="toast"></div>

<script>
const $ = id => document.getElementById(id);
let HISTORY = [];
let LAST_VERSION = null;
let SELECTED_TABLE = null;
let TABLE_INFO = {};
let BUSY = false;
let PASS_INIT = false;

const PANEL_TITLES = ['① 数据源', '② 嵌入水印', '③ 攻击与提取', '提取结果', '生成差异库', '攻击历史'];
const WIDE_GROUPS = [
  ['① 数据源', '生成差异库'],
  ['② 嵌入水印', '提取结果'],
  ['③ 攻击与提取', '攻击历史'],
];
const BOARD = { panels: {}, wide: null, ready: false };

function initBoard(){
  const main = document.querySelector('main');
  if (!main) return;
  const panelNodes = [...main.querySelectorAll('.panel')];
  panelNodes.forEach(p => {
    const title = (p.querySelector('h2')?.textContent || '').trim();
    BOARD.panels[title] = p;
  });
  // 把面板提到 main 的直接子节点，移除原来的左右列包裹层
  panelNodes.forEach(p => main.appendChild(p));
  [...main.children].forEach(c => {
    if (c.tagName === 'DIV' && !c.classList.contains('panel') && !c.classList.contains('board-col')){
      c.remove();
    }
  });
  BOARD.ready = true;
  applyBoardLayout();
  window.addEventListener('resize', () => window.requestAnimationFrame(applyBoardLayout));
}
function applyBoardLayout(){
  if (!BOARD.ready) return;
  const main = document.querySelector('main');
  if (!main) return;
  const wide = window.innerWidth >= 1200;
  if (BOARD.wide === wide) return;
  BOARD.wide = wide;
  main.classList.toggle('wide-cols', wide);
  if (wide){
    main.querySelectorAll(':scope > .board-col').forEach(c => c.remove());
    WIDE_GROUPS.forEach(titles => {
      const col = document.createElement('div');
      col.className = 'board-col';
      titles.forEach(t => { const p = BOARD.panels[t]; if (p) col.appendChild(p); });
      main.appendChild(col);
    });
  } else {
    PANEL_TITLES.forEach(t => { const p = BOARD.panels[t]; if (p) main.appendChild(p); });
    main.querySelectorAll(':scope > .board-col').forEach(c => c.remove());
  }
}

function esc(s){
  return String(s === null || s === undefined ? '' : s).replace(/[&<>"']/g, c => ({
    '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'
  }[c]));
}
function fmt(v){
  if (v === null || v === undefined) return 'NULL';
  return String(v);
}
function fmtTime(t){
  if (!t) return '—';
  const d = new Date(t);
  if (isNaN(d.getTime())) return String(t).replace('T', ' ').slice(0, 19);
  const p = n => String(n).padStart(2, '0');
  return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}
function toast(msg, err){
  const t = $('toast');
  t.textContent = msg;
  t.className = 'toast show' + (err ? ' err' : '');
  clearTimeout(t._h);
  t._h = setTimeout(() => t.className = 'toast', 4200);
}
async function api(path, body){
  const r = await fetch(path, {method:'POST', headers:{'Content-Type':'application/json'},
                               body: JSON.stringify(body || {})});
  let j;
  try { j = await r.json(); } catch(e) { throw new Error('服务器响应无法解析（HTTP ' + r.status + '）'); }
  if (!j.ok) throw new Error(j.error || ('请求失败（HTTP ' + r.status + '）'));
  return j;
}
function setEnabled(id, flag){
  const b = $(id);
  if (!b) return;
  if (!BUSY) b.disabled = !flag;
}
async function pollProgress(){
  try {
    const r = await fetch('/api/progress');
    const p = await r.json();
    if (p.running){
      if (p.stage) $('task-text').textContent = p.stage + '…';
      const pct = p.total ? Math.round(Math.min(1, p.done / p.total) * 100) : Math.round(p.percent || 0);
      $('task-fill').style.width = Math.max(0, Math.min(100, pct)) + '%';
      $('task-pct').textContent = pct + '%';
    }
  } catch(e) {}
}
async function runTask(label, fn){
  if (BUSY) return;
  BUSY = true;
  const t0 = Date.now();
  $('taskbar').classList.add('show');
  $('task-text').textContent = label + '…';
  $('task-fill').style.width = '0%';
  $('task-pct').textContent = '';
  $('task-time').textContent = '0.0s';
  document.querySelectorAll('button').forEach(b => b.disabled = true);
  const timer = setInterval(() => {
    $('task-time').textContent = ((Date.now() - t0) / 1000).toFixed(1) + 's';
  }, 100);
  const poller = setInterval(pollProgress, 350);
  try {
    await fn();
  } catch (e) {
    toast(e.message || String(e), true);
  } finally {
    clearInterval(timer);
    clearInterval(poller);
    BUSY = false;
    document.querySelectorAll('button').forEach(b => b.disabled = false);
    $('taskbar').classList.remove('show');
    try { await refresh(); } catch (e) { /* ignore */ }
  }
}

function updateKeySelect(preferred){
  const t = TABLE_INFO[SELECTED_TABLE];
  const keySel = $('keycol');
  if (!t){ keySel.innerHTML = ''; keySel.dataset.sig = ''; return; }
  const opts = t.columns.map(c =>
    `<option value="${esc(c.name)}">${esc(c.name)}${c.pk ? '（主键）' : ''}</option>`).join('');
  if (keySel.dataset.sig !== opts){ keySel.innerHTML = opts; keySel.dataset.sig = opts; }
  const names = t.columns.map(c => c.name);
  const pks = t.pk_columns || [];
  let want = null;
  if (preferred && names.includes(preferred)) want = preferred;
  else if (keySel.value && names.includes(keySel.value)) want = keySel.value;
  else want = pks[0] || names[0] || '';
  keySel.value = want;
}
function onTableChange(){
  SELECTED_TABLE = $('table').value;
  updateKeySelect();
  const t = TABLE_INFO[SELECTED_TABLE];
  $('chip-table').textContent = SELECTED_TABLE || '—';
  $('chip-rows').textContent = t ? t.rows : '—';
}
function updateDistText(s){
  const parts = Object.entries(s.distortion || {}).map(([k, v]) =>
    `${k}: MAE ${Number(v.mae).toFixed(4)} / 最大 ${Number(v.max_abs_error).toFixed(3)}`);
  $('disttext').textContent =
    `平均绝对误差 MAE = ${Number(s.stats.mae).toFixed(4)}，改动行比例 ` +
    `${(s.stats.changed_ratio * 100).toFixed(1)}%` + (parts.length ? ' · ' + parts.join('；') : '');
}
function renderPlan(s){
  const details = $('plan-details');
  const report = s.column_report || [];
  if (!s.meta || !report.length){
    details.style.display = 'none';
    $('plan-list').innerHTML = '';
    return;
  }
  details.style.display = '';
  $('plan-list').innerHTML = report.map(r => {
    const extra = (r.selected && r.delta !== null && r.delta !== undefined)
      ? `（Δ=${esc(r.delta)}${r.max_relative !== null && r.max_relative !== undefined
          ? '，单值相对失真上限 ' + (Number(r.max_relative) * 100).toFixed(3) + '%' : ''}）`
      : '';
    return `<div>${r.selected ? '✅' : '⛔'} <b>${esc(r.name)}</b> — ${esc(r.reason || '')}${extra}</div>`;
  }).join('');
}
function resetResultPanel(){
  $('m-acc').textContent = '—'; $('m-acc').className = 'v';
  $('m-acc-s').textContent = 'correct / total bits';
  $('m-ber').textContent = '—'; $('m-ber').className = 'v';
  $('m-ber-s').textContent = '阈值 τ = 0.15';
  $('m-p').textContent = '—'; $('m-p').className = 'v';
  $('m-p-s').textContent = '二项尾概率';
  $('m-det').textContent = '—'; $('m-det').className = 'v';
  $('m-det-s').textContent = 'BER ≤ τ 判定';
  $('bitviz').textContent = '—';
}
async function refresh(){
  const s = await (await fetch('/api/state')).json();
  TABLE_INFO = {};
  (s.tables || []).forEach(t => { TABLE_INFO[t.name] = t; });

  const changed = (LAST_VERSION !== s.version);
  if (changed){
    LAST_VERSION = s.version;
    resetResultPanel();
    SELECTED_TABLE = s.table || ((s.tables && s.tables[0]) ? s.tables[0].name : '');
    $('protected').value = (s.protected || []).join(', ');
    if (!PASS_INIT && s.passphrase){ $('passphrase').value = s.passphrase; PASS_INIT = true; }
    if (s.watermark && s.watermark.message) $('message').value = s.watermark.message;
    if (s.scheme === 'qim' || s.scheme === 'lsb') $('scheme').value = s.scheme;
    if (s.watermark && s.watermark.length){
      const opt = [...$('bits').options].find(o => +o.value === s.watermark.length);
      if (opt) $('bits').value = opt.value;
    }
  }
  if (!SELECTED_TABLE || !TABLE_INFO[SELECTED_TABLE]){
    SELECTED_TABLE = s.table || ((s.tables && s.tables[0]) ? s.tables[0].name : '');
  }

  const sel = $('table');
  const names = (s.tables || []).map(t => t.name);
  const opts = names.map(n =>
    `<option value="${esc(n)}">${esc(n)}（${TABLE_INFO[n].rows} 行）</option>`).join('');
  if (sel.dataset.sig !== opts){ sel.innerHTML = opts; sel.dataset.sig = opts; }
  if (SELECTED_TABLE && names.includes(SELECTED_TABLE)) sel.value = SELECTED_TABLE;
  else if (names.length){ SELECTED_TABLE = names[0]; sel.value = names[0]; }

  updateKeySelect(changed ? s.key_column : null);

  const tinfo = TABLE_INFO[SELECTED_TABLE];
  $('chip-db').textContent = s.db_name || '—';
  $('chip-db').title = s.db_path || '';
  $('chip-table').textContent = SELECTED_TABLE || '—';
  $('chip-rows').textContent = tinfo ? tinfo.rows : (s.rows || '—');
  $('chip-cols').textContent = (s.columns && s.columns.length) ? s.columns.join('、') : '—';
  $('chip-r').textContent = s.codec ? s.codec.repetition : '—';
  $('chip-c').textContent = s.codec ? s.codec.chips : '—';
  $('chip-bits').textContent = s.watermark ? (s.watermark.length + ' bit') : '—';

  $('db-path-text').textContent = '当前数据库：' + (s.db_path || '—');
  $('db-path-text').title = s.db_path || '';
  $('wm-path-text').textContent = '水印库：' + ((s.exists && s.exists.wm) ? s.wm_path : '（尚未生成）');
  $('att-path-text').textContent = s.att_stale
    ? '攻击库：旧文件仍被占用且已随新水印作废，请关闭 SQLite 后重新施加攻击'
    : ('攻击库：' + ((s.exists && s.exists.attacked) ? s.att_path : '（尚未生成）'));
  $('diff-paths').innerHTML =
    `水印库差异库：${esc(s.wm_changes_path || '—')}${s.exists.wm_changes ? '（已生成）' : '（未生成）'}<br>` +
    `攻击库差异库：${esc(s.att_changes_path || '—')}${s.exists.att_changes ? '（已生成）' : '（未生成）'}`;
  $('history-path-text').textContent = '攻击历史文件：' + (s.history_path || '—') +
    (s.history && s.history.length ? '（' + s.history.length + ' 条）' : '');
  $('colchips').innerHTML = (s.columns || []).map(c => `<span class="chip">${esc(c)}</span>`).join('');

  const ex = s.exists || {};
  setEnabled('diff-wm-btn', !!(s.meta && ex.wm));
  setEnabled('diff-att-btn', !!(s.meta && ex.attacked && !s.att_stale));

  if (s.meta && s.distortion && s.stats) updateDistText(s); else $('disttext').textContent = '';
  renderPlan(s);

  HISTORY = Array.isArray(s.history) ? s.history : [];
  renderHistory(HISTORY);
  drawChart(HISTORY);
}

async function initDemo(){
  const rows = +$('rows').value;
  const r = await api('/api/init', {rows});
  toast(r.message);
  await refresh();
}
async function uploadDb(){
  const f = $('dbfile').files[0];
  if (!f) throw new Error('请先选择一个 .db / .sqlite 文件');
  $('task-text').textContent = '正在上传 ' + f.name + '…';
  const resp = await fetch('/api/upload?name=' + encodeURIComponent(f.name),
                           {method: 'POST', body: f});
  let j;
  try { j = await resp.json(); } catch(e) { throw new Error('上传响应无法解析'); }
  if (!j.ok) throw new Error(j.error || ('上传失败（HTTP ' + resp.status + '）'));
  toast(j.message);
  $('dbfile').value = '';
  await refresh();
}
async function loadDbPath(){
  const p = $('dbpath').value.trim();
  if (!p) throw new Error('请填写数据库文件路径');
  const r = await api('/api/select_db', {path: p});
  toast(r.message + (r.warning ? '（' + r.warning + '）' : ''), !!r.warning);
  await refresh();
}
async function doEmbed(){
  const body = {
    table: $('table').value,
    key_column: $('keycol').value,
    protected: $('protected').value,
    message: $('message').value,
    passphrase: $('passphrase').value,
    bits: +$('bits').value,
    scheme: $('scheme').value,
  };
  const r = await api('/api/embed', body);
  toast(r.message + '：载体列 ' + (r.meta.columns || []).join('、'));
  await refresh();
}
async function doAttack(){
  const body = {
    type: $('atype').value,
    rate: +$('rate').value,
    mode: $('amode').value,
    passphrase: $('passphrase').value,
  };
  const r = await api('/api/attack', body);
  const e = r.entry;
  renderResult(r.result, '攻击：' + e.label);
  let msg = (e.detected ? '✅ 仍检测到水印' : '❌ 水印已不可检出') +
            '：提取率 ' + (e.extraction_rate * 100).toFixed(1) + '%';
  if (r.history_saved === false){
    toast(msg + '；但历史保存失败（请检查输出目录写权限）', true);
  } else {
    toast(msg);
  }
  await refresh();
}
async function doExtract(){
  const r = await api('/api/extract', {passphrase: $('passphrase').value});
  renderResult(r.result, '提取自 ' + r.source);
  toast('提取完成：提取率 ' + (r.result.extraction_rate * 100).toFixed(1) + '%');
}
async function makeReport(which){
  const r = await api('/api/diff_report', {which});
  toast('差异库已生成：' + r.path);
}

function renderResult(res, source){
  $('m-acc').textContent = (res.extraction_rate * 100).toFixed(2) + '%';
  $('m-acc').className = 'v ' + (res.extraction_rate > 0.85 ? 'good' : 'bad');
  $('m-acc-s').textContent = res.correct_bits + ' / ' + res.total_bits + ' bits · ' + source;
  $('m-ber').textContent = (res.ber * 100).toFixed(2) + '%';
  $('m-ber').className = 'v ' + (res.ber <= res.tau ? 'good' : 'bad');
  $('m-ber-s').textContent = '阈值 τ = ' + res.tau.toFixed(2);
  $('m-p').textContent = res.p_value > 0 ? res.p_value.toExponential(1) : '0';
  $('m-p').className = 'v';
  $('m-p-s').textContent = '−log₁₀p = ' + res.neg_log10_p.toFixed(2);
  $('m-det').textContent = res.detected ? '检出' : '未检出';
  $('m-det').className = 'v ' + (res.detected ? 'good' : 'bad');
  $('m-det-s').textContent = '扫描 ' + res.rows_scanned + ' 行 / 投票 ' + res.rows_voted + ' 行';

  let a = '', b = '';
  for (let i = 0; i < res.expected.length; i++){
    const same = res.expected[i] === res.bits[i];
    a += res.expected[i];
    b += `<span style="color:${same ? 'var(--green)' : 'var(--red)'}">${res.bits[i]}</span>`;
    if ((i + 1) % 64 === 0){ a += '<br>'; b += '<br>'; }
  }
  $('bitviz').innerHTML = '<div style="color:var(--sub)">目标 ' + a + '</div>' +
                          '<div style="margin-top:6px">提取 ' + b + '</div>';
}
function renderHistory(list){
  const tb = $('hist').querySelector('tbody');
  tb.innerHTML = list.slice().reverse().map(e => {
    const label = esc(e.label) + (e.legacy ? '<span class="legacy">旧版累计</span>' : '');
    return `<tr><td>${esc(fmtTime(e.time))}</td><td>${label}</td>` +
      `<td>${(e.ber * 100).toFixed(2)}%</td>` +
      `<td>${(e.extraction_rate * 100).toFixed(2)}%</td>` +
      `<td>${e.neg_log10_p.toFixed(2)}</td>` +
      `<td>${e.rows_after}</td>` +
      `<td class="${e.detected ? 'ok' : 'no'}">${e.detected ? '检出' : '未检出'}</td></tr>`;
  }).join('');
}
function drawChart(list){
  const cv = $('chart'), ctx = cv.getContext('2d');
  const W = cv.width, H = cv.height;
  ctx.clearRect(0, 0, W, H);
  if (!list.length) return;
  const pad = {l:46, r:16, t:14, b:52};
  ctx.strokeStyle = '#2a3441'; ctx.lineWidth = 1; ctx.font = '12px "Microsoft YaHei"';
  for (let i = 0; i <= 5; i++){
    const y = pad.t + (H - pad.t - pad.b) * i / 5;
    ctx.beginPath(); ctx.moveTo(pad.l, y); ctx.lineTo(W - pad.r, y); ctx.stroke();
    ctx.fillStyle = '#8b98a9'; ctx.fillText((100 - i * 20) + '%', 6, y + 4);
  }
  const n = list.length, slot = (W - pad.l - pad.r) / n;
  list.forEach((e, i) => {
    const x = pad.l + slot * i + slot * 0.18;
    const w = slot * 0.64;
    const h = (H - pad.t - pad.b) * e.extraction_rate;
    const y = H - pad.b - h;
    const g = ctx.createLinearGradient(0, y, 0, H - pad.b);
    if (e.detected){ g.addColorStop(0, '#2ecc8f'); g.addColorStop(1, '#12805a'); }
    else { g.addColorStop(0, '#f85149'); g.addColorStop(1, '#8e2f2b'); }
    ctx.fillStyle = g; ctx.fillRect(x, y, w, Math.max(h, 1));
    ctx.fillStyle = '#8b98a9'; ctx.save();
    ctx.translate(x + w / 2, H - pad.b + 8); ctx.rotate(-Math.PI / 8);
    ctx.textAlign = 'left'; ctx.fillText(e.label, 0, 0); ctx.restore();
  });
  ctx.fillStyle = '#8b98a9'; ctx.fillText('水印提取率', 6, 12);
}

$('atype').addEventListener('change', () => {
  $('modewrap').style.display = $('atype').value === 'modify' ? '' : 'none';
});
$('rate').addEventListener('input', () => {
  $('rateval').textContent = Math.round(+$('rate').value * 100) + '%';
});

initBoard();
(async function boot(){
  try {
    await refresh();
  } catch(e){
    toast('初始化失败：' + e.message, true);
  }
})();
</script>
</body>
</html>
"""


def serve(host: str = "127.0.0.1", port: int = 8770, db_path: str = DEFAULT_DB,
          meta_path: str | None = None) -> None:
    """创建 AppState 与本地 HTTP 服务并阻塞运行。

    正常入口是 ``python -m dbwm web``（也即 ``from .webui import serve`` 的包方式）。
    直接 ``python dbwm/webui.py`` 会因为相对导入找不到父包而失败。
    """
    global STATE
    os.makedirs(os.path.dirname(os.path.abspath(db_path)) or ".", exist_ok=True)
    STATE = AppState(db_path, meta_path)
    server = ThreadingHTTPServer((host, port), Handler)
    url = f"http://{host}:{port}"
    print("=" * 66)
    print("  DBWM 数据库水印演示控制台")
    print(f"  访问地址: {url}")
    print(f"  当前数据库: {os.path.abspath(db_path)}")
    print(f"  水印库输出: {STATE.wm_path}")
    print(f"  攻击库输出: {STATE.att_path}")
    print("  按 Ctrl+C 停止")
    print("=" * 66)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止")
    finally:
        server.server_close()
