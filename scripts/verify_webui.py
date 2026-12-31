# -*- coding: utf-8 -*-
"""Web 控制台端到端自检。

在临时目录启动一个真实的 HTTP 服务（随机端口），用接口依次验证：
生成演示库 → 嵌入 → 差异库 → 攻击/提取 → 历史持久化 → 重新嵌入 →
残差翻转攻击 → 上传自选数据库 → 按路径选择数据库。

不会修改仓库里的 data/ 或 results/。
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from dbwm import webdata, webui  # noqa: E402

CHECKS = 0


def check(cond, label: str) -> None:
    global CHECKS
    if not cond:
        raise AssertionError(label)
    CHECKS += 1


def main() -> int:
    work = tempfile.mkdtemp(prefix="dbwm_webcheck_")
    old_cwd = os.getcwd()
    server = None
    try:
        os.chdir(work)
        webui.STATE = webui.AppState(webui.DEFAULT_DB)
        server = webui.ThreadingHTTPServer(("127.0.0.1", 0), webui.Handler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{port}"

        def get(path: str):
            with urllib.request.urlopen(base + path) as r:
                return json.loads(r.read().decode("utf-8"))

        def post(path: str, body: dict):
            req = urllib.request.Request(
                base + path,
                data=json.dumps(body).encode("utf-8"),
                method="POST",
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req) as r:
                return json.loads(r.read().decode("utf-8"))

        def expect_error(path: str, body: dict) -> str:
            try:
                with contextlib.redirect_stderr(io.StringIO()):
                    post(path, body)
            except urllib.error.HTTPError as exc:
                return json.loads(exc.read().decode("utf-8")).get("error", "")
            raise AssertionError(f"应当报错：{path}")

        html = urllib.request.urlopen(base + "/").read().decode("utf-8")
        check('id="taskbar"' in html and 'id="diff-wm-btn"' in html, "页面包含进度条与差异库按钮")
        check('id="preview-table"' not in html and 'id="diff-table"' not in html
              and 'api/open' not in html, "预览/页内对比/打开按钮已移除")

        state = get("/api/state")
        check(state["tables"] == [] and state["exists"]["source"] is False, "初始为空")

        # 生成演示库
        r = post("/api/init", {"rows": 600})
        check(r["ok"], "生成演示库")
        state = get("/api/state")
        check(state["rows"] == 600 and state["table"] == "sales", "演示库行数/表")
        check(state["key_column"] == "id" and state["protected"] == ["amount"], "默认主键/保护列")
        check(os.path.exists(state["db_path"]), "演示库文件存在")
        check("预览" not in r["message"], "提示不再提到预览")

        # 嵌入
        r = post("/api/embed", {
            "table": "sales", "key_column": "id", "protected": "amount",
            "message": "VERIFY-0001", "passphrase": "pw-123", "bits": 64, "scheme": "qim",
        })
        check(r["ok"] and r["meta"]["columns"] and "amount" not in r["meta"]["columns"],
              "嵌入且保护列不在载体列中")
        meta_changed = r["meta"]["stats"]["changed_rows"]
        state = get("/api/state")
        check(state["exists"]["wm"] and state["exists"]["meta"], "水印库与元数据生成")
        check(state["history"] == [] and state["column_report"], "列规划报告存在")
        check("preview" not in state, "状态不再含预览数据")
        d = webdata.diff_databases(state["db_path"], state["wm_path"], "sales", "id", limit=0)
        check(d["changed_cells"] == meta_changed, "水印差异计数与元数据一致")

        # 差异库
        r = post("/api/diff_report", {"which": "wm"})
        check(r["ok"] and os.path.exists(r["path"]), "生成水印库差异库")
        conn = sqlite3.connect(r["path"])
        try:
            check(conn.execute("SELECT COUNT(*) FROM changes").fetchone()[0] == meta_changed,
                  "差异库 changes 条数")
            check(conn.execute("SELECT COUNT(*) FROM summary").fetchone()[0] >= 12,
                  "差异库 summary")
            check(conn.execute("SELECT COUNT(*) FROM inserted").fetchone()[0] == 0,
                  "差异库 inserted")
            check(conn.execute("SELECT COUNT(*) FROM deleted").fetchone()[0] == 0,
                  "差异库 deleted")
        finally:
            conn.close()

        # 攻击并提取
        r = post("/api/attack", {
            "type": "modify", "rate": 0.3, "mode": "uniform", "passphrase": "pw-123",
        })
        check(r["ok"] and r["entry"]["rows_after"] == 600, "攻击并自动提取")
        check(r.get("history_saved") is True, "攻击历史写盘成功")
        state = get("/api/state")
        check(state["exists"]["attacked"], "攻击库生成")
        check(len(state["history"]) == 1 and state["history"][0]["label"] == "重写30%",
              "历史记录进入状态")
        hpath = state["history_path"]
        check(os.path.exists(hpath), "历史文件存在")
        with open(hpath, "r", encoding="utf-8") as fh:
            hj = json.load(fh)
        check(hj.get("format") == "DBWM-HISTORY" and len(hj.get("entries", [])) == 1,
              "历史文件格式")
        # 模拟服务重启：重新构造 AppState 应能从磁盘恢复元数据与历史
        loaded = webui.AppState(state["db_path"])
        check(len(loaded.history) == 1 and loaded.history[0]["ber"] == state["history"][0]["ber"],
              "重启后历史可恢复")
        check(loaded.history[0].get("time"), "历史记录带时间")
        # 攻击库差异库
        r = post("/api/diff_report", {"which": "attacked"})
        check(r["ok"] and os.path.exists(r["path"]), "生成攻击库差异库")
        conn = sqlite3.connect(r["path"])
        try:
            check(conn.execute("SELECT COUNT(*) FROM changes").fetchone()[0] ==
                  webdata.diff_databases(state["db_path"], state["att_path"], "sales", "id",
                                         limit=0)["changed_cells"],
                  "攻击库差异库 changes 条数")
        finally:
            conn.close()
        r = post("/api/extract", {"passphrase": "pw-123"})
        check(r["ok"] and r["source_path"] == state["att_path"] and r["result"]["bits"],
              "直接提取优先读取攻击库")

        # 第二次攻击：历史应追加到 2 条
        r = post("/api/attack", {
            "type": "modify", "rate": 0.2, "mode": "uniform", "passphrase": "pw-123",
        })
        check(r["ok"] and r.get("history_saved") is True, "第二次攻击")
        state2 = get("/api/state")
        check(len(state2["history"]) == 2, "历史追加")

        # 重新嵌入：旧攻击库、历史必须清空
        r = post("/api/embed", {
            "table": "sales", "key_column": "id", "protected": "amount",
            "message": "VERIFY-0002", "passphrase": "pw-123", "bits": 128, "scheme": "qim",
        })
        check(r["ok"], "重新嵌入")
        state = get("/api/state")
        check(not state["exists"]["attacked"], "重新嵌入后旧攻击库被删除")
        check(state["history"] == [], "重新嵌入后历史清空")
        check(not os.path.exists(state["history_path"]), "重新嵌入后历史文件删除")

        # 残差翻转（密钥泄露）攻击
        r = post("/api/attack", {
            "type": "modify", "rate": 0.2, "mode": "residue", "passphrase": "pw-123",
        })
        check(r["ok"] and r.get("history_saved") is True, "残差翻转攻击并记入历史")
        state = get("/api/state")
        d2 = webdata.diff_databases(state["wm_path"], state["att_path"], "sales", "id", limit=3)
        check(d2["changed_cells"] > 0, "残差翻转确实修改了单元格")

        # 自选数据库上传
        uploaded = os.path.join(work, "orders.db")
        conn = sqlite3.connect(uploaded)
        conn.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, amount REAL, qty INTEGER, note TEXT)")
        conn.executemany(
            "INSERT INTO orders VALUES (?,?,?,?)",
            [(i, i * 1.25, i % 7, f"订单{i}") for i in range(1, 301)],
        )
        conn.commit()
        conn.close()
        raw = open(uploaded, "rb").read()
        req = urllib.request.Request(
            base + "/api/upload?name=orders.db", data=raw, method="POST",
            headers={"Content-Type": "application/octet-stream"},
        )
        with urllib.request.urlopen(req) as resp:
            up = json.loads(resp.read().decode("utf-8"))
        check(up["ok"], "上传自选数据库")
        state = get("/api/state")
        check(state["db_name"] == "orders.db" and state["table"] == "orders"
              and state["key_column"] == "id", "上传后默认表/主键")
        check(state["meta"] is False and state["db_path"].endswith(os.path.join("uploads", "orders.db")),
              "上传文件落入 data/uploads")
        check(state["history"] == [], "上传新库后历史为空")

        r = post("/api/embed", {
            "table": "orders", "key_column": "id", "protected": "",
            "message": "ORDERS-VERIFY", "passphrase": "pw-123", "bits": 64, "scheme": "qim",
        })
        check(r["ok"], "自定义数据库嵌入")
        state = get("/api/state")
        check(state["wm_path"].endswith("orders.wm.db"), "自定义库输出命名")
        check(state["history"] == [], "自定义库嵌入后历史为空")
        d = webdata.diff_databases(state["db_path"], state["wm_path"], "orders", "id", limit=0)
        check(d["changed_cells"] >= 1, "自定义库差异")
        r = post("/api/attack", {
            "type": "modify", "rate": 0.1, "mode": "uniform", "passphrase": "pw-123",
        })
        check(r["ok"] and r.get("history_saved") is True, "自定义库攻击并记入历史")
        state = get("/api/state")
        check(os.path.exists(state["history_path"])
              and state["history_path"].endswith("orders.wm.db.history.json"),
              "自定义库有独立历史文件")

        # 按路径选择数据库
        ext = os.path.join(work, "external.db")
        conn = sqlite3.connect(ext)
        conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, v REAL)")
        conn.executemany("INSERT INTO t VALUES (?,?)", [(i, i * 0.5) for i in range(1, 51)])
        conn.commit()
        conn.close()
        r = post("/api/select_db", {"path": ext})
        check(r["ok"], "按路径选择数据库")
        state = get("/api/state")
        check(state["db_name"] == "external.db" and state["rows"] == 50, "路径数据库信息")
        check("文件不存在" in expect_error("/api/select_db", {"path": os.path.join(work, "nope.db")}),
              "不存在的路径给出提示")

        p = get("/api/progress")
        check(p["running"] is False and "stage" in p, "进度接口")

        print(f"WEB CHECKS OK（{CHECKS} 项）")
        return 0
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
        os.chdir(old_cwd)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
