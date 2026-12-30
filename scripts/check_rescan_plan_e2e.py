#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v2.8 复扫规划 E2E：真实 API 服务 + 真实 SQLite，为「Web API + 落库 + 桌面端读回」取证。

只访问 127.0.0.1（回环），不访问任何外部地址、不调用任何大模型。

覆盖：
  1. 起真实 FastAPI 服务（uvicorn）+ 真实 SQLite 任务库；
  2. `POST /api/plan/rescan`：生成复扫计划 →
     断言步骤顺序 / 插件集合 / 预期收益与确定性规划器 `lib/rescan_planner` 逐项一致；
  3. `GET /api/plan/rescan/{task_id}`：读回落库计划 → 断言与生成结果一致；
  4. `with_ai=true` 但 AI 未配置 → 断言仍返回同一份确定性计划（不报错、不空计划）；
  5. 直接查库 → 断言 `rescan_plans` 落库行存在且内容一致；
  6. （可选）`--report` 指定一份真实扫描产出的报告 → 断言报告来源路径同样与
     确定性规划器逐项一致（步骤顺序 / 插件集合 / 预期收益），并可读回。

用法：
  python scripts/check_rescan_plan_e2e.py
  # 额外拿一份真实扫描产出的报告再验一遍（报告来源路径）：
  python scripts/check_rescan_plan_e2e.py --report reports/_e2e_probe/report.json
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

TASK_ID = "e2e-rescan-task"

SEED_RESULTS: List[Dict[str, Any]] = [
    {
        "kind": "info",
        "name": "任意文件读取",
        "status": "UNKNOWN",
        "severity": "high",
        "url": "http://127.0.0.1:18080/common/download",
        "evidence": "未登录被拒",
        "unknown_reason": "auth_wall",
        "extra": {},
    },
    {
        "kind": "info",
        "name": "SQL注入",
        "status": "UNKNOWN",
        "severity": "medium",
        "url": "http://127.0.0.1:18080/x",
        "evidence": "预算耗尽",
        "unknown_reason": "budget_exceeded",
        "extra": {},
    },
    {
        "kind": "info",
        "name": "弱口令",
        "status": "UNKNOWN",
        "severity": "low",
        "url": "http://127.0.0.1:18080/login",
        "evidence": "验证码",
        "unknown_reason": "brute_blocked",
        "extra": {},
    },
]


def _log(msg: str) -> None:
    print(msg, flush=True)


def _pick_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    sock.close()
    return port


def _post(url: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 - 仅回环地址
        return json.loads(resp.read().decode("utf-8"))


def _get(url: str) -> Dict[str, Any]:
    with urllib.request.urlopen(url, timeout=30) as resp:  # noqa: S310 - 仅回环地址
        return json.loads(resp.read().decode("utf-8"))


def _wait_ready(base: str, timeout: float = 30.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            _get(base + "/api/system/health")
            return True
        except Exception:  # noqa: BLE001 - 启动等待期间连接失败属正常
            time.sleep(0.25)
    return False


def _check_report_source(base: str, report_arg: str) -> int:
    """报告来源：用一份真实扫描产出的报告走 API，断言计划与确定性规划器逐项一致。"""
    from lib import rescan_planner

    full = Path(report_arg).resolve()
    if not full.is_file():
        _log("[!] 报告文件不存在: %s" % report_arg)
        return 1
    rel = os.path.relpath(full, os.getcwd()).replace(os.sep, "/")
    with open(full, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    rows = [r for r in data.get("results", []) if isinstance(r, dict)]
    unknown_rows = [r for r in rows if str(r.get("status", "")).upper() == "UNKNOWN"]
    coverage = data.get("coverage") if isinstance(data.get("coverage"), dict) else None
    kwargs = {
        "target": str(data.get("target", "") or ""),
        "mode": str(data.get("mode", "") or ""),
        "source": rel,
        "source_kind": "report",
        "coverage": coverage,
        "request_count": int(data.get("request_count", 0) or 0),
    }
    expected = rescan_planner.build_rescan_plan(rows, **kwargs)

    body = _post(base + "/api/plan/rescan", {"report_path": rel})
    plan = body["plan"]
    _log("[5] POST /api/plan/rescan（报告来源：%s）" % rel)
    _log("    报告结果行 = %d（UNKNOWN %d 条）" % (len(rows), len(unknown_rows)))
    _log(
        "    steps     = %s" % [(s["priority"], s["step_id"], s["plugins"], s["expected_gain"]) for s in plan["steps"]]
    )
    _log("    manual    = %s" % [m["reason"] for m in plan["manual_items"]])
    if not unknown_rows:
        _log("[!] 报告里没有 UNKNOWN 结果，用例无意义")
        return 1
    if [s["step_id"] for s in plan["steps"]] != [s["step_id"] for s in expected["steps"]]:
        _log("[!] 报告来源：步骤顺序与确定性规划器不一致")
        return 1
    if [s["plugins"] for s in plan["steps"]] != [s["plugins"] for s in expected["steps"]]:
        _log("[!] 报告来源：插件集合与确定性规划器不一致")
        return 1
    if [s["expected_gain"] for s in plan["steps"]] != [s["expected_gain"] for s in expected["steps"]]:
        _log("[!] 报告来源：预期收益与确定性规划器不一致")
        return 1
    if plan["plan_mode"] != "deterministic":
        _log("[!] 报告来源：默认路径未走确定性计划")
        return 1
    read = _get(base + "/api/plan/rescan?source=" + rel)
    if read["plan"]["steps"] != plan["steps"]:
        _log("[!] 报告来源：读回的计划与生成结果不一致")
        return 1
    _log("    读回      = 一致（report_hash=%s）" % read.get("report_hash", ""))
    return 0


def main() -> int:
    import tempfile

    import uvicorn

    parser = argparse.ArgumentParser(description="复扫规划 E2E（真实 API + 真实 SQLite）")
    parser.add_argument(
        "--report",
        default="",
        help="可选：额外用一份真实扫描产出的报告 JSON 再验一遍报告来源路径",
    )
    args = parser.parse_args()
    report_arg = str(args.report or "").strip()

    from api.app import create_app
    from core.storage import Storage
    from lib import rescan_planner

    tmp_dir = tempfile.mkdtemp(prefix="ruoyi_scan_rescan_e2e_")
    db_path = str(Path(tmp_dir) / "tasks.db")
    port = _pick_port()

    app = create_app(db_path=db_path)
    storage = Storage(db_path)
    storage.save_task(
        TASK_ID,
        {
            "task_id": TASK_ID,
            "status": "done",
            "target": "http://127.0.0.1:18080/",
            "mode": "p",
            "started_at": 1.0,
            "request_count": 9,
        },
    )
    storage.save_results(TASK_ID, list(SEED_RESULTS))

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    worker = threading.Thread(target=server.run, daemon=True)
    worker.start()
    base = "http://127.0.0.1:%d" % port
    if not _wait_ready(base):
        server.should_exit = True
        _log("[!] API 服务未能在 30s 内就绪")
        return 1

    try:
        body = _post(base + "/api/plan/rescan", {"task_id": TASK_ID})
        plan = body["plan"]
        expected = rescan_planner.build_rescan_plan(
            storage.get_results(TASK_ID),
            target="http://127.0.0.1:18080/",
            mode="p",
            source=TASK_ID,
            source_kind="task",
            request_count=9,
        )
        _log("[1] POST /api/plan/rescan（默认不请求 AI）")
        _log("    plan_mode = %s" % plan["plan_mode"])
        _log("    advisory  = %s" % plan["advisory"])
        _log(
            "    steps     = %s"
            % [(s["priority"], s["step_id"], s["plugins"], s["expected_gain"]) for s in plan["steps"]]
        )
        _log("    manual    = %s" % [m["reason"] for m in plan["manual_items"]])

        if [s["step_id"] for s in plan["steps"]] != [s["step_id"] for s in expected["steps"]]:
            _log("[!] 步骤顺序与确定性规划器不一致")
            return 1
        if [s["plugins"] for s in plan["steps"]] != [s["plugins"] for s in expected["steps"]]:
            _log("[!] 插件集合与确定性规划器不一致")
            return 1
        if [s["expected_gain"] for s in plan["steps"]] != [s["expected_gain"] for s in expected["steps"]]:
            _log("[!] 预期收益与确定性规划器不一致")
            return 1
        if plan["plan_mode"] != "deterministic":
            _log("[!] 默认路径未走确定性计划")
            return 1
        # 人工项永不进入自动步骤
        step_plugins = [p for s in plan["steps"] for p in s["plugins"]]
        if "弱口令" in step_plugins:
            _log("[!] 人工复核项进入了自动复扫步骤")
            return 1

        read = _get(base + "/api/plan/rescan/" + TASK_ID)
        _log("[2] GET /api/plan/rescan/%s（读回落库计划）" % TASK_ID)
        if read["plan"]["steps"] != plan["steps"]:
            _log("[!] 读回的计划与生成结果不一致")
            return 1
        _log("    steps     = %s" % [(s["priority"], s["step_id"]) for s in read["plan"]["steps"]])

        ai_body = _post(base + "/api/plan/rescan", {"task_id": TASK_ID, "with_ai": True})
        _log("[3] POST /api/plan/rescan（with_ai=true，AI 未配置）")
        _log("    plan_mode = %s" % ai_body["plan"]["plan_mode"])
        _log("    ai        = %s" % ai_body["ai"])
        if ai_body["plan"]["steps"] != plan["steps"]:
            _log("[!] AI 不可用时计划发生了变化")
            return 1

        stored = storage.get_rescan_plan(TASK_ID)
        _log("[4] SQLite 落库")
        _log("    rescan_plans 行数 = %d" % len(storage.list_rescan_plans(task_id=TASK_ID)))
        _log("    report_hash       = %s" % (stored or {}).get("report_hash", ""))
        if not stored or stored["plan"]["steps"] != plan["steps"]:
            _log("[!] 落库内容与生成结果不一致")
            return 1

        if report_arg:
            rc = _check_report_source(base, report_arg)
            if rc != 0:
                return rc

        _log(
            "[OK] 复扫规划 E2E 通过：生成 → 落库 → 读回；顺序/插件/预期收益与确定性规划器一致；AI 不可用仍返回确定性计划"
        )
        return 0
    finally:
        server.should_exit = True
        worker.join(timeout=10)
        import shutil

        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
