"""v2.8：复扫规划 Web API + 落库读回（端到端）。

覆盖：
- API 生成的计划与确定性规划器完全一致（顺序、插件集合、步骤内容）；
- AI 关闭 / 未配置 / 不可用时仍返回确定性计划（不报错、不空计划）；
- 计划与 AI 说明落库并能读回（任务来源走 ai_analyses 侧车，报告来源随计划存）；
- 旧库（无 rescan_plans 表）升级后仍可用，既有数据不受影响。
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib import rescan_planner

UNKNOWN_ROWS = [
    {
        "kind": "info",
        "name": "file_read",
        "status": "UNKNOWN",
        "severity": "high",
        "url": "http://127.0.0.1:18080/a",
        "evidence": "证据不足",
        "unknown_reason": "auth_wall",
        "extra": {},
    },
    {
        "kind": "info",
        "name": "sql_inject",
        "status": "UNKNOWN",
        "severity": "medium",
        "url": "http://127.0.0.1:18080/b",
        "evidence": "超时",
        "unknown_reason": "budget_exceeded",
        "extra": {},
    },
    {
        "kind": "info",
        "name": "brute",
        "status": "UNKNOWN",
        "severity": "low",
        "url": "http://127.0.0.1:18080/c",
        "evidence": "验证码",
        "unknown_reason": "brute_blocked",
        "extra": {},
    },
]


def _seed_task(client, task_id: str = "task-plan") -> None:
    storage = client.app.state.storage
    storage.save_task(
        task_id,
        {
            "task_id": task_id,
            "status": "done",
            "target": "http://127.0.0.1:18080/",
            "mode": "p",
            "started_at": 1.0,
            "request_count": 7,
        },
    )
    storage.save_results(task_id, list(UNKNOWN_ROWS))


def _expected_plan():
    return rescan_planner.build_rescan_plan(
        list(UNKNOWN_ROWS),
        target="http://127.0.0.1:18080/",
        mode="p",
        source="task-plan",
        source_kind="task",
        request_count=7,
    )


def test_api_plan_matches_deterministic_planner(client):
    """API 返回的步骤顺序与插件集合必须与确定性规划器逐字一致。"""
    _seed_task(client)
    r = client.post("/api/plan/rescan", json={"task_id": "task-plan"})
    assert r.status_code == 200, r.text
    body = r.json()
    plan = body["plan"]
    expected = _expected_plan()

    assert [s["step_id"] for s in plan["steps"]] == [s["step_id"] for s in expected["steps"]]
    assert [s["priority"] for s in plan["steps"]] == [s["priority"] for s in expected["steps"]]
    assert [s["plugins"] for s in plan["steps"]] == [s["plugins"] for s in expected["steps"]]
    assert [s["expected_gain"] for s in plan["steps"]] == [s["expected_gain"] for s in expected["steps"]]
    assert plan["summary"] == expected["summary"]
    assert plan["report_hash"] == expected["report_hash"]
    assert plan["plan_mode"] == "deterministic"
    assert plan["advisory"] == rescan_planner.ADVISORY_RULE
    # 人工项永不进入自动步骤
    step_plugins = [p for s in plan["steps"] for p in s["plugins"]]
    assert "brute" not in step_plugins
    assert [m["reason"] for m in plan["manual_items"]] == ["brute_blocked"]


def test_api_plan_without_ai_never_calls_model(client, monkeypatch):
    """默认不带 with_ai：不加载 AI 模块，0 次模型调用。"""
    import lib.ai_bootstrap as bootstrap

    called = []
    monkeypatch.setattr(bootstrap, "resolve_runtime", lambda *a, **k: called.append(a) or None)
    _seed_task(client)
    r = client.post("/api/plan/rescan", json={"task_id": "task-plan"})
    assert r.status_code == 200, r.text
    assert called == []
    body = r.json()
    assert body["ai"]["enabled"] is False
    assert body["plan"]["plan_mode"] == "deterministic"


def test_api_plan_with_ai_disabled_still_returns_deterministic_plan(client, monkeypatch, tmp_path):
    """AI 关闭时返回确定性计划，而不是报错或空计划。"""
    for key in list(os.environ):
        if key.startswith("RUOYI_AI_") or key == "RUOYI_SCAN_AI_CONFIG":
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("RUOYI_AI_DISABLED", "1")

    _seed_task(client)
    r = client.post("/api/plan/rescan", json={"task_id": "task-plan", "with_ai": True})
    assert r.status_code == 200, r.text
    body = r.json()
    plan = body["plan"]
    expected = _expected_plan()
    assert [s["step_id"] for s in plan["steps"]] == [s["step_id"] for s in expected["steps"]]
    assert plan["plan_mode"] == "deterministic"
    assert body["ai"]["enabled"] is False
    assert body["ai"]["status"] in ("disabled", "not_configured", "unavailable")


def test_api_plan_with_ai_enabled_keeps_order_and_marks_advisory(client, monkeypatch, tmp_path):
    """AI 参与时只补说明文字：顺序与插件集合不变，且明确标注仅供参考。"""
    from tests.fake_llm_server import FakeLLMServer

    for key in list(os.environ):
        if key.startswith("RUOYI_AI_") or key == "RUOYI_SCAN_AI_CONFIG":
            monkeypatch.delenv(key, raising=False)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))

    with FakeLLMServer("ok") as srv:
        cfg = home / ".ruoyi-scan" / "ai.json"
        cfg.parent.mkdir(parents=True, exist_ok=True)
        cfg.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "enabled": True,
                    "profile": "local",
                    "data_level": "redacted",
                    "profiles": {"local": {"base_url": srv.base_url, "model": "mock-model"}},
                    "features": {"rescan_plan": True},
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        _seed_task(client)
        r = client.post("/api/plan/rescan", json={"task_id": "task-plan", "with_ai": True})
        assert r.status_code == 200, r.text
        body = r.json()
        plan = body["plan"]
        expected = _expected_plan()
        # 顺序/插件集合/预期收益不受 AI 影响
        assert [s["step_id"] for s in plan["steps"]] == [s["step_id"] for s in expected["steps"]]
        assert [s["plugins"] for s in plan["steps"]] == [s["plugins"] for s in expected["steps"]]
        assert [s["expected_gain"] for s in plan["steps"]] == [s["expected_gain"] for s in expected["steps"]]
        assert plan["plan_mode"] == "llm_assisted"
        assert plan["advisory"] == rescan_planner.ADVISORY_AI
        assert "仅供参考" in plan["disclaimer"]
        assert body["ai"]["enabled"] is True
        assert body["ai"]["status"] == "ready"
        assert plan["ai_summary"]
        assert any(s["ai_explanation"] for s in plan["steps"])


def test_api_plan_is_persisted_and_readable(client):
    """生成的计划落库并能读回（内容与生成时一致）。"""
    _seed_task(client)
    r = client.post("/api/plan/rescan", json={"task_id": "task-plan"})
    assert r.status_code == 200, r.text
    generated = r.json()["plan"]

    r2 = client.get("/api/plan/rescan/task-plan")
    assert r2.status_code == 200, r2.text
    body = r2.json()
    assert body["plan"]["steps"] == generated["steps"]
    assert body["plan"]["report_hash"] == generated["report_hash"]
    assert body["plan"]["plan_mode"] == "deterministic"
    assert body["ai"]["enabled"] is False

    storage = client.app.state.storage
    stored = storage.get_rescan_plan("task-plan")
    assert stored is not None
    assert stored["plan"]["steps"] == generated["steps"]


def test_api_plan_from_report_file_persists_with_envelope(client, tmp_path, monkeypatch):
    """报告来源：没有 task_id，AI 说明随计划落库并能按 source 读回。"""
    monkeypatch.chdir(tmp_path)
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "r.json").write_text(
        json.dumps(
            {
                "target": "http://127.0.0.1:18080/",
                "mode": "p",
                "request_count": 3,
                "results": list(UNKNOWN_ROWS),
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    r = client.post("/api/plan/rescan", json={"report_path": "reports/r.json"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["source_kind"] == "report"
    # 同收益（各 1 个插件）时按补齐成本升序：time_budget(低) → auth_session(高)
    assert [s["step_id"] for s in body["plan"]["steps"]] == ["time_budget", "auth_session"]

    r2 = client.get("/api/plan/rescan", params={"source": "reports/r.json"})
    assert r2.status_code == 200, r2.text
    assert r2.json()["plan"]["steps"] == body["plan"]["steps"]


def test_api_plan_rejects_path_traversal(client, tmp_path, monkeypatch):
    """报告路径不得越出工作目录。"""
    monkeypatch.chdir(tmp_path)
    r = client.post("/api/plan/rescan", json={"report_path": "../secret.json"})
    assert r.status_code == 400, r.text
    r2 = client.post("/api/plan/rescan", json={"report_path": "reports/missing.json"})
    assert r2.status_code == 404, r2.text


def test_api_plan_requires_source(client):
    r = client.post("/api/plan/rescan", json={})
    assert r.status_code == 400, r.text
    assert "task_id" in r.json()["detail"]


def test_api_plan_rejects_key_fields(client):
    r = client.post("/api/plan/rescan", json={"task_id": "x", "api_key": "secret"})
    assert r.status_code == 400, r.text
    assert r.json()["error"] == "invalid_request"


def test_storage_old_db_upgrade_creates_rescan_plans(tmp_path):
    """旧库（无 rescan_plans 表）升级后可用，既有数据不受影响。"""
    from core.storage import Storage

    db_path = tmp_path / "old.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "CREATE TABLE tasks (task_id TEXT PRIMARY KEY, status TEXT NOT NULL DEFAULT 'pending', "
        "target TEXT, task_dict TEXT, created_at REAL, finished_at REAL)"
    )
    conn.execute(
        "INSERT INTO tasks (task_id, status, target, task_dict, created_at) VALUES (?, ?, ?, ?, ?)",
        ("old-task", "done", "http://127.0.0.1/", json.dumps({"task_id": "old-task"}), 1.0),
    )
    conn.commit()
    conn.close()

    storage = Storage(str(db_path))
    # 既有任务仍在
    assert storage.get_task("old-task") is not None
    # 新表可用
    storage.save_rescan_plan("old-task", {"steps": [{"step_id": "auth_session"}]}, source="old-task")
    stored = storage.get_rescan_plan("old-task")
    assert stored is not None
    assert stored["plan"]["steps"][0]["step_id"] == "auth_session"
    assert storage.list_rescan_plans(task_id="old-task")


def test_storage_rescan_plan_envelope_roundtrip(tmp_path):
    """AI 说明信封随计划一起存，并能原样读回。"""
    from core.storage import Storage

    storage = Storage(str(tmp_path / "t.db"))
    envelope = {"feature": "rescan_plan", "status": "ready", "model": "mock-model"}
    storage.save_rescan_plan("t1", {"steps": []}, source="report.json", envelope=envelope)
    stored = storage.get_rescan_plan("t1", "report.json")
    assert stored is not None
    assert stored["envelope"] == envelope
    # 同来源覆盖（不堆积多版本）
    storage.save_rescan_plan("t1", {"steps": [{"step_id": "time_budget"}]}, source="report.json")
    stored2 = storage.get_rescan_plan("t1", "report.json")
    assert stored2 is not None
    assert stored2["plan"]["steps"][0]["step_id"] == "time_budget"
    assert len(storage.list_rescan_plans(task_id="t1")) == 1
