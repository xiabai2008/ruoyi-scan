"""v2.5 WP-1：coverage 事件 / API / 落盘契约测试。

契约：
1. 事件顺序固定：coverage 先于 status(done) 与 complete
2. coverage 事件 payload 形状固定（CoverageReport.to_dict 键序）
3. API 任务详情带 coverage；结果接口带 evidence_v2
4. 任务快照落盘（tasks.task_dict）包含 coverage（不新增第二套表）
5. 取消/未执行路径分母保持候选插件数
"""

from __future__ import annotations

from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN, ScanResult, UnknownReason
from core.orchestrator import ScanOrchestrator, ScanRequest, ScanTask
from core.task_registry import TaskRegistry
from tests.helpers import wait_for, wait_for_task_done


class _ConfirmedFake:
    name = "契约测试-确认项"
    category = "vuln"
    severity = "high"
    path_scope = "api"
    requires_auth = False

    def verify(self, target, session):
        return ScanResult(
            kind="vuln",
            name=self.name,
            status=STATUS_CONFIRMED,
            url=target.rstrip("/") + "/confirmed",
            evidence="确认项证据：响应包含唯一标记",
            extra={"vuln_type": "contract"},
        )


class _SafeFake:
    name = "契约测试-排除项"
    category = "vuln"
    severity = "low"
    path_scope = "api"
    requires_auth = False

    def verify(self, target, session):
        return ScanResult(
            kind="info",
            name=self.name,
            status=STATUS_SAFE,
            url=target.rstrip("/") + "/safe",
            evidence="排除项证据：负向特征明确",
        )


class _AuthWallFake:
    name = "契约测试-未知项"
    category = "vuln"
    severity = "low"
    path_scope = "api"
    requires_auth = False

    def verify(self, target, session):
        return ScanResult(
            kind="info",
            name=self.name,
            status=STATUS_UNKNOWN,
            url=target.rstrip("/") + "/unknown",
            evidence="登录墙拦截",
            unknown_reason=UnknownReason.AUTH_WALL.value,
        )


def _fake_stage_load(self, *args, **kwargs):
    classes = [_ConfirmedFake, _SafeFake, _AuthWallFake]
    return classes, {"vuln": classes}, ["vuln"]


def test_run_sync_emits_coverage_before_complete(monkeypatch, mock_network):
    monkeypatch.setattr(ScanOrchestrator, "_stage_load_plugins", _fake_stage_load)
    orch = ScanOrchestrator()
    events = []
    try:
        results = orch.run_sync(
            ScanRequest(target="http://example.com/", mode="p"),
            on_event=lambda event_type, payload: events.append((event_type, payload)),
        )
    finally:
        orch.shutdown()

    assert {r.name for r in results} == {"契约测试-确认项", "契约测试-排除项", "契约测试-未知项"}
    types = [event_type for event_type, _ in events]
    assert "coverage" in types
    coverage_index = types.index("coverage")
    done_index = next(i for i, (t, p) in enumerate(events) if t == "status" and p.get("status") == "done")
    complete_index = types.index("complete")
    assert coverage_index < done_index < complete_index, "coverage 必须先于 status(done) 与 complete"

    payload = events[coverage_index][1]
    assert list(payload) == [
        "schema_version",
        "total_candidates",
        "executed",
        "determined",
        "effective_rate",
        "by_status",
        "by_reason",
        "by_plugin",
        "by_host",
        "actionable_unknown",
        "manual_unknown",
        "not_applicable_unknown",
        "request_count",
    ]
    assert payload["total_candidates"] == 3
    assert payload["executed"] == 3
    assert payload["determined"] == 2
    assert payload["effective_rate"] == 2 / 3
    assert payload["by_reason"] == {UnknownReason.AUTH_WALL.value: 1}
    assert payload["actionable_unknown"] == 1

    cov = orch.last_coverage
    assert cov is not None
    assert cov.total_candidates == 3
    assert cov.by_status == {STATUS_CONFIRMED: 1, STATUS_SAFE: 1, STATUS_UNKNOWN: 1}


def test_task_snapshot_persists_coverage(monkeypatch, storage, mock_network):
    monkeypatch.setattr(ScanOrchestrator, "_stage_load_plugins", _fake_stage_load)
    registry = TaskRegistry(storage=storage)
    orch = ScanOrchestrator(registry=registry)
    try:
        task_id = orch.submit(ScanRequest(target="http://example.com/", mode="p"))
        final = registry.get(task_id)
        assert final is not None
        assert wait_for(lambda: final.status in ("done", "failed"), timeout=15), "任务未在超时内结束"
        assert final.status == "done", final.task_dict.get("error")
        snapshot = final.task_dict
        assert snapshot["coverage"]["total_candidates"] == 3
        assert snapshot["coverage"]["effective_rate"] == 2 / 3
        persisted = storage.get_task(task_id)
        assert persisted is not None
        assert persisted["coverage"]["determined"] == 2
    finally:
        orch.shutdown()


def test_api_scan_exposes_coverage_and_evidence(client, monkeypatch):
    monkeypatch.setattr(ScanOrchestrator, "_stage_load_plugins", _fake_stage_load)
    resp = client.post("/api/scan", json={"target": "http://example.com/", "mode": "p"})
    assert resp.status_code == 200
    task_id = resp.json()["task_id"]
    assert wait_for_task_done(client, task_id, timeout=15)

    detail = client.get(f"/api/scan/{task_id}").json()
    assert detail["coverage"]["total_candidates"] == 3
    assert detail["coverage"]["effective_rate"] == 2 / 3
    assert detail["coverage"]["by_plugin"]["契约测试-确认项"] == "CONFIRMED"
    assert detail["coverage"]["actionable_unknown"] == 1

    results = client.get(f"/api/scan/{task_id}/results").json()
    assert len(results) == 3
    for row in results:
        assert "evidence_v2" in row, "结果 DTO 必须暴露 evidence_v2"
    confirmed = [r for r in results if r["status"] == "CONFIRMED"]
    assert len(confirmed) == 1
    evidence = confirmed[0]["evidence_v2"]
    assert evidence is not None
    assert evidence["request_digest"].startswith("sha256:")
    assert evidence["response_digest"].startswith("sha256:")
    assert evidence["matched_features"]


def test_finalize_coverage_on_empty_cancel_keeps_candidates():
    """取消/未执行场景：候选数不能因为没结果而缩水。"""
    orch = ScanOrchestrator()
    task = ScanTask(task_id="cancel-1", request=ScanRequest(target="http://example.com/"))
    events = []
    cov = orch._finalize_coverage(
        task,
        [],
        ["a", "b", "c"],
        None,
        lambda event_type, payload: events.append((event_type, payload)),
    )
    assert cov.total_candidates == 3
    assert cov.executed == 0
    assert cov.determined == 0
    assert cov.effective_rate == 0.0
    assert events and events[0][0] == "coverage"
    assert events[0][1]["total_candidates"] == 3
    # ScanTask.to_dict 追加 coverage 键（additive）
    snapshot = task.to_dict()
    assert snapshot["coverage"]["total_candidates"] == 3


def test_scan_task_to_dict_has_coverage_key_even_when_none():
    task = ScanTask(task_id="t-1", request=ScanRequest(target="http://example.com/"))
    assert "coverage" in task.to_dict()
    assert task.to_dict()["coverage"] is None
