"""v2.1 A4（#123）：「带条件重扫」的后端链路。

被测行为
========
UNKNOWN 条目给出的 `next_action_flag`（如 `--auth-login user:pass`）要能变成一次
真实扫描参数。前半（报告字段）已在 #121 落地，这里补的是「API 能收、编排器能用」：

1. `POST /api/scan` 接受 `auth_login` / `auth_cookie` / `surface_account` / `time_budget`；
2. Cookie 串解析成 auth 配置（名称/值都可能含 `=`，按第一个 `=` 切）；
3. `user:pass` 在**扫描线程内**登录（不在 HTTP 路由里阻塞事件循环），失败不炸任务；
4. 凭据不进任务快照（`ScanTask.to_dict()` 会经 WS 推给前端）。

为什么第 4 条要单独测：WS 事件与任务列表都走 `to_dict()`，一旦把 auth 塞进去，
口令就会出现在前端内存与浏览器 Network 面板里，而这正是 issue 要求「不写 localStorage、
不进报告」的同一条红线。
"""

import os
import sys
from typing import Any, Dict, List

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from api.deps import get_orchestrator  # noqa: E402
from api.routes.scan import _parse_cookie_header  # noqa: E402
from core.orchestrator import ScanRequest, ScanTask, _apply_auth_login  # noqa: E402

# ── Cookie 解析 ──────────────────────────────────────────


def test_cookie_header_is_split_on_first_equals():
    """Cookie 值本身含 `=`（base64 常见）时必须只按第一个 `=` 切分。"""
    parsed = _parse_cookie_header("Admin-Token=abc123==; JSESSIONID=xyz")
    assert parsed is not None
    assert parsed["cookies"] == {"Admin-Token": "abc123==", "JSESSIONID": "xyz"}
    assert parsed["headers"] == {}


def test_empty_cookie_header_returns_none():
    """空串/无 `=` 的输入返回 None，等价于「本次不带认证」。"""
    assert _parse_cookie_header("") is None
    assert _parse_cookie_header("   ;  ") is None
    assert _parse_cookie_header("novalue") is None


# ── 路由透传 ─────────────────────────────────────────────


class _RecordingOrch:
    """记录提交上来的 ScanRequest，不真的跑扫描。"""

    def __init__(self) -> None:
        self.requests: List[ScanRequest] = []

    def submit(self, req: ScanRequest) -> str:
        self.requests.append(req)
        return "task-recorded"


def test_scan_api_passes_auth_conditions(app):
    """四个新字段必须原样进入 ScanRequest（Cookie 另解析成 auth 结构）。"""
    orch = _RecordingOrch()
    app.dependency_overrides[get_orchestrator] = lambda: orch
    try:
        from starlette.testclient import TestClient

        with TestClient(app) as client:
            resp = client.post(
                "/api/scan",
                json={
                    "target": "http://127.0.0.1:1/",
                    "mode": "u",
                    "auth_login": "admin:admin123",
                    "auth_cookie": "Admin-Token=t0ken; lang=zh",
                    "surface_account": ["user:pass", "bad-no-colon"],
                    "time_budget": 600,
                },
            )
    finally:
        app.dependency_overrides.pop(get_orchestrator, None)

    assert resp.status_code == 200, resp.text
    req = orch.requests[0]
    assert req.auth_login == "admin:admin123"
    assert req.time_budget == 600
    # 无冒号的低权账号由 schema 丢弃，不留半截输入
    assert req.surface_account == ["user:pass"]
    assert req.auth == {"cookies": {"Admin-Token": "t0ken", "lang": "zh"}, "headers": {}, "type": None}


def test_scan_api_rejects_malformed_auth_login(app):
    """auth_login 不是 user:pass 时直接 422——半截输入登录必然失败，越早拒绝越好。"""
    orch = _RecordingOrch()
    app.dependency_overrides[get_orchestrator] = lambda: orch
    try:
        from starlette.testclient import TestClient

        with TestClient(app) as client:
            resp = client.post("/api/scan", json={"target": "http://127.0.0.1:1/", "auth_login": "adminonly"})
    finally:
        app.dependency_overrides.pop(get_orchestrator, None)

    assert resp.status_code == 422
    assert not orch.requests


# ── 扫描线程内的登录 ─────────────────────────────────────


def _req(**kwargs: Any) -> ScanRequest:
    base: Dict[str, Any] = {"target": "http://127.0.0.1:19105/"}
    base.update(kwargs)
    return ScanRequest(**base)


def test_auth_login_fills_session_and_status(monkeypatch):
    """登录成功：cookies 注入 auth，auth_status 变 ok，后续插件才敢给 CONFIRMED。"""

    def _fake_login(target, username, password, verbose=True):
        assert username == "admin" and password == "admin123"
        assert verbose is False, "API 侧登录不能开 verbose（会把用户名打进 stdout）"
        return {"cookies": {"Admin-Token": "tok"}, "headers": {}, "type": "jwt"}

    monkeypatch.setattr("lib.auth_inject.auto_login", _fake_login)
    req = _req(auth_login="admin:admin123")
    _apply_auth_login(req)
    assert req.auth_status == "ok"
    assert req.auth == {"cookies": {"Admin-Token": "tok"}, "headers": {}, "type": "jwt"}


def test_auth_login_failure_keeps_task_alive(monkeypatch):
    """登录抛异常 → auth_status=failed，不向上抛：任务继续跑，需会话插件降级 UNKNOWN。"""

    def _boom(*_a, **_kw):
        raise RuntimeError("captcha OCR failed")

    monkeypatch.setattr("lib.auth_inject.auto_login", _boom)
    req = _req(auth_login="admin:admin123")
    _apply_auth_login(req)
    assert req.auth_status == "failed"
    assert req.auth is None


def test_auth_login_reports_mfa(monkeypatch):
    """登录链明确报 mfa_required 时保留该状态，报告才能区分「口令错」与「测不了」。"""

    def _mfa(*_a, **_kw):
        return {"cookies": {}, "headers": {}, "type": None, "auth_status": "mfa_required"}

    monkeypatch.setattr("lib.auth_inject.auto_login", _mfa)
    req = _req(auth_login="admin:admin123")
    _apply_auth_login(req)
    assert req.auth_status == "mfa_required"


def test_explicit_cookie_wins_over_password(monkeypatch):
    """已经给了 Cookie 就不该再赌一次口令登录（显式优先，也避免多打一轮登录请求）。"""

    def _should_not_run(*_a, **_kw):
        raise AssertionError("显式 Cookie 存在时不应调用登录链")

    monkeypatch.setattr("lib.auth_inject.auto_login", _should_not_run)
    req = _req(auth_login="admin:admin123", auth={"cookies": {"Admin-Token": "t"}, "headers": {}, "type": None})
    _apply_auth_login(req)
    assert req.auth == {"cookies": {"Admin-Token": "t"}, "headers": {}, "type": None}


# ── 凭据不外泄 ───────────────────────────────────────────


def test_task_snapshot_has_no_credentials():
    """任务快照（WS/列表都走它）不得出现口令明文。"""
    req = _req(auth_login="admin:admin123")
    snapshot = str(ScanTask(task_id="t1", request=req).to_dict())
    assert "admin123" not in snapshot
    assert "auth_login" not in snapshot
