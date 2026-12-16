"""v2.5 WP-4：SessionHealth 心跳与隔离重登测试。"""

from __future__ import annotations

from core import login_chain
from core.login_chain import SessionHealth


class _Resp:
    def __init__(self, status: int = 200, body=None, location: str = "") -> None:
        self.status_code = status
        self._body = body
        self.headers = {"Location": location} if location else {}

    def json(self):
        if self._body is None:
            raise ValueError("no json")
        return self._body


class _Inner:
    def __init__(self) -> None:
        self.cookies = {}
        self.headers = {}


class _Session:
    def __init__(self, resp) -> None:
        self._resp = resp
        self.session = _Inner()
        self.get_urls = []
        self.post_calls = 0

    def get(self, url, *args, **kwargs):
        self.get_urls.append(url)
        if isinstance(self._resp, Exception):
            raise self._resp
        return self._resp

    def post(self, *args, **kwargs):
        self.post_calls += 1
        raise AssertionError("共享会话上不得执行登录 POST")


def test_healthy_session_requires_no_relogin(monkeypatch):
    called = []
    monkeypatch.setattr(login_chain, "login_with_password", lambda *a, **k: called.append(1) or (True, "ok", {}))

    session = _Session(_Resp(200, {"code": 200, "msg": "ok"}))
    health = SessionHealth("http://target.test/", "admin", "pw")
    status = health.ensure(session)
    assert status.checked is True
    assert status.healthy is True
    assert status.relogin_attempted is False
    assert called == []
    assert session.get_urls[-1] == "http://target.test/getInfo"
    assert session.post_calls == 0


def test_401_triggers_isolated_relogin_and_injects_credentials(monkeypatch):
    seen = {}

    def fake_login(target, username, password, timeout=None):
        seen["args"] = (target, username, password)
        return (
            True,
            "ok",
            {"cookies": {"JSESSIONID": "new-jwt"}, "headers": {"Authorization": "Bearer new-token"}, "type": "bearer"},
        )

    monkeypatch.setattr(login_chain, "login_with_password", fake_login)
    session = _Session(_Resp(401, {"code": 401, "msg": "请先登录"}))
    health = SessionHealth("http://target.test/", "admin", "pw", min_interval=0)
    status = health.ensure(session)
    assert status.relogin_attempted is True
    assert status.relogin_succeeded is True
    assert status.healthy is True
    assert session.session.cookies["JSESSIONID"] == "new-jwt"
    assert session.session.headers["Authorization"] == "Bearer new-token"
    # 登录在独立临时会话里发生：共享会话没有发过登录 POST
    assert session.post_calls == 0
    assert seen["args"] == ("http://target.test/", "admin", "pw")


def test_relogin_failure_reports_unhealthy_without_injecting(monkeypatch):
    monkeypatch.setattr(login_chain, "login_with_password", lambda *a, **k: (False, "bad password", {}))
    session = _Session(_Resp(200, {"code": 401, "msg": "登录已过期"}))
    health = SessionHealth("http://target.test/", "admin", "pw")
    status = health.ensure(session)
    assert status.checked is True
    assert status.relogin_attempted is True
    assert status.relogin_succeeded is False
    assert status.healthy is False
    assert "重登失败" in status.reason
    assert session.session.cookies == {}
    assert session.session.headers == {}
    assert session.post_calls == 0


def test_probe_network_error_is_conservative(monkeypatch):
    called = []
    monkeypatch.setattr(login_chain, "login_with_password", lambda *a, **k: called.append(1) or (True, "ok", {}))
    session = _Session(ConnectionError("network down"))
    health = SessionHealth("http://target.test/", "admin", "pw")
    status = health.ensure(session)
    assert status.checked is False
    assert status.healthy is True
    assert called == []


def test_login_redirect_counts_as_unhealthy(monkeypatch):
    monkeypatch.setattr(login_chain, "login_with_password", lambda *a, **k: (False, "nope", {}))
    session = _Session(_Resp(302, location="http://target.test/login"))
    status = SessionHealth("http://target.test/", "admin", "pw").ensure(session)
    assert status.checked is True
    assert status.healthy is False
    assert "登录页" in status.reason


def test_min_interval_skips_redundant_probe(monkeypatch):
    monkeypatch.setattr(login_chain, "login_with_password", lambda *a, **k: (True, "ok", {}))
    session = _Session(_Resp(200, {}))
    health = SessionHealth("http://target.test/", "admin", "pw", min_interval=3600)
    first = health.check(session)
    second = health.check(session, force=False)
    assert first.checked is True and first.healthy is True
    assert second.checked is False
    assert len(session.get_urls) == 1


class _FakeHealth:
    def __init__(self, status) -> None:
        self.status = status
        self.calls = 0

    def ensure(self, session):
        self.calls += 1
        return self.status


def test_orchestrator_health_wiring_degrades_session_on_failure():
    from types import SimpleNamespace

    from core.login_chain import SessionHealthStatus
    from core.orchestrator import ScanOrchestrator

    orch = ScanOrchestrator()
    session = SimpleNamespace(authenticated=True)
    events = []
    health = _FakeHealth(SessionHealthStatus(healthy=False, checked=True, reason="401"))
    orch._check_session_health(health, session, lambda t, p: events.append((t, p)), "task-1")
    assert health.calls == 1
    assert session.authenticated is False
    assert events[0][0] == "auth_health"
    assert events[0][1]["healthy"] is False
    assert events[0][1]["task_id"] == "task-1"


def test_orchestrator_health_wiring_restores_session_after_relogin():
    from types import SimpleNamespace

    from core.login_chain import SessionHealthStatus
    from core.orchestrator import ScanOrchestrator

    orch = ScanOrchestrator()
    session = SimpleNamespace(authenticated=False)
    events = []
    status = SessionHealthStatus(
        healthy=True, checked=True, relogin_attempted=True, relogin_succeeded=True, reason="重登成功"
    )
    orch._check_session_health(_FakeHealth(status), session, lambda t, p: events.append((t, p)), "task-2")
    assert session.authenticated is True
    assert events[0][1]["relogin_succeeded"] is True


def test_build_session_health_requires_password_login():
    from core.orchestrator import ScanOrchestrator, ScanRequest

    orch = ScanOrchestrator()
    explicit = ScanRequest(
        target="http://t/",
        auth={"cookies": {"JSESSIONID": "x"}, "headers": {}, "type": "cookie"},
        auth_status="ok",
    )
    assert orch._build_session_health(explicit, "http://t/") is None

    login_req = ScanRequest(
        target="http://t/",
        auth={"cookies": {}, "headers": {"Authorization": "Bearer x"}, "type": "bearer"},
        auth_status="ok",
        auth_login="admin:admin123",
    )
    health = orch._build_session_health(login_req, "http://t/")
    assert isinstance(health, SessionHealth)
    failed_req = ScanRequest(target="http://t/", auth_login="admin:wrong", auth_status="failed")
    assert orch._build_session_health(failed_req, "http://t/") is None
