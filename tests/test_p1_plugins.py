"""P1 首批/二批 POC 的签名靶场回归（不发真实请求）。

覆盖：
  - Nacos 3.x 管理 API 鉴权绕过（QVD-2026-59388）：只读用户/角色列表
  - JimuReport 报表目录未授权枚举（CVE-2026-75479）
  - JeecgBoot 字典关联查询 SQL 注入（CVE-2026-144887）：只读报错差分，可选低权登录
每个插件都验证 CONFIRMED / SAFE / UNKNOWN 三态，确保不把「未测到」判成安全。
"""

from __future__ import annotations

import json

from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN
from core.http import join_url
from core.session import SessionManager
from plugins.jeecgboot.dict_linkrecord_sqli import JeecgDictLinkRecordSqliPlugin
from plugins.jeecgboot.jmreport_folder_unauth import JimuReportFolderUnauthPlugin
from plugins.ruoyi.nacos_v3_auth_bypass import NacosV3AuthBypassPlugin

MOCK_TARGET = "http://ruoyi-mock.test/"
NACOS_USER_HIT = "/v3/auth/user/list?pageNo=1&pageSize=1"
NACOS_ROLE_HIT = "/v3/auth/role/list?pageNo=1&pageSize=1"
JIMU_HIT = "/jmreport/query/report/folder/template?name=&pageNo=1&pageSize=100"
JIMU_ALT = "/jeecg-boot/jmreport/query/report/folder/template?name=&pageNo=1&pageSize=100"


def mock_url(path: str) -> str:
    return join_url(MOCK_TARGET, path)


def _nacos_candidates() -> list[str]:
    return [
        "/v3/auth/user/list?pageNo=1&pageSize=1",
        "/nacos/v3/auth/user/list?pageNo=1&pageSize=1",
        "/v3/auth/role/list?pageNo=1&pageSize=1",
        "/nacos/v3/auth/role/list?pageNo=1&pageSize=1",
    ]


class TestNacosV3AuthBypass:
    def test_hit_user_list(self, requests_mock):
        requests_mock.get(
            mock_url(NACOS_USER_HIT),
            json={"code": 0, "message": "success", "data": {"pageItems": [{"username": "nacos"}], "totalCount": 1}},
        )
        result = NacosV3AuthBypassPlugin().verify(MOCK_TARGET, SessionManager())
        assert result.status == STATUS_CONFIRMED
        assert "nacos" in result.evidence
        assert result.extra["kind"] == "用户"

    def test_hit_role_list_after_user_denied(self, requests_mock):
        for path in ("/v3/auth/user/list?pageNo=1&pageSize=1", "/nacos/v3/auth/user/list?pageNo=1&pageSize=1"):
            requests_mock.get(mock_url(path), status_code=403, text='{"code":403,"message":"no permission"}')
        requests_mock.get(
            mock_url(NACOS_ROLE_HIT),
            json={"code": 0, "data": {"pageItems": [{"role": "ROLE_ADMIN"}], "totalCount": 1}},
        )
        result = NacosV3AuthBypassPlugin().verify(MOCK_TARGET, SessionManager())
        assert result.status == STATUS_CONFIRMED
        assert result.extra["kind"] == "角色"

    def test_safe_when_denied(self, requests_mock):
        for path in _nacos_candidates():
            requests_mock.get(mock_url(path), status_code=403, text='{"code":403,"message":"authorization failed"}')
        result = NacosV3AuthBypassPlugin().verify(MOCK_TARGET, SessionManager())
        assert result.status == STATUS_SAFE

    def test_unknown_when_endpoints_absent(self, requests_mock):
        for path in _nacos_candidates():
            requests_mock.get(mock_url(path), status_code=404, text="404 page not found")
        result = NacosV3AuthBypassPlugin().verify(MOCK_TARGET, SessionManager())
        assert result.status == STATUS_UNKNOWN

    def test_fixed_3_2_4_returns_safe(self, requests_mock):
        """修复版 3.2.4：v3 auth 管理接口恢复 ADMIN_API 鉴权（401/403）。"""
        for path in _nacos_candidates():
            requests_mock.get(mock_url(path), status_code=403, text='{"code":403,"message":"no permission"}')
        result = NacosV3AuthBypassPlugin().verify(MOCK_TARGET, SessionManager())
        assert result.status == STATUS_SAFE
        assert "401/403" in result.evidence


class TestJimuReportFolderUnauth:
    def test_hit(self, requests_mock):
        requests_mock.get(
            mock_url(JIMU_HIT),
            json={
                "success": True,
                "code": 200,
                "result": [
                    {"templateId": "t1", "templateName": "销售报表", "shareToken": "masked-token"},
                    {"templateId": "t2", "templateName": "库存报表", "shareToken": "masked-token-2"},
                ],
            },
        )
        result = JimuReportFolderUnauthPlugin().verify(MOCK_TARGET, SessionManager())
        assert result.status == STATUS_CONFIRMED
        assert "报表/模板列表（2 条" in result.evidence
        assert "masked-token" not in result.evidence
        assert "销售报表" not in result.evidence
        assert result.extra["share_token_count"] == 2

    def test_safe_when_denied(self, requests_mock):
        requests_mock.get(mock_url(JIMU_HIT), status_code=401, text="please login")
        requests_mock.get(mock_url(JIMU_ALT), status_code=401, text="please login")
        result = JimuReportFolderUnauthPlugin().verify(MOCK_TARGET, SessionManager())
        assert result.status == STATUS_SAFE

    def test_unknown_when_endpoint_absent(self, requests_mock):
        requests_mock.get(mock_url(JIMU_HIT), status_code=404, text="404")
        requests_mock.get(mock_url(JIMU_ALT), status_code=404, text="404")
        result = JimuReportFolderUnauthPlugin().verify(MOCK_TARGET, SessionManager())
        assert result.status == STATUS_UNKNOWN

    def test_fixed_2_3_5_returns_safe(self, requests_mock):
        """修复版 2.3.5：报表目录接口恢复登录校验（401）。"""
        requests_mock.get(mock_url(JIMU_HIT), status_code=401, text="please login")
        requests_mock.get(mock_url(JIMU_ALT), status_code=401, text="please login")
        result = JimuReportFolderUnauthPlugin().verify(MOCK_TARGET, SessionManager())
        assert result.status == STATUS_SAFE


# ------------------------- Jeecg SQL 注入（FakeSession） -------------------------


class FakeResp:
    def __init__(self, status_code: int = 200, text: str = "", headers=None):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}

    def json(self):
        return json.loads(self.text)


class FakeSession:
    """可控 GET/POST 会话；记录请求以便断言没有写请求。"""

    def __init__(self, get_fn, post_fn=None, surface_account=None):
        self._get = get_fn
        self._post = post_fn
        self.calls = []
        if surface_account is not None:
            self.surface_account = surface_account

    def get(self, url, params=None, headers=None, **kw):
        self.calls.append(("GET", url, dict(params or {}), dict(headers or {})))
        return self._get(url, params or {}, headers or {})

    def post(self, url, data=None, headers=None, **kw):
        self.calls.append(("POST", url, data, dict(headers or {})))
        if self._post is None:
            raise AssertionError("unexpected POST")
        return self._post(url, data, headers or {})


def _base_ok_resp():
    return FakeResp(200, json.dumps({"success": True, "code": 200, "result": {"records": [], "total": 0}}))


def _enable_account(session, username="low", password="lowpass") -> None:
    # SessionManager 的属性是普通对象属性；FakeSession 直接挂上即可
    session.surface_account = (username, password)


class TestJeecgDictLinkRecordSqli:
    def test_confirm_with_readonly_error_differential(self):
        def get(url, params, headers):
            if params.get("keyValues") == "1":
                return _base_ok_resp()
            return FakeResp(
                200,
                json.dumps(
                    {
                        "success": False,
                        "code": 500,
                        "message": "### Error querying database. Cause: java.sql.SQLSyntaxErrorException: "
                        "You have an error in your SQL syntax; check the manual ...",
                    }
                ),
            )

        session = FakeSession(get)
        result = JeecgDictLinkRecordSqliPlugin().verify(MOCK_TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert "SQLSyntaxErrorException" in result.evidence
        # 只读：只有 GET，没有 POST/写操作
        assert {c[0] for c in session.calls} == {"GET"}

    def test_context_prefix_fallback(self):
        """target 是根路径时，/sys/... 404 应继续试 /jeecg-boot/sys/...（标准部署）。"""

        def get(url, params, headers):
            if "/jeecg-boot/sys/dict/queryTableDataForLinkRecord" in url:
                if params.get("keyValues") == "1":
                    return _base_ok_resp()
                return FakeResp(500, "java.sql.SQLSyntaxErrorException: SQL syntax error")
            return FakeResp(404, "404 Not Found")

        session = FakeSession(get)
        result = JeecgDictLinkRecordSqliPlugin().verify(MOCK_TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert "/jeecg-boot/" in result.url

    def test_safe_when_parameter_binding(self):
        session = FakeSession(lambda url, params, headers: _base_ok_resp())
        result = JeecgDictLinkRecordSqliPlugin().verify(MOCK_TARGET, session)
        assert result.status == STATUS_SAFE

    def test_unknown_without_lowpriv_when_auth_required(self):
        session = FakeSession(lambda url, params, headers: FakeResp(401, '{"code":401,"message":"请登录"}'))
        result = JeecgDictLinkRecordSqliPlugin().verify(MOCK_TARGET, session)
        assert result.status == STATUS_UNKNOWN
        assert result.unknown_reason == "no_lowpriv"

    def test_unknown_when_login_fails(self):
        session = FakeSession(
            lambda url, params, headers: FakeResp(401, '{"code":401,"message":"请登录"}'),
            post_fn=lambda url, data, headers: FakeResp(
                200, json.dumps({"success": False, "code": 500, "message": "用户名或密码错误"})
            ),
            surface_account=("low", "badpass"),
        )
        result = JeecgDictLinkRecordSqliPlugin().verify(MOCK_TARGET, session)
        assert result.status == STATUS_UNKNOWN
        assert result.unknown_reason == "auth_wall"

    def test_fixed_3_9_6_returns_safe(self):
        """修复版 3.9.6：keyValues 参数绑定，注入探针被当作普通字符串。"""

        def get(url, params, headers):
            # 修复版：无论 keyValues 是否含反斜杠/引号，都返回正常业务 JSON
            return _base_ok_resp()

        session = FakeSession(get)
        result = JeecgDictLinkRecordSqliPlugin().verify(MOCK_TARGET, session)
        assert result.status == STATUS_SAFE

    def test_confirm_with_lowpriv_login(self):
        state = {"token_sent": False}

        def get(url, params, headers):
            if not headers.get("X-Access-Token"):
                return FakeResp(401, '{"code":401,"message":"请登录"}')
            state["token_sent"] = True
            if params.get("keyValues") == "1":
                return _base_ok_resp()
            return FakeResp(500, "java.sql.SQLException: SQL syntax error near '\\'")

        def post(url, data, headers):
            return FakeResp(200, json.dumps({"success": True, "code": 200, "result": {"token": "jwt-token"}}))

        session = FakeSession(get, post, surface_account=("low", "lowpass"))
        result = JeecgDictLinkRecordSqliPlugin().verify(MOCK_TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert state["token_sent"] is True
        assert any(c[0] == "POST" and "/sys/login" in c[1] for c in session.calls)
