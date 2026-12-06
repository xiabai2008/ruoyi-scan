"""P1 首批 POC 的签名靶场回归（requests_mock，不发真实请求）。

覆盖：
  - Nacos 3.x 管理 API 鉴权绕过（QVD-2026-59388）：只读用户/角色列表
  - JimuReport 报表目录未授权枚举（CVE-2026-75479）
  - JeecgBoot 登录部门越权（CVE-2026-9580）
每个插件都验证 CONFIRMED / SAFE / UNKNOWN 三态，确保不把「未测到」判成安全。
"""

from __future__ import annotations

from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN
from core.http import join_url
from core.session import SessionManager
from plugins.jeecgboot.jmreport_folder_unauth import JimuReportFolderUnauthPlugin
from plugins.jeecgboot.select_depart_unauth import JeecgSelectDepartUnauthPlugin
from plugins.ruoyi.nacos_v3_auth_bypass import NacosV3AuthBypassPlugin

MOCK_TARGET = "http://ruoyi-mock.test/"
NACOS_USER_HIT = "/v3/auth/user/list?pageNo=1&pageSize=1"
NACOS_ROLE_HIT = "/v3/auth/role/list?pageNo=1&pageSize=1"
JIMU_HIT = "/jmreport/query/report/folder/template?name=&pageNo=1&pageSize=100"
JIMU_ALT = "/jeecg-boot/jmreport/query/report/folder/template?name=&pageNo=1&pageSize=100"
JIMU_ALT_NOQ = None
DEPART_HIT = "/sys/selectDepart"
DEPART_ALT = "/jeecg-boot/sys/selectDepart"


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
        assert "销售报表" in result.evidence
        # 令牌不落进证据（只计数）
        assert "masked-token" not in result.evidence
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


class TestJeecgSelectDepart:
    def test_hit(self, requests_mock):
        requests_mock.get(
            mock_url(DEPART_HIT),
            json={
                "success": True,
                "code": 200,
                "result": [
                    {"id": "1", "departName": "工程部", "orgCode": "A01", "parentId": "0"},
                    {"id": "2", "departName": "财务部", "orgCode": "A02", "parentId": "0"},
                ],
            },
        )
        result = JeecgSelectDepartUnauthPlugin().verify(MOCK_TARGET, SessionManager())
        assert result.status == STATUS_CONFIRMED
        assert "工程部" in result.evidence
        assert result.extra["count"] == 2

    def test_safe_when_denied(self, requests_mock):
        requests_mock.get(mock_url(DEPART_HIT), status_code=403, text='{"code":403,"msg":"没有权限"}')
        requests_mock.get(mock_url(DEPART_ALT), status_code=403, text='{"code":403,"msg":"没有权限"}')
        result = JeecgSelectDepartUnauthPlugin().verify(MOCK_TARGET, SessionManager())
        assert result.status == STATUS_SAFE

    def test_unknown_when_endpoint_absent(self, requests_mock):
        requests_mock.get(mock_url(DEPART_HIT), status_code=404, text="404")
        requests_mock.get(mock_url(DEPART_ALT), status_code=404, text="404")
        result = JeecgSelectDepartUnauthPlugin().verify(MOCK_TARGET, SessionManager())
        assert result.status == STATUS_UNKNOWN
