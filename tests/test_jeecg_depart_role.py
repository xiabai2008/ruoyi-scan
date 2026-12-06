"""JeecgBoot 部门角色列表越权 POC 的签名靶场回归（只读）。"""

from __future__ import annotations

import json

from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN
from plugins.jeecgboot.depart_role_authz import JeecgDepartRoleAuthzPlugin

TARGET = "http://jeecg-mock.test/"


class Resp:
    def __init__(self, status_code=200, text=""):
        self.status_code = status_code
        self.text = text


class Session:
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
        self.calls.append(("POST", url, data))
        if self._post is None:
            raise AssertionError("unexpected POST")
        return self._post(url, data, headers or {})


def _login_ok():
    return Resp(200, json.dumps({"success": True, "code": 200, "result": {"token": "jwt-token"}}))


def _tree():
    return Resp(200, json.dumps({"success": True, "code": 200, "result": [{"id": "100"}]}))


def _user_list():
    return Resp(200, json.dumps({"success": True, "code": 200, "result": {"records": [{"id": "9"}]}}))


def _roles():
    return Resp(
        200,
        json.dumps(
            {
                "success": True,
                "code": 200,
                "result": [
                    {"roleName": "管理员", "roleCode": "admin", "droleId": "1", "departId": "100"},
                    {"roleName": "普通用户", "roleCode": "user", "droleId": "2", "departId": "100"},
                ],
            },
            ensure_ascii=False,
        ),
    )


class TestJeecgDepartRoleAuthz:
    def test_unauth_hit(self):
        session = Session(lambda url, params, headers: _roles())
        result = JeecgDepartRoleAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert result.extra["count"] == 2
        assert "管理员" not in result.evidence
        assert "admin" not in result.evidence

    def test_lowpriv_hit_with_harvest(self):
        def get(url, params, headers):
            if headers.get("X-Access-Token") != "jwt-token":
                return Resp(401, '{"code":401,"message":"请登录"}')
            if "/queryTreeList" in url:
                return _tree()
            if "/sys/user/list" in url:
                return _user_list()
            return _roles()

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgDepartRoleAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert result.extra["count"] == 2
        assert any("/queryTreeList" in c[1] for c in session.calls)
        assert any("/sys/user/list" in c[1] for c in session.calls)

    def test_role_binding_hit(self):
        """角色目录为空但用户-部门角色绑定可读 → CONFIRMED（CVE-2025-15121）。"""

        def get(url, params, headers):
            if headers.get("X-Access-Token") != "jwt-token":
                return Resp(401, '{"code":401,"message":"请登录"}')
            if "/queryTreeList" in url:
                return _tree()
            if "/sys/user/list" in url:
                return _user_list()
            if "/getDeptRoleByUserId" in url:
                return Resp(
                    200,
                    json.dumps(
                        {
                            "success": True,
                            "code": 200,
                            "result": [{"userId": "9001", "droleId": "8801", "departId": "7001"}],
                        }
                    ),
                )
            return Resp(200, json.dumps({"success": True, "code": 200, "result": []}))

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgDepartRoleAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert result.extra["cve"] == "CVE-2025-15121"
        assert "9001" not in result.evidence and "8801" not in result.evidence

    def test_ugroup_list_hit(self):
        def get(url, params, headers):
            if headers.get("X-Access-Token") != "jwt-token":
                return Resp(401, '{"code":401,"message":"请登录"}')
            if "/queryTreeList" in url:
                return _tree()
            if "/sys/user/list" in url:
                return _user_list()
            if "/system/sysUgroupUser/list" in url:
                return Resp(
                    200,
                    json.dumps(
                        {
                            "success": True,
                            "code": 200,
                            "result": [{"id": "7001", "userId": "9001", "groupId": "8001", "tenantId": "1"}],
                        }
                    ),
                )
            return Resp(200, json.dumps({"success": True, "code": 200, "result": []}))

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgDepartRoleAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert "9001" not in result.evidence and "8001" not in result.evidence

    def test_ugroup_by_id_hit(self):
        def get(url, params, headers):
            if headers.get("X-Access-Token") != "jwt-token":
                return Resp(401, '{"code":401,"message":"请登录"}')
            if "/queryTreeList" in url:
                return _tree()
            if "/sys/user/list" in url:
                return _user_list()
            if "/system/sysUgroupUser/queryById" in url:
                return Resp(
                    200,
                    json.dumps(
                        {
                            "success": True,
                            "code": 200,
                            "result": {"id": "7001", "userId": "9001", "groupId": "8001", "tenantId": "1"},
                        }
                    ),
                )
            return Resp(200, json.dumps({"success": True, "code": 200, "result": []}))

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgDepartRoleAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert "9001" not in result.evidence

    def test_fixed_code_510_is_safe(self):
        def get(url, params, headers):
            if headers.get("X-Access-Token") == "jwt-token":
                return Resp(200, '{"success":false,"code":510,"message":"没有权限"}')
            return Resp(401, '{"code":401,"message":"请登录"}')

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgDepartRoleAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_SAFE

    def test_no_lowpriv_is_unknown(self):
        session = Session(lambda url, params, headers: Resp(401, '{"code":401,"message":"请登录"}'))
        result = JeecgDepartRoleAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_UNKNOWN
        assert result.unknown_reason == "no_lowpriv"

    def test_login_failure_is_unknown(self):
        session = Session(
            lambda url, params, headers: Resp(401, '{"code":401,"message":"请登录"}'),
            lambda url, data, headers: Resp(200, json.dumps({"success": False, "message": "用户名或密码错误"})),
            surface_account=("low", "badpass"),
        )
        result = JeecgDepartRoleAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_UNKNOWN
        assert result.unknown_reason == "auth_wall"

    def test_empty_role_list_is_unknown(self):
        def get(url, params, headers):
            if headers.get("X-Access-Token") != "jwt-token":
                return Resp(401, '{"code":401,"message":"请登录"}')
            if "/queryTreeList" in url:
                return _tree()
            if "/sys/user/list" in url:
                return _user_list()
            return Resp(200, json.dumps({"success": True, "code": 200, "result": []}))

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgDepartRoleAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_UNKNOWN
