"""JeecgBoot /sys/api 凭据读取越权 POC 的签名靶场回归（只读）。"""

from __future__ import annotations

import json

from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN
from plugins.jeecgboot.sys_api_authz import JeecgSysApiAuthzPlugin

TARGET = "http://jeecg-mock.test/"


class Resp:
    def __init__(self, status_code=200, text="", headers=None):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}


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


def _user_resp(password="U2FsdGVkX19-encrypted"):
    return Resp(
        200,
        json.dumps(
            {
                "success": True,
                "code": 200,
                "result": {"id": "1", "username": "admin", "realname": "管理员", "password": password},
            },
            ensure_ascii=False,
        ),
    )


def _login_ok():
    return Resp(200, json.dumps({"success": True, "code": 200, "result": {"token": "jwt-token"}}))


class TestJeecgSysApiAuthz:
    def test_key_material_unauth_confirms_without_leaking(self):
        """未登录返回 AES key/iv → CONFIRMED；证据不输出 key/iv 值。"""

        def get(url, params, headers):
            if "/sys/getEncryptedString" in url:
                return Resp(
                    200,
                    json.dumps(
                        {"success": True, "code": 200, "result": {"key": "1234567890adbcde", "iv": "1234567890hjlkew"}}
                    ),
                )
            return Resp(401, '{"code":401,"message":"请登录"}')

        session = Session(get)
        result = JeecgSysApiAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert result.extra["key_exposed"] is True
        assert "1234567890adbcde" not in result.evidence
        assert "1234567890hjlkew" not in result.evidence

    def test_key_endpoint_without_material_is_not_hit(self):
        def get(url, params, headers):
            if "/sys/getEncryptedString" in url:
                return Resp(200, json.dumps({"success": True, "code": 200, "result": {}}))
            return Resp(401, '{"code":401,"message":"请登录"}')

        session = Session(get)
        result = JeecgSysApiAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_UNKNOWN
        assert result.unknown_reason == "no_lowpriv"

    def test_lowpriv_password_field_confirms_without_leaking(self):
        def get(url, params, headers):
            if headers.get("X-Access-Token") == "jwt-token":
                return _user_resp()
            return Resp(401, '{"code":401,"message":"请登录"}')

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgSysApiAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert "password" in result.evidence
        assert "U2FsdGVk" not in result.evidence  # 不解密/不输出密文
        assert any(c[0] == "POST" and "/sys/login" in c[1] for c in session.calls)
        # 读取链只允许 GET，不允许 sendWebSocketMsg 等写接口
        assert all(c[0] == "GET" or "/sys/login" in c[1] for c in session.calls)

    def test_user_list_confirms(self):
        rows = {
            "success": True,
            "code": 200,
            "result": [
                {"id": "1", "username": "admin", "email": "a@example.com"},
                {"id": "2", "username": "test", "phone": "13800000000"},
            ],
        }

        def get(url, params, headers):
            if headers.get("X-Access-Token") != "jwt-token":
                return Resp(401, '{"code":401,"message":"请登录"}')
            if "/sys/api/getUserByName" in url or "/sys/api/getUserById" in url:
                return Resp(200, json.dumps({"success": True, "code": 200, "result": {}}))
            return Resp(200, json.dumps(rows))

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgSysApiAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert result.extra["count"] >= 2

    def test_code_510_is_safe(self):
        def get(url, params, headers):
            if headers.get("X-Access-Token") == "jwt-token":
                return Resp(200, '{"success":false,"code":510,"message":"没有权限"}')
            return Resp(401, '{"code":401,"message":"请登录"}')

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgSysApiAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_SAFE

    def test_no_lowpriv_is_unknown(self):
        session = Session(lambda url, params, headers: Resp(401, '{"code":401,"message":"请登录"}'))
        result = JeecgSysApiAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_UNKNOWN
        assert result.unknown_reason == "no_lowpriv"

    def test_login_failure_is_unknown(self):
        session = Session(
            lambda url, params, headers: Resp(401, '{"code":401,"message":"请登录"}'),
            lambda url, data, headers: Resp(200, json.dumps({"success": False, "message": "用户名或密码错误"})),
            surface_account=("low", "badpass"),
        )
        result = JeecgSysApiAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_UNKNOWN
        assert result.unknown_reason == "auth_wall"

    def test_db_source_credentials_confirms_without_leaking(self):
        """getDynamicDbSourceByCode 返回 dbUrl/dbPassword → CONFIRMED，证据不含凭据值。"""
        secret = "Sup3rSecret!"

        def get(url, params, headers):
            if headers.get("X-Access-Token") != "jwt-token":
                return Resp(401, '{"code":401,"message":"请登录"}')
            if "/sys/api/getDynamicDbSourceByCode" in url and params.get("dbSourceCode") == "master":
                return Resp(
                    200,
                    json.dumps(
                        {
                            "success": True,
                            "code": 200,
                            "result": {
                                "dbUrl": "jdbc:mysql://db:3306/x",
                                "dbUsername": "root",
                                "dbPassword": secret,
                            },
                        }
                    ),
                )
            return Resp(200, json.dumps({"success": True, "code": 200, "result": {}}))

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgSysApiAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert result.extra["cve"] == "CVE-2026-108648"
        assert "dbPassword" in result.evidence
        assert secret not in result.evidence
        assert "jdbc:mysql" not in result.evidence

    def test_query_user_roles_confirms(self):
        def get(url, params, headers):
            if headers.get("X-Access-Token") != "jwt-token":
                return Resp(401, '{"code":401,"message":"请登录"}')
            if "/sys/api/queryUserRoles" in url:
                return Resp(
                    200,
                    json.dumps({"success": True, "code": 200, "result": ["admin", "test"]}),
                )
            return Resp(200, json.dumps({"success": True, "code": 200, "result": {}}))

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgSysApiAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert "test" not in result.evidence

    def test_dept_head_by_depid_confirms(self):
        def get(url, params, headers):
            if headers.get("X-Access-Token") != "jwt-token":
                return Resp(401, '{"code":401,"message":"请登录"}')
            if "/sys/api/getDeptHeadByDepId" in url:
                return Resp(200, json.dumps({"success": True, "code": 200, "result": [{"username": "admin"}]}))
            return Resp(200, json.dumps({"success": True, "code": 200, "result": {}}))

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgSysApiAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert "admin" not in result.evidence
        assert result.extra["count"] == 1

    def test_select_all_by_id_confirms(self):
        def get(url, params, headers):
            if headers.get("X-Access-Token") != "jwt-token":
                return Resp(401, '{"code":401,"message":"请登录"}')
            if "/sys/api/selectAllById" in url:
                return Resp(
                    200,
                    json.dumps(
                        {
                            "success": True,
                            "code": 200,
                            "result": {"departName": "研发部", "leader": "admin", "phone": "13800000000"},
                        }
                    ),
                )
            return Resp(200, json.dumps({"success": True, "code": 200, "result": {}}))

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgSysApiAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert "研发部" not in result.evidence
        assert "13800000000" not in result.evidence

    def test_roles_by_user_id_confirms(self):
        def get(url, params, headers):
            if headers.get("X-Access-Token") != "jwt-token":
                return Resp(401, '{"code":401,"message":"请登录"}')
            if "/sys/api/getRolesByUserId" in url:
                return Resp(200, json.dumps({"success": True, "code": 200, "result": ["admin", "dev"]}))
            return Resp(200, json.dumps({"success": True, "code": 200, "result": {}}))

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgSysApiAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert result.extra["count"] == 2
        assert "admin" not in result.evidence
        assert "dev" not in result.evidence

    def test_business_but_no_sensitive_fields_is_unknown(self):
        def get(url, params, headers):
            if headers.get("X-Access-Token") != "jwt-token":
                return Resp(401, '{"code":401,"message":"请登录"}')
            return Resp(200, json.dumps({"success": True, "code": 200, "result": {"ok": 1}}))

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgSysApiAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_UNKNOWN
