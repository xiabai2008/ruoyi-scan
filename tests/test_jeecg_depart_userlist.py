"""JeecgBoot 部门用户列表越权 POC 的签名靶场回归（只读，不发真实请求）。"""

from __future__ import annotations

import json

from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN
from plugins.jeecgboot.depart_userlist_authz import JeecgDepartUserListAuthzPlugin

TARGET = "http://jeecg-mock.test/"


class Resp:
    def __init__(self, status_code=200, text="", headers=None):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}

    def json(self):
        return json.loads(self.text)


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


def _users_resp():
    return Resp(
        200,
        json.dumps(
            {
                "success": True,
                "code": 200,
                "result": [
                    {"username": "zhangsan", "realname": "张三", "id": "1"},
                    {"username": "lisi", "realname": "李四", "id": "2"},
                ],
            },
            ensure_ascii=False,
        ),
    )


def _login_ok():
    return Resp(200, json.dumps({"success": True, "code": 200, "result": {"token": "jwt-token"}}))


class TestJeecgDepartUserListAuthz:
    def test_unauth_userlist_confirms(self):
        session = Session(lambda url, params, headers: _users_resp())
        result = JeecgDepartUserListAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert result.extra["authenticated"] is False
        assert result.extra["count"] == 2
        # 脱敏：不输出完整用户名
        assert "zhangsan" not in result.evidence
        assert "zh***" in result.evidence

    def test_lowpriv_userlist_confirms(self):
        def get(url, params, headers):
            if headers.get("X-Access-Token") == "jwt-token":
                return _users_resp()
            return Resp(401, '{"code":401,"message":"请登录"}')

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgDepartUserListAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert result.extra["authenticated"] is True

    def test_no_lowpriv_is_unknown(self):
        session = Session(lambda url, params, headers: Resp(401, '{"code":401,"message":"请登录"}'))
        result = JeecgDepartUserListAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_UNKNOWN
        assert result.unknown_reason == "no_lowpriv"

    def test_login_failure_is_unknown(self):
        session = Session(
            lambda url, params, headers: Resp(401, '{"code":401,"message":"请登录"}'),
            lambda url, data, headers: Resp(200, json.dumps({"success": False, "message": "用户名或密码错误"})),
            surface_account=("low", "badpass"),
        )
        result = JeecgDepartUserListAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_UNKNOWN
        assert result.unknown_reason == "auth_wall"

    def test_lowpriv_denied_is_safe(self):
        def get(url, params, headers):
            if headers.get("X-Access-Token") == "jwt-token":
                return Resp(403, '{"code":403,"message":"没有权限"}')
            return Resp(401, '{"code":401,"message":"请登录"}')

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgDepartUserListAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_SAFE

    def test_empty_list_is_unknown(self):
        empty = Resp(200, json.dumps({"success": True, "code": 200, "result": []}))
        session = Session(lambda url, params, headers: empty)
        result = JeecgDepartUserListAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_UNKNOWN
