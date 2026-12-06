"""JeecgBoot 部门负责人信息越权 POC 的签名靶场回归（只读）。"""

from __future__ import annotations

import json

from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN
from plugins.jeecgboot.depart_head_authz import JeecgDepartHeadAuthzPlugin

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
    return Resp(200, json.dumps({"success": True, "code": 200, "result": [{"id": "100", "children": []}]}))


def _head():
    return Resp(
        200,
        json.dumps(
            {
                "success": True,
                "code": 200,
                "result": {
                    "records": [
                        {"id": "1", "realname": "张三", "telephone": "13800000000", "avatar": "a.png"},
                        {"id": "2", "realname": "李四", "phone": "13900000000"},
                    ]
                },
            },
            ensure_ascii=False,
        ),
    )


class TestJeecgDepartHeadAuthz:
    def test_unauth_hit(self):
        session = Session(lambda url, params, headers: _head())
        result = JeecgDepartHeadAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert "张三" not in result.evidence
        assert "张*" in result.evidence
        assert "13800000000" not in result.evidence

    def test_lowpriv_hit_harvests_depart_id(self):
        def get(url, params, headers):
            if headers.get("X-Access-Token") != "jwt-token":
                return Resp(401, '{"code":401,"message":"请登录"}')
            if "/sys/sysDepart/queryTreeList" in url:
                return _tree()
            return _head()

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgDepartHeadAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert result.extra["count"] == 2
        assert result.extra["fields"]
        assert any("/queryTreeList" in c[1] for c in session.calls)

    def test_fixed_code_510_is_safe(self):
        def get(url, params, headers):
            if headers.get("X-Access-Token") == "jwt-token":
                return Resp(200, '{"success":false,"code":510,"message":"没有权限"}')
            return Resp(401, '{"code":401,"message":"请登录"}')

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgDepartHeadAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_SAFE

    def test_no_lowpriv_is_unknown(self):
        session = Session(lambda url, params, headers: Resp(401, '{"code":401,"message":"请登录"}'))
        result = JeecgDepartHeadAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_UNKNOWN
        assert result.unknown_reason == "no_lowpriv"

    def test_login_failure_is_unknown(self):
        session = Session(
            lambda url, params, headers: Resp(401, '{"code":401,"message":"请登录"}'),
            lambda url, data, headers: Resp(200, json.dumps({"success": False, "message": "用户名或密码错误"})),
            surface_account=("low", "badpass"),
        )
        result = JeecgDepartHeadAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_UNKNOWN
        assert result.unknown_reason == "auth_wall"

    def test_empty_department_is_unknown(self):
        def get(url, params, headers):
            if headers.get("X-Access-Token") != "jwt-token":
                return Resp(401, '{"code":401,"message":"请登录"}')
            if "/queryTreeList" in url:
                return _tree()
            return Resp(200, json.dumps({"success": True, "code": 200, "result": {"records": []}}))

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgDepartHeadAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_UNKNOWN
