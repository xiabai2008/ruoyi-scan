"""Jeecg 用户组 / 公告附件 / RuoYi 注册前置条件 POC 的签名靶场回归。"""

from __future__ import annotations

import json

from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN
from plugins.jeecgboot.announcement_file_read import JeecgAnnouncementFileReadPlugin
from plugins.jeecgboot.ugroup_read import JeecgUgroupReadPlugin
from plugins.ruoyi.register_precondition import RuoyiRegisterPreconditionPlugin

TARGET = "http://mock.test/"


class Resp:
    def __init__(self, status_code=200, text="", content=b""):
        self.status_code = status_code
        self.text = text
        self.content = content


class Session:
    def __init__(self, get_fn=None, post_fn=None, surface_account=None):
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


class TestJeecgUgroupRead:
    def test_lowpriv_group_confirms_without_leaking(self):
        def get(url, params, headers):
            if headers.get("X-Access-Token") != "jwt-token":
                return Resp(401, '{"code":401,"message":"请登录"}')
            if "/sys/ugroup/list" in url:
                return Resp(200, json.dumps({"success": True, "code": 200, "result": {"records": [{"id": "5"}]}}))
            return Resp(
                200,
                json.dumps(
                    {
                        "success": True,
                        "code": 200,
                        "result": {"id": "5", "groupName": "内部组", "description": "secret"},
                    }
                ),
            )

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgUgroupReadPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert "内部组" not in result.evidence and "secret" not in result.evidence

    def test_no_lowpriv_is_unknown(self):
        session = Session(lambda url, params, headers: Resp(401, '{"code":401,"message":"请登录"}'))
        result = JeecgUgroupReadPlugin().verify(TARGET, session)
        assert result.status == STATUS_UNKNOWN


class TestJeecgAnnouncementFileRead:
    def test_zip_confirms_without_saving(self):
        session = Session(lambda url, params, headers: Resp(200, content=b"PK\x03\x04zipdata"))
        result = JeecgAnnouncementFileReadPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert "zipdata" not in result.evidence

    def test_fixed_510_is_safe(self):
        def get(url, params, headers):
            return Resp(200, '{"success":false,"code":510,"message":"没有权限"}')

        session = Session(
            get,
            lambda url, data, headers: Resp(
                200, json.dumps({"success": True, "code": 200, "result": {"token": "jwt-token"}})
            ),
            surface_account=("low", "lowpass"),
        )
        result = JeecgAnnouncementFileReadPlugin().verify(TARGET, session)
        assert result.status == STATUS_SAFE


class TestRuoyiRegisterPrecondition:
    def test_disabled_is_safe(self):
        session = Session(post_fn=lambda url, data, headers: Resp(200, "当前系统没有开启注册功能！"))
        assert RuoyiRegisterPreconditionPlugin().verify(TARGET, session).status == STATUS_SAFE

    def test_enabled_validation_is_precondition(self):
        session = Session(post_fn=lambda url, data, headers: Resp(200, "注册失败：验证码不能为空"))
        result = RuoyiRegisterPreconditionPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert "未创建账号" in result.evidence

    def test_login_page_is_unknown_not_confirmed(self):
        session = Session(
            post_fn=lambda url, data, headers: Resp(200, '<form id="formLogin"><input placeholder="验证码"></form>')
        )
        result = RuoyiRegisterPreconditionPlugin().verify(TARGET, session)
        assert result.status == STATUS_UNKNOWN

    def test_404_is_unknown(self):
        session = Session(post_fn=lambda url, data, headers: Resp(404, "404"))
        result = RuoyiRegisterPreconditionPlugin().verify(TARGET, session)
        assert result.status == STATUS_UNKNOWN
        assert result.unknown_reason == "endpoint_absent"

    def test_network_error_is_unknown(self):
        def boom(url, data, headers):
            raise OSError("connection refused")

        session = Session(post_fn=boom)
        result = RuoyiRegisterPreconditionPlugin().verify(TARGET, session)
        assert result.status == STATUS_UNKNOWN
        assert result.unknown_reason == "unreachable"
