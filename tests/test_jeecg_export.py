"""JeecgBoot 导出接口越权 POC 的签名靶场回归（只读，不发真实请求）。"""

from __future__ import annotations

import json

from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN
from plugins.jeecgboot.export_authz import JeecgExportAuthzPlugin

TARGET = "http://jeecg-mock.test/"


class Resp:
    def __init__(self, status_code=200, text="", headers=None, content=b""):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}
        self.content = content

    def json(self):
        return json.loads(self.text)


class Session:
    def __init__(self, get_fn, post_fn=None, surface_account=None):
        self._get = get_fn
        self._post = post_fn
        self.calls = []
        if surface_account is not None:
            self.surface_account = surface_account

    def get(self, url, headers=None, **kw):
        self.calls.append(("GET", url, dict(headers or {})))
        return self._get(url, headers or {})

    def post(self, url, data=None, headers=None, **kw):
        self.calls.append(("POST", url, data))
        if self._post is None:
            raise AssertionError("unexpected POST")
        return self._post(url, data, headers or {})


def _export_resp():
    return Resp(
        200,
        "PK\x03\x04binary",
        {
            "Content-Type": "application/vnd.ms-excel",
            "Content-Disposition": "attachment; filename=users.xls",
        },
        b"PK\x03\x04binary",
    )


def _login_ok():
    return Resp(200, json.dumps({"success": True, "code": 200, "result": {"token": "jwt-token"}}))


class TestJeecgExportAuthz:
    def test_unauth_export_confirms(self):
        session = Session(lambda url, headers: _export_resp())
        result = JeecgExportAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert result.extra["authenticated"] is False

    def test_lowpriv_export_confirms(self):
        def get(url, headers):
            if headers.get("X-Access-Token") == "jwt-token":
                return _export_resp()
            return Resp(401, '{"code":401,"message":"请登录"}')

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgExportAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert result.extra["authenticated"] is True
        assert any(c[0] == "POST" and "/sys/login" in c[1] for c in session.calls)

    def test_lowpriv_denied_is_safe(self):
        def get(url, headers):
            if headers.get("X-Access-Token") == "jwt-token":
                return Resp(403, '{"code":403,"message":"没有权限"}')
            return Resp(401, '{"code":401,"message":"请登录"}')

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgExportAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_SAFE

    def test_position_export_confirms(self):
        """仅岗位导出接口返回文件，也应命中（CVE-2025-10980）。"""

        def get(url, headers):
            if "/sys/position/exportXls" in url:
                return _export_resp()
            return Resp(403, '{"code":403,"message":"没有权限"}')

        session = Session(get)
        result = JeecgExportAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert "/sys/position/exportXls" in result.url

    def test_comment_export_confirms(self):
        def get(url, headers):
            if "/sys/comment/exportXls" in url:
                return _export_resp()
            return Resp(403, '{"code":403,"message":"没有权限"}')

        session = Session(get)
        result = JeecgExportAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert "/sys/comment/exportXls" in result.url

    def test_no_lowpriv_is_unknown(self):
        session = Session(lambda url, headers: Resp(401, '{"code":401,"message":"请登录"}'))
        result = JeecgExportAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_UNKNOWN
        assert result.unknown_reason == "no_lowpriv"

    def test_login_failure_is_unknown(self):
        session = Session(
            lambda url, headers: Resp(401, '{"code":401,"message":"请登录"}'),
            lambda url, data, headers: Resp(200, json.dumps({"success": False, "message": "用户名或密码错误"})),
            surface_account=("low", "badpass"),
        )
        result = JeecgExportAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_UNKNOWN
        assert result.unknown_reason == "auth_wall"

    def test_html_login_page_is_not_export(self):
        session = Session(lambda url, headers: Resp(200, "<html>登录</html>", {"Content-Type": "text/html"}))
        result = JeecgExportAuthzPlugin().verify(TARGET, session)
        assert result.status == STATUS_UNKNOWN
