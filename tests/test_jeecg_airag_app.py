"""Jeecg AI 应用定义越权 POC 的签名靶场回归（只读）。"""

from __future__ import annotations

import json

from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN
from plugins.jeecgboot.airag_app_read import JeecgAiragAppReadPlugin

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


def _app_resp(secret="sk-live-prompt-secret"):
    return Resp(
        200,
        json.dumps(
            {
                "success": True,
                "code": 200,
                "result": {
                    "id": "55",
                    "name": "客服助手",
                    "prompt": secret,
                    "modelId": "gpt-4o",
                    "knowledgeIds": ["k1"],
                    "shareToken": "share-secret-token",
                },
            },
            ensure_ascii=False,
        ),
    )


def _login_ok():
    return Resp(200, json.dumps({"success": True, "code": 200, "result": {"token": "jwt-token"}}))


class TestJeecgAiragAppRead:
    def test_unauth_app_confirms_without_leaking(self):
        session = Session(lambda url, params, headers: _app_resp())
        result = JeecgAiragAppReadPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert "sk-live-prompt-secret" not in result.evidence
        assert "share-secret-token" not in result.evidence
        assert "prompt" in result.evidence

    def test_lowpriv_app_confirms(self):
        def get(url, params, headers):
            if headers.get("X-Access-Token") != "jwt-token":
                return Resp(401, '{"code":401,"message":"请登录"}')
            if "/airag/app/listDict" in url:
                return Resp(
                    200, json.dumps({"success": True, "code": 200, "result": [{"id": "55", "name": "客服助手"}]})
                )
            return _app_resp()

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgAiragAppReadPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert any("/listDict" in c[1] for c in session.calls)
        assert "sk-live-prompt-secret" not in result.evidence

    def test_fixed_code_510_is_safe(self):
        def get(url, params, headers):
            if headers.get("X-Access-Token") == "jwt-token":
                return Resp(200, '{"success":false,"code":510,"message":"没有权限"}')
            return Resp(401, '{"code":401,"message":"请登录"}')

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgAiragAppReadPlugin().verify(TARGET, session)
        assert result.status == STATUS_SAFE

    def test_no_lowpriv_is_unknown(self):
        session = Session(lambda url, params, headers: Resp(401, '{"code":401,"message":"请登录"}'))
        result = JeecgAiragAppReadPlugin().verify(TARGET, session)
        assert result.status == STATUS_UNKNOWN
        assert result.unknown_reason == "no_lowpriv"

    def test_login_failure_is_unknown(self):
        session = Session(
            lambda url, params, headers: Resp(401, '{"code":401,"message":"请登录"}'),
            lambda url, data, headers: Resp(200, json.dumps({"success": False, "message": "用户名或密码错误"})),
            surface_account=("low", "badpass"),
        )
        result = JeecgAiragAppReadPlugin().verify(TARGET, session)
        assert result.status == STATUS_UNKNOWN
        assert result.unknown_reason == "auth_wall"

    def test_business_without_fields_is_unknown(self):
        def get(url, params, headers):
            if headers.get("X-Access-Token") != "jwt-token":
                return Resp(401, '{"code":401,"message":"请登录"}')
            return Resp(200, json.dumps({"success": True, "code": 200, "result": {"ok": 1}}))

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgAiragAppReadPlugin().verify(TARGET, session)
        assert result.status == STATUS_UNKNOWN
