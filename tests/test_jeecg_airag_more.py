"""Jeecg AI 提示词 / 生成历史越权 POC 的签名靶场回归（只读）。"""

from __future__ import annotations

import json

from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN
from plugins.jeecgboot.airag_history_read import JeecgAiragHistoryReadPlugin
from plugins.jeecgboot.airag_prompt_read import JeecgAiragPromptReadPlugin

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


def _prompt_resp():
    return Resp(
        200,
        json.dumps(
            {
                "success": True,
                "code": 200,
                "result": {
                    "id": "7",
                    "content": "你是一个内部客服助手，密钥 sk-prompt",
                    "modelId": "gpt-4o",
                    "modelParam": {"temperature": 0.2},
                    "createBy": "admin",
                },
            },
            ensure_ascii=False,
        ),
    )


def _history_resp():
    return Resp(
        200,
        json.dumps(
            {
                "success": True,
                "code": 200,
                "result": [
                    {"id": "1", "prompt": "生成一段客服语音", "audioUrl": "https://cdn/secret.mp3"},
                    {"id": "2", "prompt": "生成一段广告视频", "videoUrl": "https://cdn/secret.mp4"},
                ],
            },
            ensure_ascii=False,
        ),
    )


class TestJeecgAiragPromptRead:
    def test_unauth_prompt_confirms_without_leaking(self):
        session = Session(lambda url, params, headers: _prompt_resp())
        result = JeecgAiragPromptReadPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert "sk-prompt" not in result.evidence
        assert "你是一个内部客服助手" not in result.evidence

    def test_lowpriv_prompt_confirms(self):
        def get(url, params, headers):
            if headers.get("X-Access-Token") != "jwt-token":
                return Resp(401, '{"code":401,"message":"请登录"}')
            if "/airag/prompts/list" in url:
                return Resp(200, json.dumps({"success": True, "code": 200, "result": {"records": [{"id": "7"}]}}))
            return _prompt_resp()

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgAiragPromptReadPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert any("/airag/prompts/list" in c[1] for c in session.calls)

    def test_fixed_code_510_is_safe(self):
        def get(url, params, headers):
            if headers.get("X-Access-Token") == "jwt-token":
                return Resp(200, '{"success":false,"code":510,"message":"没有权限"}')
            return Resp(401, '{"code":401,"message":"请登录"}')

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        assert JeecgAiragPromptReadPlugin().verify(TARGET, session).status == STATUS_SAFE

    def test_no_lowpriv_is_unknown(self):
        session = Session(lambda url, params, headers: Resp(401, '{"code":401,"message":"请登录"}'))
        result = JeecgAiragPromptReadPlugin().verify(TARGET, session)
        assert result.status == STATUS_UNKNOWN
        assert result.unknown_reason == "no_lowpriv"


class TestJeecgAiragHistoryRead:
    def test_lowpriv_history_confirms_without_leaking(self):
        def get(url, params, headers):
            if headers.get("X-Access-Token") != "jwt-token":
                return Resp(401, '{"code":401,"message":"请登录"}')
            return _history_resp()

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        result = JeecgAiragHistoryReadPlugin().verify(TARGET, session)
        assert result.status == STATUS_CONFIRMED
        assert result.extra["count"] == 2
        assert "secret.mp3" not in result.evidence
        assert "生成一段客服语音" not in result.evidence

    def test_fixed_empty_history_is_safe(self):
        def get(url, params, headers):
            if headers.get("X-Access-Token") != "jwt-token":
                return Resp(401, '{"code":401,"message":"请登录"}')
            return Resp(200, json.dumps({"success": True, "code": 200, "result": []}))

        session = Session(get, lambda url, data, headers: _login_ok(), surface_account=("low", "lowpass"))
        assert JeecgAiragHistoryReadPlugin().verify(TARGET, session).status == STATUS_SAFE

    def test_no_lowpriv_is_unknown(self):
        session = Session(lambda url, params, headers: Resp(401, '{"code":401,"message":"请登录"}'))
        result = JeecgAiragHistoryReadPlugin().verify(TARGET, session)
        assert result.status == STATUS_UNKNOWN
        assert result.unknown_reason == "no_lowpriv"
