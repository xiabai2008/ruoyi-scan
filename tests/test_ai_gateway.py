# v2.6 WP-A：统一 AI 网关（重试/熔断/预算/缓存/审计/脱敏/故障注入）

import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.ai_gateway import AIGateway, GatewayConfig
from tests.fake_llm_server import FakeLLMServer


def _gateway(base_url, tmp_path, **kw):
    cfg = GatewayConfig(
        base_url=base_url,
        model="mock-model",
        api_key=kw.pop("api_key", ""),
        timeout_sec=kw.pop("timeout_sec", 2.0),
        connect_timeout_sec=kw.pop("connect_timeout_sec", 0.5),
        deadline_sec=kw.pop("deadline_sec", 8.0),
        audit_log=str(tmp_path / "ai_audit.jsonl"),
        **kw,
    )
    return AIGateway(cfg)


def _messages():
    return [{"role": "user", "content": "hello"}]


def test_success_records_usage_and_audit_without_content(tmp_path):
    with FakeLLMServer("ok") as srv:
        gw = _gateway(srv.base_url, tmp_path, api_key="sk-test-secret")
        res = gw.complete(_messages(), feature="triage", prompt_version="triage-v2.0.0")
        assert res.ok is True
        assert res.content == "OK"
        assert res.attempts == 1
        assert gw.total_usage()["calls"] == 1
        assert gw.input_tokens == 12 and gw.output_tokens == 6
        assert len(srv.requests) == 1
        assert srv.requests[0]["headers"].get("Authorization") == "Bearer sk-test-secret"
        audit_lines = (tmp_path / "ai_audit.jsonl").read_text(encoding="utf-8").strip().splitlines()
        assert len(audit_lines) == 1
        rec = json.loads(audit_lines[0])
        for key in (
            "ts",
            "task_id",
            "feature",
            "model",
            "prompt_version",
            "data_level",
            "input_tokens",
            "output_tokens",
            "latency_ms",
            "cache_hit",
            "error",
            "refusal",
            "fallback",
        ):
            assert key in rec
        raw_audit = json.dumps(rec)
        assert "sk-test-secret" not in raw_audit
        assert "hello" not in raw_audit
        assert rec["error"] == "" and rec["fallback"] is False


def test_local_without_key_sends_no_authorization(tmp_path):
    with FakeLLMServer("ok") as srv:
        gw = _gateway(srv.base_url, tmp_path, api_key="")
        res = gw.complete(_messages())
        assert res.ok
        assert "Authorization" not in srv.requests[0]["headers"]


def test_reasoning_effort_payload_is_opt_in(tmp_path):
    with FakeLLMServer("ok") as srv:
        gw = _gateway(srv.base_url, tmp_path)
        assert gw.complete(_messages()).ok
        assert "reasoning_effort" not in srv.requests[0]["json"]
        gw2 = _gateway(srv.base_url, tmp_path, reasoning_effort="none")
        assert gw2.complete(_messages()).ok
        assert srv.requests[1]["json"]["reasoning_effort"] == "none"


def test_invalid_url_fails_without_request(tmp_path):
    gw = _gateway("file:///etc/passwd", tmp_path)
    res = gw.complete(_messages())
    assert res.ok is False
    assert res.error == "invalid_config"


def test_auth_error_no_retry_and_circuit_breaker(tmp_path):
    with FakeLLMServer("auth_error") as srv:
        gw = _gateway(srv.base_url, tmp_path)
        res = gw.complete(_messages())
        assert res.ok is False and res.error == "auth_error"
        assert len(srv.requests) == 1
        res2 = gw.complete(_messages())
        assert res2.ok is False and res2.error == "auth_error"
        assert len(srv.requests) == 1  # 熔断后不再发请求
        audit = [json.loads(line) for line in (tmp_path / "ai_audit.jsonl").read_text(encoding="utf-8").splitlines()]
        assert all(row["fallback"] for row in audit)
        assert all(row["error"] == "auth_error" for row in audit)


def test_forbidden_and_model_not_found(tmp_path):
    with FakeLLMServer("forbidden") as srv:
        gw = _gateway(srv.base_url, tmp_path)
        res = gw.complete(_messages())
        assert res.error == "auth_error"
        assert len(srv.requests) == 1
    with FakeLLMServer("not_found") as srv2:
        gw2 = _gateway(srv2.base_url, tmp_path)
        res2 = gw2.complete(_messages())
        assert res2.error == "model_not_found"
        assert len(srv2.requests) == 1


def test_429_and_500_retry_then_fail(tmp_path):
    with FakeLLMServer(["rate_limited", "rate_limited", "rate_limited"]) as srv:
        gw = _gateway(srv.base_url, tmp_path, deadline_sec=5.0)
        res = gw.complete(_messages())
        assert res.ok is False
        assert res.error == "rate_limited"
        assert res.attempts == 3
        assert len(srv.requests) == 3
    with FakeLLMServer(["server_error", "server_error", "server_error"]) as srv2:
        gw2 = _gateway(srv2.base_url, tmp_path, deadline_sec=5.0)
        res2 = gw2.complete(_messages())
        assert res2.error == "server_error"
        assert res2.attempts == 3


def test_retry_then_recover(tmp_path):
    with FakeLLMServer(["server_error", "ok"]) as srv:
        gw = _gateway(srv.base_url, tmp_path, deadline_sec=5.0)
        res = gw.complete(_messages())
        assert res.ok is True
        assert res.attempts == 2
        assert len(srv.requests) == 2


def test_network_error_and_timeout(tmp_path):
    # 127.0.0.1:1 通常立即连接拒绝（network_error）；若系统防火墙丢包则归为 timeout
    gw = _gateway("http://127.0.0.1:1/v1", tmp_path, connect_timeout_sec=0.5, timeout_sec=0.5, deadline_sec=3.0)
    res = gw.complete(_messages())
    assert res.ok is False
    assert res.error in ("network_error", "timeout")
    res2 = gw.complete(_messages())
    assert res2.ok is False and res2.error in ("network_error", "timeout")

    with FakeLLMServer("timeout", timeout_sleep=1.5) as srv:
        gw2 = _gateway(srv.base_url, tmp_path, timeout_sec=0.2, deadline_sec=1.0)
        t0 = time.monotonic()
        res3 = gw2.complete(_messages())
        elapsed = time.monotonic() - t0
        assert res3.ok is False
        assert res3.error == "timeout"
        assert elapsed < 3.0


def test_refusal_invalid_json_and_empty(tmp_path):
    with FakeLLMServer("refusal") as srv:
        gw = _gateway(srv.base_url, tmp_path)
        res = gw.complete(_messages())
        assert res.ok is False and res.error == "refused" and res.refusal is True
    with FakeLLMServer("refusal") as srv2:
        gw2 = _gateway(srv2.base_url, tmp_path)
        res2 = gw2.complete(_messages(), prompt_version="p2")
        rows = [json.loads(line) for line in (tmp_path / "ai_audit.jsonl").read_text(encoding="utf-8").splitlines()]
        assert any(r["refusal"] for r in rows) and res2.refusal is True
    with FakeLLMServer("invalid_json") as srv3:
        gw3 = _gateway(srv3.base_url, tmp_path)
        res3 = gw3.complete(_messages())
        assert res3.ok is False and res3.error == "invalid_output"
    with FakeLLMServer("empty") as srv4:
        gw4 = _gateway(srv4.base_url, tmp_path)
        res4 = gw4.complete(_messages())
        assert res4.ok is True and res4.content == ""


def test_budget_max_calls_and_tokens(tmp_path):
    with FakeLLMServer("ok") as srv:
        gw = _gateway(srv.base_url, tmp_path, max_calls=1)
        assert gw.complete(_messages()).ok is True
        res = gw.complete(_messages())
        assert res.ok is False and res.error == "budget_exhausted" and res.status == "budget_exhausted"
        assert len(srv.requests) == 1
    with FakeLLMServer("ok") as srv2:
        gw2 = _gateway(srv2.base_url, tmp_path, budget_tokens=5)
        res2 = gw2.complete(_messages())
        assert res2.ok is False and res2.error == "budget_exhausted"
        assert len(srv2.requests) == 0


def test_cache_hit_zero_cost(tmp_path):
    cache_dir = tmp_path / "cache"
    with FakeLLMServer("ok") as srv:
        gw = _gateway(srv.base_url, tmp_path, cache_dir=str(cache_dir))
        res1 = gw.complete(_messages(), prompt_version="p1")
        assert res1.ok and res1.cache_hit is False
        res2 = gw.complete(_messages(), prompt_version="p1")
        assert res2.ok and res2.cache_hit is True
        assert res2.content == res1.content
        assert len(srv.requests) == 1
        # 不同 prompt_version 不命中缓存
        res3 = gw.complete(_messages(), prompt_version="p2")
        assert res3.ok and res3.cache_hit is False
        assert len(srv.requests) == 2


def test_response_format_unsupported_falls_back(tmp_path):
    # 假服务对带 response_format 的请求返回 400 的兼容行为由临时 monkeypatch 模拟
    with FakeLLMServer("ok") as srv:
        orig_next = srv.next_mode

        def next_mode():
            if (
                srv.requests
                and isinstance(srv.requests[-1]["json"], dict)
                and "response_format" in srv.requests[-1]["json"]
            ):
                return "bad_request"
            return orig_next()

        srv.next_mode = next_mode  # type: ignore[method-assign]
        gw = _gateway(srv.base_url, tmp_path)
        # bad_request 模式未实现 400 响应，改用 monkeypatch requests.post 返回 400 一次
        import requests

        calls = {"n": 0}
        real_post = requests.post

        class FakeResp:
            def __init__(self, code, payload=None):
                self.status_code = code
                self._payload = payload or {"choices": [{"message": {"content": "OK"}, "finish_reason": "stop"}]}
                self.headers = {}

            def json(self):
                return self._payload

        def fake_post(url, headers=None, json=None, timeout=None):
            calls["n"] += 1
            if calls["n"] == 1:
                return FakeResp(400)
            return real_post(url, headers=headers, json=json, timeout=timeout)

        requests.post = fake_post  # type: ignore[assignment]
        try:
            res = gw.complete(_messages(), response_format={"type": "json_object"})
        finally:
            requests.post = real_post  # type: ignore[assignment]
        assert res.ok is True
        assert calls["n"] == 2


def test_audit_records_knowledge_sources_per_call_and_clears_after(tmp_path):
    refs = [{"id": "docs:usage.md#1", "source": "docs", "title": "usage", "score": 1.5}]
    with FakeLLMServer("ok") as srv:
        gw = _gateway(srv.base_url, tmp_path)
        assert gw.complete(_messages(), feature="triage", prompt_version="triage-v2.2.0", knowledge_refs=refs).ok
        assert gw.complete(_messages(), feature="triage", prompt_version="triage-v2.2.0").ok
    rows = [json.loads(line) for line in (tmp_path / "ai_audit.jsonl").read_text(encoding="utf-8").splitlines()]
    assert rows[0]["knowledge_sources"] == refs
    assert rows[1]["knowledge_sources"] == []
    assert gw._audit_extra is None


# ── v2.9 内置 Agent：function calling 支持 ────────────────────────────────────


def test_tools_payload_and_tool_calls_parsing(tmp_path):
    tools = [
        {
            "type": "function",
            "function": {
                "name": "list_tasks",
                "description": "列出任务",
                "parameters": {"type": "object", "properties": {}, "additionalProperties": False},
            },
        }
    ]
    with FakeLLMServer("agent") as srv:
        gw = _gateway(srv.base_url, tmp_path, cache_dir=str(tmp_path / "cache"))
        res = gw.complete(
            [{"role": "user", "content": "现在有哪些扫描任务？"}],
            feature="agent",
            tools=tools,
            use_cache=False,
        )
        assert res.ok is True
        assert res.tool_calls and res.tool_calls[0]["function"]["name"] == "list_tasks"
        assert json.loads(res.tool_calls[0]["function"]["arguments"]) == {"limit": 10}
        payload = srv.requests[0]["json"]
        assert payload["tools"] == tools
        assert "tool_choice" not in payload
        # tool_calls 响应不写缓存：即使 use_cache=True 也不应命中旧内容
        gw2 = _gateway(srv.base_url, tmp_path, cache_dir=str(tmp_path / "cache"))
        res2 = gw2.complete(
            [{"role": "user", "content": "现在有哪些扫描任务？"}],
            feature="agent",
            tools=tools,
        )
        assert res2.ok is True and res2.tool_calls
        assert len(srv.requests) == 2
        assert not list((tmp_path / "cache").glob("*.json"))


def test_use_cache_false_bypasses_cache_for_plain_calls(tmp_path):
    with FakeLLMServer("ok") as srv:
        gw = _gateway(srv.base_url, tmp_path, cache_dir=str(tmp_path / "cache"))
        assert gw.complete(_messages(), use_cache=False).ok
        assert gw.complete(_messages(), use_cache=False).ok
        assert len(srv.requests) == 2
        # 默认缓存仍生效
        assert gw.complete(_messages()).ok
        assert gw.complete(_messages()).cache_hit is True


def test_normalize_tool_calls_handles_variants():
    legacy = AIGateway._normalize_tool_calls({"function_call": {"name": "probe", "arguments": {"target": "x"}}})
    assert legacy and legacy[0]["function"]["name"] == "probe"
    assert json.loads(legacy[0]["function"]["arguments"]) == {"target": "x"}

    mixed = AIGateway._normalize_tool_calls(
        {
            "tool_calls": [
                {"id": "c1", "function": {"name": "get_task", "arguments": '{"task_id": "t1"}'}},
                {"function": {"name": ""}},
                {"function": {"name": "list_tasks", "arguments": None}},
                "not-a-dict",
            ]
        }
    )
    assert [c["function"]["name"] for c in mixed] == ["get_task", "list_tasks"]
    assert mixed[1]["function"]["arguments"] == "{}"


def test_tool_choice_included_only_when_given(tmp_path):
    tools = [{"type": "function", "function": {"name": "list_tasks", "parameters": {"type": "object"}}}]
    with FakeLLMServer("agent") as srv:
        gw = _gateway(srv.base_url, tmp_path)
        gw.complete(
            [{"role": "user", "content": "现在有哪些扫描任务？"}],
            tools=tools,
            tool_choice="auto",
        )
        assert srv.requests[0]["json"]["tool_choice"] == "auto"
