# v2.8 桌面端一键配置：Anthropic Messages 协议（/v1/messages）

import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.ai_gateway import AIGateway, GatewayConfig


class FakeAnthropicServer:
    """本地回环假 Anthropic Messages 服务（绝不访问外网）。"""

    def __init__(self, content_blocks: Optional[List[Dict[str, Any]]] = None, *, reject_v1: bool = False):
        self.content_blocks = content_blocks or [{"type": "text", "text": "OK"}]
        self.reject_v1 = reject_v1
        self.requests: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def port(self) -> int:
        assert self._httpd is not None
        return int(self._httpd.server_address[1])

    @property
    def base_url(self) -> str:
        return "http://127.0.0.1:%d" % self.port

    def __enter__(self) -> "FakeAnthropicServer":
        server_ref = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send(self, code: int, body: bytes) -> None:
                try:
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionError, OSError):
                    pass

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    payload = json.loads(raw.decode("utf-8")) if raw else {}
                except ValueError:
                    payload = {}
                with server_ref._lock:
                    server_ref.requests.append(
                        {
                            "path": self.path,
                            "headers": {k: v for k, v in self.headers.items()},
                            "json": payload,
                        }
                    )
                if server_ref.reject_v1 and self.path.endswith("/v1/messages"):
                    self._send(404, b'{"error":{"type":"not_found_error","message":"no such path"}}')
                    return
                body = {
                    "id": "msg_1",
                    "type": "message",
                    "role": "assistant",
                    "model": payload.get("model", "mock-model"),
                    "content": server_ref.content_blocks,
                    "stop_reason": "end_turn",
                    "usage": {"input_tokens": 11, "output_tokens": 7},
                }
                self._send(200, json.dumps(body).encode("utf-8"))

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)


def _gateway(base_url: str, tmp_path, **kw):
    cfg = GatewayConfig(
        base_url=base_url,
        model="mock-model",
        api_key=kw.pop("api_key", "sk-anthropic-secret"),
        api_format="anthropic",
        timeout_sec=kw.pop("timeout_sec", 5.0),
        connect_timeout_sec=kw.pop("connect_timeout_sec", 1.0),
        deadline_sec=kw.pop("deadline_sec", 15.0),
        audit_log=str(tmp_path / "ai_audit.jsonl"),
        **kw,
    )
    return AIGateway(cfg)


def test_anthropic_request_uses_messages_endpoint_and_headers(tmp_path):
    with FakeAnthropicServer() as srv:
        gw = _gateway(srv.base_url, tmp_path)
        res = gw.complete(
            [{"role": "user", "content": "hello"}],
            feature="triage",
            prompt_version="triage-v2.0.0",
        )
        assert res.ok is True
        assert res.content == "OK"
        assert srv.requests[0]["path"] == "/v1/messages"
        headers = srv.requests[0]["headers"]
        assert headers.get("x-api-key") == "sk-anthropic-secret"
        assert headers.get("anthropic-version") == "2023-06-01"
        assert headers.get("Authorization") == "Bearer sk-anthropic-secret"
        assert gw.input_tokens == 11 and gw.output_tokens == 7


def test_anthropic_request_converts_system_tools_and_max_tokens(tmp_path):
    with FakeAnthropicServer() as srv:
        gw = _gateway(srv.base_url, tmp_path)
        res = gw.complete(
            [
                {"role": "system", "content": "你是助手"},
                {"role": "user", "content": "hi"},
            ],
            feature="triage",
            prompt_version="triage-v2.0.0",
            tools=[
                {
                    "type": "function",
                    "function": {
                        "name": "list_tasks",
                        "description": "列任务",
                        "parameters": {"type": "object", "properties": {"limit": {"type": "integer"}}},
                    },
                }
            ],
            tool_choice={"type": "function", "function": {"name": "list_tasks"}},
        )
        assert res.ok is True
        payload = srv.requests[0]["json"]
        assert payload["system"] == "你是助手"
        assert payload["max_tokens"] > 0
        assert payload["messages"] == [{"role": "user", "content": [{"type": "text", "text": "hi"}]}]
        assert payload["tools"][0]["name"] == "list_tasks"
        assert payload["tools"][0]["input_schema"]["type"] == "object"
        assert payload["tool_choice"] == {"type": "tool", "name": "list_tasks"}
        # Anthropic 没有 response_format 字段
        assert "response_format" not in payload


def test_anthropic_json_mode_becomes_system_instruction(tmp_path):
    with FakeAnthropicServer() as srv:
        gw = _gateway(srv.base_url, tmp_path)
        res = gw.complete(
            [{"role": "user", "content": "给 JSON"}],
            feature="triage",
            prompt_version="triage-v2.0.0",
            response_format={"type": "json_object"},
        )
        assert res.ok is True
        payload = srv.requests[0]["json"]
        assert "JSON" in str(payload.get("system") or "")
        assert "response_format" not in payload


def test_anthropic_tool_use_is_normalized_to_openai_shape(tmp_path):
    blocks = [
        {"type": "text", "text": "我先查一下"},
        {"type": "tool_use", "id": "toolu_1", "name": "list_tasks", "input": {"limit": 3}},
    ]
    with FakeAnthropicServer(blocks) as srv:
        gw = _gateway(srv.base_url, tmp_path)
        res = gw.complete(
            [{"role": "user", "content": "列任务"}],
            feature="agent",
            prompt_version="agent-v1.3.0",
            tools=[{"type": "function", "function": {"name": "list_tasks", "parameters": {}}}],
        )
        assert res.ok is True
        assert res.content == "我先查一下"
        assert len(res.tool_calls) == 1
        call = res.tool_calls[0]
        assert call["id"] == "toolu_1"
        assert call["type"] == "function"
        assert call["function"]["name"] == "list_tasks"
        assert json.loads(call["function"]["arguments"]) == {"limit": 3}


def test_anthropic_tool_result_round_trip_is_converted(tmp_path):
    blocks = [{"type": "text", "text": "done"}]
    with FakeAnthropicServer(blocks) as srv:
        gw = _gateway(srv.base_url, tmp_path)
        res = gw.complete(
            [
                {"role": "user", "content": "列任务"},
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {"name": "list_tasks", "arguments": '{"limit": 3}'},
                        }
                    ],
                },
                {"role": "tool", "tool_call_id": "call_1", "content": "任务列表"},
            ],
            feature="agent",
            prompt_version="agent-v1.3.0",
        )
        assert res.ok is True
        messages = srv.requests[0]["json"]["messages"]
        assistant = [m for m in messages if m["role"] == "assistant"][0]
        assert assistant["content"][0]["type"] == "tool_use"
        assert assistant["content"][0]["name"] == "list_tasks"
        assert assistant["content"][0]["input"] == {"limit": 3}
        user_blocks = [m for m in messages if m["role"] == "user"][-1]["content"]
        assert user_blocks[0]["type"] == "tool_result"
        assert user_blocks[0]["tool_use_id"] == "call_1"


def test_anthropic_falls_back_to_alternate_messages_path(tmp_path):
    with FakeAnthropicServer(reject_v1=True) as srv:
        gw = _gateway(srv.base_url, tmp_path)
        res = gw.complete(
            [{"role": "user", "content": "hello"}],
            feature="triage",
            prompt_version="triage-v2.0.0",
        )
        assert res.ok is True
        assert res.content == "OK"
        paths = [r["path"] for r in srv.requests]
        assert paths == ["/v1/messages", "/messages"]
