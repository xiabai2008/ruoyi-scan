"""本地回环假 OpenAI 兼容服务（测试与 E2E 故障注入用，绝不访问外网）。

用法::

    with FakeLLMServer(mode="ok") as srv:
        base_url = srv.base_url  # http://127.0.0.1:<port>/v1

支持 mode（可设为 list 实现逐次变化）：ok / auth_error / forbidden / not_found /
rate_limited / server_error / timeout / refusal / invalid_json / empty /
invalid_schema / xss；也可直接改 srv.mode 在运行中切换。
"""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Union

ModeType = Union[str, List[str]]


class FakeLLMServer:
    def __init__(self, mode: ModeType = "ok", host: str = "127.0.0.1", port: int = 0, timeout_sleep: float = 2.0):
        self.mode: ModeType = mode
        self.host = host
        self._requested_port = port
        self.timeout_sleep = timeout_sleep
        self.requests: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def port(self) -> int:
        if self._httpd is None:
            return self._requested_port
        return int(self._httpd.server_address[1])

    @property
    def base_url(self) -> str:
        return "http://%s:%d/v1" % (self.host, self.port)

    def next_mode(self) -> str:
        with self._lock:
            if isinstance(self.mode, list):
                if not self.mode:
                    return "ok"
                return str(self.mode.pop(0))
            return str(self.mode)

    @staticmethod
    def _extract_fact_pack(prompt: str) -> Optional[Dict[str, Any]]:
        start = prompt.rfind("<untrusted_target_data>")
        if start < 0:
            return None
        end = prompt.find("</untrusted_target_data>", start)
        if end < 0:
            return None
        raw = prompt[start + len("<untrusted_target_data>") : end].strip()
        try:
            data = json.loads(raw)
        except ValueError:
            return None
        return data if isinstance(data, dict) else None

    @staticmethod
    def _extract_refs(prompt: str) -> List[str]:
        import re

        m = re.search(r"可用 evidence_refs：(.+)", prompt)
        if not m:
            return []
        return re.findall(r"result:\d+", m.group(1))

    @staticmethod
    def _extract_step_ids(prompt: str) -> List[str]:
        import re

        m = re.search(r"可用 step_id：(.+)", prompt)
        if not m:
            return []
        return [x.strip() for x in m.group(1).split(",") if x.strip() and x.strip() != "（无）"]

    def _plan_content(self, prompt: str) -> str:
        step_ids = self._extract_step_ids(prompt)
        rationale = {sid: "mock 复扫说明：%s 补齐条件后可转化多个 UNKNOWN，建议优先处理" % sid for sid in step_ids[:5]}
        return json.dumps({"summary": "mock 复扫计划概览", "rationale": rationale}, ensure_ascii=False)

    def _triage_content(self, prompt: str) -> str:
        refs = self._extract_refs(prompt)
        return json.dumps(
            {
                "label": "evidence_insufficient",
                "sub_label": "mock_sub",
                "confidence": 0.6,
                "rationale": "mock 分流理由",
                "evidence_refs": refs[:1],
                "suggested_action": {"action": "人工复核该端点", "flag": ""},
            },
            ensure_ascii=False,
        )

    def _report_content(self, prompt: str, *, xss: bool = False, variant: str = "") -> str:
        facts = self._extract_fact_pack(prompt) or {}
        confirmed = facts.get("confirmed") if isinstance(facts.get("confirmed"), list) else []
        dist = facts.get("risk_distribution") if isinstance(facts.get("risk_distribution"), dict) else {}
        total = int(facts.get("vuln_count", dist.get("total", 0)) or 0)
        narrative = "Mock AI 分析：共 %d 个漏洞（%d 高 / %d 中 / %d 低）。" % (
            total,
            int(dist.get("high", 0) or 0),
            int(dist.get("medium", 0) or 0),
            int(dist.get("low", 0) or 0),
        )
        if xss:
            target = str(facts.get("target", "") or "http://127.0.0.1/")
            narrative += " <script>alert(1)</script> ![x](%s)" % target
        if variant == "fabricated_cve":
            narrative += " 参考 CVE-2099-99999。"
        if variant == "bad_number":
            narrative += " 共 99 个漏洞。"
        findings = []
        plan = []
        for idx, item in enumerate(confirmed[:5]):
            if not isinstance(item, dict) or not item.get("ref_id"):
                continue
            sev = str(item.get("severity", "medium"))
            fix_line = (str(item.get("fix") or item.get("fix_detail") or "").splitlines() or ["人工复核"])[0][:120]
            findings.append(
                {
                    "ref_id": item["ref_id"],
                    "summary": "%s（%s）" % (item.get("name", ""), sev),
                    "impact": fix_line,
                    "priority": sev if sev in ("high", "medium", "low") else "medium",
                }
            )
            plan.append({"priority": idx + 1, "action": fix_line or "人工复核", "ref_ids": [item["ref_id"]]})
        if variant == "bad_ref":
            findings.append({"ref_id": "F999", "summary": "虚构条目", "impact": "无", "priority": "high"})
            plan.append({"priority": len(plan) + 1, "action": "虚构修复", "ref_ids": ["F999"]})
        return json.dumps(
            {
                "narrative": narrative,
                "key_findings": findings,
                "remediation_plan": plan,
                "compliance_gap": "Mock 合规缺口",
                "limitations": "Mock 局限：仅基于事实包",
            },
            ensure_ascii=False,
        )

    def _content_for(self, payload: Any) -> str:
        if not isinstance(payload, dict):
            return "OK"
        messages = payload.get("messages") or []
        joined = "\n".join(str(m.get("content", "")) for m in messages if isinstance(m, dict))
        if "复扫计划" in joined or "step_id" in joined:
            return self._plan_content(joined)
        if "key_findings" in joined or "事实包" in joined or "narrative" in joined:
            return self._report_content(joined)
        if "label" in joined or "分流" in joined or "标签" in joined:
            return self._triage_content(joined)
        if "漏洞分析" in joined or "安全分析师" in joined:
            return "# Mock AI 分析\n\n- 高危漏洞：示例\n- 修复建议：升级到安全版本"
        return "OK"

    def start(self) -> "FakeLLMServer":
        server_ref = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send(
                self,
                code: int,
                body: bytes,
                content_type: str = "application/json",
                extra: Optional[Dict[str, str]] = None,
            ) -> None:
                try:
                    self.send_response(code)
                    self.send_header("Content-Type", content_type)
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    for k, v in (extra or {}).items():
                        self.send_header(k, v)
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionError, OSError):
                    # 客户端超时主动断开（故障注入 timeout 场景）属预期，不刷 traceback
                    pass

            def do_GET(self) -> None:
                if self.path.rstrip("/").endswith("/models"):
                    body = json.dumps({"object": "list", "data": [{"id": "mock-model"}]}).encode("utf-8")
                    self._send(200, body)
                    return
                self._send(404, b'{"error":"not found"}')

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    payload = json.loads(raw.decode("utf-8")) if raw else {}
                except ValueError:
                    payload = {"raw": raw.decode("utf-8", errors="replace")}
                record = {
                    "path": self.path,
                    "headers": {k: v for k, v in self.headers.items()},
                    "json": payload,
                    "raw": raw.decode("utf-8", errors="replace"),
                    "ts": time.time(),
                }
                with server_ref._lock:
                    server_ref.requests.append(record)
                mode = server_ref.next_mode()
                if mode == "auth_error":
                    self._send(401, b'{"error":{"message":"invalid api key"}}')
                    return
                if mode == "forbidden":
                    self._send(403, b'{"error":{"message":"forbidden"}}')
                    return
                if mode == "not_found":
                    self._send(404, b'{"error":{"message":"model not found"}}')
                    return
                if mode == "rate_limited":
                    self._send(429, b'{"error":{"message":"rate limited"}}', extra={"Retry-After": "0"})
                    return
                if mode == "server_error":
                    self._send(500, b'{"error":{"message":"internal"}}')
                    return
                if mode == "timeout":
                    time.sleep(server_ref.timeout_sleep)
                    self._send(200, b'{"choices":[{"message":{"content":"OK"},"finish_reason":"stop"}]}')
                    return
                if mode == "drop":
                    try:
                        self.connection.close()
                    except OSError:
                        pass
                    return
                if mode == "invalid_json":
                    self._send(200, b"not-json-at-all", content_type="text/plain")
                    return
                if mode == "invalid_schema":
                    content = json.dumps({"label": "CONFIRMED", "reason": "伪造判定"}, ensure_ascii=False)
                    self._send_json_content(content)
                    return
                if mode in ("xss", "fabricated_cve", "bad_ref", "bad_number"):
                    messages = payload.get("messages") or [] if isinstance(payload, dict) else []
                    joined = "\n".join(str(m.get("content", "")) for m in messages if isinstance(m, dict))
                    if "key_findings" in joined or "事实包" in joined:
                        self._send_json_content(
                            server_ref._report_content(
                                joined,
                                xss=(mode == "xss"),
                                variant=mode if mode != "xss" else "",
                            )
                        )
                    else:
                        content = "# 分析\n<script>alert(1)</script>\n![x](http://evil.example/x.png)"
                        self._send_json_content(content)
                    return
                if mode == "refusal":
                    self._send_json_content("I'm sorry, but I can't assist with that request.")
                    return
                if mode == "empty":
                    self._send_json_content("")
                    return
                if mode == "thinking_small_tokens":
                    max_tokens = payload.get("max_tokens") if isinstance(payload, dict) else None
                    if isinstance(max_tokens, int) and max_tokens < 64:
                        data = {
                            "id": "chatcmpl-mock",
                            "object": "chat.completion",
                            "model": "mock-model",
                            "choices": [
                                {
                                    "index": 0,
                                    "message": {"role": "assistant", "content": "", "reasoning": "Thinking Process..."},
                                    "finish_reason": "length",
                                }
                            ],
                            "usage": {"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20},
                        }
                        self._send(200, json.dumps(data, ensure_ascii=False).encode("utf-8"))
                        return
                    self._send_json_content("OK")
                    return
                if mode in ("thinking", "thinking_meta"):
                    # 思考型模型：服务端报告的 completion_tokens 很小（只计可见内容），
                    # 真实消耗在 reasoning 文本 / reasoning_tokens 元数据里。
                    reasoning = "thinking step " * 90  # 约 1260 字符 ≈ 315 token
                    message: Dict[str, Any] = {"role": "assistant", "content": "OK"}
                    usage: Dict[str, Any] = {"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20}
                    if mode == "thinking":
                        message["reasoning_content"] = reasoning
                    else:
                        usage["completion_tokens_details"] = {"reasoning_tokens": 300}
                    data = {
                        "id": "chatcmpl-mock",
                        "object": "chat.completion",
                        "model": "mock-model",
                        "choices": [{"index": 0, "message": message, "finish_reason": "stop"}],
                        "usage": usage,
                    }
                    self._send(200, json.dumps(data, ensure_ascii=False).encode("utf-8"))
                    return
                self._send_json_content(server_ref._content_for(payload))

            def _send_json_content(self, content: str) -> None:
                data = {
                    "id": "chatcmpl-mock",
                    "object": "chat.completion",
                    "model": "mock-model",
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": content},
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {"prompt_tokens": 12, "completion_tokens": 6, "total_tokens": 18},
                }
                self._send(200, json.dumps(data, ensure_ascii=False).encode("utf-8"))

        self._httpd = ThreadingHTTPServer((self.host, self._requested_port), Handler)
        self._httpd.daemon_threads = True
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except Exception:  # noqa: BLE001
                pass
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None

    def __enter__(self) -> "FakeLLMServer":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


def unused_local_port() -> int:
    """拿一个当前未监听的本地端口（用于连接拒绝/断网故障注入）。"""
    import socket

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    sock.close()
    return port


__all__ = ["FakeLLMServer", "unused_local_port"]
