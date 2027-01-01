"""WP-A 统一 AI 网关：OpenAI 兼容 /chat/completions + Anthropic Messages /v1/messages。

约束：
- 仅依赖标准库 + requests；
- 永远不把未捕获异常抛到扫描主流程，失败通过 GatewayResult 返回并记账；
- 审计只记统计与错误类型，不存 prompt/响应原文与任何凭据。

协议边界（v2.8 桌面端一键配置）
==============================
- `api_format="openai"`（默认）：`POST {base_url}/chat/completions`，`Authorization: Bearer`。
- `api_format="anthropic"`：`POST {base_url}/v1/messages`，`x-api-key` + `anthropic-version`。
  两种协议在**引擎内部**统一收敛：对外仍返回 OpenAI 形状的 tool_calls，
  内置 Agent 与其他调用方不需要感知协议差异。
- 未实现的协议（如 Ollama 原生 /api/chat）不提供，避免「选了却用不了」。
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from config.ai_providers import API_FORMAT_ANTHROPIC, API_FORMAT_OPENAI
from lib.ai_guard import detect_refusal
from lib.ai_schemas import estimate_tokens

MAX_RETRIES = 2
_BACKOFF_BASE = 0.2
# Anthropic Messages 必填 max_tokens（OpenAI 兼容侧可以不传）；调用方没给时的保守默认值
DEFAULT_ANTHROPIC_MAX_TOKENS = 4096


def _anthropic_text(content: Any) -> str:
    """把 OpenAI 形状的 content（字符串或内容块数组）压成纯文本。"""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: List[str] = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict) and str(block.get("type") or "") == "text":
                parts.append(str(block.get("text") or ""))
        return "\n".join(parts)
    return str(content)


def _append_anthropic_blocks(out: List[Dict[str, Any]], role: str, blocks: List[Dict[str, Any]]) -> None:
    """追加 Anthropic 内容块；同角色连续消息合并（Anthropic 要求角色交替）。"""
    if out and out[-1].get("role") == role:
        existing = out[-1].get("content")
        if isinstance(existing, list):
            existing.extend(blocks)
            return
    out.append({"role": role, "content": list(blocks)})


def _to_anthropic_messages(messages: List[Dict[str, Any]]) -> Tuple[str, List[Dict[str, Any]]]:
    """OpenAI 形状的 messages → (system 文本, Anthropic messages)。

    - system 消息合并进顶层 system 字段；
    - tool 结果转成 user 角色的 tool_result 块；
    - assistant 的 tool_calls 转成 tool_use 块；
    - 同角色连续消息合并（Anthropic 要求角色交替）。
    """
    system_parts: List[str] = []
    out: List[Dict[str, Any]] = []
    for msg in messages or []:
        if not isinstance(msg, dict):
            continue
        role = str(msg.get("role") or "user").strip().lower()
        if role == "system":
            text = _anthropic_text(msg.get("content"))
            if text:
                system_parts.append(text)
            continue
        if role == "tool":
            block = {
                "type": "tool_result",
                "tool_use_id": str(msg.get("tool_call_id") or ""),
                "content": _anthropic_text(msg.get("content")),
            }
            _append_anthropic_blocks(out, "user", [block])
            continue
        if role == "assistant":
            blocks: List[Dict[str, Any]] = []
            text = _anthropic_text(msg.get("content"))
            if text:
                blocks.append({"type": "text", "text": text})
            for call in msg.get("tool_calls") or []:
                if not isinstance(call, dict):
                    continue
                fn = call.get("function")
                if not isinstance(fn, dict):
                    continue
                name = str(fn.get("name") or "").strip()
                if not name:
                    continue
                args = fn.get("arguments")
                if isinstance(args, str):
                    try:
                        args = json.loads(args)
                    except ValueError:
                        args = {}
                if not isinstance(args, dict):
                    args = {}
                blocks.append(
                    {
                        "type": "tool_use",
                        "id": str(call.get("id") or ""),
                        "name": name,
                        "input": args,
                    }
                )
            if not blocks:
                blocks.append({"type": "text", "text": ""})
            _append_anthropic_blocks(out, "assistant", blocks)
            continue
        text = _anthropic_text(msg.get("content"))
        _append_anthropic_blocks(out, "user", [{"type": "text", "text": text}])
    return "\n\n".join(system_parts), out


def _to_anthropic_tools(tools: Optional[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    """OpenAI function 工具定义 → Anthropic tools（name/description/input_schema）。"""
    out: List[Dict[str, Any]] = []
    for item in tools or []:
        if not isinstance(item, dict):
            continue
        fn = item.get("function")
        if not isinstance(fn, dict):
            continue
        name = str(fn.get("name") or "").strip()
        if not name:
            continue
        schema = fn.get("parameters")
        if not isinstance(schema, dict):
            schema = {"type": "object", "properties": {}}
        out.append(
            {
                "name": name,
                "description": str(fn.get("description") or ""),
                "input_schema": schema,
            }
        )
    return out


def _to_anthropic_tool_choice(tool_choice: Any) -> Optional[Dict[str, Any]]:
    """OpenAI tool_choice → Anthropic tool_choice（只映射明确支持的形态）。"""
    if not isinstance(tool_choice, dict):
        return None
    fn = tool_choice.get("function")
    if isinstance(fn, dict):
        name = str(fn.get("name") or "").strip()
        return {"type": "tool", "name": name} if name else None
    kind = str(tool_choice.get("type") or "").strip().lower()
    if kind == "auto":
        return {"type": "auto"}
    return None


# 调用前为本次响应预留的输出预算（调用方未设 max_tokens 时的保守值）：
# 只按「已累计 + prompt 估算」判断会让剩余预算不足的调用被放行（多放一个响应）。
DEFAULT_OUTPUT_RESERVE_TOKENS = 1024


@dataclass
class GatewayConfig:
    base_url: str = ""
    model: str = ""
    api_key: str = ""
    provider: str = "openai-compatible"
    api_format: str = API_FORMAT_OPENAI
    profile: str = "local"
    data_level: str = "redacted"
    budget_tokens: int = 60000
    max_calls: int = 20
    timeout_sec: float = 60.0
    connect_timeout_sec: float = 5.0
    deadline_sec: float = 120.0
    reasoning_effort: Optional[str] = None
    cache_dir: Optional[str] = None
    audit_log: Optional[str] = None
    verbose: bool = False
    task_id: str = ""
    feature: str = ""
    temperature: float = 0.2


@dataclass
class GatewayResult:
    ok: bool
    content: str = ""
    error: str = ""
    status: str = "ready"
    refusal: bool = False
    cache_hit: bool = False
    latency_ms: int = 0
    attempts: int = 0
    http_status: Optional[int] = None
    finish_reason: str = ""
    usage: Dict[str, Any] = field(default_factory=dict)
    # v2.9 内置 Agent：OpenAI 兼容 function calling 的 tool_calls（未调用工具时为空）
    tool_calls: List[Dict[str, Any]] = field(default_factory=list)


class AIGateway:
    """统一 LLM 客户端（一次运行一个实例，跨功能共享预算与熔断状态）。"""

    def __init__(self, config: GatewayConfig):
        self.cfg = config
        self.calls = 0
        self.input_tokens = 0
        self.output_tokens = 0
        self.completed = 0
        self.consecutive_network_failures = 0
        self.breaker_reason = ""
        self._deadline_at: Optional[float] = None
        self.audit_callback: Optional[Any] = None
        # 单次调用携带的审计附加字段（如知识库检索来源），仅存活于 complete() 期间
        self._audit_extra: Optional[Dict[str, Any]] = None

    @classmethod
    def from_config(cls, ai_config: Any, *, task_id: str = "", feature: str = "") -> "AIGateway":
        opts = (
            ai_config.gateway_options(task_id=task_id, feature=feature) if hasattr(ai_config, "gateway_options") else {}
        )
        return cls(
            GatewayConfig(
                base_url=str(opts.get("base_url", "")),
                model=str(opts.get("model", "")),
                api_key=str(opts.get("api_key", "")),
                provider=str(opts.get("provider", "openai-compatible")),
                api_format=str(opts.get("api_format", API_FORMAT_OPENAI)),
                profile=str(opts.get("profile", "local")),
                data_level=str(opts.get("data_level", "redacted")),
                budget_tokens=int(opts.get("budget_tokens", 60000)),
                max_calls=int(opts.get("max_calls", 20)),
                timeout_sec=float(opts.get("timeout_sec", 60.0)),
                connect_timeout_sec=float(opts.get("connect_timeout_sec", 5.0)),
                deadline_sec=float(opts.get("deadline_sec", 120.0)),
                reasoning_effort=(str(opts["reasoning_effort"]) if opts.get("reasoning_effort") else None),
                cache_dir=opts.get("cache_dir"),
                audit_log=opts.get("audit_log"),
                verbose=bool(opts.get("verbose", False)),
                task_id=task_id,
                feature=feature,
            )
        )

    def total_usage(self) -> Dict[str, Any]:
        return {
            "calls": int(self.calls),
            "input_tokens": int(self.input_tokens),
            "output_tokens": int(self.output_tokens),
            "estimated_cost": 0.0,
        }

    def record_fallback(
        self,
        error: str,
        *,
        feature: Optional[str] = None,
        prompt_version: str = "",
        input_tokens: int = 0,
        output_tokens: int = 0,
        knowledge_refs: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        """记录一次「模型返回成功但本地校验失败」的降级（不重复计入调用数）。"""
        prev_extra = self._audit_extra
        self._audit_extra = (
            {"knowledge_sources": list(knowledge_refs or [])} if knowledge_refs is not None else prev_extra
        )
        try:
            self._audit(
                feature=feature or self.cfg.feature,
                prompt_version=prompt_version,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                latency_ms=0,
                cache_hit=False,
                error=str(error or "invalid_output"),
                refusal=str(error) == "refused",
                fallback=True,
                status="fallback",
                http_status=None,
                attempts=0,
            )
        finally:
            self._audit_extra = prev_extra

    # ── 审计 ──
    def _audit_path(self) -> Path:
        if self.cfg.audit_log:
            return Path(os.path.expanduser(self.cfg.audit_log))
        return Path("data") / "ai_audit.jsonl"

    def _audit(
        self,
        *,
        feature: str,
        prompt_version: str,
        input_tokens: int,
        output_tokens: int,
        latency_ms: int,
        cache_hit: bool,
        error: str,
        refusal: bool,
        fallback: bool,
        status: str,
        http_status: Optional[int],
        attempts: int,
    ) -> None:
        record = {
            "ts": time.time(),
            "task_id": self.cfg.task_id,
            "feature": feature or self.cfg.feature,
            "provider": self.cfg.provider,
            "profile": self.cfg.profile,
            "model": self.cfg.model,
            "prompt_version": prompt_version,
            "data_level": self.cfg.data_level,
            "input_tokens": int(input_tokens),
            "output_tokens": int(output_tokens),
            "latency_ms": int(latency_ms),
            "cache_hit": bool(cache_hit),
            "error": error,
            "refusal": bool(refusal),
            "fallback": bool(fallback),
            "status": status,
            "http_status": http_status,
            "attempts": int(attempts),
            "knowledge_sources": list((self._audit_extra or {}).get("knowledge_sources") or []),
        }
        try:
            path = self._audit_path()
            if path.parent and not path.parent.exists():
                path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError:
            pass
        if self.audit_callback is not None:
            try:
                self.audit_callback(record)
            except Exception:  # noqa: BLE001
                pass

    # ── 缓存 ──
    def _cache_key(
        self,
        messages: List[Dict[str, Any]],
        prompt_version: str,
        model: str,
        tools: Optional[List[Dict[str, Any]]] = None,
    ) -> str:
        payload: Dict[str, Any] = {
            "prompt_version": prompt_version,
            "model": model,
            "data_level": self.cfg.data_level,
            "messages": messages,
        }
        if tools is not None:
            payload["tools"] = tools
        raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)
        # errors="replace"：输入/上游若混入 surrogate（如错误的 stdin 解码），缓存键哈希也不抛 UnicodeEncodeError
        return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()

    def _cache_read(self, key: str) -> Optional[Dict[str, Any]]:
        if not self.cfg.cache_dir:
            return None
        path = Path(os.path.expanduser(self.cfg.cache_dir)) / (key + ".json")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) and isinstance(data.get("content"), str) else None

    def _cache_write(self, key: str, content: str) -> None:
        if not self.cfg.cache_dir or not content:
            return
        try:
            directory = Path(os.path.expanduser(self.cfg.cache_dir))
            directory.mkdir(parents=True, exist_ok=True)
            tmp = directory / (key + ".tmp")
            tmp.write_text(json.dumps({"content": content}, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, directory / (key + ".json"))
        except OSError:
            pass

    # ── 主调用 ──
    def complete(
        self,
        messages: List[Dict[str, Any]],
        *,
        feature: Optional[str] = None,
        prompt_version: str = "",
        response_format: Optional[Dict[str, Any]] = None,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
        deadline_sec: Optional[float] = None,
        knowledge_refs: Optional[List[Dict[str, Any]]] = None,
        tools: Optional[List[Dict[str, Any]]] = None,
        tool_choice: Optional[Any] = None,
        use_cache: bool = True,
    ) -> GatewayResult:
        feature_name = feature or self.cfg.feature
        started = time.monotonic()
        # 知识库检索来源（只记 id/source/title/score，不记正文），随本次调用写入审计
        self._audit_extra = {"knowledge_sources": list(knowledge_refs or [])}
        try:
            return self._complete_inner(
                messages,
                feature=feature_name,
                prompt_version=prompt_version,
                response_format=response_format,
                max_tokens=max_tokens,
                temperature=temperature,
                deadline_sec=deadline_sec,
                started=started,
                tools=tools,
                tool_choice=tool_choice,
                use_cache=use_cache,
            )
        except Exception as exc:  # noqa: BLE001
            # 仅记录异常类型名（不记异常消息，避免把提示词片段写进日志），便于定位内部缺陷
            logging.getLogger(__name__).debug("ai gateway internal error: %s", type(exc).__name__)
            latency = int((time.monotonic() - started) * 1000)
            self._audit(
                feature=feature_name,
                prompt_version=prompt_version,
                input_tokens=0,
                output_tokens=0,
                latency_ms=latency,
                cache_hit=False,
                error="internal_error",
                refusal=False,
                fallback=True,
                status="fallback",
                http_status=None,
                attempts=0,
            )
            return GatewayResult(ok=False, error="internal_error", status="fallback", latency_ms=latency)
        finally:
            self._audit_extra = None

    def _pre_checks(
        self,
        messages: List[Dict[str, Any]],
        *,
        feature: str,
        prompt_version: str,
        started: float,
        model: str,
        max_tokens: Optional[int] = None,
        tools: Optional[List[Dict[str, Any]]] = None,
        use_cache: bool = True,
    ) -> Tuple[Optional[GatewayResult], str, int]:
        if self.breaker_reason:
            return (
                self._fail(
                    error=self.breaker_reason,
                    feature=feature,
                    prompt_version=prompt_version,
                    started=started,
                    attempts=0,
                ),
                "",
                0,
            )
        cache_key = self._cache_key(messages, prompt_version, model, tools)
        cached = self._cache_read(cache_key) if use_cache else None
        if cached is not None:
            latency = int((time.monotonic() - started) * 1000)
            self._audit(
                feature=feature,
                prompt_version=prompt_version,
                input_tokens=0,
                output_tokens=0,
                latency_ms=latency,
                cache_hit=True,
                error="",
                refusal=False,
                fallback=False,
                status="ready",
                http_status=None,
                attempts=0,
            )
            return (
                GatewayResult(
                    ok=True,
                    content=str(cached.get("content", "")),
                    cache_hit=True,
                    latency_ms=latency,
                    attempts=0,
                    usage=self.total_usage(),
                ),
                cache_key,
                0,
            )
        prompt_est = sum(estimate_tokens(m.get("content", "")) + 4 for m in messages)
        if tools:
            prompt_est += estimate_tokens(json.dumps(tools, ensure_ascii=False, default=str))
        if self.cfg.max_calls > 0 and self.calls >= self.cfg.max_calls:
            return (
                self._fail(
                    error="budget_exhausted",
                    feature=feature,
                    prompt_version=prompt_version,
                    started=started,
                    attempts=0,
                    status="budget_exhausted",
                    input_tokens=prompt_est,
                ),
                cache_key,
                prompt_est,
            )
        output_reserve = (
            int(max_tokens) if isinstance(max_tokens, int) and max_tokens > 0 else DEFAULT_OUTPUT_RESERVE_TOKENS
        )
        if (
            self.cfg.budget_tokens > 0
            and (self.input_tokens + self.output_tokens + prompt_est + output_reserve) > self.cfg.budget_tokens
        ):
            return (
                self._fail(
                    error="budget_exhausted",
                    feature=feature,
                    prompt_version=prompt_version,
                    started=started,
                    attempts=0,
                    status="budget_exhausted",
                    input_tokens=prompt_est,
                ),
                cache_key,
                prompt_est,
            )
        return None, cache_key, prompt_est

    def _build_request(
        self,
        messages: List[Dict[str, Any]],
        response_format: Optional[Dict[str, Any]],
        max_tokens: Optional[int],
        temperature: Optional[float],
        tools: Optional[List[Dict[str, Any]]] = None,
        tool_choice: Optional[Any] = None,
    ) -> Tuple[Dict[str, Any], Dict[str, str]]:
        if self.cfg.api_format == API_FORMAT_ANTHROPIC:
            return self._build_anthropic_request(messages, response_format, max_tokens, temperature, tools, tool_choice)
        payload: Dict[str, Any] = {
            "model": self.cfg.model,
            "messages": messages,
            "temperature": self.cfg.temperature if temperature is None else temperature,
        }
        if response_format is not None:
            payload["response_format"] = response_format
        if max_tokens is not None:
            payload["max_tokens"] = int(max_tokens)
        if self.cfg.reasoning_effort:
            payload["reasoning_effort"] = str(self.cfg.reasoning_effort)
        if tools:
            payload["tools"] = tools
            if tool_choice is not None:
                payload["tool_choice"] = tool_choice
        headers = {"Content-Type": "application/json"}
        if self.cfg.api_key:
            headers["Authorization"] = "Bearer %s" % self.cfg.api_key
        return payload, headers

    def _build_anthropic_request(
        self,
        messages: List[Dict[str, Any]],
        response_format: Optional[Dict[str, Any]],
        max_tokens: Optional[int],
        temperature: Optional[float],
        tools: Optional[List[Dict[str, Any]]] = None,
        tool_choice: Optional[Any] = None,
    ) -> Tuple[Dict[str, Any], Dict[str, str]]:
        """构造 Anthropic Messages 请求体与请求头。

        与 OpenAI 兼容路径的差异：
        - system 走顶层字段；max_tokens 必填；
        - 没有 response_format 字段，json_object 模式改用系统指令近似；
        - 鉴权头同时带 x-api-key 与 Authorization（服务端忽略不认的头）。
        """
        system, anth_messages = _to_anthropic_messages(messages)
        payload: Dict[str, Any] = {
            "model": self.cfg.model,
            "messages": anth_messages,
            "max_tokens": int(max_tokens) if max_tokens else DEFAULT_ANTHROPIC_MAX_TOKENS,
        }
        if system:
            payload["system"] = system
        if temperature is not None:
            payload["temperature"] = float(temperature)
        anth_tools = _to_anthropic_tools(tools)
        if anth_tools:
            payload["tools"] = anth_tools
            choice = _to_anthropic_tool_choice(tool_choice)
            if choice:
                payload["tool_choice"] = choice
        headers = {"Content-Type": "application/json", "anthropic-version": "2023-06-01"}
        if self.cfg.api_key:
            # Anthropic 原生用 x-api-key；国内厂商的 Anthropic 兼容入口多按 Authorization: Bearer 校验。
            # 两个头都带上（服务端会忽略不认的头），同一份配置在不同厂商之间不用反复试。
            headers["x-api-key"] = self.cfg.api_key
            headers["Authorization"] = "Bearer %s" % self.cfg.api_key
        if response_format is not None and str(response_format.get("type") or "") == "json_object":
            instruction = "[输出约束] 只输出一个 JSON 对象，不要输出解释文字或 Markdown 代码块。"
            current = str(payload.get("system") or "")
            payload["system"] = ("%s\n\n%s" % (current, instruction)) if current else instruction
        return payload, headers

    def _post_once(self, url: str, headers: Dict[str, str], payload: Dict[str, Any]) -> Tuple[Any, Optional[Exception]]:
        import requests

        timeout_tuple: Tuple[float, float] = (self.cfg.connect_timeout_sec, self.cfg.timeout_sec)
        if self._deadline_at is not None:
            remaining = max(0.1, self._deadline_at - time.monotonic())
            timeout_tuple = (
                min(self.cfg.connect_timeout_sec, remaining),
                min(self.cfg.timeout_sec, remaining),
            )
        try:
            resp = requests.post(url, headers=headers, json=payload, timeout=timeout_tuple)
            return resp, None
        except Exception as exc:  # noqa: BLE001
            return None, exc

    def _classify_response(self, resp: Any, payload: Dict[str, Any], json_mode_active: bool) -> Tuple[str, str, bool]:
        """返回 (action, error, drop_json_mode)。action: success/retry/fail/drop_json。"""
        code = resp.status_code
        if code == 400 and json_mode_active:
            return "drop_json", "", True
        if code in (401, 403):
            return "fail", "auth_error", False
        if code == 404:
            return "fail", "model_not_found", False
        if code == 429:
            return "retry", "rate_limited", False
        if code >= 500:
            return "retry", "server_error", False
        if code >= 400:
            return "fail", "http_error", False
        return "success", "", False

    @staticmethod
    def _estimate_output_tokens(
        usage: Dict[str, Any],
        message: Dict[str, Any],
        content: str,
        finish_reason: str,
        max_tokens: Optional[int],
    ) -> int:
        """估算本次输出 token，覆盖思考型模型（reasoning 文本/元数据不丢）。"""
        content_est = estimate_tokens(content)
        reasoning_parts: List[str] = []
        for key in ("reasoning_content", "reasoning", "thinking"):
            value = message.get(key)
            if isinstance(value, str) and value.strip():
                reasoning_parts.append(value)
        reasoning_est = estimate_tokens("\n".join(reasoning_parts)) if reasoning_parts else 0
        raw_tool_calls = message.get("tool_calls") or message.get("function_call")
        tool_est = estimate_tokens(json.dumps(raw_tool_calls, ensure_ascii=False, default=str)) if raw_tool_calls else 0
        reasoning_meta = 0
        for key in ("reasoning_tokens", "thinking_tokens"):
            value = usage.get(key)
            if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                reasoning_meta = max(reasoning_meta, value)
        for detail_key in ("completion_tokens_details", "output_tokens_details"):
            details = usage.get(detail_key)
            if isinstance(details, dict):
                value = details.get("reasoning_tokens")
                if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                    reasoning_meta = max(reasoning_meta, value)
        reported = usage.get("completion_tokens")
        reported_out = reported if isinstance(reported, int) and not isinstance(reported, bool) and reported >= 0 else 0
        out_tok = max(
            reported_out,
            content_est,
            content_est + tool_est,
            content_est + reasoning_est,
            reasoning_meta + content_est + tool_est,
        )
        if finish_reason == "length" and isinstance(max_tokens, int) and max_tokens > 0:
            # 被 max_tokens 截断时输出至少消耗了该上限（思考型模型常见：可见内容为空但 reasoning 已耗尽）
            out_tok = max(out_tok, int(max_tokens))
        return int(out_tok)

    @staticmethod
    def _normalize_tool_calls(message: Dict[str, Any]) -> List[Dict[str, Any]]:
        """把 OpenAI 兼容响应的 tool_calls（含旧式 function_call）收敛成统一形状。"""
        out: List[Dict[str, Any]] = []
        raw_calls = message.get("tool_calls")
        if isinstance(raw_calls, list):
            for idx, call in enumerate(raw_calls):
                if not isinstance(call, dict):
                    continue
                fn = call.get("function")
                if not isinstance(fn, dict):
                    continue
                name = str(fn.get("name") or "").strip()
                if not name:
                    continue
                args = fn.get("arguments")
                if args is None:
                    arg_text = "{}"
                elif isinstance(args, str):
                    arg_text = args
                else:
                    arg_text = json.dumps(args, ensure_ascii=False, default=str)
                out.append(
                    {
                        "id": str(call.get("id") or ("call_%d" % (idx + 1))),
                        "type": "function",
                        "function": {"name": name, "arguments": arg_text},
                    }
                )
        if not out:
            legacy = message.get("function_call")
            if isinstance(legacy, dict) and str(legacy.get("name") or "").strip():
                args = legacy.get("arguments")
                arg_text = (
                    args
                    if isinstance(args, str)
                    else json.dumps(args if args is not None else {}, ensure_ascii=False, default=str)
                )
                out.append(
                    {
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": str(legacy.get("name")).strip(), "arguments": arg_text},
                    }
                )
        return out

    def _parse_success(
        self,
        resp: Any,
        prompt_est: int,
        fallback_model: str,
        max_tokens: Optional[int] = None,
    ) -> Tuple[Optional[Tuple[str, str, int, int, List[Dict[str, Any]]]], str, str]:
        try:
            data = resp.json()
        except ValueError:
            return None, "invalid_output", ""
        if not isinstance(data, dict):
            return None, "invalid_output", ""
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            return None, "invalid_output", ""
        choice = choices[0]
        message = choice.get("message")
        if not isinstance(message, dict):
            return None, "invalid_output", ""
        content_raw = message.get("content", "")
        content = "" if content_raw is None else str(content_raw)
        tool_calls = self._normalize_tool_calls(message)
        finish_reason = str(choice.get("finish_reason", "") or "")
        usage_raw = data.get("usage")
        usage: Dict[str, Any] = usage_raw if isinstance(usage_raw, dict) else {}
        in_tok = usage.get("prompt_tokens")
        if not isinstance(in_tok, int) or isinstance(in_tok, bool) or in_tok < 0:
            in_tok = prompt_est
        out_tok = self._estimate_output_tokens(usage, message, content, finish_reason, max_tokens)
        _ = fallback_model
        return (content, finish_reason, in_tok, out_tok, tool_calls), "", finish_reason

    def _resolve_endpoints(self, base_url: str) -> Tuple[str, str]:
        """返回本次请求用的 (主地址, 备用地址)。

        OpenAI 兼容只有 /chat/completions 一个地址；Anthropic 兼容可能需要备用路径。
        """
        if self.cfg.api_format == API_FORMAT_ANTHROPIC:
            return self._anthropic_endpoints(base_url)
        return base_url.rstrip("/") + "/chat/completions", ""

    def _parse_response(
        self,
        resp: Any,
        prompt_est: int,
        max_tokens: Optional[int],
    ) -> Tuple[Optional[Tuple[str, str, int, int, List[Dict[str, Any]]]], str, str]:
        """按协议解析响应（两种协议收敛成同一形状）。"""
        if self.cfg.api_format == API_FORMAT_ANTHROPIC:
            return self._parse_anthropic_success(resp, prompt_est, max_tokens)
        return self._parse_success(resp, prompt_est, self.cfg.model, max_tokens)

    def _audit_success(
        self,
        *,
        feature: str,
        prompt_version: str,
        input_tokens: int,
        output_tokens: int,
        latency_ms: int,
        http_status: Optional[int],
        attempts: int,
    ) -> None:
        """成功调用的审计记账（只记统计，不存 prompt/响应原文与凭据）。"""
        self._audit(
            feature=feature,
            prompt_version=prompt_version,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            latency_ms=latency_ms,
            cache_hit=False,
            error="",
            refusal=False,
            fallback=False,
            status="ready",
            http_status=http_status,
            attempts=attempts,
        )

    @staticmethod
    def _anthropic_endpoints(base_url: str) -> Tuple[str, str]:
        """返回 Anthropic Messages 的 (主地址, 备用地址)。

        各厂商的 Anthropic 兼容入口路径不完全一致（/v1/messages 与 /messages 都存在），
        主地址 404 时由调用方切到备用地址再试一次。
        """
        base = base_url.rstrip("/")
        if base.endswith("/v1"):
            return base + "/messages", base[:-3].rstrip("/") + "/v1/messages"
        return base + "/v1/messages", base + "/messages"

    def _parse_anthropic_success(
        self,
        resp: Any,
        prompt_est: int,
        max_tokens: Optional[int] = None,
    ) -> Tuple[Optional[Tuple[str, str, int, int, List[Dict[str, Any]]]], str, str]:
        """解析 Anthropic Messages 响应，收敛成与 OpenAI 兼容路径完全一致的形状。

        对外仍输出 OpenAI 形状的 tool_calls，内置 Agent 与其他调用方无需感知协议差异。
        """
        try:
            data = resp.json()
        except ValueError:
            return None, "invalid_output", ""
        if not isinstance(data, dict):
            return None, "invalid_output", ""
        blocks = data.get("content")
        if not isinstance(blocks, list):
            return None, "invalid_output", ""
        text_parts: List[str] = []
        tool_calls: List[Dict[str, Any]] = []
        for idx, block in enumerate(blocks):
            if not isinstance(block, dict):
                continue
            btype = str(block.get("type") or "")
            if btype == "text":
                text_parts.append(str(block.get("text") or ""))
                continue
            if btype != "tool_use":
                continue
            name = str(block.get("name") or "").strip()
            if not name:
                continue
            raw_input = block.get("input")
            args = raw_input if isinstance(raw_input, dict) else {}
            tool_calls.append(
                {
                    "id": str(block.get("id") or ("call_%d" % (idx + 1))),
                    "type": "function",
                    "function": {"name": name, "arguments": json.dumps(args, ensure_ascii=False, default=str)},
                }
            )
        content = "\n".join(text_parts)
        finish_reason = str(data.get("stop_reason") or "")
        usage_raw = data.get("usage")
        usage = usage_raw if isinstance(usage_raw, dict) else {}
        in_tok = usage.get("input_tokens")
        if not isinstance(in_tok, int) or isinstance(in_tok, bool) or in_tok < 0:
            in_tok = prompt_est
        out_tok = usage.get("output_tokens")
        if not isinstance(out_tok, int) or isinstance(out_tok, bool) or out_tok < 0:
            out_tok = max(1, len(content) // 4)
        if finish_reason == "max_tokens" and isinstance(max_tokens, int) and max_tokens > 0:
            out_tok = max(out_tok, int(max_tokens))
        return (content, finish_reason, in_tok, out_tok, tool_calls), "", finish_reason

    def _complete_inner(
        self,
        messages: List[Dict[str, Any]],
        *,
        feature: str,
        prompt_version: str,
        response_format: Optional[Dict[str, Any]],
        max_tokens: Optional[int],
        temperature: Optional[float],
        deadline_sec: Optional[float],
        started: float,
        tools: Optional[List[Dict[str, Any]]] = None,
        tool_choice: Optional[Any] = None,
        use_cache: bool = True,
    ) -> GatewayResult:
        early, cache_key, prompt_est = self._pre_checks(
            messages,
            feature=feature,
            prompt_version=prompt_version,
            started=started,
            model=self.cfg.model,
            max_tokens=max_tokens,
            tools=tools,
            use_cache=use_cache,
        )
        if early is not None:
            return early
        base_url = str(self.cfg.base_url or "").strip()
        url, alt_url = self._resolve_endpoints(base_url)
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return self._fail(
                error="invalid_config",
                feature=feature,
                prompt_version=prompt_version,
                started=started,
                attempts=0,
            )
        deadline_total = self.cfg.deadline_sec if deadline_sec is None else float(deadline_sec)
        self._deadline_at = (started + deadline_total) if deadline_total and deadline_total > 0 else None
        payload, headers = self._build_request(messages, response_format, max_tokens, temperature, tools, tool_choice)
        # Anthropic 没有 response_format 字段，不走 drop_json 回退（那条分支是 OpenAI 专属）
        json_mode_active = response_format is not None and self.cfg.api_format != API_FORMAT_ANTHROPIC
        alt_tried = False
        attempts = 0
        last_error = "network_error"
        last_http: Optional[int] = None
        last_finish = ""

        while attempts <= MAX_RETRIES:
            if self._deadline_exceeded():
                last_error = "timeout"
                break
            attempts += 1
            self.calls += 1
            resp, exc = self._post_once(url, headers, payload)
            if exc is not None:
                last_error = "timeout" if "Timeout" in type(exc).__name__ else "network_error"
                self.consecutive_network_failures += 1
                if self.consecutive_network_failures >= 2:
                    self.breaker_reason = "network_error"
                if attempts <= MAX_RETRIES and not self._deadline_exceeded():
                    self._sleep_backoff(attempts, None)
                    continue
                break
            last_http = resp.status_code
            if resp.status_code == 404 and alt_url and not alt_tried:
                # 端点路径差异（/v1/messages 与 /messages 在不同厂商都存在）：换备用地址再试一次，
                # 不计入失败重试次数，也不改变判定结果。
                alt_tried = True
                url = alt_url
                alt_url = ""
                attempts -= 1
                continue
            action, err, _drop = self._classify_response(resp, payload, json_mode_active)
            if action == "drop_json":
                json_mode_active = False
                payload.pop("response_format", None)
                attempts -= 1
                continue
            if action == "retry":
                last_error = err
                if attempts <= MAX_RETRIES and not self._deadline_exceeded():
                    retry_after = self._retry_after(resp) if err == "rate_limited" else None
                    self._sleep_backoff(attempts, retry_after)
                    continue
                break
            if action == "fail":
                last_error = err
                if err in ("auth_error", "model_not_found"):
                    self.breaker_reason = err
                break
            parsed, parse_err, last_finish = self._parse_response(resp, prompt_est, max_tokens)
            if parsed is None:
                last_error = parse_err
                break
            content, last_finish, in_tok, out_tok, tool_calls = parsed
            self.consecutive_network_failures = 0
            self.input_tokens += in_tok
            self.output_tokens += out_tok
            self.completed += 1
            if use_cache and not tool_calls:
                self._cache_write(cache_key, content)
            if detect_refusal(content, last_finish):
                return self._fail(
                    error="refused",
                    feature=feature,
                    prompt_version=prompt_version,
                    started=started,
                    attempts=attempts,
                    refusal=True,
                    input_tokens=in_tok,
                    output_tokens=out_tok,
                    http_status=resp.status_code,
                    finish_reason=last_finish,
                )
            latency = int((time.monotonic() - started) * 1000)
            self._audit_success(
                feature=feature,
                prompt_version=prompt_version,
                input_tokens=in_tok,
                output_tokens=out_tok,
                latency_ms=latency,
                http_status=resp.status_code,
                attempts=attempts,
            )
            return GatewayResult(
                ok=True,
                content=content,
                status="ready",
                latency_ms=latency,
                attempts=attempts,
                http_status=resp.status_code,
                finish_reason=last_finish,
                usage=self.total_usage(),
                tool_calls=tool_calls,
            )
        return self._fail(
            error=last_error,
            feature=feature,
            prompt_version=prompt_version,
            started=started,
            attempts=attempts,
            http_status=last_http,
            finish_reason=last_finish,
        )

    # ── 内部工具 ──
    def _deadline_exceeded(self) -> bool:
        return self._deadline_at is not None and time.monotonic() >= self._deadline_at

    def _retry_after(self, resp: Any) -> Optional[float]:
        try:
            raw = resp.headers.get("Retry-After")
        except Exception:  # noqa: BLE001
            return None
        if not raw:
            return None
        try:
            return max(0.0, min(float(raw), 5.0))
        except (TypeError, ValueError):
            return None

    def _sleep_backoff(self, attempt: int, retry_after: Optional[float]) -> None:
        delay = retry_after if retry_after is not None else _BACKOFF_BASE * (2 ** (attempt - 1))
        delay = min(delay, 2.0)
        if self._deadline_at is not None:
            remaining = self._deadline_at - time.monotonic()
            if remaining <= 0:
                return
            delay = min(delay, remaining)
        if delay > 0:
            time.sleep(delay)

    def _fail(
        self,
        *,
        error: str,
        feature: str,
        prompt_version: str,
        started: float,
        attempts: int,
        status: Optional[str] = None,
        refusal: bool = False,
        input_tokens: int = 0,
        output_tokens: int = 0,
        http_status: Optional[int] = None,
        finish_reason: str = "",
    ) -> GatewayResult:
        latency = int((time.monotonic() - started) * 1000)
        final_status = status or ("budget_exhausted" if error == "budget_exhausted" else "fallback")
        self._audit(
            feature=feature,
            prompt_version=prompt_version,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            latency_ms=latency,
            cache_hit=False,
            error=error,
            refusal=refusal,
            fallback=True,
            status=final_status,
            http_status=http_status,
            attempts=attempts,
        )
        return GatewayResult(
            ok=False,
            error=error,
            status=final_status,
            refusal=refusal,
            latency_ms=latency,
            attempts=attempts,
            http_status=http_status,
            finish_reason=finish_reason,
            usage=self.total_usage(),
        )


__all__ = ["AIGateway", "GatewayConfig", "GatewayResult", "MAX_RETRIES"]
