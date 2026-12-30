"""v2.9 内置 Agent 对话运行时（枚依助手）。

职责
====
- 直接复用 `lib/mcp_tools.py` 作为唯一工具层（与 MCP 共用同一套边界与判定来源）；
- 会话态只在内存（不落盘 prompt / 回复原文），重启即清空；
- 通过网关做 OpenAI 兼容 function calling 循环（只读工具），失败如实说明、不编造；
- 发起扫描走确定性闸门：Agent 已启用 → 目标命中白名单 → 输出授权提醒 → 用户确认 →
  调用 submit_scan；任一不满足就如实说明并停止，不替代用户操作、不绕过；
- 零配置边界：AI 未启用/未配置时不 import 任何 `lib.ai_*`、不发请求、不产生输出。
"""

from __future__ import annotations

import hmac
import json
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from lib import mcp_tools
from lib.agent_gate import AgentAiGate, peek_agent_ai_status, status_hint
from lib.agent_guard import (
    AUTHORIZATION_NOTICE,
    detect_scan_intent,
    extract_scan_mode,
    extract_scan_targets,
    is_explicit_greeting,
    looks_like_data_question,
    looks_like_safe_claim,
    mentions_unknown,
    payload_has_unknown,
    strip_authorization_notice,
    verify_reply_claims,
)

MAX_MESSAGE_CHARS = 4000
MAX_TOOL_CONTENT_CHARS = 12000
MAX_TOOL_STEPS = 6
MAX_SESSIONS = 64
SESSION_TTL_SEC = 3600.0
PENDING_TTL_SEC = 300.0
MAX_HISTORY = 12
# 每轮发给模型的工具声明 token 上限（粗估：JSON UTF-8 字节数 / 4）；
# 按轮裁剪后单轮子集应远低于整张只读工具表。
MAX_TURN_TOOL_DECLARATION_TOKENS = 2000


@dataclass
class AgentSession:
    """一次对话会话（只在内存；不存数据库、不写文件）。"""

    session_id: str
    history: List[Dict[str, str]] = field(default_factory=list)
    pending: Optional[Dict[str, Any]] = None
    created_at: float = 0.0
    updated_at: float = 0.0


def _tool_definition(spec: mcp_tools.ToolSpec) -> Dict[str, Any]:
    """ToolSpec → OpenAI 兼容 function 工具声明。"""
    return {
        "type": "function",
        "function": {
            "name": spec.name,
            "description": spec.description,
            "parameters": spec.input_schema,
        },
    }


# ── 按轮只读工具子集选择 ────────────────────────────────────────────────────
# 裁剪只是优化而不是门槛：只选择白名单里的只读工具（submit_scan 永不进入）；
# 只有「明确寒暄且会话无历史」才允许空工具集，任何未明确匹配的问法或带历史追问
# 一律回退到全部只读工具（全部只读声明约 1107 tokens，仍远低于 MCP 整表 3470）。
_TURN_TOOL_PATTERNS: Tuple[Tuple[str, Tuple[re.Pattern[str], ...]], ...] = (
    ("list_plugins", (re.compile(r"插件|\bplugins?\b", re.I),)),
    ("get_capabilities", (re.compile(r"能力分级|能力清单|能力级别|capabilit", re.I),)),
    (
        "list_reports",
        (
            re.compile(
                r"(?:哪些|所有|全部|列出|可读|历史|最近|最新|上次|上一次|已有|几个|多少个|多少份|多少).{0,10}报告"
            ),
            re.compile(r"报告\s*(?:列表|清单|总览)"),
            re.compile(r"报告.{0,10}(?:有哪些|有什么|列表|清单|总览|几个|多少个|多少份)"),
        ),
    ),
    (
        "list_tasks",
        (
            re.compile(
                r"(?:哪些|所有|全部|列出|最近|最新|上次|上一次|历史|现在|当前|目前|已有|有几个|多少个|多少条|我的)"
                r".{0,10}(?:扫描)?任务"
            ),
            re.compile(r"(?:扫描)?任务\s*(?:列表|清单|总览|概况)"),
            re.compile(r"(?:扫描)?任务\s*(?:有多少|共多少|几个)"),
        ),
    ),
    ("plan_rescan", (re.compile(r"复扫|重新扫描.{0,6}计划|再扫.{0,6}计划|计划|rescan", re.I),)),
    ("get_ai_analysis", (re.compile(r"ai\s*(?:分析|说明|侧车)|ai\s*analysis|分析说明|侧车", re.I),)),
    ("get_report", (re.compile(r"结论|修复|建议|解释|总结|风险|报告|漏洞详情"),)),
    (
        "get_results",
        (
            re.compile(
                r"结果|明细|条目|待定|未知项|unknown|命中|confirmed|安全项|多少条|各多少|分布|漏洞列|results?", re.I
            ),
        ),
    ),
    ("get_task", (re.compile(r"状态|进度|概况|摘要|详情|任务情况|完成(?:了)?吗|跑完"),)),
    ("fingerprint", (re.compile(r"指纹|fingerprint|\bcms\b|\bwaf\b", re.I),)),
    (
        "probe",
        (re.compile(r"可达|预检|能不能访问|能否访问|能访问吗|可访问吗|可以访问吗|能连上|连通|访问性|\bprobe\b", re.I),),
    ),
)
_REPORT_CONTENT_HINT = re.compile(
    r"讲了什么|说了什么|写了什么|内容|详情|结论|修复|建议|解释|总结|风险|漏洞详情|原文|指出|发现|摘要|分析"
)
_REPORT_LIST_ONLY = re.compile(
    r"(?:哪些|列出|列表|清单|总览|可读|多少|几个|多少份|所有|全部|历史).{0,10}报告"
    r"|报告.{0,10}(?:有哪些|有什么|列表|清单|总览|几个|多少个|多少份)"
)
_LATEST_SCAN_RE = re.compile(r"(?:最近|最新|上次|上一次|刚才|刚刚|我的).{0,12}(?:扫描|任务|结果|计划|复扫|方案)")
_EXPLICIT_TASK_ID_RE = re.compile(
    r"(?:task_id\s*[=:：]?\s*[`\"'“”]?[A-Za-z0-9][A-Za-z0-9_.\-]*"
    r"|任务\s*[=:：]?\s*[`\"'“”]?[A-Za-z0-9][A-Za-z0-9_.\-]*)",
    re.I,
)


def select_readonly_tools(
    message: str,
    specs: List[mcp_tools.ToolSpec],
    *,
    has_history: bool = False,
) -> List[mcp_tools.ToolSpec]:
    """按用户本轮问题裁剪只读工具子集（按 TOOL_SPECS 原顺序返回）。

    只有明确的整句寒暄且会话无历史时返回空；其余未匹配问法、带历史追问和无法
    判定的意图都回退到全部只读工具，避免把工具裁剪变成能力门槛。
    """
    readonly = [spec for spec in specs if spec.read_only]
    text = str(message or "").strip()
    if not text:
        return []
    if is_explicit_greeting(text) and not has_history:
        return []
    selected: Set[str] = set()
    for name, patterns in _TURN_TOOL_PATTERNS:
        if any(pattern.search(text) for pattern in patterns):
            selected.add(name)
    # 「探测」是集合词：可达性预检与指纹探测都可能需要，一起给出。
    if "探测" in text:
        selected.update({"probe", "fingerprint"})
    # 报告列表查询不夹带单份报告结论；报告内容类（讲了什么 / 最近那份报告）两者都要。
    if "list_reports" in selected and _REPORT_LIST_ONLY.search(text) and not _REPORT_CONTENT_HINT.search(text):
        selected.discard("get_report")
    # 解释结论/修复建议要能看到明细里的修复字段，同轮暴露 get_report + get_results。
    if "get_report" in selected:
        selected.add("get_results")
    # 统计/计数类问题同时需要任务摘要计数与结果明细。
    if "get_results" in selected and re.search(r"多少|总数|数量|一共|各多少|几个", text):
        selected.add("get_task")
    # 没有给出 task_id 的「最近 / 最新 / 上次 / 我的扫描」类问法先给 list_tasks。
    if _LATEST_SCAN_RE.search(text) and not _EXPLICIT_TASK_ID_RE.search(text):
        selected.add("list_tasks")
    if not selected:
        return readonly
    return [spec for spec in readonly if spec.name in selected]


def _parse_tool_args(raw: Any) -> Tuple[Optional[Dict[str, Any]], str]:
    if raw is None or raw == "":
        return {}, ""
    if isinstance(raw, dict):
        return raw, ""
    if not isinstance(raw, str):
        return None, "工具参数必须是 JSON 对象。"
    try:
        parsed = json.loads(raw)
    except ValueError:
        return None, "工具参数不是合法 JSON。"
    if not isinstance(parsed, dict):
        return None, "工具参数必须是 JSON 对象。"
    return parsed, ""


def _sanitize_result(result: Any) -> Any:
    """复用 ai_guard 的脱敏（仅在 AI 已就绪的调用路径里懒加载）。"""
    try:
        from lib import ai_guard

        return ai_guard.redact_payload(result, limit=500)
    except Exception:  # noqa: BLE001 - 脱敏失败不得拖垮工具结果返回
        return result


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + "\n...[已截断]"


# ── 不可信工具数据边界标记（仅做加法：内容语义不变，只标明来源与边界）──────────
UNTRUSTED_TOOL_DATA_BEGIN = "UNTRUSTED_TOOL_DATA_BEGIN"
UNTRUSTED_TOOL_DATA_END = "UNTRUSTED_TOOL_DATA_END"
_MARKER_VALUE_RE = re.compile(r"[^A-Za-z0-9_.:-]")


def _marker_value(value: Any, limit: int = 96) -> str:
    text = str(value if value is not None else "").strip()
    return _MARKER_VALUE_RE.sub("_", text)[:limit]


def wrap_untrusted_tool_content(
    tool_name: str,
    arguments: Any,
    content_text: str,
    *,
    fallback_task_id: str = "",
) -> str:
    """给成功的工具返回结果包上不可信数据标记（工具名 / task_id + 起止边界）。"""
    safe_name = _marker_value(tool_name, 64) or "unknown"
    task_id = ""
    if isinstance(arguments, dict):
        task_id = _marker_value(arguments.get("task_id") or "", 96)
    if not task_id:
        task_id = _marker_value(fallback_task_id, 96)
    header = "%s tool=%s" % (UNTRUSTED_TOOL_DATA_BEGIN, safe_name)
    if task_id:
        header += " task_id=" + task_id
    body = str(content_text or "")
    # 防止工具数据内伪造边界标记逃逸出不可信数据区块。
    body = body.replace(UNTRUSTED_TOOL_DATA_BEGIN, UNTRUSTED_TOOL_DATA_BEGIN + "_ESCAPED")
    body = body.replace(UNTRUSTED_TOOL_DATA_END, UNTRUSTED_TOOL_DATA_END + "_ESCAPED")
    return header + "\n" + body + "\n" + UNTRUSTED_TOOL_DATA_END


def unwrap_untrusted_tool_content(content: str) -> Tuple[Dict[str, str], str]:
    """解析不可信数据标记，返回 (header 字段, 正文)；未包裹或边界异常抛 ValueError。"""
    raw = str(content or "")
    first, sep, rest = raw.partition("\n")
    if not sep or not first.startswith(UNTRUSTED_TOOL_DATA_BEGIN + " "):
        raise ValueError("工具消息缺少不可信数据起始标记")
    body, sep2, tail = rest.rpartition("\n")
    if not sep2 or tail != UNTRUSTED_TOOL_DATA_END:
        raise ValueError("工具消息缺少不可信数据结束标记")
    fields: Dict[str, str] = {}
    for part in first[len(UNTRUSTED_TOOL_DATA_BEGIN) + 1 :].split():
        key, _, value = part.partition("=")
        if key:
            fields[key] = value
    return fields, body


def _summarize_tool_result(name: str, result: Any) -> str:
    """给 UI/记录用的短摘要（全部来自工具结果，不做额外推断）。"""
    if not isinstance(result, dict):
        return _truncate(str(result), 180)
    if name == "list_tasks":
        return "返回 %s 个任务" % result.get("count", 0)
    if name == "list_reports":
        return "返回 %s 个可读报告" % result.get("count", 0)
    if name == "list_plugins":
        return "插件 %s 个（%s 个包）" % (result.get("count", 0), len(result.get("packages") or []))
    if name == "get_capabilities":
        return "能力分级 %s 项" % result.get("count", 0)
    if name == "get_task":
        task = result.get("task") if isinstance(result.get("task"), dict) else {}
        return "任务 %s 状态 %s（命中 %s / 安全 %s / 待定 %s）" % (
            task.get("task_id", ""),
            task.get("status", ""),
            task.get("confirmed_count", 0),
            task.get("safe_count", 0),
            task.get("unknown_count", 0),
        )
    if name == "get_results":
        return "共 %s 条结果，返回 %s 条" % (result.get("total", 0), result.get("returned", 0))
    if name == "get_report":
        report = result.get("report") if isinstance(result.get("report"), dict) else {}
        return "报告结论：命中 %s 个（风险分布 %s）" % (
            report.get("vuln_count", 0),
            json.dumps(report.get("risk_distribution") or {}, ensure_ascii=False),
        )
    if name == "get_ai_analysis":
        return "AI 说明状态：%s" % result.get("status", "disabled")
    if name == "plan_rescan":
        plan = result.get("plan") if isinstance(result.get("plan"), dict) else {}
        steps = plan.get("steps") if isinstance(plan.get("steps"), list) else []
        return "复扫计划 %s 步" % len(steps)
    if name == "fingerprint":
        return "CMS=%s WAF=%s" % (result.get("cms", ""), result.get("waf", ""))
    if name == "probe":
        return "可达性：%s（%s %s）" % (
            "可达" if result.get("ok") else "不可达",
            result.get("stage", ""),
            result.get("reason", ""),
        )
    if name == "submit_scan":
        return "已提交扫描任务 %s" % result.get("task_id", "")
    return _truncate(json.dumps(result, ensure_ascii=False, default=str), 180)


def _pick_items(rows: Any, limit: int = 10) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(rows, list):
        return out
    for row in rows[:limit]:
        if not isinstance(row, dict):
            continue
        out.append(
            {
                "name": str(row.get("name", "") or ""),
                "status": str(row.get("status", "") or ""),
                "severity": str(row.get("severity", "") or ""),
                "url": str(row.get("url", "") or ""),
                "unknown_reason": str(row.get("unknown_reason", "") or ""),
            }
        )
    return out


def _evidence_refs(name: str, args: Dict[str, Any], result: Any) -> List[Dict[str, Any]]:
    """把一次成功的工具调用收敛成可展示/可引用的证据条目。"""
    if not isinstance(result, dict):
        return []
    task_id = str(args.get("task_id") or result.get("task_id") or "")
    if not task_id and isinstance(result.get("task"), dict):
        task_id = str(result["task"].get("task_id") or "")
    base: Dict[str, Any] = {"tool": name}
    if task_id:
        base["task_id"] = task_id
    if name == "get_results":
        base["items"] = _pick_items(result.get("results"))
    elif name == "get_report":
        base["items"] = _pick_items(result.get("findings"))
        report = result.get("report") if isinstance(result.get("report"), dict) else {}
        base["vuln_count"] = report.get("vuln_count", 0)
    elif name == "get_task" and isinstance(result.get("task"), dict):
        task = result["task"]
        base["status"] = str(task.get("status", "") or "")
        base["unknown_count"] = task.get("unknown_count", 0)
        base["confirmed_count"] = task.get("confirmed_count", 0)
    elif name == "plan_rescan":
        plan = result.get("plan") if isinstance(result.get("plan"), dict) else {}
        steps = plan.get("steps") if isinstance(plan.get("steps"), list) else []
        base["steps"] = [
            {
                "step_id": str(step.get("step_id", "") or ""),
                "priority": step.get("priority"),
                "action": str(step.get("action", "") or ""),
                "expected_gain": step.get("expected_gain"),
                "plugins": list(step.get("plugins") or []),
            }
            for step in steps[:10]
            if isinstance(step, dict)
        ]
    elif name == "list_tasks":
        base["tasks"] = [
            {"task_id": str(row.get("task_id", "") or ""), "status": str(row.get("status", "") or "")}
            for row in (result.get("tasks") or [])[:10]
            if isinstance(row, dict)
        ]
    elif name == "list_reports":
        base["reports"] = [
            {"task_id": str(row.get("task_id", "") or ""), "finding_count": row.get("finding_count", 0)}
            for row in (result.get("reports") or [])[:10]
            if isinstance(row, dict)
        ]
    elif name == "get_ai_analysis":
        base["status"] = str(result.get("status", "") or "")
        base["model"] = str(result.get("model", "") or "")
    elif name in ("fingerprint", "probe"):
        base["target"] = str(result.get("target", "") or "")
        if name == "fingerprint":
            base["cms"] = str(result.get("cms", "") or "")
            base["waf"] = str(result.get("waf", "") or "")
        else:
            base["ok"] = bool(result.get("ok"))
    elif name == "submit_scan":
        base["status"] = str(result.get("status", "") or "")
        base["target"] = str(result.get("target", "") or "")
    elif name == "get_capabilities":
        base["count"] = result.get("count", 0)
    elif name == "list_plugins":
        base["count"] = result.get("count", 0)
    return [base]


def _ref_labels(refs: List[Dict[str, Any]]) -> List[str]:
    labels: List[str] = []
    for ref in refs:
        tool = str(ref.get("tool") or "")
        task_id = str(ref.get("task_id") or "")
        label = "%s(task_id=%s)" % (tool, task_id) if task_id else tool
        if label and label not in labels:
            labels.append(label)
    return labels


def _apply_output_discipline(content: str, has_unknown: bool, refs: List[Dict[str, Any]]) -> str:
    """输出纪律：UNKNOWN 不得说成安全；结论挂证据引用。"""
    text = str(content or "").strip()
    if has_unknown and looks_like_safe_claim(text) and not mentions_unknown(text):
        text = (
            "⚠️ 工具结果中存在 UNKNOWN（待定）项：UNKNOWN 不等于安全，需要人工复核或按复扫计划补齐条件，"
            "不能将本次结果表述为「安全 / 未发现漏洞」。请以工具证据卡片与引擎三态判定为准。"
        )
    labels = _ref_labels(refs)
    if labels and not any(label in text for label in labels):
        if not any(str(ref.get("task_id") or "") and str(ref.get("task_id")) in text for ref in refs):
            text += "\n\n证据引用：" + "；".join(labels)
    return text


class AgentRuntime:
    """枚依助手运行时：会话内存态 + 共享工具层 + 网关 function calling 循环。"""

    def __init__(
        self,
        storage: Any,
        registry: Any = None,
        orchestrator: Any = None,
        *,
        allow_scan: bool = False,
        allow_targets: Tuple[str, ...] = (),
        cli_args: Any = None,
        environ: Any = None,
        home: Optional[str] = None,
        cwd: Optional[str] = None,
        max_tool_steps: int = MAX_TOOL_STEPS,
    ) -> None:
        self.storage = storage
        self.registry = registry
        self.orchestrator = orchestrator
        self.allow_scan = bool(allow_scan)
        self.allow_targets = tuple(str(item) for item in (allow_targets or ()))
        self.cli_args = cli_args
        self.environ = environ
        self.home = home
        self.cwd = cwd
        self.max_tool_steps = max(1, int(max_tool_steps))
        self._sessions: Dict[str, AgentSession] = {}

    # ── 工具层上下文（与 MCP 同层，配置独立） ──

    def tool_context(self) -> mcp_tools.ToolContext:
        return mcp_tools.ToolContext(
            storage=self.storage,
            registry=self.registry,
            orchestrator=self.orchestrator,
            allow_scan=self.allow_scan,
            allow_targets=self.allow_targets,
            scan_flag="--agent-allow-scan",
            target_flag="--agent-allow-target",
        )

    # ── AI 就绪与状态 ──

    def _peek_gate(self) -> AgentAiGate:
        return peek_agent_ai_status(self.cli_args, self.environ, cwd=self.cwd, home=self.home)

    def _resolve_runtime(self) -> Any:
        """仅在预判可用后懒加载 `lib.ai_bootstrap`（未启用/未配置路径绝不调用）。"""
        try:
            from lib import ai_bootstrap
        except Exception:  # noqa: BLE001
            return None
        try:
            runtime = ai_bootstrap.resolve_runtime(
                self.cli_args,
                feature="",
                explicit=False,
                environ=self.environ,
                cwd=self.cwd,
                home=self.home,
            )
        except Exception:  # noqa: BLE001
            return None
        if self.storage is not None and hasattr(self.storage, "save_ai_audit"):
            runtime.audit_callback = self.storage.save_ai_audit
        return runtime

    def _ready_state(self) -> Tuple[AgentAiGate, Any]:
        gate = self._peek_gate()
        if not gate.ready:
            return gate, None
        runtime = self._resolve_runtime()
        if runtime is None or getattr(runtime, "status", "") != "ready":
            reason = getattr(runtime, "reason", "") if runtime is not None else "missing_dependency"
            downgraded = AgentAiGate(
                "unavailable",
                str(reason or "unavailable"),
                bool(runtime.enabled) if runtime is not None else False,
                False,
                gate.model,
                gate.provider,
                gate.profile,
            )
            return downgraded, None
        return gate, runtime

    def status(self) -> Dict[str, Any]:
        """Agent 状态摘要（不发起任何 LLM 请求）。"""
        gate, runtime = self._ready_state()
        ready = runtime is not None
        ctx = self.tool_context()
        return {
            "feature": "agent",
            "state": "ready" if ready else gate.status,
            "available": ready,
            "enabled": gate.enabled if ready else False,
            "configured": gate.configured,
            "reason": "" if ready else (gate.reason or "unavailable"),
            "label": "可用" if ready else "未启用（可选）",
            "hint": status_hint(gate) if ready else status_hint(gate),
            "model": gate.model,
            "provider": gate.provider,
            "profile": gate.profile,
            "scan_gate": {"allow_scan": self.allow_scan, "allow_targets": list(self.allow_targets)},
            "tools": [
                {
                    "name": spec.name,
                    "title": spec.title,
                    "read_only": spec.read_only,
                    "requires_scan": spec.requires_scan,
                }
                for spec in mcp_tools.tool_specs(ctx)
            ],
            "authorization_notice": AUTHORIZATION_NOTICE,
        }

    # ── 会话管理（只在内存） ──

    def _prune_sessions(self, now: float) -> None:
        expired = [sid for sid, session in self._sessions.items() if now - session.updated_at > SESSION_TTL_SEC]
        for sid in expired:
            self._sessions.pop(sid, None)
        if len(self._sessions) >= MAX_SESSIONS:
            ordered = sorted(self._sessions.items(), key=lambda item: item[1].updated_at)
            for sid, _session in ordered[: max(1, len(self._sessions) - MAX_SESSIONS + 1)]:
                self._sessions.pop(sid, None)

    def _get_or_create_session(self, session_id: str) -> AgentSession:
        now = time.time()
        self._prune_sessions(now)
        sid = str(session_id or "").strip()
        session = self._sessions.get(sid) if sid else None
        if session is None:
            sid = secrets.token_hex(16)
            session = AgentSession(session_id=sid, created_at=now, updated_at=now)
            self._sessions[sid] = session
        session.updated_at = now
        return session

    def _remember(self, session: AgentSession, user_message: str, assistant_reply: str) -> None:
        session.history.append({"role": "user", "content": user_message})
        session.history.append({"role": "assistant", "content": assistant_reply})
        if len(session.history) > MAX_HISTORY:
            session.history = session.history[-MAX_HISTORY:]

    # ── 对外入口 ──

    def chat(
        self,
        session_id: str = "",
        message: str = "",
        confirm_token: str = "",
    ) -> Dict[str, Any]:
        """处理一条用户消息或一次授权确认。返回结构化响应（不落盘原文）。"""
        text = str(message or "").strip()
        token = str(confirm_token or "").strip()
        if len(text) > MAX_MESSAGE_CHARS:
            return self._error_payload(session_id, "message_too_long", "消息过长（上限 %d 字符）。" % MAX_MESSAGE_CHARS)
        if not text and not token:
            return self._error_payload(session_id, "empty_message", "请输入消息内容。")

        gate, runtime = self._ready_state()
        if runtime is None:
            return {
                "session_id": session_id,
                "status": "disabled",
                "state": gate.status,
                "reason": gate.reason or "unavailable",
                "hint": status_hint(gate),
                "reply": "",
                "authorization_notice": "",
                "requires_confirmation": None,
                "tool_calls": [],
                "evidence_refs": [],
                "degraded": True,
                "error": gate.reason or "unavailable",
            }

        if token:
            session = self._sessions.get(str(session_id or "").strip())
            if session is None:
                return self._error_payload(session_id, "confirmation_invalid", "授权确认已失效，请重新提出扫描请求。")
            session.updated_at = time.time()
            result = self._handle_confirm(session, token)
            result.setdefault("session_id", session.session_id)
            return result

        session = self._get_or_create_session(session_id)
        session.pending = None
        if detect_scan_intent(text):
            result = self._handle_scan_intent(session, text)
        else:
            result = self._handle_readonly_turn(session, text, runtime)
        result["session_id"] = session.session_id
        reply = str(result.get("reply") or "")
        if reply:
            self._remember(session, text, reply)
        return result

    def _error_payload(self, session_id: str, error: str, reply: str) -> Dict[str, Any]:
        return {
            "session_id": session_id,
            "status": "error",
            "reply": reply,
            "authorization_notice": "",
            "requires_confirmation": None,
            "tool_calls": [],
            "evidence_refs": [],
            "degraded": True,
            "error": error,
        }

    # ── 发起扫描：意图 → 闸门 → 提醒 → 用户确认 ──

    def _handle_scan_intent(self, session: AgentSession, message: str) -> Dict[str, Any]:
        notice = AUTHORIZATION_NOTICE
        ctx = self.tool_context()
        targets = extract_scan_targets(message)
        mode = extract_scan_mode(message)
        base = {
            "authorization_notice": notice,
            "requires_confirmation": None,
            "tool_calls": [],
            "evidence_refs": [],
            "degraded": False,
            "error": "",
        }
        if not self.allow_scan:
            return {
                **base,
                "status": "scan_denied",
                "reply": (
                    notice
                    + "\n\n当前未开启内置 Agent 的发起扫描能力（默认关闭），本次扫描请求已被拒绝，不会发起任何扫描。"
                    "如需开启，请由服务端/命令行显式使用 --agent-allow-scan，并用 --agent-allow-target 配置目标白名单。"
                ),
            }
        if len(targets) > 1:
            return {
                **base,
                "status": "needs_target",
                "reply": notice
                + "\n\n检测到多个目标（%s），请一次只提供一个目标 URL，我再进入授权确认。" % "、".join(targets[:5]),
            }
        if not targets:
            return {
                **base,
                "status": "needs_target",
                "reply": (
                    notice + "\n\n请告诉我具体的目标 URL（例如 http://127.0.0.1:8080/）。"
                    "在目标明确、命中白名单并经你确认前，我不会发起扫描。"
                ),
            }
        target = targets[0]
        if not ctx.target_allowed(target):
            return {
                **base,
                "status": "target_not_allowed",
                "reply": (
                    notice + "\n\n目标 %s 不在内置 Agent 的目标白名单内，本次扫描请求已被拒绝，不会发起任何扫描。"
                    "请由服务端在 --agent-allow-target 白名单中显式加入该目标后再试。" % target
                ),
            }
        token = secrets.token_urlsafe(16)
        session.pending = {"token": token, "target": target, "mode": mode, "created_at": time.time()}
        return {
            **base,
            "status": "needs_confirmation",
            "reply": (
                notice + "\n\n已确认目标 %s 在白名单内（模式 %s）。请确认该目标属于你或你已获得书面授权；"
                "点击确认后才会发起扫描。" % (target, mode)
            ),
            "requires_confirmation": {"token": token, "target": target, "mode": mode, "notice": notice},
        }

    def _handle_confirm(self, session: AgentSession, token: str) -> Dict[str, Any]:
        notice = AUTHORIZATION_NOTICE
        pending = session.pending
        now = time.time()
        if (
            not isinstance(pending, dict)
            or not pending.get("token")
            or not hmac.compare_digest(str(pending.get("token")), token)
            or now - float(pending.get("created_at") or 0.0) > PENDING_TTL_SEC
        ):
            session.pending = None
            return self._error_payload(
                session.session_id,
                "confirmation_invalid",
                "授权确认无效或已过期，本次不会发起扫描。请重新提出扫描请求。",
            )
        session.pending = None
        target = str(pending.get("target") or "")
        mode = str(pending.get("mode") or "u")
        ctx = self.tool_context()
        if not self.allow_scan or not ctx.target_allowed(target):
            return {
                "session_id": session.session_id,
                "status": "scan_denied",
                "reply": notice
                + "\n\n扫描闸门未通过（开关关闭或目标不在白名单内），本次扫描请求已被拒绝，不会发起扫描。",
                "authorization_notice": notice,
                "requires_confirmation": None,
                "tool_calls": [],
                "evidence_refs": [],
                "degraded": False,
                "error": "scan_gate_denied",
            }

        record: Dict[str, Any] = {"name": "submit_scan", "arguments": {"target": target, "mode": mode}, "ok": False}
        refs: List[Dict[str, Any]] = []
        try:
            result = mcp_tools.call_tool(ctx, "submit_scan", {"target": target, "mode": mode})
            record["ok"] = True
            record["summary"] = _summarize_tool_result("submit_scan", result)
            refs = _evidence_refs("submit_scan", {"target": target, "mode": mode}, result)
            reply = (
                notice
                + "\n\n已确认授权并提交扫描（任务 %s，目标 %s，模式 %s）。可用「查看任务 %s 的状态」了解进度。"
                % (result.get("task_id", ""), target, mode, result.get("task_id", ""))
            )
            status = "scan_submitted"
            error = ""
        except mcp_tools.ToolError as exc:
            record["error"] = exc.message
            record["summary"] = "发起扫描被拒绝：%s" % exc.message
            reply = notice + "\n\n发起扫描被拒绝：%s" % exc.message
            status = "scan_denied"
            error = exc.code
        reply_msg = reply
        self._remember(session, "（授权确认）", reply_msg)
        return {
            "session_id": session.session_id,
            "status": status,
            "reply": reply_msg,
            "authorization_notice": notice,
            "requires_confirmation": None,
            "tool_calls": [record],
            "evidence_refs": refs,
            "degraded": False,
            "error": error,
        }

    # ── 只读对话：OpenAI 兼容 function calling 循环 ──

    def _make_gateway(self, runtime: Any) -> Any:
        gateway_cls = getattr(runtime, "gateway_cls", None)
        if gateway_cls is None:
            return None
        try:
            gateway = gateway_cls.from_config(runtime.config, task_id="", feature="agent")
        except Exception:  # noqa: BLE001
            return None
        if self.storage is not None and hasattr(self.storage, "save_ai_audit"):
            gateway.audit_callback = self.storage.save_ai_audit
        return gateway

    def _load_agent_prompt(self) -> Any:
        try:
            from lib import ai_prompts
        except Exception:  # noqa: BLE001
            return None
        return ai_prompts.try_load_prompt("agent")

    def _execute_tool_call(
        self,
        call: Dict[str, Any],
        allowed_names: set,
        ctx: mcp_tools.ToolContext,
    ) -> Tuple[Dict[str, Any], Dict[str, Any], List[Dict[str, Any]], bool]:
        record, tool_message, refs, has_unknown, _evidence = self._run_tool_call(call, allowed_names, ctx)
        return record, tool_message, refs, has_unknown

    def _run_tool_call(
        self,
        call: Dict[str, Any],
        allowed_names: set,
        ctx: mcp_tools.ToolContext,
    ) -> Tuple[Dict[str, Any], Dict[str, Any], List[Dict[str, Any]], bool, Dict[str, Any]]:
        call_id = str(call.get("id") or "call")
        fn = call.get("function") if isinstance(call.get("function"), dict) else {}
        name = str(fn.get("name") or "")
        args, parse_err = _parse_tool_args(fn.get("arguments"))
        record: Dict[str, Any] = {"name": name, "arguments": {}, "ok": False}
        evidence: Dict[str, Any] = {"name": name, "arguments": {}, "result": None, "ok": False}
        refs: List[Dict[str, Any]] = []
        has_unknown = False
        if parse_err or args is None:
            record["error"] = parse_err or "工具参数无效。"
            evidence["error_code"] = "invalid_arguments"
            content_text = json.dumps(
                {
                    "error": {
                        "code": "invalid_arguments",
                        "message": record["error"],
                        "hint": '请提供合法的 JSON 对象参数，例如 {"task_id": "<task_id>"}。',
                    }
                },
                ensure_ascii=False,
            )
        elif name not in allowed_names:
            record["error"] = "工具未开放给当前对话（仅提供本轮需要的只读工具）。"
            evidence["error_code"] = "tool_not_allowed"
            content_text = json.dumps(
                {
                    "error": {
                        "code": "tool_not_allowed",
                        "message": record["error"],
                        "hint": "请仅使用本轮提供的只读工具；不要调用 submit_scan 或本轮未提供的工具。",
                    }
                },
                ensure_ascii=False,
            )
        else:
            safe_args = _sanitize_result(args)
            record["arguments"] = safe_args if isinstance(safe_args, dict) else args
            evidence["arguments"] = record["arguments"] if isinstance(record["arguments"], dict) else {}
            try:
                result = mcp_tools.call_tool(ctx, name, args)
            except mcp_tools.ToolError as exc:
                record["error"] = exc.message
                evidence["error_code"] = exc.code
                content_text = json.dumps(exc.to_payload(), ensure_ascii=False)
            except Exception:  # noqa: BLE001
                record["error"] = "工具执行失败（内部错误详情已隐藏）。"
                evidence["error_code"] = "tool_failed"
                content_text = json.dumps(
                    {
                        "error": {
                            "code": "tool_failed",
                            "message": record["error"],
                            "hint": "请如实说明该工具调用失败，不要编造数据结论。",
                        }
                    },
                    ensure_ascii=False,
                )
            else:
                sanitized = _sanitize_result(result)
                record["ok"] = True
                record["summary"] = _summarize_tool_result(name, sanitized)
                refs = _evidence_refs(name, args, sanitized)
                has_unknown = payload_has_unknown(sanitized)
                evidence["ok"] = True
                evidence["result"] = sanitized
                content_text = _truncate(json.dumps(sanitized, ensure_ascii=False, default=str), MAX_TOOL_CONTENT_CHARS)
                fallback_task_id = str(sanitized.get("task_id") or "") if isinstance(sanitized, dict) else ""
                content_text = wrap_untrusted_tool_content(name, args, content_text, fallback_task_id=fallback_task_id)
        tool_message = {"role": "tool", "tool_call_id": call_id, "name": name, "content": content_text}
        return record, tool_message, refs, has_unknown, evidence

    def _handle_readonly_turn(self, session: AgentSession, message: str, runtime: Any) -> Dict[str, Any]:
        prompt = self._load_agent_prompt()
        if prompt is None:
            return self._fallback_payload(
                "提示词加载失败，本次未产生任何结论。", error="prompt_unavailable", tool_calls=[], refs=[]
            )
        gateway = self._make_gateway(runtime)
        if gateway is None:
            return self._fallback_payload(
                "AI 网关不可用，本次未产生任何结论。", error="gateway_unavailable", tool_calls=[], refs=[]
            )
        ctx = self.tool_context()
        readonly_specs = [spec for spec in mcp_tools.tool_specs(ctx) if spec.read_only]
        specs = select_readonly_tools(message, readonly_specs, has_history=bool(session.history))
        tool_defs = [_tool_definition(spec) for spec in specs]
        allowed_names = {spec.name for spec in specs}
        messages: List[Dict[str, Any]] = [{"role": "system", "content": prompt.text}]
        messages.extend(session.history[-MAX_HISTORY:])
        messages.append({"role": "user", "content": message})

        tool_records: List[Dict[str, Any]] = []
        refs: List[Dict[str, Any]] = []
        tool_evidence: List[Dict[str, Any]] = []
        has_unknown = False
        data_question = looks_like_data_question(message, has_history=bool(session.history))
        required_retried = False

        for step in range(self.max_tool_steps + 1):
            result = gateway.complete(
                messages,
                feature="agent",
                prompt_version=prompt.version,
                tools=tool_defs,
                use_cache=False,
            )
            if not result.ok:
                return self._gateway_failure_payload(result.error, tool_records, refs, result.usage)
            if result.tool_calls:
                if step >= self.max_tool_steps:
                    break
                has_unknown = (
                    self._consume_tool_calls(
                        messages,
                        result.tool_calls,
                        str(result.content or ""),
                        allowed_names,
                        ctx,
                        tool_records,
                        refs,
                        tool_evidence,
                    )
                    or has_unknown
                )
                continue
            if data_question and not tool_records and not required_retried:
                # 同会话追问可能让模型依据上一轮回复直接作答：强制它本轮重新调用只读工具。
                required_retried = True
                retry = gateway.complete(
                    messages,
                    feature="agent",
                    prompt_version=prompt.version,
                    tools=tool_defs,
                    tool_choice="required",
                    use_cache=False,
                )
                if not retry.ok:
                    return self._gateway_failure_payload(retry.error, tool_records, refs, retry.usage)
                if retry.tool_calls:
                    if step >= self.max_tool_steps:
                        break
                    has_unknown = (
                        self._consume_tool_calls(
                            messages,
                            retry.tool_calls,
                            str(retry.content or ""),
                            allowed_names,
                            ctx,
                            tool_records,
                            refs,
                            tool_evidence,
                        )
                        or has_unknown
                    )
                    continue
                if not str(retry.content or "").strip():
                    return self._fallback_payload(
                        "模型返回了空结果，本次未形成结论。",
                        error="empty_output",
                        tool_calls=tool_records,
                        refs=refs,
                        usage=retry.usage,
                    )
                return self._fallback_payload(
                    "无法确认：本轮数据类提问没有调用任何只读工具，不能依据历史对话或推测给出数据结论。"
                    "请重新提问，或明确要查询的任务 / 目标后我再调用工具核对。",
                    error="tools_not_called",
                    tool_calls=tool_records,
                    refs=refs,
                    usage=retry.usage,
                )
            if tool_records and not refs:
                # 工具被拒（tool_not_allowed）/ 缺参 / 调用失败且本轮没有可用证据：明确降级。
                return self._no_evidence_payload(tool_records, tool_evidence, refs, result.usage)
            if data_question and not tool_records:
                return self._fallback_payload(
                    "无法确认：本轮数据类提问没有调用任何只读工具，不能依据历史对话或推测给出数据结论。"
                    "请重新提问，或明确要查询的任务 / 目标后我再调用工具核对。",
                    error="tools_not_called",
                    tool_calls=tool_records,
                    refs=refs,
                    usage=result.usage,
                )
            return self._readonly_final_payload(
                str(result.content or ""),
                has_unknown=has_unknown,
                refs=refs,
                tool_records=tool_records,
                tool_evidence=tool_evidence,
                usage=result.usage,
                prompt_version=prompt.version,
                data_question=data_question,
            )
        return self._fallback_payload(
            "工具调用步数达到上限，本次未形成最终结论；已返回的工具结果见下。",
            error="max_tool_steps",
            tool_calls=tool_records,
            refs=refs,
        )

    def _gateway_failure_payload(
        self,
        error: str,
        tool_records: List[Dict[str, Any]],
        refs: List[Dict[str, Any]],
        usage: Optional[Dict[str, Any]],
    ) -> Dict[str, Any]:
        return self._fallback_payload(
            "AI 调用失败（%s），本次未形成最终结论；已有工具结果仅供参考，未编造任何结论。"
            % (error or "unknown_error"),
            error=error,
            tool_calls=tool_records,
            refs=refs,
            usage=usage,
        )

    def _consume_tool_calls(
        self,
        messages: List[Dict[str, Any]],
        calls: List[Dict[str, Any]],
        content: str,
        allowed_names: set,
        ctx: mcp_tools.ToolContext,
        tool_records: List[Dict[str, Any]],
        refs: List[Dict[str, Any]],
        tool_evidence: List[Dict[str, Any]],
    ) -> bool:
        """执行模型的一轮工具调用并追加消息/记录；返回其中是否出现 UNKNOWN。"""
        has_unknown = False
        messages.append({"role": "assistant", "content": content or "", "tool_calls": calls})
        for call in calls:
            record, tool_message, call_refs, call_unknown, evidence = self._run_tool_call(call, allowed_names, ctx)
            tool_records.append(record)
            refs.extend(call_refs)
            tool_evidence.append(evidence)
            has_unknown = has_unknown or call_unknown
            messages.append(tool_message)
        return has_unknown

    def _no_evidence_payload(
        self,
        tool_records: List[Dict[str, Any]],
        tool_evidence: List[Dict[str, Any]],
        refs: List[Dict[str, Any]],
        usage: Optional[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """工具被拒或调用失败且本轮没有可用证据：确定性降级，绝不以 status=ok 收尾。"""
        code = ""
        for evidence in reversed(tool_evidence):
            if not evidence.get("ok"):
                code = str(evidence.get("error_code") or "")
                if code:
                    break
        detail = ""
        for record in reversed(tool_records):
            if not record.get("ok") and record.get("error"):
                detail = str(record["error"])
                break
        reason = code or "tool_failed"
        suffix = "：%s" % detail if detail else ""
        return self._fallback_payload(
            "无法确认：本轮只读工具调用未取得可用证据（%s）%s。未形成任何数据结论，请检查参数或任务 ID 后重试。"
            % (reason, suffix),
            error=reason,
            tool_calls=tool_records,
            refs=refs,
            usage=usage,
        )

    def _readonly_final_payload(
        self,
        content: str,
        *,
        has_unknown: bool,
        refs: List[Dict[str, Any]],
        tool_records: List[Dict[str, Any]],
        tool_evidence: List[Dict[str, Any]],
        usage: Optional[Dict[str, Any]],
        prompt_version: str,
        data_question: bool,
    ) -> Dict[str, Any]:
        """只读最终回复：数据类回合才剥离复述提醒并核验声明；普通回复原样保留。"""
        raw = content.strip()
        cleaned = strip_authorization_notice(raw) if data_question else raw
        if not cleaned:
            return self._fallback_payload(
                "模型返回了空结果，本次未形成结论。",
                error="empty_output",
                tool_calls=tool_records,
                refs=refs,
                usage=usage,
            )
        if data_question:
            issues = verify_reply_claims(cleaned, tool_evidence, scan_submitted=False)
            if issues:
                labels: List[str] = []
                for issue in issues:
                    kind = str(issue.get("kind") or "")
                    label = {
                        "task_id": "任务 ID 不一致",
                        "count": "计数不一致",
                        "scan_claim": "扫描提交声明与实际不符",
                    }.get(kind, "声明不一致")
                    if label not in labels:
                        labels.append(label)
                return self._fallback_payload(
                    "无法确认：模型回复中的部分声明与本轮工具结果不一致（%s），已降级处理、不采信该回复；"
                    "请以本轮工具证据为准。" % "、".join(labels),
                    error="claim_mismatch",
                    tool_calls=tool_records,
                    refs=refs,
                    usage=usage,
                )
        final_text = _apply_output_discipline(cleaned, has_unknown, refs)
        return {
            "status": "ok",
            "reply": final_text,
            "authorization_notice": "",
            "requires_confirmation": None,
            "tool_calls": tool_records,
            "evidence_refs": refs[:20],
            "degraded": False,
            "error": "",
            "usage": usage,
            "prompt_version": prompt_version,
        }

    def _fallback_payload(
        self,
        reply: str,
        *,
        error: str,
        tool_calls: List[Dict[str, Any]],
        refs: List[Dict[str, Any]],
        usage: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        return {
            "status": "fallback",
            "reply": reply,
            "authorization_notice": "",
            "requires_confirmation": None,
            "tool_calls": tool_calls,
            "evidence_refs": refs[:20],
            "degraded": True,
            "error": error or "fallback",
            "usage": usage or {},
        }


__all__ = [
    "AgentRuntime",
    "AgentSession",
    "MAX_MESSAGE_CHARS",
    "UNTRUSTED_TOOL_DATA_BEGIN",
    "UNTRUSTED_TOOL_DATA_END",
    "unwrap_untrusted_tool_content",
    "wrap_untrusted_tool_content",
]
