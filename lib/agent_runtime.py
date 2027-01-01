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

import copy
import hmac
import json
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from lib import mcp_tools
from lib.agent_gate import AgentAiGate, peek_agent_ai_status, status_hint
from lib.agent_guard import (
    AUTHORIZATION_NOTICE,
    detect_cancel_intent,
    detect_scan_intent,
    extract_cancel_task_ids,
    extract_scan_mode,
    extract_scan_targets,
    is_explicit_greeting,
    looks_like_data_question,
    looks_like_safe_claim,
    mentions_unknown,
    payload_has_unknown,
    refers_to_last_task,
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
# SSE 回复分片大小（字符）。分片只用于传输：声明核验始终对完整回复执行一次，
# 再把已通过核验的完整回复切成 delta 事件，跨片声明（如「已为你提交扫描」）不会漏检。
STREAM_CHUNK_CHARS = 24
# 只读修复语料（引擎/插件 fix / fix_detail）展示上限。
_FIX_SUMMARY_LIMIT = 300
_FIX_DETAIL_LIMIT = 4000


@dataclass
class AgentSession:
    """一次对话会话（只在内存；不存数据库、不写文件）。"""

    session_id: str
    history: List[Dict[str, str]] = field(default_factory=list)
    pending: Optional[Dict[str, Any]] = None
    # 跨轮上下文：最近一次任务与轻量摘要（仅内存、只含白名单字段，绝不落盘）
    last_task_id: str = ""
    last_summary: Dict[str, Any] = field(default_factory=dict)
    # 同一目标+模式的确认尝试次数：pending.attempt 从 1 起递增，提交成功后清零
    pending_attempts: Dict[str, int] = field(default_factory=dict)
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
_CONTEXT_REF_RE = re.compile(
    r"(?:最近|最新|上次|上一次|刚才|刚刚|之前|我的).{0,12}(?:扫描|任务|报告|结果|计划|复扫|方案|分析|说明)"
)
_TASK_DATA_TOOLS = {"list_reports", "get_task", "get_results", "get_report", "get_ai_analysis", "plan_rescan"}
# 需要 task_id 才能查的任务类工具：没有已知 task_id 时，模型只能凭空造 ID，
# 工具必然返回 task_not_found（其错误提示还让模型「先用 list_tasks」，而那轮工具表里
# 根本没有 list_tasks）→ 整轮降级成「无法确认」。这类工具集必须补上 list_tasks。
_TASK_SCOPED_TOOLS = {"get_task", "get_results", "get_report", "get_ai_analysis", "plan_rescan"}
_TASK_RESOLVER_TOOLS = {"list_tasks", "list_reports"}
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
    has_last_task: bool = False,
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
    # 没有给出 task_id 的「最近 / 最新 / 上次 / 我的扫描」类问法：会话里已有最近任务时
    # 直接给出按 last_task_id 查询的工具；没有时才给 list_tasks 让模型先找任务。
    if not _EXPLICIT_TASK_ID_RE.search(text):
        latest_ref = bool(_LATEST_SCAN_RE.search(text))
        context_ref = bool(_CONTEXT_REF_RE.search(text))
        if (latest_ref or context_ref) and has_last_task:
            selected.discard("list_tasks")
            if not (selected & _TASK_DATA_TOOLS):
                selected.update({"get_task", "get_results"})
        elif latest_ref:
            selected.add("list_tasks")
    # 用户没给 task_id、会话里也没有已知任务时：任务类工具无从查起，模型只能瞎编 ID
    # （例如把内部字段名 last_task_id 当成任务 ID）。补上 list_tasks，模型才有合法途径
    # 先拿到真实 task_id 再查，或列出任务请用户确认是哪一次。
    if not _EXPLICIT_TASK_ID_RE.search(text) and not has_last_task:
        if (selected & _TASK_SCOPED_TOOLS) and not (selected & _TASK_RESOLVER_TOOLS):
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
    """复用 ai_guard 的脱敏（仅在 AI 已就绪的调用路径里懒加载）；失败由调用方 fail-closed 处理。"""
    from lib import ai_guard

    return ai_guard.redact_payload(result, limit=500)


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
    if name == "cancel_scan":
        return "取消任务 %s：当前状态 %s" % (result.get("task_id", ""), result.get("status", ""))
    return _truncate(json.dumps(result, ensure_ascii=False, default=str), 180)


def error_payload(session_id: str, error: str, reply: str) -> Dict[str, Any]:
    """构造 status=error 的确定性响应体（同步接口与流式预检共用同一字段集合）。"""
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
        "terminal": "",
    }


def message_too_long_payload(session_id: str) -> Dict[str, Any]:
    return error_payload(session_id, "message_too_long", "消息过长（上限 %d 字符）。" % MAX_MESSAGE_CHARS)


def message_length_error(session_id: str, message: str) -> Optional[Dict[str, Any]]:
    """消息超长校验（同步 chat 与流式路由预检共用同一阈值与响应体）。"""
    if len(str(message or "").strip()) <= MAX_MESSAGE_CHARS:
        return None
    return message_too_long_payload(session_id)


def chunk_stream_text(text: str, size: int = STREAM_CHUNK_CHARS) -> List[str]:
    """把**已通过完整核验**的最终回复切成 SSE delta 分片（仅传输用，不逐片核验）。"""
    raw = str(text or "")
    if not raw:
        return []
    step = max(1, int(size))
    return [raw[i : i + step] for i in range(0, len(raw), step)]


def _sanitize_fix_text(value: Any, limit: int) -> str:
    """只读修复语料文本：逐行脱敏后截断（未命中脱敏的行保留缩进，命中行按脱敏结果输出）。

    脱敏失败（异常）时按 fail-closed 返回空串，绝不回退为未脱敏原文。
    """
    raw = str(value or "").replace("\r\n", "\n").replace("\r", "\n")
    raw = "".join(ch for ch in raw if ch in ("\n", "\t") or ord(ch) >= 32)
    if not raw.strip():
        return ""
    try:
        from lib import ai_guard

        lines: List[str] = []
        for line in raw.split("\n"):
            if not line.strip():
                lines.append("")
                continue
            # redact_text 会折叠空白；若脱敏没有改动任何非空白字符，保留原始缩进（diff 可读性）
            redacted = ai_guard.redact_text(line, limit=len(line) + limit)
            if "".join(redacted.split()) == "".join(line.split()):
                lines.append(line.rstrip())
            else:
                lines.append(redacted)
        raw = "\n".join(lines)
    except Exception:  # noqa: BLE001 - 脱敏失败即不输出语料（fail-closed）
        return ""
    return raw.strip("\n")[:limit]


def _fix_map_from_rows(rows: Any) -> Dict[Tuple[str, str, str], Dict[str, str]]:
    """从引擎落库结果行提取只读修复语料（fix / fix_detail），按 name+url+status 索引。"""
    out: Dict[Tuple[str, str, str], Dict[str, str]] = {}
    if not isinstance(rows, list):
        return out
    for row in rows:
        if not isinstance(row, dict):
            continue
        fix = _sanitize_fix_text(row.get("fix"), _FIX_SUMMARY_LIMIT)
        detail = _sanitize_fix_text(row.get("fix_detail"), _FIX_DETAIL_LIMIT)
        if not fix and not detail:
            continue
        key = (str(row.get("name") or ""), str(row.get("url") or ""), str(row.get("status") or ""))
        entry: Dict[str, str] = {}
        if fix:
            entry["fix"] = fix
        if detail:
            entry["fix_detail"] = detail
        if entry and key not in out:
            out[key] = entry
    return out


def _pick_items(
    rows: Any,
    limit: int = 10,
    *,
    fix_map: Optional[Dict[Tuple[str, str, str], Dict[str, str]]] = None,
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(rows, list):
        return out
    for row in rows[:limit]:
        if not isinstance(row, dict):
            continue
        item: Dict[str, Any] = {
            "name": str(row.get("name", "") or ""),
            "status": str(row.get("status", "") or ""),
            "severity": str(row.get("severity", "") or ""),
            "url": str(row.get("url", "") or ""),
            "unknown_reason": str(row.get("unknown_reason", "") or ""),
        }
        if fix_map:
            entry = fix_map.get((item["name"], item["url"], item["status"]))
            if entry:
                item.update(entry)
        out.append(item)
    return out


def _evidence_refs(
    name: str,
    args: Dict[str, Any],
    result: Any,
    *,
    fix_map: Optional[Dict[Tuple[str, str, str], Dict[str, str]]] = None,
) -> List[Dict[str, Any]]:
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
        base["items"] = _pick_items(result.get("results"), fix_map=fix_map)
    elif name == "get_report":
        base["items"] = _pick_items(result.get("findings"), fix_map=fix_map)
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


_CANCEL_RE = re.compile(r"^\s*(?:取消|取消扫描|取消这次扫描|算了|不扫了|放弃|不扫描了|cancel)\s*[!！。.？?]*\s*$", re.I)


def _pending_schema(target: str, mode: str) -> Dict[str, Any]:
    """待确认动作的参数 JSON Schema（由 submit_scan 工具声明派生并绑定本次取值）。"""
    spec = mcp_tools.TOOL_SPECS_BY_NAME.get("submit_scan")
    base: Dict[str, Any] = copy.deepcopy(spec.input_schema) if spec is not None else {"type": "object"}
    props = base.get("properties") if isinstance(base.get("properties"), dict) else {}
    props = dict(props)
    target_prop = dict(props.get("target") or {"type": "string"})
    target_prop["const"] = target
    props["target"] = target_prop
    mode_prop = dict(props.get("mode") or {"type": "string", "enum": ["u", "m", "p", "l"]})
    mode_prop["const"] = mode
    props["mode"] = mode_prop
    base["type"] = "object"
    base["properties"] = props
    base["required"] = ["target", "mode"]
    base["additionalProperties"] = False
    base["title"] = "submit_scan"
    base["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    return base


def _session_context_text(session: "AgentSession") -> str:
    """把会话里的 last_task_id 与轻量摘要注入系统上下文，用于解析「上次/刚才」指代。"""
    safe_tid = _marker_value(session.last_task_id, 96)
    if not safe_tid:
        return ""
    lines = [
        "## 会话上下文（内部状态，仅用于解析指代）",
        "- last_task_id=%s" % safe_tid,
    ]
    summary = session.last_summary if isinstance(session.last_summary, dict) else {}
    items: List[str] = []
    for key in (
        "tool",
        "status",
        "confirmed_count",
        "unknown_count",
        "safe_count",
        "result_count",
        "finding_count",
        "plan_steps",
    ):
        value = summary.get(key)
        if isinstance(value, bool) or value is None:
            continue
        if isinstance(value, int):
            items.append("%s=%d" % (key, value))
        elif isinstance(value, str) and value:
            items.append("%s=%s" % (key, _marker_value(value, 48)))
    if items:
        lines.append("- 轻量摘要：" + "；".join(items))
    lines.append(
        "- 用户用「上一次那个扫描」「刚才那个报告」等指代且未给出 task_id 时，使用上述 last_task_id "
        "调用对应只读工具在本轮重新核对；摘要只是线索，不得替代本轮工具证据或凭历史回复直接作答。"
    )
    return "\n".join(lines)


def _build_task_summary(name: str, args: Dict[str, Any], result: Any) -> Tuple[str, Dict[str, Any]]:
    """从成功的工具结果提取最近任务与轻量摘要（只含白名单字段，不含 URL/证据/凭据）。"""
    if not isinstance(result, dict):
        return "", {}
    task_id = str(args.get("task_id") or result.get("task_id") or "")
    if not task_id and isinstance(result.get("task"), dict):
        task_id = str(result["task"].get("task_id") or "")
    if not task_id and name in ("list_tasks", "list_reports", "submit_scan"):
        rows = result.get("tasks") if name == "list_tasks" else result.get("reports")
        if isinstance(rows, list) and rows and isinstance(rows[0], dict):
            task_id = str(rows[0].get("task_id") or "")
    if not task_id:
        return "", {}
    summary: Dict[str, Any] = {"task_id": task_id, "tool": name}

    def add_int(source: Any, key: str, out_key: Optional[str] = None) -> None:
        if not isinstance(source, dict):
            return
        value = source.get(key)
        if isinstance(value, int) and not isinstance(value, bool):
            summary[out_key or key] = int(value)

    task: Any = result.get("task") if isinstance(result.get("task"), dict) else None
    if task is None and name == "list_tasks":
        rows = result.get("tasks")
        if isinstance(rows, list) and rows and isinstance(rows[0], dict):
            task = rows[0]
    if name in ("get_task", "list_tasks") and isinstance(task, dict):
        if isinstance(task.get("status"), str):
            summary["status"] = _marker_value(task.get("status"), 32)
        add_int(task, "confirmed_count")
        add_int(task, "unknown_count")
        add_int(task, "safe_count")
        add_int(task, "result_count")
    elif name == "get_results":
        add_int(result, "total", "result_count")
        rows = result.get("results")
        if isinstance(rows, list):
            tally = {"confirmed_count": 0, "unknown_count": 0, "safe_count": 0}
            for row in rows:
                if not isinstance(row, dict):
                    continue
                status = str(row.get("status") or "").upper()
                if status == "CONFIRMED":
                    tally["confirmed_count"] += 1
                elif status == "UNKNOWN":
                    tally["unknown_count"] += 1
                elif status == "SAFE":
                    tally["safe_count"] += 1
            summary.update(tally)
    elif name == "get_report":
        report = result.get("report") if isinstance(result.get("report"), dict) else {}
        add_int(report, "vuln_count", "confirmed_count")
        add_int(result, "finding_count", "result_count")
        reasons = report.get("unknown_reasons")
        if isinstance(reasons, dict):
            total = sum(int(v) for v in reasons.values() if isinstance(v, int) and not isinstance(v, bool))
            summary["unknown_count"] = total
    elif name == "plan_rescan":
        plan = result.get("plan") if isinstance(result.get("plan"), dict) else {}
        block = plan.get("summary") if isinstance(plan.get("summary"), dict) else {}
        add_int(block, "unknown_total", "unknown_count")
        steps = plan.get("steps")
        if isinstance(steps, list):
            summary["plan_steps"] = len(steps)
    elif name in ("get_ai_analysis", "submit_scan"):
        if isinstance(result.get("status"), str):
            summary["status"] = _marker_value(result.get("status"), 32)
    elif name == "list_reports":
        rows = result.get("reports")
        if isinstance(rows, list) and rows and isinstance(rows[0], dict):
            add_int(rows[0], "finding_count", "result_count")
    return task_id, summary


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
        allow_cancel: bool = False,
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
        # 取消扫描的独立授权：与 allow_scan 互不影响（详见 lib/mcp_tools.py 的 ToolContext）
        self.allow_cancel = bool(allow_cancel)
        self.cli_args = cli_args
        self.environ = environ
        self.home = home
        self.cwd = cwd
        self.max_tool_steps = max(1, int(max_tool_steps))
        self._sessions: Dict[str, AgentSession] = {}
        # 最近一次模型网关调用的失败码（空串=正常/尚未失败）：只记在内存里，
        # 用于 status() 反映真实可用性；不影响 state=ready 契约与判定权。
        self._last_runtime_error: str = ""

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
            allow_cancel=self.allow_cancel,
            cancel_flag="--agent-allow-cancel",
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

    def readiness(self) -> Dict[str, Any]:
        """轻量就绪判定（不发起 LLM 请求；未就绪时不 import 任何 lib.ai_*）。"""
        gate, runtime = self._ready_state()
        ready = runtime is not None
        return {
            "available": ready,
            "state": "ready" if ready else gate.status,
            "reason": "" if ready else (gate.reason or "unavailable"),
            "hint": status_hint(gate),
        }

    def reset_runtime_error(self) -> None:
        """清除上一次的运行时模型调用失败标记（保存 AI 配置后调用，纯内存操作）。"""
        self._last_runtime_error = ""

    def _record_gateway_result(self, result: Any) -> None:
        """根据网关结果更新最近一次运行时错误码（只认真实模型调用结果）。"""
        if getattr(result, "ok", False):
            self._last_runtime_error = ""
        else:
            self._last_runtime_error = str(getattr(result, "error", "") or "ai_error")

    def status(self) -> Dict[str, Any]:
        """Agent 状态摘要（不发起任何 LLM 请求，保持零配置时不 import lib.ai_*）。"""
        gate, runtime = self._ready_state()
        ready = runtime is not None
        ctx = self.tool_context()
        last_error = self._last_runtime_error if ready else ""
        runtime_degraded = bool(ready and last_error)
        label = "可用" if ready else "未启用（可选）"
        hint = status_hint(gate)
        if runtime_degraded:
            if last_error == "auth_error":
                label = "Key 鉴权失败"
                hint = "%s；上次调用 Key 鉴权失败，请到「设置 → AI 辅助」检查或更新 API Key 后重试" % status_hint(gate)
            else:
                label = "调用异常"
                hint = "%s；上次模型调用失败（%s），可稍后重试或检查网络/额度" % (status_hint(gate), last_error)
        return {
            "feature": "agent",
            "state": "ready" if ready else gate.status,
            "available": ready,
            "enabled": gate.enabled if ready else False,
            "configured": gate.configured,
            "reason": "" if ready else (gate.reason or "unavailable"),
            "label": label,
            "hint": hint,
            "runtime_degraded": runtime_degraded,
            "last_runtime_error": last_error,
            "model": gate.model,
            "provider": gate.provider,
            "profile": gate.profile,
            "scan_gate": {"allow_scan": self.allow_scan, "allow_targets": list(self.allow_targets)},
            "cancel_gate": {"allow_cancel": self.allow_cancel, "allow_targets": list(self.allow_targets)},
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

    @staticmethod
    def _emit(emit: Optional[Callable[[Dict[str, Any]], None]], event: Dict[str, Any]) -> None:
        """向流式订阅者发一个安全事件（只含工具名/状态；回调异常不影响主流程）。"""
        if emit is None:
            return
        try:
            emit(event)
        except Exception:  # noqa: BLE001 - 事件消费方失败不得中断会话
            pass

    def chat(
        self,
        session_id: str = "",
        message: str = "",
        confirm_token: str = "",
        *,
        emit: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> Dict[str, Any]:
        """处理一条用户消息或一次授权确认。返回结构化响应（不落盘原文）。

        emit 为可选的流式事件回调（仅工具进度：tool_started / tool_result，只含工具名与状态）；
        同步调用不传 emit 时行为与原实现完全一致，流式与同步共用同一条护栏/闸门路径。
        """
        text = str(message or "").strip()
        token = str(confirm_token or "").strip()
        length_error = message_length_error(session_id, text)
        if length_error is not None:
            return length_error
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
                "terminal": "",
            }

        if token:
            session = self._sessions.get(str(session_id or "").strip())
            if session is None:
                stopped = self._stopped_payload(
                    "授权确认已被拒绝（会话不存在或已失效），本次不会发起扫描。请重新提出扫描请求。",
                    terminal="rejected",
                    error="confirmation_rejected",
                )
                stopped["session_id"] = str(session_id or "").strip()
                return stopped
            session.updated_at = time.time()
            result = self._handle_confirm(session, token, emit=emit)
            result.setdefault("session_id", session.session_id)
            return self._with_session_state(session, result)

        session = self._get_or_create_session(session_id)
        if isinstance(session.pending, dict):
            if _CANCEL_RE.match(text):
                result = self._handle_cancel(session)
                result["session_id"] = session.session_id
                self._remember(session, text, str(result.get("reply") or ""))
                return self._with_session_state(session, result)
            # 新消息（非取消）到来：旧待确认请求作废（不发起扫描）。
            session.pending = None
        if detect_scan_intent(text):
            result = self._handle_scan_intent(session, text)
        elif detect_cancel_intent(text):
            result = self._handle_cancel_intent(session, text)
        else:
            result = self._handle_readonly_turn(session, text, runtime, emit=emit)
        result["session_id"] = session.session_id
        reply = str(result.get("reply") or "")
        if reply:
            self._remember(session, text, reply)
        return self._with_session_state(session, result)

    def _with_session_state(self, session: "AgentSession", result: Dict[str, Any]) -> Dict[str, Any]:
        result["last_task_id"] = session.last_task_id
        result["last_summary"] = dict(session.last_summary)
        return result

    def _cancel_pending(self, session: "AgentSession") -> Dict[str, Any]:
        pending = session.pending if isinstance(session.pending, dict) else {}
        attempt = pending.get("attempt")
        session.pending = None
        payload = self._stopped_payload(
            "已取消，未发起扫描。",
            terminal="cancelled",
            error="confirmation_cancelled",
            attempt=int(attempt) if isinstance(attempt, int) and not isinstance(attempt, bool) else None,
        )
        return payload

    def cancel_pending(self, session_id: str = "") -> Dict[str, Any]:
        """用户主动取消当前会话里等待确认的扫描请求（终态 cancelled）。"""
        session = self._sessions.get(str(session_id or "").strip())
        if session is None:
            stopped = self._stopped_payload(
                "授权确认已被拒绝（会话不存在或已失效），本次不会发起扫描。请重新提出扫描请求。",
                terminal="rejected",
                error="confirmation_rejected",
            )
            stopped["session_id"] = str(session_id or "").strip()
            return stopped
        session.updated_at = time.time()
        if not isinstance(session.pending, dict):
            return self._with_session_state(
                session,
                self._stopped_payload(
                    "没有待确认的扫描请求，未发起扫描。", terminal="cancelled", error="confirmation_cancelled"
                ),
            )
        result = self._cancel_pending(session)
        result.setdefault("session_id", session.session_id)
        self._remember(session, "（取消）", str(result.get("reply") or ""))
        return self._with_session_state(session, result)

    def _handle_cancel(self, session: "AgentSession") -> Dict[str, Any]:
        return self._cancel_pending(session)

    def _error_payload(self, session_id: str, error: str, reply: str) -> Dict[str, Any]:
        return error_payload(session_id, error, reply)

    # ── 发起扫描：意图 → 闸门 → 提醒 → 用户确认 ──

    def _stopped_payload(
        self,
        reply: str,
        *,
        terminal: str,
        error: str,
        notice: str = "",
        tool_calls: Optional[List[Dict[str, Any]]] = None,
        refs: Optional[List[Dict[str, Any]]] = None,
        attempt: Optional[int] = None,
    ) -> Dict[str, Any]:
        """主动停止（系统闸门拒绝 / 用户取消 / 确认过期）的确定性响应：degraded=False。"""
        out: Dict[str, Any] = {
            "status": "stopped",
            "reply": reply,
            "terminal": terminal,
            "authorization_notice": notice,
            "requires_confirmation": None,
            "tool_calls": list(tool_calls or []),
            "evidence_refs": list(refs or [])[:20],
            "degraded": False,
            "error": error,
        }
        if attempt is not None:
            out["attempt"] = int(attempt)
        return out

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
            "terminal": "",
        }
        if not self.allow_scan:
            return self._stopped_payload(
                notice + "\n\n当前未开启内置 Agent 的发起扫描能力（默认关闭），本次扫描请求已被拒绝，不会发起任何扫描。"
                "如需开启，请由服务端/命令行显式使用 --agent-allow-scan，并用 --agent-allow-target 配置目标白名单。",
                terminal="rejected",
                error="scan_disabled",
                notice=notice,
            )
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
            return self._stopped_payload(
                notice + "\n\n目标 %s 不在内置 Agent 的目标白名单内，本次扫描请求已被拒绝，不会发起任何扫描。"
                "请由服务端在 --agent-allow-target 白名单中显式加入该目标后再试。" % target,
                terminal="rejected",
                error="target_not_allowed",
                notice=notice,
            )
        token = secrets.token_urlsafe(16)
        now = time.time()
        key = target + "|" + mode
        attempt = int(session.pending_attempts.get(key, 0)) + 1
        session.pending_attempts[key] = attempt
        schema = _pending_schema(target, mode)
        session.pending = {
            "token": token,
            "target": target,
            "mode": mode,
            "created_at": now,
            "attempt": attempt,
            "schema": schema,
            "state": "pending",
        }
        confirmation = {
            "token": token,
            "target": target,
            "mode": mode,
            "notice": notice,
            "attempt": attempt,
            "schema": schema,
            "state": "pending",
            "expires_at": round(now + PENDING_TTL_SEC, 3),
        }
        return {
            **base,
            "status": "needs_confirmation",
            "reply": (
                notice + "\n\n已确认目标 %s 在白名单内（模式 %s）。请确认该目标属于你或你已获得书面授权；"
                "点击确认后才会发起扫描。" % (target, mode)
            ),
            "requires_confirmation": confirmation,
        }

    def _handle_cancel_intent(self, session: AgentSession, message: str) -> Dict[str, Any]:
        """取消扫描：独立授权（取消开关 + 目标白名单范围），由**用户明示**发起。

        与发起扫描同构的顺序：取消能力已开启 → 目标任务在白名单内 → 执行取消。
        任何一步不满足都如实说明并停止；不代替用户操作、不绕过、被拒绝时任务状态不变。

        为什么模型不能自行取消：模型工具集只含只读工具，取消由运行时的确定性
        意图分支触发（用户明说才走），因此提示词注入无法凭空取消一个任务。
        """
        ctx = self.tool_context()
        base = {
            "authorization_notice": "",
            "requires_confirmation": None,
            "tool_calls": [],
            "evidence_refs": [],
            "degraded": False,
            "error": "",
            "terminal": "",
        }
        task_ids = extract_cancel_task_ids(message)
        task_id = task_ids[0] if task_ids else ""
        if not task_id and session.last_task_id and refers_to_last_task(message):
            task_id = session.last_task_id
        if not task_id:
            return {
                **base,
                "status": "needs_task_id",
                "reply": (
                    "要取消扫描，请先告诉我任务 ID（例如「取消扫描 agent-task-1」）；"
                    "取消只对目标在白名单内的任务生效，我先不动任何任务。"
                ),
            }
        if not self.allow_cancel:
            return self._stopped_payload(
                "当前未开启内置 Agent 的取消扫描能力（默认关闭），本次取消请求已被拒绝，任务状态未变。"
                "如需开启，请由服务端/命令行显式使用 --agent-allow-cancel，并用 --agent-allow-target "
                "配置目标白名单（取消权限与发起扫描权限互相独立，开了扫描不等于开了取消）。",
                terminal="rejected",
                error="cancel_disabled",
            )
        record: Dict[str, Any] = {"name": "cancel_scan", "arguments": {"task_id": task_id}, "ok": False}
        try:
            result = mcp_tools.call_tool(ctx, "cancel_scan", {"task_id": task_id})
        except mcp_tools.ToolError as exc:
            record["error"] = exc.message
            record["summary"] = "取消扫描被拒绝：%s" % exc.message
            return self._stopped_payload(
                "取消扫描被拒绝：%s" % exc.message,
                terminal="rejected",
                error=exc.code or "cancel_denied",
                tool_calls=[record],
                refs=[],
            )
        record["ok"] = True
        record["summary"] = _summarize_tool_result("cancel_scan", result)
        status = str(result.get("status") or "")
        reply = "已按你的要求处理取消请求：任务 %s 当前状态 %s。%s" % (
            task_id,
            status,
            str(result.get("message") or ""),
        )
        refs = _evidence_refs("cancel_scan", {"task_id": task_id}, result)
        return {
            **base,
            "status": "scan_cancelled",
            "reply": reply,
            "tool_calls": [record],
            "evidence_refs": refs,
        }

    def _handle_confirm(
        self,
        session: AgentSession,
        token: str,
        *,
        emit: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> Dict[str, Any]:
        notice = AUTHORIZATION_NOTICE
        pending = session.pending if isinstance(session.pending, dict) else None
        now = time.time()
        if not pending or not pending.get("token"):
            session.pending = None
            return self._stopped_payload(
                "授权确认已被拒绝（令牌无效、已使用或会话不匹配），本次不会发起扫描。请重新提出扫描请求。",
                terminal="rejected",
                error="confirmation_rejected",
            )
        attempt = int(pending.get("attempt") or 1)
        if not hmac.compare_digest(str(pending.get("token")), token):
            session.pending = None
            return self._stopped_payload(
                "授权确认已被拒绝（令牌无效、已使用或会话不匹配），本次不会发起扫描。请重新提出扫描请求。",
                terminal="rejected",
                error="confirmation_rejected",
                attempt=attempt,
            )
        if now - float(pending.get("created_at") or 0.0) > PENDING_TTL_SEC:
            session.pending = None
            return self._stopped_payload(
                "授权确认已过期，本次不会发起扫描。请重新提出扫描请求。",
                terminal="expired",
                error="confirmation_expired",
                attempt=attempt,
            )
        session.pending = None
        target = str(pending.get("target") or "")
        mode = str(pending.get("mode") or "u")
        ctx = self.tool_context()
        if not self.allow_scan or not ctx.target_allowed(target):
            return self._stopped_payload(
                notice + "\n\n扫描闸门未通过（开关关闭或目标不在白名单内），本次扫描请求已被拒绝，不会发起扫描。",
                terminal="rejected",
                error="scan_gate_denied",
                notice=notice,
                attempt=attempt,
            )

        record: Dict[str, Any] = {"name": "submit_scan", "arguments": {"target": target, "mode": mode}, "ok": False}
        self._emit(emit, {"type": "tool_started", "name": "submit_scan"})
        try:
            result = mcp_tools.call_tool(ctx, "submit_scan", {"target": target, "mode": mode})
            self._emit(emit, {"type": "tool_result", "name": "submit_scan", "status": "ok"})
            record["ok"] = True
            record["summary"] = _summarize_tool_result("submit_scan", result)
            refs = _evidence_refs("submit_scan", {"target": target, "mode": mode}, result)
            reply = (
                notice
                + "\n\n已确认授权并提交扫描（任务 %s，目标 %s，模式 %s）。可用「查看任务 %s 的状态」了解进度。"
                % (result.get("task_id", ""), target, mode, result.get("task_id", ""))
            )
            self._update_session_from_tool(session, "submit_scan", {"target": target, "mode": mode}, result)
            session.pending_attempts.pop(target + "|" + mode, None)
            self._remember(session, "（授权确认）", reply)
            return {
                "session_id": session.session_id,
                "status": "scan_submitted",
                "terminal": "",
                "reply": reply,
                "authorization_notice": notice,
                "requires_confirmation": None,
                "tool_calls": [record],
                "evidence_refs": refs,
                "degraded": False,
                "error": "",
                "attempt": attempt,
            }
        except mcp_tools.ToolError as exc:
            self._emit(emit, {"type": "tool_result", "name": "submit_scan", "status": "error"})
            record["error"] = exc.message
            record["summary"] = "发起扫描被拒绝：%s" % exc.message
            reply = notice + "\n\n发起扫描被拒绝：%s" % exc.message
            self._remember(session, "（授权确认）", reply)
            return self._stopped_payload(
                reply,
                terminal="rejected",
                error=exc.code or "scan_denied",
                notice=notice,
                tool_calls=[record],
                refs=[],
                attempt=attempt,
            )

    def _update_session_from_tool(self, session: AgentSession, name: str, args: Dict[str, Any], result: Any) -> None:
        """工具成功后记录最近任务与轻量摘要（只在内存，不含敏感原文）。"""
        task_id, summary = _build_task_summary(name, args if isinstance(args, dict) else {}, result)
        if task_id:
            session.last_task_id = task_id
            session.last_summary = summary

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
        *,
        emit: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> Tuple[Dict[str, Any], Dict[str, Any], List[Dict[str, Any]], bool]:
        record, tool_message, refs, has_unknown, _evidence = self._run_tool_call(call, allowed_names, ctx, emit=emit)
        return record, tool_message, refs, has_unknown

    def _fix_map_for(
        self,
        ctx: mcp_tools.ToolContext,
        name: str,
        result: Any,
    ) -> Dict[Tuple[str, str, str], Dict[str, str]]:
        """从引擎落库结果行取只读修复语料（get_results / get_report 证据引用用）。"""
        if name not in ("get_results", "get_report") or not isinstance(result, dict):
            return {}
        task_id = str(result.get("task_id") or "")
        storage = getattr(ctx, "storage", None)
        if not task_id or storage is None or not hasattr(storage, "get_results"):
            return {}
        try:
            rows = storage.get_results(task_id)
        except Exception:  # noqa: BLE001 - 修复语料读取失败不得影响工具结果
            return {}
        return _fix_map_from_rows(rows)

    def _run_tool_call(
        self,
        call: Dict[str, Any],
        allowed_names: set,
        ctx: mcp_tools.ToolContext,
        *,
        emit: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> Tuple[Dict[str, Any], Dict[str, Any], List[Dict[str, Any]], bool, Dict[str, Any]]:
        call_id = str(call.get("id") or "call")
        fn = call.get("function") if isinstance(call.get("function"), dict) else {}
        name = str(fn.get("name") or "")
        safe_name = _marker_value(name, 64) or "unknown"
        args, parse_err = _parse_tool_args(fn.get("arguments"))
        record: Dict[str, Any] = {"name": name, "arguments": {}, "ok": False}
        evidence: Dict[str, Any] = {"name": name, "arguments": {}, "result": None, "ok": False}
        refs: List[Dict[str, Any]] = []
        has_unknown = False
        if parse_err or args is None:
            record["error"] = parse_err or "工具参数无效。"
            evidence["error_code"] = "invalid_arguments"
            self._emit(emit, {"type": "tool_result", "name": safe_name, "status": "error"})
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
            self._emit(emit, {"type": "tool_result", "name": safe_name, "status": "error"})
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
            try:
                safe_args = _sanitize_result(args)
            except Exception:  # noqa: BLE001 - 脱敏失败即拒绝执行（fail-closed）
                # 脱敏失败 = 无法保证参数里没有凭据/敏感值 → 这一次工具调用**不执行**：
                # 既不按原始参数跑，也不把原始参数写进记录、证据、日志或返回值。
                record["arguments"] = {}
                evidence["arguments"] = {}
                record["error"] = "工具参数脱敏失败（内部错误详情已隐藏），本次工具调用已被拒绝、未执行。"
                evidence["error_code"] = "redaction_failed"
                self._emit(emit, {"type": "tool_result", "name": safe_name, "status": "error"})
                content_text = json.dumps(
                    {
                        "error": {
                            "code": "redaction_failed",
                            "message": record["error"],
                            "hint": "请如实说明该工具调用失败，不要编造数据结论；不要用同一组参数重试。",
                        }
                    },
                    ensure_ascii=False,
                )
            else:
                record["arguments"] = safe_args if isinstance(safe_args, dict) else {}
                evidence["arguments"] = record["arguments"]
                self._emit(emit, {"type": "tool_started", "name": safe_name})
                try:
                    result = mcp_tools.call_tool(ctx, name, args)
                except mcp_tools.ToolError as exc:
                    self._emit(emit, {"type": "tool_result", "name": safe_name, "status": "error"})
                    record["error"] = exc.message
                    evidence["error_code"] = exc.code
                    content_text = json.dumps(exc.to_payload(), ensure_ascii=False)
                except Exception:  # noqa: BLE001
                    self._emit(emit, {"type": "tool_result", "name": safe_name, "status": "error"})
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
                    try:
                        sanitized = _sanitize_result(result)
                    except Exception:  # noqa: BLE001 - 脱敏失败即不输出原始工具结果（fail-closed）
                        self._emit(emit, {"type": "tool_result", "name": safe_name, "status": "error"})
                        record["error"] = "工具结果脱敏失败（内部错误详情已隐藏）。"
                        evidence["error_code"] = "redaction_failed"
                        content_text = json.dumps(
                            {
                                "error": {
                                    "code": "redaction_failed",
                                    "message": record["error"],
                                    "hint": "请如实说明该工具调用失败，不要编造数据结论。",
                                }
                            },
                            ensure_ascii=False,
                        )
                    else:
                        record["ok"] = True
                        record["summary"] = _summarize_tool_result(name, sanitized)
                        fix_map = self._fix_map_for(ctx, name, sanitized)
                        refs = _evidence_refs(name, args, sanitized, fix_map=fix_map)
                        has_unknown = payload_has_unknown(sanitized)
                        evidence["ok"] = True
                        evidence["result"] = sanitized
                        content_text = _truncate(
                            json.dumps(sanitized, ensure_ascii=False, default=str), MAX_TOOL_CONTENT_CHARS
                        )
                        fallback_task_id = str(sanitized.get("task_id") or "") if isinstance(sanitized, dict) else ""
                        content_text = wrap_untrusted_tool_content(
                            name, args, content_text, fallback_task_id=fallback_task_id
                        )
                        self._emit(emit, {"type": "tool_result", "name": safe_name, "status": "ok"})
        tool_message = {"role": "tool", "tool_call_id": call_id, "name": name, "content": content_text}
        return record, tool_message, refs, has_unknown, evidence

    def _handle_readonly_turn(
        self,
        session: AgentSession,
        message: str,
        runtime: Any,
        *,
        emit: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> Dict[str, Any]:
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
        specs = select_readonly_tools(
            message,
            readonly_specs,
            has_history=bool(session.history),
            has_last_task=bool(session.last_task_id),
        )
        tool_defs = [_tool_definition(spec) for spec in specs]
        allowed_names = {spec.name for spec in specs}
        system_text = prompt.text
        context_block = _session_context_text(session)
        if context_block:
            system_text = prompt.text + "\n\n" + context_block
        messages: List[Dict[str, Any]] = [{"role": "system", "content": system_text}]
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
            self._record_gateway_result(result)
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
                        session=session,
                        emit=emit,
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
                self._record_gateway_result(retry)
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
                            session=session,
                            emit=emit,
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
                session=session,
            )
        return self._max_tool_steps_payload(tool_records, tool_evidence, refs)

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
        session: Optional[AgentSession] = None,
        *,
        emit: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> bool:
        """执行模型的一轮工具调用并追加消息/记录；返回其中是否出现 UNKNOWN。"""
        has_unknown = False
        messages.append({"role": "assistant", "content": content or "", "tool_calls": calls})
        for call in calls:
            record, tool_message, call_refs, call_unknown, evidence = self._run_tool_call(
                call, allowed_names, ctx, emit=emit
            )
            tool_records.append(record)
            refs.extend(call_refs)
            tool_evidence.append(evidence)
            if session is not None and record.get("ok"):
                args = evidence.get("arguments") if isinstance(evidence.get("arguments"), dict) else {}
                self._update_session_from_tool(session, str(record.get("name") or ""), args, evidence.get("result"))
            has_unknown = has_unknown or call_unknown
            messages.append(tool_message)
        return has_unknown

    def _known_task_ids(self, session: Optional[AgentSession] = None) -> Set[str]:
        """任务 ID 声明核验的**额外**合法基准：会话已知的 last_task_id 与引擎存储里真实存在的任务。

        这些 ID 不是编造的（用户能在扫描器里看到它们），按「无依据声明」降级属于误伤；
        基准之外的编造 ID 仍然照旧降级。读不到就返回空集（绝不因此放宽拦截）。
        """
        out: Set[str] = set()
        if session is not None and session.last_task_id:
            out.add(str(session.last_task_id).strip())
        storage = self.storage
        if storage is not None and hasattr(storage, "list_tasks"):
            try:
                rows = storage.list_tasks(limit=200)
            except Exception:  # noqa: BLE001 - 读取失败只是没有基准，不放宽拦截
                rows = []
            for row in rows:
                task_id = row.get("task_id") if isinstance(row, dict) else ""
                if task_id:
                    out.add(str(task_id).strip())
        return {item for item in out if item}

    def _max_tool_steps_payload(
        self,
        tool_records: List[Dict[str, Any]],
        tool_evidence: List[Dict[str, Any]],
        refs: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """工具调用步数耗尽时的降级响应。

        卡在「任务不存在」时直接告诉用户怎么给 task_id，而不是只丢一句「步数达到上限」。
        """
        if any(str(item.get("error_code") or "") == "task_not_found" for item in tool_evidence):
            return self._fallback_payload(
                "无法确定你指的是哪一次扫描：工具返回「任务不存在」（本轮没有可用的 task_id）。"
                "请直接给我 task_id，或让我先列出最近的任务再挑一个。",
                error="max_tool_steps",
                tool_calls=tool_records,
                refs=refs,
            )
        return self._fallback_payload(
            "工具调用步数达到上限，本次未形成最终结论；已返回的工具结果见下。",
            error="max_tool_steps",
            tool_calls=tool_records,
            refs=refs,
        )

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
        session: Optional[AgentSession] = None,
    ) -> Dict[str, Any]:
        """只读最终回复：数据类回合剥离复述提醒；所有只读回复一律核验声明后再输出。"""
        raw = content.strip()
        stripped = strip_authorization_notice(raw)
        cleaned = stripped if data_question else raw
        if not cleaned:
            return self._fallback_payload(
                "模型返回了空结果，本次未形成结论。",
                error="empty_output",
                tool_calls=tool_records,
                refs=refs,
                usage=usage,
            )
        # 声明核验不依赖 data_question：寒暄 / 身份 / 规则问答同样对完整回复核验
        # （扫描提交声明、任务 ID 与计数一律核对，不通过即降级，流式不会下发被降级内容）。
        issues = verify_reply_claims(
            stripped,
            tool_evidence,
            scan_submitted=False,
            known_task_ids=self._known_task_ids(session),
        )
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
            "terminal": "",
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
            "terminal": "",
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
    "STREAM_CHUNK_CHARS",
    "UNTRUSTED_TOOL_DATA_BEGIN",
    "UNTRUSTED_TOOL_DATA_END",
    "chunk_stream_text",
    "error_payload",
    "message_length_error",
    "message_too_long_payload",
    "unwrap_untrusted_tool_content",
    "wrap_untrusted_tool_content",
]
