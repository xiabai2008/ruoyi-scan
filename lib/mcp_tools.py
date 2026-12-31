"""v2.9 MCP 工具层：与传输层解耦的进程内工具集合。

为什么要单独一层
================
MCP 只是「把外部 AI 助手接进来」的一层协议适配。真正需要长期稳定的不是协议，
而是**工具的行为契约**（返回什么、拒绝什么、边界在哪）。所以本模块刻意不 import
任何 MCP SDK：它是一组普通函数 + 一张工具表，MCP Server（stdio 传输）与未来的
内置 Agent（自然语言 + function calling）共用同一层实现，不会出现两套口径。

边界（与项目既有架构原则一致：判定权在引擎，AI/助手只做解释和建议）
======================================================================
- **判定权在引擎**：本模块不复制任何判定或排序逻辑。
  报告结论来自 `core/report.py::ReportBuilder`（含去重聚合、风险分布、覆盖度），
  复扫计划来自 `lib/rescan_planner.build_rescan_plan`。
  工具返回的结论与「直接调用引擎」逐字一致（AI 说明层不在本模块内）。
- **不提供改写判定的入口**：没有任何工具能写入 status / severity / 计划顺序 /
  插件集合。助手只能读，只能让引擎去判。
- **不接收凭据**：参数里任何形似凭据的键（api_key / token / password / cookie …）
  递归命中即拒绝；错误文案只回显**键名**，绝不回显值。
  （比 `api/routes/plan.py` 的 5 个顶层键检查更严：嵌套、大小写、变体都覆盖。）
- **不接受任意文件路径**：报告/结论只按 task_id 从存储层取，不提供路径参数。
- **错误不回显内部细节**：错误只给「错误码 + 一句人话」，不含绝对路径、堆栈、
  凭据值。调用方拿不到服务器内部结构。
- **只读默认**：所有工具默认只读。唯一的主动工具（发起扫描）默认关闭，
  需显式开启且目标在白名单内，否则明确拒绝且不产生任何扫描。
- **取消扫描有独立授权**（v2.10）：`cancel_scan` 是破坏性操作，**不进默认工具表**，
  也**不随发起扫描能力一起放开**——必须另开 `--mcp-allow-cancel` / `--agent-allow-cancel`，
  且只作用于「目标在白名单内」的任务；持有 scan 能力**不等于**持有 cancel 能力，
  持有 cancel 能力也**不等于**能取消白名单外的任务（见 `ToolContext.cancel_enabled` /
  `cancel_target_allowed`）。
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, replace
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.storage import Storage

MCP_TOOL_VERSION = "1.0"

# ── 凭据键识别 ───────────────────────────────────────────────────────────────
# 为什么要递归全量匹配，而不是像 api/routes/plan.py 那样只看 5 个顶层键：
# 上一轮留下的缺口是「api_key_env / api_key_file / 嵌套写法」都被忽略。
# MCP 的参数由外部助手构造，形状不可控，因此这里对**任意层级**的键做归一化匹配。
#
# 归一化：去掉所有非字母数字字符并转小写（api_key / API-KEY / apiKey → apikey）。
_SECRET_EXACT = {
    "apikey",
    "key",
    "secret",
    "token",
    "password",
    "passwd",
    "pwd",
    "pass",
    "passphrase",
    "credential",
    "credentials",
    "authorization",
    "cookie",
    "session",
    "bearer",
    "auth",
    "privatekey",
    "accesskey",
    "accesskeyid",
    "secretkey",
    "clientsecret",
    "nvdapikey",
    "openaiapikey",
    "deepseekapikey",
}
# 后缀匹配：xxx_api_key / myToken / user_password 之类
_SECRET_SUFFIX = (
    "apikey",
    "token",
    "secret",
    "password",
    "passwd",
    "pwd",
    "cookie",
    "accesskey",
    "privatekey",
    "clientsecret",
    "authorization",
    "credential",
    "credentials",
    "sessionkey",
)
# 分段匹配：把键名按分隔符与驼峰拆开，命中任一「凭据词」即判定。
# 这一层解决 api_key_env / apiKey / API-KEY 这类形态：
# 归一化后它们分别是 apikeyenv / apikey / apikey，只靠全串匹配会漏掉前者。
_SECRET_SEGMENTS = {
    "key",
    "apikey",
    "token",
    "secret",
    "password",
    "passwd",
    "pwd",
    "pass",
    "passphrase",
    "credential",
    "credentials",
    "authorization",
    "cookie",
    "session",
    "bearer",
    "auth",
    "privatekey",
    "accesskey",
    "accesskeyid",
    "secretkey",
    "clientsecret",
}


def _key_segments(key: Any) -> List[str]:
    """键名分段：api_key_env → [api, key, env]；apiKey → [api, key]。"""
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(key))
    return [part.lower() for part in re.split(r"[^A-Za-z0-9]+", text) if part]


class ToolError(Exception):
    """工具层错误。

    message 是给外部助手看的安全文案：不含绝对路径、不含堆栈、不含凭据值；
    hint 是给模型可操作的下一步（例如该用哪个工具、如何获取 task_id）。
    对外错误负载固定只含 code / message / hint 三个字段。
    """

    def __init__(self, code: str, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.hint = hint

    def to_payload(self) -> Dict[str, Any]:
        return {"error": {"code": self.code, "message": self.message, "hint": self.hint}}


@dataclass
class ToolContext:
    """工具层运行上下文（由 CLI / MCP Server / 未来的内置 Agent 注入）。"""

    storage: Storage
    registry: Optional[Any] = None
    orchestrator: Optional[Any] = None
    # 主动工具开关：默认关闭（零配置等价）
    allow_scan: bool = False
    # 目标白名单：只有显式列出的目标才允许发起扫描
    allow_targets: Tuple[str, ...] = ()
    # 拒绝文案里引用的开关名：MCP 与内置 Agent 各管各的配置，共用工具层但口径独立
    scan_flag: str = "--mcp-allow-scan"
    target_flag: str = "--mcp-allow-target"
    # 取消扫描的**独立**授权开关：默认关闭。
    # 与 allow_scan 互不影响——持有发起扫描能力不等于持有取消能力（反之亦然）。
    allow_cancel: bool = False
    # 取消开关在拒绝文案里引用的名字（MCP 与内置 Agent 各管各的）
    cancel_flag: str = "--mcp-allow-cancel"

    def scan_enabled(self) -> bool:
        """主动工具是否已显式开启。"""
        return bool(self.allow_scan)

    def target_allowed(self, target: str) -> bool:
        """目标是否在白名单内（未开启主动工具时一律 False）。"""
        if not self.allow_scan:
            return False
        return any(_target_matches(target, allowed) for allowed in self.allow_targets)

    def cancel_enabled(self) -> bool:
        """取消扫描能力是否已显式开启（独立于发起扫描开关）。"""
        return bool(self.allow_cancel)

    def cancel_target_allowed(self, target: str) -> bool:
        """取消的作用范围：目标必须在白名单内。

        未开启取消能力时一律 False；**不依赖 allow_scan**——取消与发起扫描是
        两套独立授权，开了一个不会顺带打开另一个。
        """
        if not self.allow_cancel:
            return False
        return any(_target_matches(target, allowed) for allowed in self.allow_targets)


@dataclass(frozen=True)
class ToolAnnotations:
    """显式 MCP 工具注解（协议键：readOnlyHint / destructiveHint / idempotentHint / openWorldHint）。

    每个工具的四个值都在 `TOOL_SPECS` 中逐条显式写出，不从 read_only / requires_scan
    推导——注解是给客户端的语义声明，必须与工具真实副作用一致。
    """

    read_only_hint: bool
    destructive_hint: bool
    idempotent_hint: bool
    open_world_hint: bool

    def to_dict(self) -> Dict[str, bool]:
        return {
            "readOnlyHint": self.read_only_hint,
            "destructiveHint": self.destructive_hint,
            "idempotentHint": self.idempotent_hint,
            "openWorldHint": self.open_world_hint,
        }


@dataclass(frozen=True)
class ToolSpec:
    """一张工具的声明（名称、说明、入参/出参 schema、显式注解、处理函数）。"""

    name: str
    title: str
    description: str
    input_schema: Dict[str, Any]
    output_schema: Dict[str, Any]
    annotations: ToolAnnotations
    handler: Callable[[ToolContext, Dict[str, Any]], Dict[str, Any]]
    read_only: bool = True
    requires_scan: bool = False


# ── 通用小工具 ───────────────────────────────────────────────────────────────


def _normalize_key(key: Any) -> str:
    """参数键归一化：去非字母数字 + 转小写。"""
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def find_credential_keys(payload: Any, path: str = "") -> List[str]:
    """递归找出形似凭据的键（只回显键名，不回显值）。

    覆盖嵌套 dict / list，键名做归一化后按「精确匹配 + 后缀匹配」判定。
    """
    hits: List[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            norm = _normalize_key(key)
            where = "%s%s" % (path, str(key))
            segments = _key_segments(key)
            if (
                norm in _SECRET_EXACT
                or norm.endswith(_SECRET_SUFFIX)
                or any(segment in _SECRET_SEGMENTS for segment in segments)
            ):
                hits.append(where)
            hits.extend(find_credential_keys(value, "%s." % where))
    elif isinstance(payload, (list, tuple)):
        for index, item in enumerate(payload):
            hits.extend(find_credential_keys(item, "%s[%d]." % (path, index)))
    return hits


def _split_target(url: Any) -> Optional[Tuple[str, str, str, str]]:
    """把目标拆成 (scheme, host, port, path)；非法目标返回 None。

    含 userinfo（http://user:pass@host）的目标直接判非法——那是在 URL 里塞凭据。
    """
    raw = str(url or "").strip()
    if not raw:
        return None
    scheme = ""
    for candidate in ("http://", "https://"):
        if raw.lower().startswith(candidate):
            scheme = candidate[:-3]
            raw = raw[len(candidate) :]
            break
    else:
        return None
    hostport, _, path = raw.partition("/")
    path = "/" + path if path else "/"
    if "@" in hostport or not hostport:
        return None
    host, _, port = hostport.partition(":")
    if not host:
        return None
    return (scheme, host.lower(), port, path)


def _target_matches(target: Any, allowed: Any) -> bool:
    """白名单匹配：scheme + host + port 必须一致，路径按前缀匹配。

    未显式写端口时按协议默认端口比较（http=80 / https=443），
    避免「白名单写了不带端口的域名、目标却是 8080」这种误放行。
    """
    left = _split_target(target)
    right = _split_target(allowed)
    if not left or not right:
        return False
    l_scheme, l_host, l_port, l_path = left
    r_scheme, r_host, r_port, r_path = right
    if l_scheme != r_scheme or l_host != r_host:
        return False
    default_port = "80" if l_scheme == "http" else "443"
    if (l_port or default_port) != (r_port or default_port):
        return False
    return l_path.startswith(r_path)


def _task_id_of(task: Dict[str, Any]) -> str:
    return str(task.get("task_id") or "")


def _task_summary(task: Dict[str, Any]) -> Dict[str, Any]:
    """任务摘要（只取安全字段：不回显本地绝对路径、不回显凭据）。"""
    return {
        "task_id": _task_id_of(task),
        "status": str(task.get("status") or ""),
        "target": str(task.get("target") or ""),
        "mode": str(task.get("mode") or ""),
        "started_at": float(task.get("started_at") or 0.0),
        "finished_at": float(task.get("finished_at") or 0.0),
        "duration": float(task.get("duration") or 0.0),
        "request_count": int(task.get("request_count") or 0),
        "result_count": int(task.get("result_count") or 0),
        "confirmed_count": int(task.get("confirmed_count") or 0),
        "unknown_count": int(task.get("unknown_count") or 0),
        "safe_count": int(task.get("safe_count") or 0),
        "error": str(task.get("error") or ""),
    }


def _relative_reports(task: Dict[str, Any]) -> List[str]:
    """任务产出的报告文件（只保留工作目录内的相对路径）。"""
    out: List[str] = []
    for raw in task.get("report_paths") or []:
        path = str(raw or "").replace("\\", "/")
        if not path or path.startswith("/") or ":" in path.split("/")[0]:
            continue
        if ".." in path.split("/"):
            continue
        out.append(path)
    return out


# ── 输出 schema（工具声明用；真实输出必须通过校验） ──────────────────────────


def _out_schema(properties: Dict[str, Any], required: Optional[List[str]] = None) -> Dict[str, Any]:
    schema: Dict[str, Any] = {"type": "object", "properties": properties, "additionalProperties": False}
    if required:
        schema["required"] = list(required)
    return schema


_TASK_SUMMARY_PROPERTIES: Dict[str, Any] = {
    "task_id": {"type": "string"},
    "status": {"type": "string"},
    "target": {"type": "string"},
    "mode": {"type": "string"},
    "started_at": {"type": "number"},
    "finished_at": {"type": "number"},
    "duration": {"type": "number"},
    "request_count": {"type": "integer"},
    "result_count": {"type": "integer"},
    "confirmed_count": {"type": "integer"},
    "unknown_count": {"type": "integer"},
    "safe_count": {"type": "integer"},
    "error": {"type": "string"},
}
_TASK_SUMMARY_REQUIRED = list(_TASK_SUMMARY_PROPERTIES)
_TASK_SUMMARY_SCHEMA = _out_schema(dict(_TASK_SUMMARY_PROPERTIES), _TASK_SUMMARY_REQUIRED)
_TASK_DETAIL_SCHEMA = _out_schema(
    {**_TASK_SUMMARY_PROPERTIES, "coverage": {"type": ["object", "null"]}},
    [*_TASK_SUMMARY_REQUIRED, "coverage"],
)
_LIST_REPORT_ITEM_SCHEMA = _out_schema(
    {
        **_TASK_SUMMARY_PROPERTIES,
        "finding_count": {"type": "integer"},
        "report_files": {"type": "array", "items": {"type": "string"}},
    },
    [*_TASK_SUMMARY_REQUIRED, "finding_count", "report_files"],
)
_PLUGIN_ITEM_SCHEMA = _out_schema(
    {
        "package": {"type": "string"},
        "name": {"type": "string"},
        "severity": {"type": "string"},
        "category": {"type": "string"},
        "cve": {"type": "string"},
    },
    ["package", "name", "severity", "category", "cve"],
)
_CAPABILITY_ITEM_SCHEMA = _out_schema(
    {
        "id": {"type": "string"},
        "name": {"type": "string"},
        "level": {"type": "string"},
        "level_label": {"type": "string"},
        "evidence": {"type": "string"},
        "note": {"type": "string"},
        "deprecated": {"type": "string"},
    },
    ["id", "name", "level", "level_label", "evidence", "note", "deprecated"],
)
_FINDING_SCHEMA = _out_schema(
    {
        "name": {"type": "string"},
        "status": {"type": "string"},
        "severity": {"type": "string"},
        "url": {"type": "string"},
    },
    ["name", "status", "severity", "url"],
)
_REPORT_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "target": {"type": "string"},
        "scan_time": {"type": ["number", "string"]},
        "duration_sec": {"type": "number"},
        "request_count": {"type": "integer"},
        "plugin_metrics": {"type": "array"},
        "mode": {"type": "string"},
        "meta": {"type": "object"},
        "fingerprint": {"type": ["object", "null"]},
        "version_matrix": {"type": "array"},
        "blocked": {"type": ["object", "null"]},
        "waf": {"type": ["object", "null"]},
        "risk_distribution": {"type": "object"},
        "vuln_count": {"type": "integer"},
        "host_level_count": {"type": "integer"},
        "unknown_reasons": {"type": "object"},
        "unknown_next_actions": {"type": "object"},
        "coverage": {"type": "object"},
    },
    "required": [
        "target",
        "scan_time",
        "duration_sec",
        "request_count",
        "plugin_metrics",
        "mode",
        "meta",
        "fingerprint",
        "version_matrix",
        "blocked",
        "waf",
        "risk_distribution",
        "vuln_count",
        "host_level_count",
        "unknown_reasons",
        "unknown_next_actions",
    ],
}
_PLAN_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "schema_version": {"type": "string"},
        "feature": {"type": "string"},
        "target": {"type": "string"},
        "mode": {"type": "string"},
        "source": {"type": "string"},
        "source_kind": {"type": "string"},
        "summary": {"type": "object"},
        "steps": {"type": "array", "items": {"type": "object"}},
    },
    "required": ["schema_version", "feature", "target", "mode", "source", "source_kind", "summary", "steps"],
}

# ── 工具实现 ─────────────────────────────────────────────────────────────────


def _tool_list_plugins(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    """列出插件包、框架类别与插件元信息。"""
    from core import loader

    packages = loader.discover_plugin_packages()
    plugins: List[Dict[str, Any]] = []
    for package in packages:
        try:
            classes = loader.load_plugins(package)
        except Exception:  # noqa: BLE001 - 单个包加载失败不应让整个工具失败
            classes = []
        for cls in classes:
            plugins.append(
                {
                    "package": package,
                    "name": str(getattr(cls, "name", "") or getattr(cls, "__name__", "")),
                    "severity": str(getattr(cls, "severity", "") or ""),
                    "category": str(getattr(cls, "category", "") or ""),
                    "cve": str(getattr(cls, "cve", "") or ""),
                }
            )
    return {
        "packages": packages,
        "categories": loader.known_categories(),
        "plugins": plugins,
        "count": len(plugins),
    }


def _tool_get_capabilities(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    """列出非插件能力分级（事实源：config/capability_levels.py）。"""
    from config.capability_levels import CAPABILITIES, LEVEL_LABEL, counts

    return {
        "capabilities": [
            {
                "id": str(cap.get("id") or ""),
                "name": str(cap.get("name") or ""),
                "level": str(cap.get("level") or ""),
                "level_label": LEVEL_LABEL.get(str(cap.get("level") or ""), ""),
                "evidence": str(cap.get("evidence") or ""),
                "note": str(cap.get("note") or ""),
                "deprecated": str(cap.get("deprecated") or ""),
            }
            for cap in CAPABILITIES
        ],
        "counts": counts(),
    }


def _tool_list_tasks(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    """列出扫描任务。"""
    limit = int(args.get("limit") or 50)
    rows = ctx.storage.list_tasks(limit=limit)
    return {"tasks": [_task_summary(row) for row in rows], "count": len(rows)}


def _tool_list_reports(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    """列出可读取的报告（按任务维度，不接受任意文件路径）。"""
    limit = int(args.get("limit") or 50)
    rows = ctx.storage.list_tasks(limit=limit)
    reports: List[Dict[str, Any]] = []
    for row in rows:
        task_id = _task_id_of(row)
        findings = ctx.storage.get_results(task_id) if task_id else []
        summary = _task_summary(row)
        summary["finding_count"] = len(findings)
        summary["report_files"] = _relative_reports(row)
        reports.append(summary)
    return {"reports": reports, "count": len(reports)}


def _require_task(ctx: ToolContext, task_id: str) -> Dict[str, Any]:
    task = ctx.storage.get_task(task_id)
    if not task:
        raise ToolError(
            "task_not_found",
            "任务不存在：%s" % task_id,
            "请先用 list_tasks 查看可用的 task_id，再用正确的 task_id 调用本工具。",
        )
    return task


def _tool_get_task(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    """读取单个任务的状态与结论摘要。"""
    task = _require_task(ctx, str(args.get("task_id") or ""))
    summary = _task_summary(task)
    coverage = task.get("coverage")
    summary["coverage"] = coverage if isinstance(coverage, dict) else None
    return {"task": summary}


def _tool_get_results(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    """读取任务的结果明细（引擎落库的原始行）。"""
    task_id = str(args.get("task_id") or "")
    _require_task(ctx, task_id)
    rows = ctx.storage.get_results(task_id)
    offset = max(0, int(args.get("offset") or 0))
    limit = max(1, min(int(args.get("limit") or 200), 1000))
    window = rows[offset : offset + limit]
    return {
        "task_id": task_id,
        "total": len(rows),
        "offset": offset,
        "returned": len(window),
        "results": window,
    }


def _rows_to_results(rows: List[Dict[str, Any]]) -> List[Any]:
    """把落库的结果行还原成引擎的 ScanResult（报告构建的输入契约）。"""
    from common.models import Evidence, ScanResult

    fields = (
        "kind",
        "name",
        "severity",
        "status",
        "url",
        "evidence",
        "extra",
        "fix",
        "fix_detail",
        "reproduce",
        "cve",
        "cvss_score",
        "cvss_vector",
        "compliance",
        "unknown_reason",
    )
    out: List[Any] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        kwargs: Dict[str, Any] = {name: row[name] for name in fields if name in row}
        kwargs.setdefault("kind", "info")
        kwargs.setdefault("name", "")
        evidence = row.get("evidence_v2")
        if isinstance(evidence, dict):
            kwargs["evidence_v2"] = Evidence.from_dict(evidence)
        try:
            out.append(ScanResult(**kwargs))
        except TypeError:
            continue
    return out


def _tool_get_report(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    """读取某份报告的结论（由引擎的 ReportBuilder 计算，不是本模块自己判）。"""
    from core.report import ReportBuilder

    task_id = str(args.get("task_id") or "")
    task = _require_task(ctx, task_id)
    rows = ctx.storage.get_results(task_id)
    summary = {
        "started_at": task.get("started_at", 0.0),
        "duration": task.get("duration", 0.0),
        "request_count": task.get("request_count", 0),
        "mode": task.get("mode", ""),
        "fingerprint": task.get("fingerprint") or {},
        "plugin_metrics": task.get("plugin_metrics") or [],
    }
    builder = ReportBuilder(
        _rows_to_results(rows),
        target=str(task.get("target") or ""),
        summary=summary,
        coverage=task.get("coverage"),
    )
    report = builder.to_dict()
    findings = [
        {
            "name": str(getattr(item, "name", "") or ""),
            "status": str(getattr(item, "status", "") or ""),
            "severity": str(getattr(item, "severity", "") or ""),
            "url": str(getattr(item, "url", "") or ""),
        }
        for item in builder.sorted_results()[:20]
    ]
    report.pop("results", None)
    return {
        "task_id": task_id,
        "report": report,
        "findings": findings,
        "finding_count": len(rows),
    }


def _tool_get_ai_analysis(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    """读取任务的 AI 侧车说明（AI 未启用时如实返回 disabled）。"""
    task_id = str(args.get("task_id") or "")
    feature = str(args.get("feature") or "")
    _require_task(ctx, task_id)
    envelope = ctx.storage.get_ai_analysis(task_id, feature or None)
    if not isinstance(envelope, dict):
        return {
            "task_id": task_id,
            "status": "disabled",
            "reason": "not_found",
            "analysis": None,
        }
    return {
        "task_id": task_id,
        "status": str(envelope.get("status") or "disabled"),
        "enabled": bool(envelope.get("enabled")),
        "reason": str(envelope.get("reason") or ""),
        "model": str(envelope.get("model") or ""),
        "prompt_version": str(envelope.get("prompt_version") or ""),
        "disclaimer": str(envelope.get("disclaimer") or ""),
        "analysis": envelope,
    }


def _tool_plan_rescan(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    """生成 UNKNOWN 复扫计划（排序与插件集合全部由确定性规划器给出）。"""
    from lib import rescan_planner

    task_id = str(args.get("task_id") or "")
    task = _require_task(ctx, task_id)
    rows = [row for row in ctx.storage.get_results(task_id) if isinstance(row, dict)]
    coverage = task.get("coverage") if isinstance(task.get("coverage"), dict) else None
    plan = rescan_planner.build_rescan_plan(
        rows,
        target=str(task.get("target") or ""),
        mode=str(task.get("mode") or ""),
        source=task_id,
        source_kind="task",
        coverage=coverage,
        request_count=int(task.get("request_count") or 0),
    )
    return {
        "task_id": task_id,
        "plan": plan,
        "ai": {
            "enabled": False,
            "status": "disabled",
            "reason": "not_requested",
            "advisory": str(plan.get("advisory") or ""),
        },
    }


def _normalize_probe_target(raw: Any) -> str:
    """在线探测目标归一化（拒绝 userinfo 形式，避免把凭据塞进 URL）。"""
    from core.http import normalize_scan_target

    try:
        normalized = normalize_scan_target(str(raw or ""))
    except ValueError:
        raise ToolError(
            "invalid_target",
            "目标 URL 无效（需 http:// 或 https:// 开头）。",
            "请提供 http:// 或 https:// 开头、且不含用户信息的目标 URL 后重试。",
        ) from None
    if _split_target(normalized) is None:
        raise ToolError(
            "invalid_target",
            "目标 URL 无效或包含凭据信息。",
            "请移除 URL 中的用户信息/凭据，改为 http:// 或 https:// 开头后重试。",
        )
    return normalized


def _tool_fingerprint(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    """在线指纹探测（只读轻量探测，不写入任务表；不接受任意路径/凭据）。"""
    from core.fingerprint import detect_cms, detect_waf
    from core.session import SessionManager

    target = _normalize_probe_target(args.get("target"))
    timeout = int(args.get("timeout") or 8)
    session = None
    try:
        session = SessionManager(timeout=timeout)
        fp = detect_cms(target, session)
        waf = detect_waf(target, session)
    except Exception:  # noqa: BLE001 - 细节不得外泄（可能含内部路径/堆栈）
        raise ToolError(
            "probe_failed",
            "指纹探测失败：目标不可达或响应异常。",
            "请先用 probe 检查目标是否可达，确认目标可访问后重试。",
        ) from None
    finally:
        if session is not None:
            try:
                session.close()
            except Exception:  # noqa: BLE001
                pass
    matched = getattr(fp, "matched", None)
    return {
        "target": target,
        "cms": str(getattr(fp, "cms", "") or ""),
        "version": str(getattr(fp, "version", "") or ""),
        "confidence": round(float(getattr(fp, "confidence", 0.0) or 0.0), 2),
        "matched": [str(item)[:120] for item in list(matched or [])[:20]] if isinstance(matched, (list, tuple)) else [],
        "waf": str((waf or {}).get("waf", "") or "") if isinstance(waf, dict) else "",
        "waf_display": str((waf or {}).get("display", "") or "") if isinstance(waf, dict) else "",
    }


def _tool_probe(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    """目标可达性预检（只读；不可达也是 200 语义的 ok=false，不伪装网络错误）。"""
    from core.http import preflight

    target = _normalize_probe_target(args.get("target"))
    timeout = int(args.get("timeout") or 5)
    started = time.time()
    try:
        ok, stage, reason = preflight(target, timeout=float(timeout))
    except Exception:  # noqa: BLE001
        raise ToolError(
            "probe_failed",
            "目标可达性预检失败（内部错误详情已隐藏）。",
            "请确认目标 URL 正确且网络可达后重试；不要编造探测结论。",
        ) from None
    safe_reason = " ".join(str(reason or "").split())[:200]
    return {
        "target": target,
        "ok": bool(ok),
        "stage": str(stage or "")[:40],
        "reason": safe_reason,
        "elapsed_ms": round((time.time() - started) * 1000),
    }


def _tool_submit_scan(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    """发起扫描（默认关闭；必须显式开启且目标在白名单内）。"""
    target = str(args.get("target") or "").strip()
    if not ctx.scan_enabled():
        raise ToolError(
            "scan_disabled",
            "发起扫描默认关闭：服务端需以 %s 显式开启，本次调用已被拒绝，未产生任何扫描。" % ctx.scan_flag,
            "不要重试发起扫描；可改用 list_tasks / get_results 查看已有任务，或请服务端显式开启 %s 并配置目标白名单。"
            % ctx.scan_flag,
        )
    if not ctx.target_allowed(target):
        raise ToolError(
            "target_not_allowed",
            "目标不在 %s 白名单内，本次调用已被拒绝，未产生任何扫描。" % ctx.target_flag,
            "请改用 %s 白名单内的目标；可先用 list_tasks 查看已有任务，或请服务端把该目标加入白名单。"
            % ctx.target_flag,
        )
    if ctx.orchestrator is None:
        raise ToolError(
            "scan_unavailable",
            "扫描编排器不可用，本次调用已被拒绝。",
            "不要假设扫描已提交；请稍后重试，或先用 list_tasks 查看已有任务。",
        )

    from core.orchestrator import ScanRequest

    mode = str(args.get("mode") or "u")
    timeout = int(args.get("timeout") or 10)
    request = ScanRequest(
        target=target,
        mode=mode,
        threads=1,
        timeout=timeout,
        report_dir="",
        report_format="none",
    )
    task_id = ctx.orchestrator.submit(request)
    return {
        "task_id": task_id,
        "status": "pending",
        "target": target,
        "mode": mode,
        "message": "扫描已提交；用 get_task 查状态、用 get_results 读结果。",
    }


def _tool_cancel_scan(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    """取消扫描任务（独立授权：默认关闭 + 只作用于白名单内的目标任务）。

    为什么取消要有**自己的**授权，而不是复用发起扫描的开关：
    - 发起扫描的能力（allow_scan）与取消的能力（allow_cancel）语义不同、风险不同；
      持有其中一个**不等于**持有另一个，否则「能发起扫描」就等于「能取消别处的任务」；
    - 取消是破坏性动作，即使开了取消能力，也只允许作用于**目标在白名单内**的任务，
      避免通过 task_id 越权取消其它目标正在跑的扫描；
    - 拒绝时必须给出明确错误码（cancel_disabled / cancel_target_not_allowed /
      task_not_found / cancel_unavailable），且**不改变任务状态**。
    """
    task_id = str(args.get("task_id") or "").strip()
    if not ctx.cancel_enabled():
        raise ToolError(
            "cancel_disabled",
            "取消扫描默认关闭：服务端需以 %s 显式开启，本次调用已被拒绝，任务状态未变。" % ctx.cancel_flag,
            "不要重试取消扫描；取消权限与发起扫描权限互相独立，请服务端显式开启 %s "
            "并配置目标白名单。" % ctx.cancel_flag,
        )
    task = ctx.storage.get_task(task_id) if task_id else None
    if not task:
        raise ToolError(
            "task_not_found",
            "任务不存在：%s" % task_id,
            "请先用 list_tasks 查看可用的 task_id，再用正确的 task_id 调用本工具。",
        )
    target = str(task.get("target") or "")
    if not ctx.cancel_target_allowed(target):
        raise ToolError(
            "cancel_target_not_allowed",
            "任务 %s 的目标不在 %s 白名单内，本次取消已被拒绝，任务状态未变。" % (task_id, ctx.target_flag),
            "请改用 %s 白名单内的目标任务；取消权限独立于发起扫描权限，"
            "不会因为能发起扫描就自动获得取消权限。" % ctx.target_flag,
        )
    if ctx.orchestrator is None:
        raise ToolError(
            "cancel_unavailable",
            "扫描编排器不可用，本次取消已被拒绝，任务状态未变。",
            "不要假设任务已取消；请稍后重试，或先用 get_task 查看任务状态。",
        )
    status = str(task.get("status") or "")
    if status in ("done", "failed", "cancelled", "interrupted"):
        # 已是终态：幂等返回当前状态（与 Web API 的 DELETE /scan/{task_id} 口径一致）
        return {
            "task_id": task_id,
            "status": status,
            "target": target,
            "message": "任务已处于终态（%s），无需取消，状态未变。" % status,
        }
    if not ctx.orchestrator.cancel(task_id):
        # 任务不在执行队列中（线程可能刚结束）：以存储层记录的状态为准，不谎报已取消
        return {
            "task_id": task_id,
            "status": status or "unknown",
            "target": target,
            "message": "任务不在执行队列中，未执行取消；请用 get_task 核对当前状态。",
        }
    return {
        "task_id": task_id,
        "status": "cancelled",
        "target": target,
        "message": "已请求取消任务 %s：已收集的结果保留，不再启动后续插件。" % task_id,
    }


# ── 工具表 ───────────────────────────────────────────────────────────────────

_NO_ARGS: Dict[str, Any] = {"type": "object", "properties": {}, "additionalProperties": False}


def _schema(properties: Dict[str, Any], required: Optional[List[str]] = None) -> Dict[str, Any]:
    schema: Dict[str, Any] = {
        "type": "object",
        "properties": properties,
        "additionalProperties": False,
    }
    if required:
        schema["required"] = list(required)
    return schema


_OUT_LIST_PLUGINS = _out_schema(
    {
        "packages": {"type": "array", "items": {"type": "string"}},
        "categories": {"type": "array", "items": {"type": "string"}},
        "plugins": {"type": "array", "items": _PLUGIN_ITEM_SCHEMA},
        "count": {"type": "integer"},
    },
    ["packages", "categories", "plugins", "count"],
)
_OUT_GET_CAPABILITIES = _out_schema(
    {
        "capabilities": {"type": "array", "items": _CAPABILITY_ITEM_SCHEMA},
        "counts": _out_schema(
            {
                "verified": {"type": "integer"},
                "experimental": {"type": "integer"},
                "code-only": {"type": "integer"},
            },
            ["verified", "experimental", "code-only"],
        ),
    },
    ["capabilities", "counts"],
)
_OUT_LIST_TASKS = _out_schema(
    {"tasks": {"type": "array", "items": _TASK_SUMMARY_SCHEMA}, "count": {"type": "integer"}},
    ["tasks", "count"],
)
_OUT_LIST_REPORTS = _out_schema(
    {"reports": {"type": "array", "items": _LIST_REPORT_ITEM_SCHEMA}, "count": {"type": "integer"}},
    ["reports", "count"],
)
_OUT_GET_TASK = _out_schema({"task": _TASK_DETAIL_SCHEMA}, ["task"])
_OUT_GET_RESULTS = _out_schema(
    {
        "task_id": {"type": "string"},
        "total": {"type": "integer"},
        "offset": {"type": "integer"},
        "returned": {"type": "integer"},
        "results": {"type": "array", "items": {"type": "object"}},
    },
    ["task_id", "total", "offset", "returned", "results"],
)
_OUT_GET_REPORT = _out_schema(
    {
        "task_id": {"type": "string"},
        "report": _REPORT_SCHEMA,
        "findings": {"type": "array", "items": _FINDING_SCHEMA},
        "finding_count": {"type": "integer"},
    },
    ["task_id", "report", "findings", "finding_count"],
)
_OUT_GET_AI_ANALYSIS = _out_schema(
    {
        "task_id": {"type": "string"},
        "status": {"type": "string"},
        "reason": {"type": "string"},
        "enabled": {"type": "boolean"},
        "model": {"type": "string"},
        "prompt_version": {"type": "string"},
        "disclaimer": {"type": "string"},
        "analysis": {"type": ["object", "null"]},
    },
    ["task_id", "status", "reason", "analysis"],
)
_OUT_PLAN_RESCAN = _out_schema(
    {
        "task_id": {"type": "string"},
        "plan": _PLAN_SCHEMA,
        "ai": _out_schema(
            {
                "enabled": {"type": "boolean"},
                "status": {"type": "string"},
                "reason": {"type": "string"},
                "advisory": {"type": "string"},
            },
            ["enabled", "status", "reason", "advisory"],
        ),
    },
    ["task_id", "plan", "ai"],
)
_OUT_FINGERPRINT = _out_schema(
    {
        "target": {"type": "string"},
        "cms": {"type": "string"},
        "version": {"type": "string"},
        "confidence": {"type": "number"},
        "matched": {"type": "array", "items": {"type": "string"}},
        "waf": {"type": "string"},
        "waf_display": {"type": "string"},
    },
    ["target", "cms", "version", "confidence", "matched", "waf", "waf_display"],
)
_OUT_PROBE = _out_schema(
    {
        "target": {"type": "string"},
        "ok": {"type": "boolean"},
        "stage": {"type": "string"},
        "reason": {"type": "string"},
        "elapsed_ms": {"type": "integer"},
    },
    ["target", "ok", "stage", "reason", "elapsed_ms"],
)
_OUT_SUBMIT_SCAN = _out_schema(
    {
        "task_id": {"type": "string"},
        "status": {"type": "string"},
        "target": {"type": "string"},
        "mode": {"type": "string"},
        "message": {"type": "string"},
    },
    ["task_id", "status", "target", "mode", "message"],
)

TOOL_SPECS: List[ToolSpec] = [
    ToolSpec(
        name="list_plugins",
        title="列出扫描插件",
        description="列出当前扫描器可用的插件包、框架类别与插件元信息（只读）。",
        input_schema=_NO_ARGS,
        output_schema=_OUT_LIST_PLUGINS,
        annotations=ToolAnnotations(
            read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False
        ),
        handler=_tool_list_plugins,
    ),
    ToolSpec(
        name="get_capabilities",
        title="列出能力分级",
        description="列出扫描器的非插件能力及其证据强度分级（只读）。",
        input_schema=_NO_ARGS,
        output_schema=_OUT_GET_CAPABILITIES,
        annotations=ToolAnnotations(
            read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False
        ),
        handler=_tool_get_capabilities,
    ),
    ToolSpec(
        name="list_tasks",
        title="列出扫描任务",
        description="列出历史扫描任务（只读）。",
        input_schema=_schema(
            {
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 500,
                    "description": "返回条数上限（默认 50）",
                }
            }
        ),
        output_schema=_OUT_LIST_TASKS,
        annotations=ToolAnnotations(
            read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False
        ),
        handler=_tool_list_tasks,
    ),
    ToolSpec(
        name="list_reports",
        title="列出可读报告",
        description="按任务列出可读取的报告（只读）。报告只按任务 ID 索引，不接受任意文件路径。",
        input_schema=_schema(
            {
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 500,
                    "description": "返回条数上限（默认 50）",
                }
            }
        ),
        output_schema=_OUT_LIST_REPORTS,
        annotations=ToolAnnotations(
            read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False
        ),
        handler=_tool_list_reports,
    ),
    ToolSpec(
        name="get_task",
        title="读取任务状态",
        description="按 task_id 读取扫描任务的状态与结论摘要（只读）。",
        input_schema=_schema(
            {"task_id": {"type": "string", "description": "任务 ID（可先用 list_tasks 查询）"}}, ["task_id"]
        ),
        output_schema=_OUT_GET_TASK,
        annotations=ToolAnnotations(
            read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False
        ),
        handler=_tool_get_task,
    ),
    ToolSpec(
        name="get_results",
        title="读取扫描结果",
        description="按 task_id 读取引擎落库的结果明细（只读）。",
        input_schema=_schema(
            {
                "task_id": {"type": "string", "description": "任务 ID（可先用 list_tasks 查询）"},
                "offset": {"type": "integer", "minimum": 0, "description": "起始偏移（默认 0）"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 1000, "description": "返回条数（默认 200）"},
            },
            ["task_id"],
        ),
        output_schema=_OUT_GET_RESULTS,
        annotations=ToolAnnotations(
            read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False
        ),
        handler=_tool_get_results,
    ),
    ToolSpec(
        name="get_report",
        title="读取报告结论",
        description=(
            "按 task_id 读取该次扫描的报告结论（风险分布、覆盖度、按引擎顺序排列的命中摘要）。"
            "结论由引擎的报告构建器计算，与直接读取报告文件一致（只读）。"
        ),
        input_schema=_schema(
            {"task_id": {"type": "string", "description": "任务 ID（可先用 list_tasks 查询）"}}, ["task_id"]
        ),
        output_schema=_OUT_GET_REPORT,
        annotations=ToolAnnotations(
            read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False
        ),
        handler=_tool_get_report,
    ),
    ToolSpec(
        name="get_ai_analysis",
        title="读取 AI 说明",
        description=(
            "按 task_id 读取 AI 侧车说明（AI 未启用或无记录时如实返回 disabled）。AI 只写说明文字，改不了判定（只读）。"
        ),
        input_schema=_schema(
            {
                "task_id": {"type": "string", "description": "任务 ID（可先用 list_tasks 查询）"},
                "feature": {"type": "string", "description": "功能名（如 rescan_plan；留空=最近一条）"},
            },
            ["task_id"],
        ),
        output_schema=_OUT_GET_AI_ANALYSIS,
        annotations=ToolAnnotations(
            read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False
        ),
        handler=_tool_get_ai_analysis,
    ),
    ToolSpec(
        name="plan_rescan",
        title="生成复扫计划",
        description=(
            "按 task_id 生成 UNKNOWN 复扫计划：步骤顺序、插件集合与预期收益全部由确定性规划器给出，"
            "助手改不了顺序。本工具只出计划、不发起扫描、也不落库（只读）。"
        ),
        input_schema=_schema(
            {"task_id": {"type": "string", "description": "任务 ID（可先用 list_tasks 查询）"}}, ["task_id"]
        ),
        output_schema=_OUT_PLAN_RESCAN,
        annotations=ToolAnnotations(
            read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False
        ),
        handler=_tool_plan_rescan,
    ),
    ToolSpec(
        name="fingerprint",
        title="在线指纹探测",
        description=(
            "对目标做轻量在线指纹探测（CMS 与 WAF，只读、不写入任务表）。"
            "只接受目标 URL 与超时秒数，不接受文件路径或凭据。"
        ),
        input_schema=_schema(
            {
                "target": {"type": "string", "description": "目标 URL（http:// 或 https:// 开头，不含凭据）"},
                "timeout": {"type": "integer", "minimum": 1, "maximum": 30, "description": "探测超时秒数（默认 8）"},
            },
            ["target"],
        ),
        output_schema=_OUT_FINGERPRINT,
        annotations=ToolAnnotations(
            read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=True
        ),
        handler=_tool_fingerprint,
    ),
    ToolSpec(
        name="probe",
        title="目标可达性预检",
        description=(
            "对目标做扫描前可达性预检（TCP 可连 + HTTP 有响应；只读、不发起扫描）。"
            "只接受目标 URL 与超时秒数，不接受文件路径或凭据。"
        ),
        input_schema=_schema(
            {
                "target": {"type": "string", "description": "目标 URL（http:// 或 https:// 开头，不含凭据）"},
                "timeout": {"type": "integer", "minimum": 1, "maximum": 15, "description": "探测超时秒数（默认 5）"},
            },
            ["target"],
        ),
        output_schema=_OUT_PROBE,
        annotations=ToolAnnotations(
            read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=True
        ),
        handler=_tool_probe,
    ),
    ToolSpec(
        name="submit_scan",
        title="发起扫描（默认关闭）",
        description=(
            "发起一次扫描。**默认关闭**：服务端需以 --mcp-allow-scan 显式开启，且目标必须在 "
            "--mcp-allow-target 白名单内；否则调用被明确拒绝且不产生任何扫描。"
            "本工具不接收任何凭据，也不接受任意文件路径。"
        ),
        input_schema=_schema(
            {
                "target": {"type": "string", "description": "扫描目标 URL（http:// 或 https:// 开头，须在白名单内）"},
                "mode": {
                    "type": "string",
                    "enum": ["u", "m", "p", "l"],
                    "description": "扫描模式：u=综合 m=目录 p=漏洞 l=爆破（默认 u）",
                },
                "timeout": {"type": "integer", "minimum": 1, "maximum": 300, "description": "请求超时秒数（默认 10）"},
            },
            ["target"],
        ),
        output_schema=_OUT_SUBMIT_SCAN,
        annotations=ToolAnnotations(
            read_only_hint=False, destructive_hint=False, idempotent_hint=False, open_world_hint=True
        ),
        handler=_tool_submit_scan,
        read_only=False,
        requires_scan=True,
    ),
]

TOOL_SPECS_BY_NAME: Dict[str, ToolSpec] = {spec.name: spec for spec in TOOL_SPECS}

# 取消扫描工具（破坏性）：**不进默认工具表**，只在显式开启取消能力时随上下文出现。
# 为什么单独放：默认工具表是「只读 + 受闸门保护的 submit_scan」的固定契约，
# 破坏性的取消能力必须由运维显式开启（--mcp-allow-cancel / --agent-allow-cancel）
# 才会出现在助手可见的工具清单里；即使客户端绕过清单直接调用，处理函数也会再次
# 校验开关与白名单并拒绝。
_OUT_CANCEL_SCAN = _out_schema(
    {
        "task_id": {"type": "string"},
        "status": {"type": "string"},
        "target": {"type": "string"},
        "message": {"type": "string"},
    },
    ["task_id", "status", "target", "message"],
)

CANCEL_SCAN_SPEC = ToolSpec(
    name="cancel_scan",
    title="取消扫描（默认关闭）",
    description=(
        "取消一个正在运行的扫描任务。**默认关闭且需要独立授权**：服务端需以 "
        "--mcp-allow-cancel（或内置 Agent 的 --agent-allow-cancel）显式开启，"
        "且该任务的目标必须在目标白名单内；否则调用被明确拒绝且任务状态不变。"
        "取消权限与发起扫描权限互相独立：能发起扫描不等于能取消，能取消也不等于能取消白名单外的任务。"
        "本工具不接收任何凭据，只接受 task_id。"
    ),
    input_schema=_schema(
        {"task_id": {"type": "string", "description": "要取消的任务 ID（可先用 list_tasks 查询）"}}, ["task_id"]
    ),
    output_schema=_OUT_CANCEL_SCAN,
    annotations=ToolAnnotations(
        read_only_hint=False, destructive_hint=True, idempotent_hint=True, open_world_hint=False
    ),
    handler=_tool_cancel_scan,
    read_only=False,
    requires_scan=False,
)

# 全部可调用工具（含默认关闭的取消工具）：call_tool 用它解析工具名
ALL_SPECS_BY_NAME: Dict[str, ToolSpec] = dict(TOOL_SPECS_BY_NAME)
ALL_SPECS_BY_NAME[CANCEL_SCAN_SPEC.name] = CANCEL_SCAN_SPEC

# 工具声明 token 预算：工具表继续变胖（说明/多份 schema 膨胀）会直接让门禁失败。
# 估算口径：声明 JSON 的 UTF-8 字节数 / 4（中英文混合的保守近似，不引第三方 tokenizer）。
TOOL_DECLARATION_TOKEN_BUDGET = 5000


def estimate_tool_tokens(declarations: Any) -> int:
    """粗略估算工具声明 token 数（JSON UTF-8 字节数 / 4）。"""
    payload = json.dumps(declarations, ensure_ascii=False, separators=(",", ":"), sort_keys=True, default=str)
    return (len(payload.encode("utf-8")) + 3) // 4


def estimate_tool_declaration_tokens(specs: Optional[List[ToolSpec]] = None) -> int:
    """估算工具表（MCP 声明形状）的 token 数，供预算门禁使用。"""
    entries = []
    for spec in specs if specs is not None else TOOL_SPECS:
        entries.append(
            {
                "name": spec.name,
                "title": spec.title,
                "description": spec.description,
                "inputSchema": spec.input_schema,
                "outputSchema": spec.output_schema,
                "annotations": spec.annotations.to_dict(),
            }
        )
    return estimate_tool_tokens(entries)


# ── 调用入口 ─────────────────────────────────────────────────────────────────


def _validate_arguments(spec: ToolSpec, arguments: Any) -> Dict[str, Any]:
    """参数校验（自带，不依赖 MCP SDK 的 schema 校验）。

    顺序刻意是「先查凭据」：外部助手一旦塞进 API Key，我们先拒，
    错误文案里只有键名，没有值。
    """
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise ToolError(
            "invalid_arguments",
            "参数必须是 JSON 对象。",
            '请提供 JSON 对象参数，例如 {"task_id": "<task_id>"}；未知 task_id 可先用 list_tasks 查询。',
        )
    credential_keys = find_credential_keys(arguments)
    if credential_keys:
        raise ToolError(
            "credentials_not_accepted",
            "工具不接受凭据字段：%s。请在扫描器侧配置凭据，不要通过 MCP 传递。"
            % ", ".join(sorted(set(credential_keys))),
            "请移除凭据字段后重试；凭据应在扫描器配置中设置，或改用只读工具查询已有任务。",
        )
    properties = spec.input_schema.get("properties") or {}
    unknown = sorted(str(key) for key in arguments if key not in properties)
    if unknown:
        raise ToolError(
            "unknown_argument",
            "不支持的参数：%s" % ", ".join(unknown),
            "请只使用该工具参数说明中声明的参数；task_id 可先用 list_tasks 查询。",
        )
    missing = [str(key) for key in (spec.input_schema.get("required") or []) if arguments.get(key) in (None, "")]
    if missing:
        raise ToolError(
            "missing_argument",
            "缺少必填参数：%s" % ", ".join(missing),
            "请补齐必填参数后重试；task_id 可先用 list_tasks 查询，目标需为 http(s) URL。",
        )
    for key, value in arguments.items():
        rule = properties.get(key) or {}
        expected = rule.get("type")
        if expected == "string" and not isinstance(value, str):
            raise ToolError(
                "invalid_argument",
                "参数 %s 必须是字符串。" % key,
                "请按参数说明传入字符串后重试；task_id 可先用 list_tasks 查询。",
            )
        if expected == "integer" and (not isinstance(value, int) or isinstance(value, bool)):
            raise ToolError(
                "invalid_argument",
                "参数 %s 必须是整数。" % key,
                "请按参数说明传入整数后重试。",
            )
        if expected == "boolean" and not isinstance(value, bool):
            raise ToolError(
                "invalid_argument",
                "参数 %s 必须是布尔值。" % key,
                "请按参数说明传入布尔值后重试。",
            )
        choices = rule.get("enum")
        if choices and value not in choices:
            raise ToolError(
                "invalid_argument",
                "参数 %s 取值非法。" % key,
                "请从参数说明给出的枚举值中选择后重试。",
            )
        if expected == "integer":
            low, high = rule.get("minimum"), rule.get("maximum")
            if low is not None and int(value) < int(low):
                raise ToolError(
                    "invalid_argument",
                    "参数 %s 超出允许范围。" % key,
                    "请按参数说明的取值范围修正后重试。",
                )
            if high is not None and int(value) > int(high):
                raise ToolError(
                    "invalid_argument",
                    "参数 %s 超出允许范围。" % key,
                    "请按参数说明的取值范围修正后重试。",
                )
    return dict(arguments)


def tool_specs(ctx: Optional[ToolContext] = None) -> List[ToolSpec]:
    """工具表（带上下文的动态说明）。

    用 dataclasses.replace 只替换 description，确保 output_schema / annotations 等
    声明字段不会被动态副本漏掉。
    """
    specs: List[ToolSpec] = []
    for spec in TOOL_SPECS:
        if spec.requires_scan and ctx is not None:
            state = "已开启（目标限白名单）" if ctx.scan_enabled() else "当前未开启，调用会被拒绝"
            specs.append(replace(spec, description="%s 当前状态：%s。" % (spec.description, state)))
        else:
            specs.append(spec)
    if ctx is not None and ctx.cancel_enabled():
        # 取消工具只在显式开启取消能力后才对助手可见（默认工具表仍是 12 个）
        specs.append(
            replace(
                CANCEL_SCAN_SPEC,
                description="%s 当前状态：已开启（仅限白名单内目标）。" % CANCEL_SCAN_SPEC.description,
            )
        )
    return specs


def call_tool(ctx: ToolContext, name: str, arguments: Any = None) -> Dict[str, Any]:
    """调用一个工具（传输层无关的入口）。

    - 未知工具 → ToolError
    - 参数含凭据 / 非法 → ToolError（文案只含键名）
    - 工具内部异常 → ToolError（隐藏细节，不回显堆栈与绝对路径）
    """
    spec = ALL_SPECS_BY_NAME.get(str(name or ""))
    if spec is None:
        safe_name = re.sub(r"[^A-Za-z0-9_.-]", "", str(name or ""))[:64]
        raise ToolError(
            "unknown_tool",
            "未知工具：%s" % safe_name if safe_name else "未知工具。",
            "请使用本轮工具列表中提供的工具；可先用 list_tasks 查看任务、再按需调用 get_task / get_results。",
        )
    payload = _validate_arguments(spec, arguments)
    try:
        return spec.handler(ctx, payload)
    except ToolError:
        raise
    except Exception as exc:  # noqa: BLE001 - 任何内部异常都不得把细节泄给外部
        raise ToolError(
            "tool_failed",
            "工具执行失败（%s）：%s" % (spec.name, type(exc).__name__),
            "请如实说明该工具调用失败，不要编造数据结论；可稍后重试或改用其他只读工具。",
        ) from None


__all__ = [
    "ALL_SPECS_BY_NAME",
    "CANCEL_SCAN_SPEC",
    "MCP_TOOL_VERSION",
    "TOOL_DECLARATION_TOKEN_BUDGET",
    "TOOL_SPECS",
    "TOOL_SPECS_BY_NAME",
    "ToolAnnotations",
    "ToolContext",
    "ToolError",
    "ToolSpec",
    "call_tool",
    "estimate_tool_declaration_tokens",
    "estimate_tool_tokens",
    "find_credential_keys",
    "tool_specs",
]
