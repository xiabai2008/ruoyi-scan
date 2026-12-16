"""结构化判定证据 v2（v2.5 WP-2）。

为什么由引擎统一封装
====================
v1.6 的教训是「判定逻辑各写一遍然后漂移」。证据如果让每个插件自己拼，
会出现同一结论在终端、JSON、SARIF 里带不同证据；因此原材料只从插件
已经产出的 `ScanResult` 字段与 `extra` 结构化标记中取，**不新增 HTTP
请求**，在引擎结果回调之前一次性封装。终端逐条打印与报告因此读同一份
`ScanResult.to_dict()`，口径一致（F13 纪律）。

脱敏红线
========
- `request_digest` / `response_digest` 只存 sha256 摘要，不存 URL 查询串、
  Cookie、Authorization、口令、Token 原文。
- `matched_features` / `negative_exclusions` 只读取白名单键（见
  `_FEATURE_KEYS` / `_NEGATIVE_KEYS`），不搬运 `extra` 中的凭据键。
- 证据文本作为特征兜底时会先经过 `_redact()` 抹掉常见凭据形态。
"""

from __future__ import annotations

import hashlib
import re
import time
from typing import Any, Dict, List, Optional

from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN, Evidence, ScanResult
from config import settings
from lib.attribution import ATTR_KEY, classify

EVIDENCE_SCHEMA_VERSION = "1.0"

# 只收集这些键：描述「命中了什么」且不会是凭据。
_FEATURE_KEYS = (
    "status_code",
    "vuln_type",
    "payload_class",
    "path",
    "endpoint",
    "param",
    "injection",
    "component",
    "detected_version",
    "db_name",
    "job_endpoint",
    "upload_endpoint",
)

# 负向排除项来源（插件可显式写入）
_NEGATIVE_KEYS = ("negatives", "negative_exclusions", "negative_reason", "not_found_reason")

# 结构化响应摘要键（存在则优先于证据文本）
_RESPONSE_KEYS = ("status_code", "content_length", "length", "body_sha256", "response_sha256", "etag")

# 证据文本中的常见凭据形态（兜底特征前抹掉）
_SECRET_PATTERN = re.compile(
    r"(?i)\b(cookie|authorization|token|password|passwd|pwd|secret|jsessionid|sessionid)\s*[:=]\s*[^\s;,]+"
)
_BEARER_PATTERN = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+")


def _digest(text: str) -> str:
    """规范化文本 → 短摘要（不保留原文）。"""
    return "sha256:" + hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:16]


def _one_line(value: Any, limit: int = 120) -> str:
    text = " ".join(str(value).split())
    return text[:limit]


def _redact(text: Any) -> str:
    """抹掉证据文本中常见的凭据形态后再截断。"""
    cleaned = _BEARER_PATTERN.sub("Bearer ***", str(text or ""))
    cleaned = _SECRET_PATTERN.sub(lambda m: f"{m.group(1)}=***", cleaned)
    return _one_line(cleaned, 160)


def _session_id(session: Any) -> str:
    return str(getattr(session, "session_id", "") or "")


def _plugin_version(inst: Any) -> str:
    """插件包版本（插件类未单独声明 version 时回退到扫描器版本）。"""
    version = getattr(inst, "version", "") if inst is not None else ""
    return str(version or settings.VERSION)


def _target_base(inst: Any) -> str:
    """实际探测基准：插件声明的 path_scope（api/root/both）。"""
    return str(getattr(inst, "path_scope", "") or "api")


def _attribution(extra: Dict[str, Any], result: ScanResult, root_target: str) -> str:
    """优先读取引擎已写入的归属标注；缺失时复用 classify() 现算（不重写逻辑）。"""
    info = extra.get(ATTR_KEY)
    if isinstance(info, dict) and info.get("scope"):
        return str(info["scope"])
    try:
        return str(classify(root_target, str(getattr(result, "url", "") or ""))["scope"])
    except Exception:
        return ""


def _collect_features(extra: Dict[str, Any], result: ScanResult, evidence_text: str) -> List[str]:
    features: List[str] = []
    for key in _FEATURE_KEYS:
        value = extra.get(key)
        if value in (None, "", [], {}, ()):
            continue
        if isinstance(value, (list, tuple)):
            rendered = ",".join(_one_line(item, 60) for item in list(value)[:5])
        else:
            rendered = _one_line(_redact(value), 120)
        if rendered:
            features.append(f"{key}={rendered}")
    cve = str(getattr(result, "cve", "") or "")
    if cve and cve.upper() != "N/A":
        features.append(f"cve={cve}")
    if result.status == STATUS_CONFIRMED and not features:
        # 兜底：至少给出可复核的正向依据摘要（已脱敏）
        features.append("evidence: " + (_redact(evidence_text) or "status=CONFIRMED"))
    return features


def _collect_exclusions(extra: Dict[str, Any], result: ScanResult, evidence_text: str) -> List[str]:
    exclusions: List[str] = []
    for key in _NEGATIVE_KEYS:
        value = extra.get(key)
        if value in (None, "", [], {}, ()):
            continue
        if isinstance(value, (list, tuple)):
            exclusions.extend(_redact(item) for item in list(value)[:8] if _redact(item))
        else:
            rendered = _redact(value)
            if rendered:
                exclusions.append(f"{key}={rendered}")
    if result.status == STATUS_SAFE and not exclusions:
        exclusions.append("evidence: " + (_redact(evidence_text) or "status=SAFE"))
    if result.status == STATUS_UNKNOWN:
        exclusions.append("unknown_reason=" + str(getattr(result, "unknown_reason", "") or "unclassified"))
    return exclusions


def build_evidence(
    inst: Any,
    result: ScanResult,
    session: Any,
    exec_target: str,
    *,
    root_target: str = "",
    retry_count: Optional[int] = None,
    now: Optional[float] = None,
) -> Evidence:
    """从结果既有字段构造 Evidence（不新增 HTTP 请求）。

    Args:
        inst: 插件实例或插件类（可空，仅用于读取 path_scope / version）
        result: 引擎聚合后的结果（归属标注已写入 extra 时最好）
        session: 当前会话（读取随机 session_id，不含凭据）
        exec_target: 本次实际探测基准 URL
        root_target: 站点根（归属缺失时 classify 需要），默认取 exec_target
        retry_count: 复扫 attempt 序号；缺省读 extra 或 0
        now: 时间戳注入点（测试用）
    """
    extra = result.extra if isinstance(result.extra, dict) else {}
    evidence_text = str(getattr(result, "evidence", "") or "")
    url = str(getattr(result, "url", "") or "")

    method = _one_line(extra.get("method", "GET"), 10).upper() or "GET"
    probe = url or str(exec_target or "")
    request_digest = _digest(f"{method} {probe}")

    parts: List[str] = []
    for key in _RESPONSE_KEYS:
        if key in extra and extra.get(key) not in (None, ""):
            parts.append(f"{key}={_one_line(extra.get(key), 80)}")
    response_source = "|".join(parts) if parts else evidence_text
    response_digest = _digest(f"{result.status}|{response_source}")

    baseline = extra.get("soft404_baseline") if extra.get("soft404_baseline") is not None else extra.get("baseline")
    if retry_count is None:
        retry_count = int(extra.get("retry_count", 0) or 0)

    return Evidence(
        schema_version=EVIDENCE_SCHEMA_VERSION,
        request_digest=request_digest,
        response_digest=response_digest,
        matched_features=_collect_features(extra, result, evidence_text),
        negative_exclusions=_collect_exclusions(extra, result, evidence_text),
        soft404_baseline=_one_line(baseline, 240) if baseline else "",
        session_id=_session_id(session),
        retry_count=max(0, int(retry_count or 0)),
        attribution=_attribution(extra, result, root_target or str(exec_target or "")),
        plugin_version=_plugin_version(inst),
        target_base=_target_base(inst),
        timestamp=float(now if now is not None else time.time()),
    )


def ensure_evidence(
    inst: Any,
    result: ScanResult,
    session: Any,
    exec_target: str,
    *,
    root_target: str = "",
    retry_count: Optional[int] = None,
    now: Optional[float] = None,
) -> Evidence:
    """只填空值：插件/调用方已显式给出证据时原样保留。"""
    existing = getattr(result, "evidence_v2", None)
    if isinstance(existing, Evidence):
        return existing
    evidence = build_evidence(
        inst,
        result,
        session,
        exec_target,
        root_target=root_target,
        retry_count=retry_count,
        now=now,
    )
    result.evidence_v2 = evidence
    return evidence


def build_exception_evidence(
    inst: Any,
    exc: BaseException,
    session: Any,
    exec_target: str,
    *,
    root_target: str = "",
    retry_count: int = 0,
    now: Optional[float] = None,
) -> Evidence:
    """异常路径的证据：只记录异常类名摘要，不泄露堆栈/消息（消息可能含 URL 凭据）。"""
    exc_name = type(exc).__name__
    evidence_text = f"execution_exception:{exc_name}"
    return Evidence(
        schema_version=EVIDENCE_SCHEMA_VERSION,
        request_digest=_digest(f"GET {exec_target or ''}"),
        response_digest=_digest(evidence_text),
        matched_features=[],
        negative_exclusions=[f"exception_class={exc_name}"],
        soft404_baseline="",
        session_id=_session_id(session),
        retry_count=max(0, int(retry_count or 0)),
        attribution="",
        plugin_version=_plugin_version(inst),
        target_base=_target_base(inst),
        timestamp=float(now if now is not None else time.time()),
    )


def fill_missing_evidence(results: List[ScanResult], exec_target: str, root_target: str = "") -> int:
    """兜底：为引擎之外并入的 CONFIRMED/SAFE（auth-surface / logic-scan 等）补齐证据。

    正常插件结果已由引擎在回调前封装；此处只填空值，不覆盖已有证据。
    """
    filled = 0
    for result in results:
        if getattr(result, "status", "") not in (STATUS_CONFIRMED, STATUS_SAFE):
            continue
        if getattr(result, "evidence_v2", None) is not None:
            continue
        ensure_evidence(None, result, None, exec_target, root_target=root_target)
        filled += 1
    return filled


__all__ = [
    "EVIDENCE_SCHEMA_VERSION",
    "build_evidence",
    "build_exception_evidence",
    "ensure_evidence",
    "fill_missing_evidence",
]
