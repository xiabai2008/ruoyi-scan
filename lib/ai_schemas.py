"""AI 输出 Schema（轻量校验器 + 统一侧车信封 AIEnvelope v1，纯标准库）。

红线：AI 输出不得包含三态判定（CONFIRMED/SAFE）写入路径；校验器只保留白名单字段，
未知字段直接丢弃，枚举值非法即拒绝。
"""

from __future__ import annotations

import json
import re
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from config.ai_settings import DISCLAIMER

ENVELOPE_SCHEMA_VERSION = "1.0"

ENVELOPE_STATUSES = (
    "disabled",
    "not_configured",
    "ready",
    "partial",
    "fallback",
    "budget_exhausted",
    "unavailable",
)

# 旧版 4 标签（v2.5 兼容符号；legacy triage_unknowns 仍使用，v2 新链路见 TRIAGE_V2_LABELS）
TRIAGE_LABELS = ("suspected_waf", "network_error", "captcha_or_auth", "needs_manual_review")

# v2.6 WP-B Triage v2 固定 7 类标签（§6.2）
TRIAGE_V2_LABELS = (
    "missing_credentials",
    "protected_or_throttled",
    "network_unstable",
    "budget_limited",
    "oast_unreachable",
    "evidence_insufficient",
    "not_applicable",
)

# 允许进入 LLM 细分的原因码（其余原因码走确定性映射，不调用 LLM）
TRIAGE_AI_ELIGIBLE_REASONS = ("insufficient_evidence", "no_evidence", "unclassified", "")

REPORT_V2_SCHEMA_VERSION = "1.0"
REPORT_PRIORITIES = ("high", "medium", "low")

# v2.7 WP-D：复扫计划 AI 说明输出（仅 summary + 每步 rationale，不得改变排序/插件/参数）
PLAN_AI_SCHEMA_VERSION = "1.0"

# AI 建议参数白名单前缀（防止模型输出任意命令/参数被一键预填）
_SAFE_ACTION_FLAG_PREFIXES = (
    "--auth-login",
    "--auth-mode",
    "--surface-account",
    "--time-budget",
    "--timeout",
    "--proxy",
    "--bypass-waf",
    "--oast",
    "--oast-host",
    "--cookie",
    "--header",
    "--retry-unknown",
    "--report",
)
_SAFE_FLAG_RE = re.compile(r"^--[a-z][a-z0-9-]*(?: [A-Za-z0-9_\-=:<>.@/]+)*$")

ENVELOPE_KEYS = (
    "schema_version",
    "feature",
    "task_id",
    "status",
    "enabled",
    "reason",
    "provider",
    "model",
    "profile",
    "prompt_version",
    "data_level",
    "generated_at",
    "usage",
    "sections",
    "warnings",
    "disclaimer",
)

USAGE_KEYS = ("calls", "input_tokens", "output_tokens", "estimated_cost")

# 三态判定词：出现在 AI 输出的任意字段中都不得被当作有效结论
_FORBIDDEN_VERDICTS = ("CONFIRMED", "SAFE", "UNKNOWN")


def estimate_tokens(text: Any) -> int:
    """粗略 token 估算（无 tokenizer 依赖，用于预算硬停）。"""
    s = str(text or "")
    if not s:
        return 0
    # 中英混合按 4 字符 ≈ 1 token 的保守估算
    return max(1, (len(s) + 3) // 4)


def normalize_usage(raw: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    data = raw if isinstance(raw, dict) else {}
    calls = data.get("calls", 0)
    input_tokens = data.get("input_tokens", 0)
    output_tokens = data.get("output_tokens", 0)
    cost = data.get("estimated_cost", 0.0)
    try:
        calls_i = max(0, int(calls))
    except (TypeError, ValueError):
        calls_i = 0
    try:
        in_i = max(0, int(input_tokens))
    except (TypeError, ValueError):
        in_i = 0
    try:
        out_i = max(0, int(output_tokens))
    except (TypeError, ValueError):
        out_i = 0
    try:
        cost_f = max(0.0, float(cost))
    except (TypeError, ValueError):
        cost_f = 0.0
    return {"calls": calls_i, "input_tokens": in_i, "output_tokens": out_i, "estimated_cost": cost_f}


def build_envelope(
    *,
    feature: str,
    task_id: str = "",
    status: str = "disabled",
    enabled: bool = False,
    reason: Optional[str] = None,
    provider: str = "",
    model: str = "",
    profile: str = "",
    prompt_version: str = "",
    data_level: str = "redacted",
    generated_at: Optional[float] = None,
    usage: Optional[Dict[str, Any]] = None,
    sections: Optional[List[Any]] = None,
    warnings: Optional[List[str]] = None,
    disclaimer: str = DISCLAIMER,
) -> Dict[str, Any]:
    """构造 AIEnvelope v1：无论 disabled/ready/fallback，键集合与类型完全一致。"""
    if status not in ENVELOPE_STATUSES:
        status = "fallback"
    return {
        "schema_version": ENVELOPE_SCHEMA_VERSION,
        "feature": str(feature or ""),
        "task_id": str(task_id or ""),
        "status": status,
        "enabled": bool(enabled),
        "reason": str(reason) if reason not in (None, "") else None,
        "provider": str(provider or ""),
        "model": str(model or ""),
        "profile": str(profile or ""),
        "prompt_version": str(prompt_version or ""),
        "data_level": str(data_level or "redacted"),
        "generated_at": float(generated_at if generated_at is not None else time.time()),
        "usage": normalize_usage(usage),
        "sections": list(sections) if sections is not None else [],
        "warnings": [str(w) for w in (warnings or [])],
        "disclaimer": str(disclaimer or ""),
    }


def validate_envelope(envelope: Any) -> List[str]:
    """校验信封键集合与类型；返回错误列表（空列表=通过）。"""
    errors: List[str] = []
    if not isinstance(envelope, dict):
        return ["envelope 必须是 dict"]
    keys = set(envelope.keys())
    expected = set(ENVELOPE_KEYS)
    missing = expected - keys
    extra = keys - expected
    if missing:
        errors.append("缺少字段: %s" % sorted(missing))
    if extra:
        errors.append("多余字段: %s" % sorted(extra))
    if envelope.get("schema_version") != ENVELOPE_SCHEMA_VERSION:
        errors.append("schema_version 非法")
    if envelope.get("status") not in ENVELOPE_STATUSES:
        errors.append("status 非法")
    for key in ("feature", "task_id", "provider", "model", "profile", "prompt_version", "data_level", "disclaimer"):
        if not isinstance(envelope.get(key), str):
            errors.append("%s 必须为字符串" % key)
    if not isinstance(envelope.get("enabled"), bool):
        errors.append("enabled 必须为 bool")
    if envelope.get("reason") is not None and not isinstance(envelope.get("reason"), str):
        errors.append("reason 必须为字符串或 null")
    if not isinstance(envelope.get("generated_at"), (int, float)):
        errors.append("generated_at 必须为数字")
    usage = envelope.get("usage")
    if not isinstance(usage, dict) or set(usage.keys()) != set(USAGE_KEYS):
        errors.append("usage 字段集合不一致")
    else:
        if not isinstance(usage.get("calls"), int) or not isinstance(usage.get("input_tokens"), int):
            errors.append("usage 计数必须为 int")
        if not isinstance(usage.get("output_tokens"), int):
            errors.append("usage.output_tokens 必须为 int")
        if not isinstance(usage.get("estimated_cost"), (int, float)):
            errors.append("usage.estimated_cost 必须为数字")
    if not isinstance(envelope.get("sections"), list):
        errors.append("sections 必须为数组")
    if not isinstance(envelope.get("warnings"), list):
        errors.append("warnings 必须为数组")
    return errors


def extract_json_object(raw: str) -> Optional[Dict[str, Any]]:
    """从模型输出中提取首个 JSON 对象（容忍 markdown 包裹与前后噪声）。"""
    if not raw or not isinstance(raw, str):
        return None
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else None
    except (ValueError, TypeError):
        pass
    start = raw.find("{")
    if start < 0:
        return None
    try:
        data, _ = json.JSONDecoder().raw_decode(raw[start:])
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def validate_triage_output(data: Any) -> Tuple[bool, Dict[str, str], str]:
    """校验单组分流输出：只接受 4 个固定标签，丢弃一切三态判定字段。"""
    if not isinstance(data, dict):
        return False, {}, "invalid_output"
    # 显式丢弃三态判定字段（防模型返回 CONFIRMED/SAFE 污染）
    cleaned_source: Dict[str, Any] = {}
    for key, value in data.items():
        if key.lower() in ("status", "verdict", "vulnerable", "confirmed", "safe"):
            continue
        cleaned_source[key] = value
    label = cleaned_source.get("label")
    if not isinstance(label, str) or label not in TRIAGE_LABELS:
        return False, {}, "invalid_output"
    reason = cleaned_source.get("reason", "")
    if not isinstance(reason, str):
        reason = str(reason)
    reason = reason.strip()[:200]
    return True, {"label": label, "reason": reason}, ""


def validate_report_text(raw: Any) -> Tuple[bool, str, str]:
    """校验报告解读文本：非空、非超长；拒答由 ai_guard 单独识别。"""
    if not isinstance(raw, str):
        return False, "", "invalid_output"
    text = raw.strip()
    if not text:
        return False, "", "empty_output"
    if len(text) > 32000:
        return False, "", "invalid_output"
    return True, text, ""


def contains_forbidden_verdict(payload: Any) -> bool:
    """递归检查结构化输出是否包含三态判定字段/值（用于契约测试与防御）。"""
    if isinstance(payload, dict):
        for key, value in payload.items():
            if str(key).lower() in ("status", "verdict", "vulnerable", "confirmed", "safe"):
                return True
            if isinstance(value, str) and value.upper() in _FORBIDDEN_VERDICTS:
                return True
            if contains_forbidden_verdict(value):
                return True
    elif isinstance(payload, list):
        return any(contains_forbidden_verdict(item) for item in payload)
    return False


_FORBIDDEN_KEY_NAMES = ("status", "verdict", "vulnerable", "confirmed", "safe")
_FORBIDDEN_WORD_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])(CONFIRMED|SAFE|vulnerable)(?![A-Za-z0-9_])")
# 允许 rationale 引用“插件判定为 SAFE / 引号中的 SAFE”这类非判定语境；其余位置仍严格拒绝
_FORBIDDEN_ALLOWED_RE = re.compile(
    r"""(?i)(?:["'“「『]\s*(?:CONFIRMED|SAFE|vulnerable)\s*["'”」』]|"""
    r"""(?:插件|模型|引擎|系统|原状态|原判定)?\s*(?:自判|判定为|判定|标记为|原判为|原状态为|原状态)\s*(?:为|是)?\s*["'“「]?SAFE["'”」]?)"""
)
_SAFE_FLAG_NAMES = {
    "--auth-login",
    "--auth-mode",
    "--surface-account",
    "--time-budget",
    "--timeout",
    "--proxy",
    "--bypass-waf",
    "--oast",
    "--oast-host",
    "--cookie",
    "--header",
    "--retry-unknown",
    "--report",
}


def _clean_text(value: Any, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    return value.strip()[: max(0, int(limit))]


def _has_forbidden_key(payload: Any) -> bool:
    if isinstance(payload, dict):
        for key, value in payload.items():
            if str(key).lower() in _FORBIDDEN_KEY_NAMES:
                return True
            if _has_forbidden_key(value):
                return True
    elif isinstance(payload, list):
        return any(_has_forbidden_key(item) for item in payload)
    return False


def _has_forbidden_word(value: Any) -> bool:
    if isinstance(value, str):
        cleaned = _FORBIDDEN_ALLOWED_RE.sub("", value)
        return bool(_FORBIDDEN_WORD_RE.search(cleaned))
    if isinstance(value, dict):
        return any(_has_forbidden_word(v) for v in value.values())
    if isinstance(value, list):
        return any(_has_forbidden_word(v) for v in value)
    return False


def safe_action_flag(flag: Any) -> Optional[str]:
    """校验 AI 建议参数是否可安全预填；非法返回 None。空串合法。"""
    if flag in (None, ""):
        return ""
    if not isinstance(flag, str):
        return None
    text = " ".join(flag.strip().split())
    if not text:
        return ""
    if len(text) > 120 or not _SAFE_FLAG_RE.match(text):
        return None
    head = text.split(" ", 1)[0].split("=", 1)[0]
    if head not in _SAFE_FLAG_NAMES:
        return None
    return text


def validate_triage_v2_output(data: Any, allowed_refs: Optional[List[str]] = None) -> Tuple[bool, Dict[str, Any], str]:
    """校验 Triage v2 单组 LLM 输出；拒绝三态判定词/非法标签/不存在的证据引用。"""
    if not isinstance(data, dict):
        return False, {}, "invalid_output"
    if _has_forbidden_key(data) or _has_forbidden_word(data):
        return False, {}, "invalid_output"
    label = data.get("label")
    if not isinstance(label, str) or label not in TRIAGE_V2_LABELS:
        return False, {}, "invalid_output"
    refs_raw = data.get("evidence_refs", [])
    if refs_raw is None:
        refs_raw = []
    if not isinstance(refs_raw, list):
        return False, {}, "invalid_output"
    allowed = set(str(r) for r in (allowed_refs or []))
    refs: List[str] = []
    for item in refs_raw:
        if not isinstance(item, str) or not item.strip():
            return False, {}, "invalid_output"
        ref = item.strip()[:64]
        if allowed and ref not in allowed:
            return False, {}, "invalid_evidence_ref"
        if ref not in refs:
            refs.append(ref)
    confidence_raw = data.get("confidence", 0.5)
    if isinstance(confidence_raw, bool) or not isinstance(confidence_raw, (int, float)):
        confidence = 0.5
    else:
        confidence = max(0.0, min(1.0, float(confidence_raw)))
    action_raw = data.get("suggested_action")
    action: Dict[str, str] = {"action": "", "flag": ""}
    if isinstance(action_raw, dict):
        action["action"] = _clean_text(action_raw.get("action"), 160)
        flag = safe_action_flag(action_raw.get("flag"))
        if flag is None:
            return False, {}, "invalid_action_flag"
        action["flag"] = flag
    elif isinstance(action_raw, str):
        action["action"] = _clean_text(action_raw, 160)
    cleaned = {
        "label": label,
        "sub_label": _clean_text(data.get("sub_label"), 48),
        "confidence": round(confidence, 3),
        "rationale": _clean_text(data.get("rationale", data.get("reason")), 240),
        "evidence_refs": refs,
        "suggested_action": action,
    }
    return True, cleaned, ""


_CVE_RE = re.compile(r"(?i)\bCVE-\d{4}-\d{4,}\b")
# URL 在中文标点（（），。；：、！？【】《》「」『』）处断词，避免把紧跟的中文说明吞进 URL
_URL_RE = re.compile(r"""https?://[^\s"'<>)\]（）【】《》「」『』，。；：、！？}]+""")
_URL_TRAIL_CHARS = ".,;:)]}）】》，。；：、！？"
_VULN_COUNT_RE = re.compile(r"(?:确认漏洞|漏洞总数|共|总计|发现|存在)\s*(\d+)\s*(?:个|条)?\s*(?:确认)?漏洞")
_SEV_COUNT_RE = {
    "high": re.compile(r"(?:高危|高风险)\s*(\d+)\s*(?:个|条)"),
    "medium": re.compile(r"(?:中危|中风险)\s*(\d+)\s*(?:个|条)"),
    "low": re.compile(r"(?:低危|低风险)\s*(\d+)\s*(?:个|条)"),
}
_PCT_RE = re.compile(r"(?:占比|比例|占)\s*(\d+(?:\.\d+)?)\s*%")
_COMPLIANCE_NEGATIVE_RE = re.compile(r"违反|不符合|未满足|不满足|未达到|缺口|缺失|待整改")
_COMPLIANCE_POSITIVE_RE = re.compile(r"(?<![不未])(?:符合|满足)[^。；;\n]{0,24}(?:合规|等保|OWASP|要求|标准)")


def _fact_pack_allowed_citations(fact_pack: Dict[str, Any]) -> Tuple[Set[str], Set[str], Dict[str, int]]:
    canonical = json.dumps(fact_pack, ensure_ascii=False, sort_keys=True, default=str)
    cves = {m.group(0).upper() for m in _CVE_RE.finditer(canonical)}
    urls: Set[str] = set()
    for m in _URL_RE.finditer(canonical):
        urls.add(m.group(0).rstrip(_URL_TRAIL_CHARS))
    dist_raw = fact_pack.get("risk_distribution")
    dist: Dict[str, Any] = dist_raw if isinstance(dist_raw, dict) else {}
    counts = {
        "total": int(fact_pack.get("vuln_count", dist.get("total", 0)) or 0),
        "high": int(dist.get("high", 0) or 0),
        "medium": int(dist.get("medium", 0) or 0),
        "low": int(dist.get("low", 0) or 0),
    }
    return cves, urls, counts


def _citation_error(texts: List[str], fact_pack: Dict[str, Any]) -> str:
    allowed_cves, allowed_urls, counts = _fact_pack_allowed_citations(fact_pack)
    total = counts["total"]
    allowed_pcts: Set[float] = set()
    for key in ("high", "medium", "low"):
        if total > 0:
            allowed_pcts.add(round(counts[key] * 100.0 / total, 1))
            allowed_pcts.add(round(counts[key] * 100.0 / total))
    for text in texts:
        for m in _CVE_RE.finditer(text):
            if m.group(0).upper() not in allowed_cves:
                return "fabricated_cve"
        for m in _URL_RE.finditer(text):
            url = m.group(0).rstrip(_URL_TRAIL_CHARS)
            if url not in allowed_urls:
                return "fabricated_url"
        for m in _VULN_COUNT_RE.finditer(text):
            if int(m.group(1)) != total:
                return "number_mismatch"
        for key, pattern in _SEV_COUNT_RE.items():
            for m in pattern.finditer(text):
                if int(m.group(1)) != counts[key]:
                    return "number_mismatch"
        for m in _PCT_RE.finditer(text):
            value = float(m.group(1))
            if not any(abs(value - p) <= 0.11 for p in allowed_pcts):
                return "number_mismatch"
    return ""


def validate_report_v2_output(data: Any, fact_pack: Dict[str, Any]) -> Tuple[bool, Dict[str, Any], str]:
    """校验 Report v2 结构化输出：引用存在、CVE/URL 不虚构、数字一致、无新判定语义。"""
    if not isinstance(data, dict):
        return False, {}, "invalid_output"
    if _has_forbidden_key(data):
        return False, {}, "invalid_output"
    confirmed_raw = fact_pack.get("confirmed")
    confirmed: List[Any] = confirmed_raw if isinstance(confirmed_raw, list) else []
    allowed_refs = {str(item.get("ref_id")) for item in confirmed if isinstance(item, dict) and item.get("ref_id")}
    narrative = _clean_text(data.get("narrative"), 4000)
    if not narrative:
        return False, {}, "invalid_output"
    findings_raw = data.get("key_findings", [])
    if not isinstance(findings_raw, list) or len(findings_raw) > 50:
        return False, {}, "invalid_output"
    findings: List[Dict[str, Any]] = []
    for item in findings_raw:
        if not isinstance(item, dict):
            return False, {}, "invalid_output"
        ref_id = _clean_text(item.get("ref_id"), 32)
        if not ref_id or ref_id not in allowed_refs:
            return False, {}, "invalid_ref"
        summary = _clean_text(item.get("summary"), 300)
        if not summary:
            return False, {}, "invalid_output"
        priority = str(item.get("priority", "medium")).lower()
        if priority not in REPORT_PRIORITIES:
            priority = "medium"
        findings.append(
            {
                "ref_id": ref_id,
                "summary": summary,
                "impact": _clean_text(item.get("impact"), 300),
                "priority": priority,
            }
        )
    plan_raw = data.get("remediation_plan", [])
    if not isinstance(plan_raw, list) or len(plan_raw) > 30:
        return False, {}, "invalid_output"
    plan: List[Dict[str, Any]] = []
    for idx, item in enumerate(plan_raw):
        if not isinstance(item, dict):
            return False, {}, "invalid_output"
        action = _clean_text(item.get("action"), 300)
        if not action:
            return False, {}, "invalid_output"
        raw_priority = item.get("priority", idx + 1)
        if isinstance(raw_priority, bool) or not isinstance(raw_priority, int):
            priority_num = idx + 1
        else:
            priority_num = max(1, min(99, raw_priority))
        ref_ids_raw = item.get("ref_ids", [])
        if ref_ids_raw is None:
            ref_ids_raw = []
        if not isinstance(ref_ids_raw, list):
            return False, {}, "invalid_ref"
        ref_ids: List[str] = []
        for ref in ref_ids_raw:
            ref_text = _clean_text(ref, 32)
            if ref_text not in allowed_refs:
                return False, {}, "invalid_ref"
            if ref_text not in ref_ids:
                ref_ids.append(ref_text)
        plan.append({"priority": priority_num, "action": action, "ref_ids": ref_ids})
    plan.sort(key=lambda item: item["priority"])
    compliance_gap = _clean_text(data.get("compliance_gap"), 1000)
    limitations = _clean_text(data.get("limitations"), 1000)
    cleaned: Dict[str, Any] = {
        "schema_version": REPORT_V2_SCHEMA_VERSION,
        "narrative": narrative,
        "key_findings": findings,
        "remediation_plan": plan,
        "compliance_gap": compliance_gap,
        "limitations": limitations,
    }
    # 合规缺口固定表述：非空必须含“违反/不符合/缺口/待整改”等否定语，且不得出现“符合…合规要求”反转
    gaps_raw = fact_pack.get("compliance_gaps")
    has_gaps = isinstance(gaps_raw, dict) and bool((gaps_raw.get("dengbao") or []) or (gaps_raw.get("owasp") or []))
    if compliance_gap:
        if not _COMPLIANCE_NEGATIVE_RE.search(compliance_gap) or _COMPLIANCE_POSITIVE_RE.search(compliance_gap):
            return False, {}, "compliance_inversion"
    if has_gaps and _COMPLIANCE_POSITIVE_RE.search(narrative):
        return False, {}, "compliance_inversion"
    texts = [narrative, compliance_gap, limitations]
    for item in findings:
        texts.extend([str(item["summary"]), str(item["impact"])])
    for item in plan:
        texts.append(str(item["action"]))
    err = _citation_error(texts, fact_pack)
    if err:
        return False, {}, err
    return True, cleaned, ""


def validate_rescan_plan_ai_output(data: Any, step_ids: Optional[List[str]] = None) -> Tuple[bool, Dict[str, Any], str]:
    """校验复扫计划的 AI 说明输出：仅允许 summary + 按 step_id 的 rationale。

    红线：AI 不得输出三态判定词，也不得改变步骤顺序/插件/参数/预期收益——
    这些字段根本不在白名单内，额外字段一律忽略。未知 step_id 直接丢弃。
    """
    if not isinstance(data, dict):
        return False, {}, "invalid_output"
    if _has_forbidden_key(data) or _has_forbidden_word(data):
        return False, {}, "invalid_output"
    summary = _clean_text(data.get("summary"), 300)
    rationale_raw = data.get("rationale")
    allowed = set(str(s) for s in (step_ids or []))
    cleaned_rationale: Dict[str, str] = {}
    if rationale_raw is not None:
        if not isinstance(rationale_raw, dict):
            return False, {}, "invalid_output"
        for raw_key, raw_value in rationale_raw.items():
            if not isinstance(raw_key, str) or not isinstance(raw_value, str):
                return False, {}, "invalid_output"
            key = raw_key.strip()
            if not key:
                continue
            if allowed and key not in allowed:
                continue
            if _has_forbidden_word(raw_value):
                return False, {}, "invalid_output"
            text = _clean_text(raw_value, 240)
            if text:
                cleaned_rationale[key] = text
    if not summary and not cleaned_rationale:
        return False, {}, "empty_output"
    return True, {"summary": summary, "rationale": cleaned_rationale}, ""


__all__ = [
    "ENVELOPE_KEYS",
    "ENVELOPE_SCHEMA_VERSION",
    "ENVELOPE_STATUSES",
    "PLAN_AI_SCHEMA_VERSION",
    "REPORT_PRIORITIES",
    "REPORT_V2_SCHEMA_VERSION",
    "TRIAGE_AI_ELIGIBLE_REASONS",
    "TRIAGE_LABELS",
    "TRIAGE_V2_LABELS",
    "build_envelope",
    "contains_forbidden_verdict",
    "estimate_tokens",
    "extract_json_object",
    "normalize_usage",
    "safe_action_flag",
    "validate_envelope",
    "validate_report_text",
    "validate_report_v2_output",
    "validate_rescan_plan_ai_output",
    "validate_triage_output",
    "validate_triage_v2_output",
]
