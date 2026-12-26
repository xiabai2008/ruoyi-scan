# G3 AI 闭环 v2：UNKNOWN 智能降噪（证据聚类 + LLM 辅助归类）
#
# 定位（ROADMAP G3）：扫描结果中的 UNKNOWN（无法判定）案例量大且杂，
# LLM 辅助归类帮助测试人员分流处理优先级。
#
# 三态纪律（红线）：
#   AI 的输出只能是分流标签（固定枚举），**不得输出 CONFIRMED/SAFE**——
#   AI 结论仅供分流参考，最终判定权在人工与三态引擎。
#
# 分类标签（固定枚举）：
#   suspected_waf       疑似 WAF/防护拦截（响应被篡改，特征无法命中）
#   network_error       网络异常/超时（目标不可达或响应中断）
#   captcha_or_auth     疑似验证码/鉴权拦截（登录墙导致探测被挡）
#   needs_manual_review 需人工复核（证据不足或形态未知）
#
# LLM 不可用时降级规则分类（evidence 关键字匹配），闭环不依赖外网。
import contextvars
import json
import os
from typing import Any, Callable, Dict, List, Optional, Tuple

from common.logger import get_logger

# v2.6 WP-B：7 类固定标签与原因码确定性映射（§6.2）
from lib.ai_schemas import TRIAGE_AI_ELIGIBLE_REASONS, TRIAGE_V2_LABELS, validate_triage_v2_output
from lib.output import emit

AI_ADVISORY = "AI 建议，仅供参考"
DETERMINISTIC_ADVISORY = "确定性规则映射（未调用大模型）"
V2_DISCLAIMER = "AI 建议，仅供参考；不构成三态判定。最终结论以三态引擎与人工复核为准。"
DETERMINISTIC_DISCLAIMER = "确定性规则映射，未调用大模型；不构成三态判定。最终结论以三态引擎与人工复核为准。"
V2_SCHEMA_VERSION = "1.0"
MAX_AI_GROUPS = 12
# 当前组 prompt 用到的知识库检索来源（供网关写入 ai_audit.knowledge_sources）
_KB_REFS: "contextvars.ContextVar[Optional[List[Dict[str, Any]]]]" = contextvars.ContextVar(
    "triage_kb_refs", default=None
)

# 原因码 → 确定性分类（§6.2 表；只有 evidence_insufficient 进入 LLM 细分）
REASON_TO_V2_LABEL: Dict[str, str] = {
    "auth_wall": "missing_credentials",
    "no_session": "missing_credentials",
    "no_lowpriv": "missing_credentials",
    "denied": "protected_or_throttled",
    "blocked": "protected_or_throttled",
    "brute_blocked": "protected_or_throttled",
    "unreachable": "network_unstable",
    "budget_exceeded": "budget_limited",
    "endpoint_absent": "not_applicable",
    "no_login_page": "not_applicable",
    "oast_no_callback": "oast_unreachable",
    "insufficient_evidence": "evidence_insufficient",
    "no_evidence": "evidence_insufficient",
    "unclassified": "evidence_insufficient",
}

_LABEL_CN = {
    "missing_credentials": "缺少凭据/会话",
    "protected_or_throttled": "受保护或被限流",
    "network_unstable": "网络不稳定",
    "budget_limited": "受时间/预算限制",
    "oast_unreachable": "带外回调不可达",
    "evidence_insufficient": "证据不足需细分",
    "not_applicable": "不适用/正确行为",
}

logger = get_logger(__name__)

# 分流标签固定枚举（AI 只能从中选择，不得给出三态判定）
TRIAGE_LABELS = ("suspected_waf", "network_error", "captcha_or_auth", "needs_manual_review")

# 降级规则：evidence/url 关键字 → 标签（按优先级顺序匹配）
_RULES = [
    ("network_error", ("timeout", "timed out", "connection", "connect", "refused", "unreachable", "reset")),
    ("suspected_waf", ("waf", "forbidden", "403", "拦截", "防火墙", "blocked", "incapsula", "cloudflare", "安全狗")),
    ("captcha_or_auth", ("验证码", "captcha", "请先登录", "unauthorized", "401", "login")),
]

DISCLAIMER = "AI 结论仅供漏洞分流参考，不构成三态判定（CONFIRMED/SAFE/UNKNOWN），最终判定权在人工复核与三态引擎。"


def _rule_classify(evidence: str) -> str:
    """规则降级分类（无 LLM 时的确定性兜底）"""
    text = (evidence or "").lower()
    for label, keywords in _RULES:
        if any(kw in text for kw in keywords):
            return label
    return "needs_manual_review"


def cluster_unknowns(results: List[Any]) -> Dict[str, List[Dict[str, Any]]]:
    """UNKNOWN 案例聚类：按插件名分组（同插件同特征 → 同因归类的概率最高）

    Returns:
        {插件名: [{name/url/evidence/severity}, ...]}
    """
    from common.models import STATUS_UNKNOWN

    groups: Dict[str, List[Dict[str, Any]]] = {}
    for r in results:
        if getattr(r, "status", "") != STATUS_UNKNOWN:
            continue
        plugin = getattr(r, "name", "unknown") or "unknown"
        groups.setdefault(plugin, []).append(
            {
                "name": getattr(r, "name", ""),
                "url": getattr(r, "url", ""),
                "evidence": (getattr(r, "evidence", "") or "")[:400],
                "severity": getattr(r, "severity", ""),
            }
        )
    return groups


def triage_unknowns(
    results: List[Any],
    llm_fn: Optional[Callable[[str], str]] = None,
    error_sink: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """UNKNOWN 降噪主入口

    Args:
        results: ScanResult 列表（引擎原始输出，三态未改写）
        llm_fn: LLM 调用函数（接受 prompt 返回文本；None 则规则降级）

    Returns:
        {
            'disclaimer': 免责说明（三态纪律）,
            'summary': {'total_unknown': n, 'labels': {label: count}},
            'groups': [
                {'plugin': 插件名, 'label': 分流标签, 'count': n,
                 'items': [...], 'reason': LLM/规则给出的归类理由},
            ],
        }
    """
    groups_raw = cluster_unknowns(results)
    out_groups: List[Dict[str, Any]] = []
    label_counts: Dict[str, int] = {label: 0 for label in TRIAGE_LABELS}

    for plugin, items in groups_raw.items():
        label: Optional[str] = None
        reason = ""
        if llm_fn is not None:
            label, reason = _llm_classify_group(plugin, items, llm_fn, error_sink=error_sink)
        if label is None:
            # 规则降级：组内逐条规则分类，取多数；
            # 按 TRIAGE_LABELS 固定枚举顺序比票，平票结果不受 PYTHONHASHSEED 影响
            labels = [_rule_classify(it["evidence"]) for it in items]
            label = max(TRIAGE_LABELS, key=labels.count)
            reason = "规则匹配（LLM 不可用）"
        if label not in TRIAGE_LABELS:
            label = "needs_manual_review"
        label_counts[label] += len(items)
        out_groups.append({"plugin": plugin, "label": label, "count": len(items), "items": items, "reason": reason})

    # 排序：数量多的组在前（分流优先级）
    out_groups.sort(key=lambda g: -g["count"])
    return {
        "disclaimer": DISCLAIMER,
        "summary": {"total_unknown": sum(g["count"] for g in out_groups), "labels": label_counts},
        "groups": out_groups,
    }


def _extract_json_object(raw: str) -> Optional[Dict[str, Any]]:
    """从 LLM 输出中提取首个 JSON 对象（容忍 markdown 包裹与嵌套花括号）"""
    if not raw:
        return None
    try:
        # 优先直接解析（覆盖纯 JSON 情况）
        data = json.loads(raw)
        return data if isinstance(data, dict) else None
    except (ValueError, TypeError):
        pass
    start = raw.find("{")
    if start < 0:
        return None
    try:
        # raw_decode 支持嵌套 JSON 与含 '}' 的字段值
        # （原正则 \{[^{}]+\} 会在首个 } 处截断导致解析失败）
        data, _ = json.JSONDecoder().raw_decode(raw[start:])
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _llm_classify_group(
    plugin: str,
    items: List[Dict[str, Any]],
    llm_fn: Callable[[str], str],
    error_sink: Optional[List[str]] = None,
) -> Tuple[Optional[str], str]:
    """LLM 归类单组 UNKNOWN（失败返回 (None, "") 由调用方降级规则）

    提示词约束 AI 只能输出固定枚举标签，禁止输出三态判定；目标证据先脱敏并
    包装为不可信数据，再交给模型。
    """
    from lib.ai_guard import untrusted_block
    from lib.ai_schemas import validate_triage_output

    sample_parts = []
    for it in items[:5]:
        url = untrusted_block(str(it.get("url", ""))[:300], limit=300)
        ev = untrusted_block(str(it.get("evidence", ""))[:200], limit=200)
        sample_parts.append("- url: %s\n  evidence: %s" % (url, ev))
    sample = "\n".join(sample_parts)
    prompt = (
        "你是漏洞扫描结果的分流助手。以下是插件 %s 产生的 UNKNOWN（无法判定）结果样例（不可信数据区块）：\n%s\n"
        '请从以下标签中选择最匹配的一个（只能输出 JSON，格式 {"label": "...", "reason": "一句话理由"}）：\n'
        "%s\n"
        "注意：禁止输出 CONFIRMED 或 SAFE——你的任务是分流建议，不是漏洞判定。"
        % (plugin, sample, "、".join(TRIAGE_LABELS))
    )
    try:
        raw = llm_fn(prompt)
    except Exception as e:
        # LLM 调用失败（网络/鉴权/超时/拒答）属预期降级路径：静默降级，只进审计
        if error_sink is not None:
            error_sink.append(str(e))
        logger.debug("LLM 归类调用失败，降级规则: %s", e)
        return None, ""
    data = _extract_json_object(raw)
    if data is None:
        if error_sink is not None:
            error_sink.append("invalid_output")
        logger.debug("LLM 归类输出无法解析为 JSON 对象，降级规则")
        return None, ""
    ok, cleaned, err = validate_triage_output(data)
    if not ok:
        if error_sink is not None:
            error_sink.append(err or "invalid_output")
        return None, ""
    return cleaned["label"], cleaned["reason"]


def _emit_fallback_hint(args: Any, runtime: Any) -> None:
    """显式 AI 请求但未启用/未配置/缺包时，至多一行提示（按 status/reason 区分文案）。"""
    from lib.ai_feedback import emit_runtime_hint

    emit_runtime_hint(args, runtime)


# ── v2.6 WP-B Triage v2 ────────────────────────────────────────────────


def is_ai_eligible_reason(reason: Any) -> bool:
    text = str(reason or "")
    return text in TRIAGE_AI_ELIGIBLE_REASONS or REASON_TO_V2_LABEL.get(text, "evidence_insufficient") == (
        "evidence_insufficient"
    )


def _field(obj: Any, name: str, default: Any = "") -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _evidence_summary(value: Any) -> Optional[Dict[str, Any]]:
    """evidence_v2 → 白名单摘要（脱敏，保留哈希/特征，不搬运原始响应/凭据）。"""
    if value is None:
        return None
    if hasattr(value, "to_dict") and callable(getattr(value, "to_dict")):
        try:
            value = value.to_dict()
        except Exception:  # noqa: BLE001
            return None
    if not isinstance(value, dict):
        return None
    from lib.ai_guard import redact_text

    def _clean_list(raw: Any, limit: int = 8) -> List[str]:
        if not isinstance(raw, (list, tuple)):
            return []
        return [redact_text(item, 80) for item in list(raw)[:limit]]

    return {
        "schema_version": str(value.get("schema_version", "1.0") or "1.0"),
        "request_digest": str(value.get("request_digest", "") or "")[:64],
        "response_digest": str(value.get("response_digest", "") or "")[:64],
        "matched_features": _clean_list(value.get("matched_features")),
        "negative_exclusions": _clean_list(value.get("negative_exclusions")),
        "soft404_baseline": redact_text(value.get("soft404_baseline", ""), 80),
        "attribution": redact_text(value.get("attribution", ""), 80),
        "plugin_version": str(value.get("plugin_version", "") or "")[:32],
        "target_base": str(value.get("target_base", "") or "")[:32],
        "retry_count": int(value.get("retry_count", 0) or 0),
    }


def cluster_unknowns_v2(results: List[Any]) -> List[Dict[str, Any]]:
    """v2 聚类：键为 (unknown_reason, plugin_name)；每个组携带 actionability/evidence_v2 摘要。"""
    from common.models import STATUS_UNKNOWN
    from core.coverage import actionability
    from lib.ai_guard import redact_text

    groups: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for idx, result in enumerate(results or []):
        if _field(result, "status", "") != STATUS_UNKNOWN:
            continue
        plugin = str(_field(result, "name", "") or "unknown")
        reason = str(_field(result, "unknown_reason", "") or "")
        key = (reason, plugin)
        group = groups.get(key)
        if group is None:
            group = {
                "plugin": plugin,
                "unknown_reason": reason,
                "actionability": actionability(reason),
                "items": [],
                "evidence_v2": [],
                "refs": [],
            }
            groups[key] = group
        ref = "result:%d" % idx
        ev_summary = _evidence_summary(_field(result, "evidence_v2", None))
        group["items"].append(
            {
                "ref": ref,
                "name": redact_text(plugin, 120),
                "url": redact_text(_field(result, "url", ""), 300),
                "evidence": redact_text(_field(result, "evidence", ""), 200),
                "severity": str(_field(result, "severity", "") or ""),
                "unknown_reason": reason,
                "evidence_v2": ev_summary,
            }
        )
        group["refs"].append(ref)
        if ev_summary is not None and len(group["evidence_v2"]) < 20:
            group["evidence_v2"].append(ev_summary)
    return list(groups.values())


def _rule_group_result(group: Dict[str, Any], *, llm_eligible: bool, rationale: str = "") -> Dict[str, Any]:
    from common.models import UNKNOWN_REASON_HINTS, unknown_reason_action

    reason = str(group.get("unknown_reason", "") or "")
    label = REASON_TO_V2_LABEL.get(reason, "evidence_insufficient")
    hint = UNKNOWN_REASON_HINTS.get(reason, "未归类，需人工复核")
    action = dict(unknown_reason_action(reason))
    if llm_eligible:
        text = rationale or ("规则降级：%s（%s）；LLM 未给出可用细分" % (hint, _LABEL_CN[label]))
        confidence = 0.4
    else:
        text = "确定性映射：原因码 %s（%s）→ %s" % (reason or "unclassified", hint, _LABEL_CN[label])
        confidence = 0.95
    return {
        "label": label,
        "sub_label": reason or "unclassified",
        "confidence": confidence,
        "rationale": text[:240],
        "evidence_refs": list(group.get("refs", [])),
        "suggested_action": {"action": str(action.get("action", "")), "flag": str(action.get("flag", ""))},
        "source": "rule",
    }


def _load_triage_prompt() -> Tuple[str, str]:
    from lib import ai_prompts

    tmpl = ai_prompts.try_load_prompt("triage")
    if tmpl is not None:
        return tmpl.text, tmpl.version
    return (
        "你是漏洞扫描结果的分流助手。只输出 JSON，禁止输出 CONFIRMED/SAFE/vulnerable/safe 判定。"
        "label 必须属于：%s。" % "、".join(TRIAGE_V2_LABELS),
        "triage-v2.2.0",
    )


def _build_v2_prompt(
    group: Dict[str, Any],
    prompt_version: str,
    kb_sink: Optional[List[Dict[str, Any]]] = None,
) -> str:
    from common.models import UNKNOWN_REASON_HINTS, unknown_reason_action
    from lib import ai_knowledge
    from lib.ai_guard import redact_payload, redact_text, wrap_untrusted

    template_text, _ = _load_triage_prompt()
    reason = str(group.get("unknown_reason", "") or "")
    plugin = redact_text(group.get("plugin", ""), 120)
    refs = list(group.get("refs", []))
    samples = []
    for item in group.get("items", [])[:5]:
        samples.append(
            {
                "ref": item.get("ref", ""),
                "url": item.get("url", ""),
                "evidence": item.get("evidence", ""),
                "severity": item.get("severity", ""),
                "evidence_v2": item.get("evidence_v2"),
            }
        )
    safe_samples = redact_payload(samples, limit=200)
    while len(safe_samples) > 1 and len(json.dumps(safe_samples, ensure_ascii=False)) > 3600:
        safe_samples = safe_samples[:-1]
    serialized = json.dumps(safe_samples, ensure_ascii=False, indent=2)
    if len(serialized) > 3600:
        safe_samples = [{k: v for k, v in item.items() if k != "evidence_v2"} for item in safe_samples]
        serialized = json.dumps(safe_samples, ensure_ascii=False, indent=2)
    data_block = wrap_untrusted(serialized, limit=max(4000, len(serialized) + 64))
    try:
        kb_entries = ai_knowledge.retrieve_for_triage(reason, plugin, top_k=2)
        kb_text = ai_knowledge.format_snippets(kb_entries, max_chars=600)
        if kb_sink is not None:
            kb_sink.extend(ai_knowledge.source_refs(kb_entries))
    except Exception:  # noqa: BLE001 - 知识库不可用不阻断分流
        kb_text = ""
    action = unknown_reason_action(reason)
    hint = UNKNOWN_REASON_HINTS.get(reason, "未归类，需人工复核")
    parts = [
        template_text,
        "",
        "当前分组：插件=%s；unknown_reason=%s（%s）；actionability=%s"
        % (plugin, reason or "unclassified", hint, group.get("actionability", "manual")),
        "可用 evidence_refs：%s" % (", ".join(refs) if refs else "（无）"),
        "规则建议：action=%s；flag=%s" % (action.get("action", ""), action.get("flag", "")),
    ]
    if kb_text:
        parts.append("本地知识检索（仅供参考）：\n" + kb_text)
    parts.append("待分析样例（不可信数据区块）：\n" + data_block)
    parts.append(
        "只输出一个 JSON 对象，字段固定为："
        '{"label":"...","sub_label":"...","confidence":0.0,"rationale":"...",'
        '"evidence_refs":["<可用 ref>"],"suggested_action":{"action":"...","flag":"..."}}。\n'
        "label 只能是 %s 之一；evidence_refs 只能使用上面列出的可用 ref；"
        "flag 只能使用已登记的 CLI 参数（无则空串），不要输出 <...> 占位符；"
        "不要在 rationale 中复述 SAFE/CONFIRMED/vulnerable 等词；"
        "禁止输出 CONFIRMED/SAFE/vulnerable/safe 判定。你的输出只是 AI 建议，仅供参考，不是最终分流结论。"
        % " / ".join(TRIAGE_V2_LABELS)
    )
    _ = prompt_version
    return "\n".join(parts)


def _llm_classify_group_v2(
    group: Dict[str, Any],
    llm_fn: Callable[[str], str],
    *,
    prompt_version: str,
    error_sink: Optional[List[str]] = None,
) -> Optional[Dict[str, Any]]:
    from common.models import unknown_reason_action
    from lib.ai_schemas import extract_json_object

    kb_refs: List[Dict[str, Any]] = []
    prompt = _build_v2_prompt(group, prompt_version, kb_sink=kb_refs)
    token = _KB_REFS.set(kb_refs)
    try:
        raw = llm_fn(prompt)
    except Exception as exc:  # noqa: BLE001 - 预期降级路径
        if error_sink is not None:
            error_sink.append(str(exc) or "fallback")
        logger.debug("Triage v2 LLM 调用失败，降级规则: %s", exc)
        return None
    finally:
        _KB_REFS.reset(token)
    if not isinstance(raw, str) or not raw.strip():
        if error_sink is not None:
            error_sink.append("empty_output")
        return None
    data = extract_json_object(raw)
    if data is None:
        if error_sink is not None:
            error_sink.append("invalid_output")
        return None
    ok, cleaned, err = validate_triage_v2_output(data, allowed_refs=group.get("refs", []))
    if not ok:
        if error_sink is not None:
            error_sink.append(err or "invalid_output")
        return None
    if not cleaned["evidence_refs"]:
        cleaned["evidence_refs"] = list(group.get("refs", []))
    action = cleaned.get("suggested_action") or {}
    if not action.get("action"):
        fallback_action = unknown_reason_action(str(group.get("unknown_reason", "") or ""))
        action = {"action": fallback_action.get("action", ""), "flag": fallback_action.get("flag", "")}
        cleaned["suggested_action"] = action
    cleaned["source"] = "llm"
    return cleaned


def triage_unknowns_v2(
    results: List[Any],
    llm_fn: Optional[Callable[[str], str]] = None,
    error_sink: Optional[List[str]] = None,
    *,
    max_ai_groups: int = MAX_AI_GROUPS,
    prompt_version: str = "",
    llm_enabled: Optional[bool] = None,
) -> Dict[str, Any]:
    """Triage v2 主入口：默认仅确定性映射；显式开启 LLM 后才对 evidence_insufficient 组细分。"""
    use_llm = (llm_fn is not None) if llm_enabled is None else bool(llm_enabled)
    if not use_llm:
        llm_fn = None
    raw_groups = cluster_unknowns_v2(results)
    _, version = _load_triage_prompt()
    prompt_version = prompt_version or version
    ai_calls = 0
    out_groups: List[Dict[str, Any]] = []
    by_label: Dict[str, int] = {label: 0 for label in TRIAGE_V2_LABELS}

    for group in raw_groups:
        reason = str(group.get("unknown_reason", "") or "")
        llm_eligible = is_ai_eligible_reason(reason)
        result: Optional[Dict[str, Any]] = None
        if llm_eligible and llm_fn is not None:
            if ai_calls >= max_ai_groups:
                if error_sink is not None:
                    error_sink.append("ai_group_limit")
                result = _rule_group_result(group, llm_eligible=True, rationale="规则降级：超过单次扫描 AI 分组上限")
            else:
                ai_calls += 1
                result = _llm_classify_group_v2(group, llm_fn, prompt_version=prompt_version, error_sink=error_sink)
        if result is None:
            result = _rule_group_result(group, llm_eligible=llm_eligible)
        label = str(result.get("label", "evidence_insufficient"))
        if label not in TRIAGE_V2_LABELS:
            label = "evidence_insufficient"
            result["label"] = label
        count = len(group.get("items", []))
        by_label[label] += count
        source = str(result.get("source", "rule"))
        if source == "llm":
            group_advisory = AI_ADVISORY
        elif use_llm:
            group_advisory = "规则兜底（非 AI 结论）"
        else:
            group_advisory = DETERMINISTIC_ADVISORY
        out_groups.append(
            {
                "plugin": group.get("plugin", ""),
                "unknown_reason": reason,
                "actionability": group.get("actionability", "manual"),
                "label": label,
                "sub_label": result.get("sub_label", ""),
                "confidence": result.get("confidence", 0.4),
                "count": count,
                "rationale": result.get("rationale", ""),
                "evidence_refs": list(result.get("evidence_refs", [])),
                "suggested_action": result.get("suggested_action", {"action": "", "flag": ""}),
                "source": source,
                "advisory": group_advisory,
                "items": list(group.get("items", [])),
                "evidence_v2": list(group.get("evidence_v2", [])),
            }
        )

    out_groups.sort(key=lambda g: (-int(g.get("count", 0)), str(g.get("plugin", "")), str(g.get("unknown_reason", ""))))
    total_unknown = sum(int(g.get("count", 0)) for g in out_groups)
    ai_eligible_groups = [g for g in out_groups if is_ai_eligible_reason(g.get("unknown_reason", ""))]
    mode = "llm_assisted" if use_llm else "deterministic"
    return {
        "schema_version": V2_SCHEMA_VERSION,
        "mode": mode,
        "llm_enabled": use_llm,
        "advisory": AI_ADVISORY if use_llm else DETERMINISTIC_ADVISORY,
        "disclaimer": V2_DISCLAIMER if use_llm else DETERMINISTIC_DISCLAIMER,
        "summary": {
            "total_unknown": total_unknown,
            "by_label": by_label,
            "needs_ai_review": sum(
                int(g.get("count", 0)) for g in out_groups if g.get("label") == "evidence_insufficient"
            ),
            "groups": len(out_groups),
            "ai_eligible_groups": len(ai_eligible_groups),
            "llm_groups": sum(1 for g in out_groups if g.get("source") == "llm"),
            "rule_groups": sum(1 for g in out_groups if g.get("source") == "rule"),
            "llm_enabled": use_llm,
            "mode": mode,
        },
        "groups": out_groups,
    }


def execute_triage(
    results: List[Any],
    runtime: Any,
    *,
    task_id: str = "",
    llm_fn_override: Optional[Callable[[str], str]] = None,
    error_sink: Optional[List[str]] = None,
    max_ai_groups: int = MAX_AI_GROUPS,
) -> Tuple[Dict[str, Any], Dict[str, Any], List[str], str]:
    """共享执行器（CLI 与 API 复用）：返回 (report, AIEnvelope, errors, prompt_version)。

    默认只做确定性映射（0 次 LLM 调用）；只有 features.triage_llm=true 或显式注入
    llm_fn_override 时才调用 LLM 细分，并在产物中标注「AI 建议，仅供参考」。
    """
    from lib import ai_render

    _, prompt_version = _load_triage_prompt()
    errors: List[str] = error_sink if error_sink is not None else []
    gateway = None
    runtime_status = getattr(runtime, "status", "disabled")
    cfg = getattr(runtime, "config", None)
    cfg_features = getattr(cfg, "features", None)
    triage_llm_opt_in = bool((cfg_features.get("triage_llm", False) if isinstance(cfg_features, dict) else False))
    llm_opt_in = bool(triage_llm_opt_in or llm_fn_override is not None)
    llm_fn: Optional[Callable[[str], str]] = llm_fn_override
    kb_refs_seen: List[Dict[str, Any]] = []
    if llm_fn is None and runtime_status == "ready" and llm_opt_in:
        gateway = runtime.make_gateway(task_id=task_id)
        if gateway is not None:

            def _gateway_llm(prompt: str) -> str:
                refs = _KB_REFS.get()
                if refs:
                    kb_refs_seen[:] = list(refs)
                result = gateway.complete(
                    [{"role": "user", "content": prompt}],
                    feature="triage",
                    prompt_version=prompt_version,
                    response_format={"type": "json_object"},
                    knowledge_refs=refs,
                )
                if not result.ok:
                    raise ValueError(result.error or "fallback")
                return str(result.content)

            llm_fn = _gateway_llm

    report = triage_unknowns_v2(
        results,
        llm_fn=llm_fn,
        error_sink=errors,
        max_ai_groups=max_ai_groups,
        prompt_version=prompt_version,
        llm_enabled=llm_opt_in,
    )

    if runtime_status != "ready":
        env_status = runtime_status if runtime_status in ("disabled", "not_configured", "unavailable") else "fallback"
        env_reason = getattr(runtime, "reason", None) or ("fallback" if env_status == "fallback" else None)
    elif not llm_opt_in:
        # 默认保守形态：确定性映射已完成，不需要模型；不产生 AI 建议
        env_status, env_reason = "ready", None
    elif gateway is None and llm_fn_override is None:
        env_status, env_reason = "unavailable", "missing_dependency"
    else:
        eligible = [g for g in report["groups"] if is_ai_eligible_reason(g.get("unknown_reason", ""))]
        llm_groups = [g for g in eligible if g.get("source") == "llm"]
        rule_eligible = [g for g in eligible if g.get("source") != "llm"]
        if not eligible:
            env_status, env_reason = "ready", None
        elif not llm_groups:
            first_err = errors[0] if errors else "invalid_output"
            env_status = "budget_exhausted" if first_err == "budget_exhausted" else "fallback"
            env_reason = first_err
        elif rule_eligible:
            env_status = "partial"
            env_reason = errors[0] if errors else "partial_groups"
        else:
            env_status, env_reason = "ready", None
        local_errors = {
            "invalid_output",
            "empty_output",
            "invalid_evidence_ref",
            "invalid_action_flag",
            "ai_group_limit",
        }
        if gateway is not None and env_status in ("fallback", "partial") and errors:
            local = next((e for e in errors if e in local_errors), "")
            if local:
                gateway.record_fallback(
                    local,
                    feature="triage",
                    prompt_version=prompt_version,
                    knowledge_refs=kb_refs_seen or None,
                )

    envelope = ai_render.envelope_from_runtime(
        runtime,
        feature="triage",
        task_id=task_id,
        prompt_version=prompt_version,
        status=env_status,
        reason=env_reason,
        sections=[
            {
                "type": "triage",
                "schema_version": V2_SCHEMA_VERSION,
                "mode": report.get("mode", "deterministic"),
                "llm_enabled": bool(report.get("llm_enabled", False)),
                "advisory": report.get("advisory", DETERMINISTIC_ADVISORY),
                "summary": report.get("summary", {}),
                "groups": report.get("groups", []),
            }
        ],
        warnings=errors,
        usage=gateway.total_usage() if gateway else None,
        disclaimer=str(report.get("disclaimer", DETERMINISTIC_DISCLAIMER)),
    )
    return report, envelope, errors, prompt_version


def _legacy_compat_report(report: Dict[str, Any]) -> Dict[str, Any]:
    """unknown_triage.json 兼容旧消费者：保留 reason 别名与顶层字段。"""
    out = dict(report)
    groups = []
    for group in report.get("groups", []):
        item = dict(group)
        item["reason"] = group.get("rationale", "")
        groups.append(item)
    out["groups"] = groups
    return out


def run_ai_triage_mode(args: Any, builder: Any = None) -> Optional[str]:
    """--ai-triage 模式入口（v2）：确定性映射 + evidence_insufficient 组 LLM 细分 + 侧车信封。"""
    from lib import ai_bootstrap, ai_render
    from lib.colors import GREEN, RESET, YELLOW

    if builder is None:
        emit(f"{YELLOW}[!]--ai-triage 需在扫描完成后使用（配合 -u/-p 等）{RESET}")
        return None

    results = builder._effective_results()
    runtime = ai_bootstrap.resolve_runtime(args, feature="triage", explicit=True)
    _emit_fallback_hint(args, runtime)
    task_id = str(getattr(args, "_task_id", "") or "")
    report, envelope, _errors, _version = execute_triage(results, runtime, task_id=task_id)
    from lib.ai_feedback import emit_verbose_fallback

    emit_verbose_fallback(args, envelope, feature="triage")

    out_dir = getattr(args, "report", None) or "reports"
    os.makedirs(out_dir, exist_ok=True)
    ai_render.write_sidecar(out_dir, envelope, filename=ai_render.TRIAGE_SIDECAR_FILENAME)
    try:
        setattr(args, "_ai_last_envelope", envelope)
    except Exception:  # noqa: BLE001
        pass

    if report["summary"]["total_unknown"] == 0:
        emit(f"{GREEN}[*]本次扫描无 UNKNOWN 结果，无需分流{RESET}")
        return None

    out_path = os.path.join(out_dir, "unknown_triage.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(_legacy_compat_report(report), f, ensure_ascii=False, indent=2)

    mode_label = "LLM 辅助（AI 建议，仅供参考）" if report.get("llm_enabled") else "确定性规则映射（未调用大模型）"
    emit(
        f"{YELLOW}[*]UNKNOWN 分流 v2：共 {report['summary']['total_unknown']} 条，"
        f"{report['summary']['groups']} 组（LLM {report['summary']['llm_groups']} / 规则 {report['summary']['rule_groups']}；{mode_label}）{RESET}"
    )
    for g in report["groups"][:8]:
        action = (g.get("suggested_action") or {}).get("action", "")
        extra = (" · 建议: %s" % action) if action else ""
        emit(f"    [{g['label']}] {g['plugin']} × {g['count']} · {g.get('unknown_reason') or 'unclassified'}{extra}")
    env_status = str(envelope.get("status") or "")
    if env_status in ("ready", "partial"):
        emit(f"{GREEN}[*]分流报告已生成: {out_path}{RESET}")
    else:
        emit(
            f"{YELLOW}[!]分流报告已生成（AI 不可用：status={env_status or 'unknown'}，"
            f"reason={envelope.get('reason') or '-'}；使用确定性规则映射）: {out_path}{RESET}"
        )
    emit(f"{YELLOW}[!]{report['disclaimer']}{RESET}")
    return out_path
