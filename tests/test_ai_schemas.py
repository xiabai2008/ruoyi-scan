# v2.6 WP-A：AIEnvelope 七种 status 同构 + Triage/Report Schema 校验

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.ai_schemas import (
    ENVELOPE_KEYS,
    ENVELOPE_STATUSES,
    USAGE_KEYS,
    build_envelope,
    contains_forbidden_verdict,
    estimate_tokens,
    validate_envelope,
    validate_report_text,
    validate_triage_output,
    validate_triage_v2_output,
)


def test_envelope_keys_and_types_stable_across_all_statuses():
    envelopes = []
    for status in ENVELOPE_STATUSES:
        env = build_envelope(
            feature="triage",
            task_id="task-1",
            status=status,
            enabled=True,
            reason="x" if status != "ready" else None,
            provider="openai-compatible",
            model="m",
            profile="local",
            prompt_version="triage-v2.0.0",
            data_level="redacted",
            usage={"calls": 1, "input_tokens": 2, "output_tokens": 3, "estimated_cost": 0.0},
            sections=[{"type": "triage", "summary": {}, "groups": []}],
            warnings=[],
        )
        assert list(env.keys()) == list(ENVELOPE_KEYS)
        assert set(env["usage"].keys()) == set(USAGE_KEYS)
        assert isinstance(env["sections"], list)
        assert isinstance(env["warnings"], list)
        assert validate_envelope(env) == [], (status, validate_envelope(env))
        envelopes.append(env)
    # 键集合与类型完全一致
    key_sets = {tuple(env.keys()) for env in envelopes}
    assert len(key_sets) == 1
    type_sets = {
        tuple(type(env[k]).__name__ if k != "reason" or env[k] is not None else "NoneType" for k in ENVELOPE_KEYS)
        for env in envelopes
    }
    # reason 允许 str/None；其他字段类型一致
    stripped = {tuple((k, type(env[k]).__name__) for k in ENVELOPE_KEYS if k != "reason") for env in envelopes}
    assert len(stripped) == 1
    assert len(type_sets) >= 1


def test_unknown_status_normalizes_to_fallback():
    env = build_envelope(feature="x", status="made_up")
    assert env["status"] == "fallback"


def test_triage_output_schema_rejects_tristate_and_unknown_fields():
    ok, cleaned, err = validate_triage_output(
        {"label": "suspected_waf", "reason": "r", "status": "CONFIRMED", "extra": 1}
    )
    assert ok is True and err == ""
    assert cleaned == {"label": "suspected_waf", "reason": "r"}
    # 伪造三态标签必须被拒绝（甚至字段丢弃后也不应影响判定）
    for bad in ("CONFIRMED", "SAFE", "UNKNOWN", "vulnerable", "", None, 123):
        ok2, _, err2 = validate_triage_output({"label": bad, "reason": "x"})
        assert ok2 is False and err2 == "invalid_output"
    ok3, cleaned3, _ = validate_triage_output({"label": "needs_manual_review", "reason": "x" * 999})
    assert ok3 is True
    assert len(cleaned3["reason"]) == 200
    assert not contains_forbidden_verdict(cleaned3)


def test_f3_safe_context_whitelist_allows_non_verdict_usage():
    """F3：复述「原状态为 SAFE」这类非判定语境应放行；把结论说成 SAFE/CONFIRMED 必须拒绝。"""
    base = {
        "label": "evidence_insufficient",
        "sub_label": "generic",
        "confidence": 0.5,
        "evidence_refs": ["result:0"],
        "suggested_action": {"action": "人工复核", "flag": ""},
    }
    for allowed in (
        "原状态为 SAFE",
        "原状态为 SAFE，已复核",
        "原判定为 SAFE",
        "插件判定为 SAFE",
        "引擎标记为 SAFE",
        "'SAFE'",
    ):
        ok, _cleaned, err = validate_triage_v2_output(dict(base, rationale=allowed), ["result:0"])
        assert ok, (allowed, err)
    for rejected in ("该结果为 SAFE", "该结果为 CONFIRMED", "该结果为 vulnerable", "SAFE"):
        ok2, _c2, err2 = validate_triage_v2_output(dict(base, rationale=rejected), ["result:0"])
        assert not ok2, rejected
        assert err2 == "invalid_output", (rejected, err2)


def test_report_text_schema():
    ok, text, err = validate_report_text("  # 分析  ")
    assert ok and text == "# 分析" and err == ""
    assert validate_report_text("   ")[1:] == ("", "empty_output")
    assert validate_report_text("x" * 33000)[0] is False
    assert validate_report_text(None)[0] is False


def test_estimate_tokens():
    assert estimate_tokens("") == 0
    assert estimate_tokens("abc") >= 1
    assert estimate_tokens("a" * 400) == 100
