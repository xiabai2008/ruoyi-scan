# v2.6 WP-C：Report v2（事实包、引用/数字校验、修复重试、增强导出、侧车）

import copy
import hashlib
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN
from lib import ai_render
from lib.ai_report import (
    _generate_report_v2,
    _run_ai_report_v2,
    _template_report_struct,
    build_fact_pack,
    fact_pack_hash,
)
from lib.ai_schemas import validate_envelope, validate_report_v2_output
from tests.fake_llm_server import FakeLLMServer


def _report_dict(**overrides):
    base = {
        "target": "http://127.0.0.1:18080/",
        "scan_time": "2026-12-20 10:00:00",
        "mode": "u",
        "meta": {"auth_status": "not_attempted"},
        "fingerprint": {"cms": "ruoyi", "version": "4.7.8"},
        "version_matrix": [{"plugin": "任意文件读取", "applicable": True}],
        "blocked": {"blocked": False},
        "waf": {"detected": False},
        "coverage": {"total_candidates": 3, "determined": 2, "effective_rate": 0.66},
        "risk_distribution": {"high": 1, "medium": 0, "low": 0, "total": 1},
        "vuln_count": 1,
        "results": [
            {
                "kind": "vuln",
                "name": "任意文件读取",
                "severity": "high",
                "status": STATUS_CONFIRMED,
                "url": "http://127.0.0.1:18080/common/download/resource?token=secret123",
                "evidence": "root:x:0:0 password=hunter2",
                "fix": "升级若依",
                "fix_detail": "Cookie: JSESSIONID=supersecret123\n" + "x" * 1000,
                "reproduce": "curl " + "y" * 500,
                "cve": "CVE-2023-12345",
                "cvss_score": 7.5,
                "compliance": {"等保2.0": "8.1.4", "OWASP": "A01:2021"},
            },
            {
                "kind": "info",
                "name": "POST型报错注入（dept）",
                "severity": "high",
                "status": STATUS_UNKNOWN,
                "unknown_reason": "insufficient_evidence",
                "url": "http://127.0.0.1:18080/system/dept/list",
                "evidence": "响应与基线一致",
            },
            {
                "kind": "info",
                "name": "弱口令爆破",
                "severity": "high",
                "status": STATUS_UNKNOWN,
                "unknown_reason": "brute_blocked",
                "url": "http://127.0.0.1:18080/login",
                "evidence": "触发锁定",
            },
            {"kind": "info", "name": "目录扫描", "severity": "low", "status": STATUS_SAFE, "url": ""},
        ],
    }
    base.update(overrides)
    return base


def _llm_env(monkeypatch, tmp_path, base_url, **extra):
    for key in list(os.environ):
        if key.startswith("RUOYI_AI_"):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("RUOYI_AI_ENABLED", "1")
    monkeypatch.setenv("RUOYI_AI_BASE_URL", base_url)
    monkeypatch.setenv("RUOYI_AI_MODEL", "mock-model")
    monkeypatch.setenv("RUOYI_AI_PROFILE", "local")
    monkeypatch.setenv("RUOYI_AI_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("RUOYI_AI_TIMEOUT", "5")
    for key, value in extra.items():
        monkeypatch.setenv(key, value)


def _runtime(feature="report"):
    from lib import ai_bootstrap

    return ai_bootstrap.resolve_runtime(None, feature=feature, explicit=True)


def test_build_fact_pack_redacts_truncates_and_does_not_mutate():
    report = _report_dict()
    snapshot = copy.deepcopy(report)
    pack = build_fact_pack(report)
    assert report == snapshot, "build_fact_pack 不得修改输入报告"
    assert pack["schema_version"] == "1.0"
    assert pack["vuln_count"] == 1
    assert pack["risk_distribution"] == {"high": 1, "medium": 0, "low": 0, "total": 1}
    assert len(pack["confirmed"]) == 1
    item = pack["confirmed"][0]
    assert item["ref_id"] == "F1"
    assert item["name"] == "任意文件读取"
    assert len(item["fix_detail"]) <= 300
    assert len(item["reproduce"]) <= 200
    assert len(item["evidence"]) <= 200
    dumped = json.dumps(pack, ensure_ascii=False)
    for secret in ("secret123", "hunter2", "supersecret123"):
        assert secret not in dumped, secret
    assert pack["unknown"]["total"] == 2
    assert pack["unknown"]["reasons"] == {"insufficient_evidence": 1, "brute_blocked": 1}
    assert pack["unknown"]["next_actions"]
    assert pack["compliance_gaps"]["dengbao"][0]["clause"] == "8.1.4"
    assert pack["compliance_gaps"]["owasp"][0]["category"] == "A01:2021"
    assert pack["missing_info"] == []


def test_fact_pack_missing_info_and_hash_stability():
    report = _report_dict(
        scan_time="",
        fingerprint={},
        coverage={},
        version_matrix=[],
        results=[],
        risk_distribution={"high": 0, "medium": 0, "low": 0, "total": 0},
        vuln_count=0,
    )
    pack = build_fact_pack(report)
    assert "scan_time 缺失" in pack["missing_info"]
    assert any("fingerprint" in item for item in pack["missing_info"])
    assert "结果列表为空" in pack["missing_info"]
    h1 = fact_pack_hash(pack)
    h2 = fact_pack_hash(build_fact_pack(copy.deepcopy(report)))
    assert h1 == h2 and len(h1) == 64
    pack["target"] = "http://other/"
    assert fact_pack_hash(pack) != h1


def test_validate_report_v2_output_accepts_valid_and_rejects_bad():
    pack = build_fact_pack(_report_dict())
    valid = {
        "narrative": "共 1 个漏洞（1 高 / 0 中 / 0 低）。高危占比 100%。",
        "key_findings": [
            {
                "ref_id": "F1",
                "summary": "任意文件读取（high）",
                "impact": "泄露文件",
                "priority": "high",
                "extra": "drop",
            }
        ],
        "remediation_plan": [
            {"priority": 2, "action": "升级若依", "ref_ids": ["F1"]},
            {"priority": 1, "action": "排查暴露面", "ref_ids": []},
        ],
        "compliance_gap": "不符合等保2.0 8.1.4",
        "limitations": "仅基于事实包",
        "generated_from": {"fact_pack_hash": "ignored"},
    }
    ok, cleaned, err = validate_report_v2_output(valid, pack)
    assert ok, err
    assert set(cleaned) == {
        "schema_version",
        "narrative",
        "key_findings",
        "remediation_plan",
        "compliance_gap",
        "limitations",
    }
    assert "extra" not in cleaned["key_findings"][0]
    assert [p["priority"] for p in cleaned["remediation_plan"]] == [1, 2]

    bad_cases = {
        "invalid_ref": dict(valid, key_findings=[{"ref_id": "F9", "summary": "x"}]),
        "plan_ref": dict(valid, remediation_plan=[{"priority": 1, "action": "x", "ref_ids": ["F9"]}]),
        "fabricated_cve": dict(valid, narrative="共 1 个漏洞，参考 CVE-2099-99999。"),
        "fabricated_url": dict(valid, narrative="共 1 个漏洞，详见 https://evil.example/poc"),
        "number_mismatch": dict(valid, narrative="共 99 个漏洞。"),
        "severity_mismatch": dict(valid, narrative="高危 3 个。"),
        "percent_mismatch": dict(valid, narrative="高危占比 55%。"),
        "forbidden_key": dict(valid, status="CONFIRMED"),
        "empty_narrative": dict(valid, narrative="  "),
        "non_dict": "nope",
    }
    for name, payload in bad_cases.items():
        ok, _c, err = validate_report_v2_output(payload, pack)
        assert not ok, name
        assert err, name


def test_f2_url_breaks_at_chinese_punctuation_and_is_not_fabricated():
    """F2：URL 在中文标点处断词；尾随中文说明不得被当成 URL 判 fabricated_url。"""
    report = _report_dict(
        results=[
            {
                "kind": "vuln",
                "name": "任意文件读取",
                "severity": "high",
                "status": STATUS_CONFIRMED,
                "url": "http://example.com/a",
                "evidence": "root:x:0:0",
                "fix": "升级若依",
                "cvss_score": 7.5,
                "compliance": {"等保2.0": "8.1.4"},
            }
        ],
        risk_distribution={"high": 1, "medium": 0, "low": 0, "total": 1},
        vuln_count=1,
    )
    pack = build_fact_pack(report)
    payload = {
        "narrative": "共 1 个漏洞（1 高 / 0 中 / 0 低）。端点 http://example.com/a（指纹识别为指纹一致）需复核。",
        "key_findings": [{"ref_id": "F1", "summary": "任意文件读取（high）", "impact": "泄露文件", "priority": "high"}],
        "remediation_plan": [{"priority": 1, "action": "升级若依", "ref_ids": ["F1"]}],
        "compliance_gap": "不符合等保2.0 8.1.4",
        "limitations": "仅基于事实包",
    }
    ok, _cleaned, err = validate_report_v2_output(payload, pack)
    assert ok, err


def test_f5_compliance_semantics_inversion_is_rejected():
    """F5：合规缺口必须是否定表述；把「不符合」写成「符合」必须判 compliance_inversion。"""
    pack = build_fact_pack(_report_dict())
    base = {
        "narrative": "共 1 个漏洞（1 高 / 0 中 / 0 低）。高危占比 100%。",
        "key_findings": [{"ref_id": "F1", "summary": "任意文件读取（high）", "impact": "泄露文件", "priority": "high"}],
        "remediation_plan": [{"priority": 1, "action": "升级若依", "ref_ids": ["F1"]}],
        "compliance_gap": "不符合等保2.0 8.1.4",
        "limitations": "仅基于事实包",
    }
    ok, _c, err = validate_report_v2_output(base, pack)
    assert ok, err
    for good in ("违反等保2.0 8.1.4", "不符合等保2.0 8.1.4", "不符合 OWASP A01:2021"):
        ok_g, _cg, err_g = validate_report_v2_output(dict(base, compliance_gap=good), pack)
        assert ok_g, (good, err_g)
    for bad in ("符合等保2.0 8.1.4", "符合等保2.0 要求", "满足等保2.0 8.1.4"):
        ok_b, _cb, err_b = validate_report_v2_output(dict(base, compliance_gap=bad), pack)
        assert not ok_b, bad
        assert err_b == "compliance_inversion", (bad, err_b)
    ok_n, _cn, err_n = validate_report_v2_output(
        dict(base, narrative="共 1 个漏洞（1 高 / 0 中 / 0 低）。系统符合等保2.0 要求。"), pack
    )
    assert not ok_n
    assert err_n == "compliance_inversion"


def test_generate_report_v2_ready_retry_fallback_and_skip(monkeypatch, tmp_path):
    # ready + 无 CONFIRMED 无 UNKNOWN -> 跳过 LLM
    empty = _report_dict(
        results=[{"kind": "info", "name": "x", "status": STATUS_SAFE, "severity": "low"}],
        risk_distribution={"high": 0, "medium": 0, "low": 0, "total": 0},
        vuln_count=0,
    )
    with FakeLLMServer("ok") as srv:
        _llm_env(monkeypatch, tmp_path, srv.base_url)
        rt = _runtime()
        md, env, _s = _generate_report_v2(empty, "zh", rt, task_id="empty")
        assert env["status"] == "ready"
        assert env["sections"][0]["source"] == "template"
        assert "empty_report" in env["warnings"]
        assert srv.requests == []
        assert "模板模式" in md

    # ready：正常结构化输出 + 侧车结构 + 无凭据泄露
    with FakeLLMServer("ok") as srv:
        _llm_env(monkeypatch, tmp_path, srv.base_url)
        rt = _runtime()
        md, env, structured = _generate_report_v2(_report_dict(), "zh", rt, task_id="ready")
        assert env["status"] == "ready", env["reason"]
        assert validate_envelope(env) == []
        assert env["sections"][0]["type"] == "narrative"
        assert env["sections"][0]["source"] == "llm"
        assert env["sections"][1]["type"] == "report_facts"
        assert env["sections"][1]["generated_from"]["fact_pack_hash"]
        assert "Mock AI 分析" in md and "关键发现" in md and "修复优先级" in md
        assert "generated_from" in md
        assert structured["key_findings"][0]["ref_id"] == "F1"
        sent = json.dumps(srv.requests, ensure_ascii=False)
        for secret in ("secret123", "hunter2", "supersecret123"):
            assert secret not in sent
        audit = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
        for secret in ("secret123", "hunter2", "supersecret123"):
            assert secret not in audit
        report_rows = [json.loads(line) for line in audit.splitlines() if line.strip()]
        report_rows = [row for row in report_rows if row.get("feature") == "report"]
        assert report_rows
        for row in report_rows:
            refs = row["knowledge_sources"]
            assert refs and all(ref["id"] and ref["source"] and "text" not in ref for ref in refs)

    # 首次编造 CVE -> 修复重试一次成功
    with FakeLLMServer(["fabricated_cve", "ok"]) as srv:
        _llm_env(monkeypatch, tmp_path, srv.base_url)
        rt = _runtime()
        md, env, _s = _generate_report_v2(_report_dict(), "zh", rt, task_id="retry")
        assert env["status"] == "ready", env["reason"]
        assert len(srv.requests) == 2
        assert env["usage"]["calls"] == 2
        assert "Mock AI 分析" in md

    # 两种失败路径：编造 CVE / 坏引用 / 数字不一致 / 拒答 / 非法 JSON / 空输出
    for mode, reason in (
        ("fabricated_cve", "fabricated_cve"),
        ("bad_ref", "invalid_ref"),
        ("bad_number", "number_mismatch"),
        ("refusal", "refused"),
        ("invalid_json", "invalid_output"),
        ("empty", "empty_output"),
    ):
        with FakeLLMServer(mode) as srv:
            _llm_env(monkeypatch, tmp_path, srv.base_url)
            rt = _runtime()
            md, env, _s = _generate_report_v2(_report_dict(), "zh", rt, task_id="fb-%s" % mode)
            assert env["status"] == "fallback", mode
            assert env["reason"] == reason, (mode, env["reason"])
            assert env["sections"][0]["source"] == "template"
            assert "模板模式" in md
            rows = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
            assert any(row.get("fallback") for row in rows), mode

    # 超预算
    with FakeLLMServer("ok") as srv:
        _llm_env(monkeypatch, tmp_path, srv.base_url, RUOYI_AI_BUDGET_TOKENS="1")
        rt = _runtime()
        md, env, _s = _generate_report_v2(_report_dict(), "zh", rt, task_id="budget")
        assert env["status"] == "budget_exhausted"
        assert env["reason"] == "budget_exhausted"
        assert "模板模式" in md


def test_xss_enhanced_export_and_sidecar_files(monkeypatch, tmp_path):
    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    base_html = out_dir / "report.html"
    base_html.write_text("<html><body><h1>BASE</h1></body></html>", encoding="utf-8")
    base_hash = hashlib.sha256(base_html.read_bytes()).hexdigest()
    with FakeLLMServer("xss") as srv:
        _llm_env(monkeypatch, tmp_path, srv.base_url)
        rt = _runtime()
        holder = {}
        md_path = _run_ai_report_v2(str(out_dir), _report_dict(), "zh", runtime=rt, task_id="xss", envelope_out=holder)
        assert md_path.endswith("report.analysis.zh.md")
        env = ai_render.read_sidecar(str(out_dir))
        assert env == holder and env["status"] == "ready"
        assert "<script>alert(1)</script>" in (out_dir / "report.analysis.zh.md").read_text(encoding="utf-8")
        paths = ai_render.export_enhanced_report(str(out_dir), env, stem="report")
        assert hashlib.sha256(base_html.read_bytes()).hexdigest() == base_hash
        enhanced = Path(paths["html"]).read_text(encoding="utf-8")
        assert "AI 增强版（AI 生成，仅供参考）" in enhanced
        assert "<script>alert(1)</script>" not in enhanced
        assert "&lt;script&gt;" in enhanced
        assert "<img" not in enhanced


def test_large_fact_pack_prompt_stays_valid_json_and_bounded():
    from lib.ai_report import _build_v2_prompt, _fact_pack_prompt_json

    results = []
    for i in range(30):
        results.append(
            {
                "kind": "vuln",
                "name": "漏洞%d" % i,
                "severity": "high",
                "status": STATUS_CONFIRMED,
                "url": "http://127.0.0.1:18080/path/%d?token=secret123" % i,
                "evidence": "evidence %d password=hunter2" % i,
                "fix": "修复建议%d" % i,
                "fix_detail": "很长的修复详情" * 80,
                "reproduce": "curl " + "z" * 400,
                "cve": "CVE-2023-%05d" % (10000 + i),
                "cvss_score": 8.0,
                "compliance": {"等保2.0": "8.1.4", "OWASP": "A01:2021"},
            }
        )
    report = _report_dict(
        results=results,
        risk_distribution={"high": 30, "medium": 0, "low": 0, "total": 30},
        vuln_count=30,
    )
    pack = build_fact_pack(report)
    text = _fact_pack_prompt_json(pack, max_chars=12000)
    parsed = json.loads(text)
    assert len(parsed["confirmed"]) < 30
    assert parsed["vuln_count"] == 30
    assert len(text) <= 12000
    assert "secret123" not in text and "hunter2" not in text
    prompt, _version = _build_v2_prompt(pack, "zh")
    start = prompt.rfind("<untrusted_target_data>")
    end = prompt.find("</untrusted_target_data>", start)
    assert start >= 0 and end > start
    extracted = json.loads(prompt[start + len("<untrusted_target_data>") : end].strip())
    assert extracted["vuln_count"] == 30


def test_template_struct_and_template_summary_include_unknown():
    pack = build_fact_pack(_report_dict())
    struct = _template_report_struct(pack, "zh")
    assert struct["key_findings"][0]["ref_id"] == "F1"
    assert struct["remediation_plan"][0]["ref_ids"] == ["F1"]
    assert "8.1.4" in struct["compliance_gap"]
    from lib.ai_report import _template_summary

    md = _template_summary(_report_dict(), "zh")
    assert "待定项（UNKNOWN）原因分布" in md
    assert "brute_blocked" in md
