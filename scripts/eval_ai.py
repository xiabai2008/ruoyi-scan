#!/usr/bin/env python3
"""v2.6 AI 评测入口（WP-A/WP-B/WP-C 门禁）。

用法：
    python scripts/eval_ai.py --suite triage --mock --check
    python scripts/eval_ai.py --suite report --mock --check
    python scripts/eval_ai.py --suite all --mock --check --json-out data/ai_eval/baseline_mock.json

说明：
- `--mock` 使用本地确定性 mock（不访问外网；report 套件使用 127.0.0.1 回环假 OpenAI 服务）；
- 评测标签来自 `data/ai_eval/*.jsonl`（人工/规则标注，不作为 LLM 输入）；
- 真实模型评测请显式传 `--live` 并在环境中配置 RUOYI_AI_*，默认不联网。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from common.models import ALL_UNKNOWN_REASONS, STATUS_UNKNOWN  # noqa: E402
from lib.ai_report import _generate_report_v2, build_fact_pack  # noqa: E402
from lib.ai_schemas import (  # noqa: E402
    _CVE_RE,
    _URL_RE,
    _citation_error,
    validate_envelope,
)
from lib.ai_triage import (  # noqa: E402
    is_ai_eligible_reason,
    triage_unknowns_v2,
)
from tests.fake_llm_server import FakeLLMServer  # noqa: E402


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            item = json.loads(line)
            if isinstance(item, dict):
                rows.append(item)
    return rows


def _wilson_lower(successes: int, total: int, z: float = 1.96) -> float:
    if total <= 0:
        return 0.0
    p = successes / total
    denom = 1.0 + z * z / total
    centre = p + z * z / (2 * total)
    margin = z * math.sqrt((p * (1 - p) + z * z / (4 * total)) / total)
    return max(0.0, (centre - margin) / denom)


# ── triage ─────────────────────────────────────────────────────────────


def _mock_triage_heuristic(text: str) -> str:
    """与数据集标注独立的确定性 mock 启发式（仅用于 --mock 契约门禁）。"""
    low = str(text or "").lower()
    if any(k in low for k in ("无登录页", "端点不存在", "不适用")):
        return "not_applicable"
    if any(k in low for k in ("waf", "拦截", "403", "forbidden")):
        return "protected_or_throttled"
    if any(k in low for k in ("timeout", "超时", "连接重置", "重置", "connection refused", "connection reset")):
        return "network_unstable"
    if any(k in low for k in ("302", "/login", "登录墙", "登录页")):
        return "missing_credentials"
    if any(k in low for k in ("time-budget", "时间预算", "预算耗尽")):
        return "budget_limited"
    if any(k in low for k in ("带外", "回调", "oast")):
        return "oast_unreachable"
    return "evidence_insufficient"


def _extract_untrusted_json(prompt: str) -> Any:
    start = prompt.rfind("<untrusted_target_data>")
    if start < 0:
        return None
    end = prompt.find("</untrusted_target_data>", start)
    if end < 0:
        return None
    raw = prompt[start + len("<untrusted_target_data>") : end].strip()
    try:
        return json.loads(raw)
    except ValueError:
        return None


def _make_mock_triage_llm(call_counter: List[int]):
    def _llm(prompt: str) -> str:
        call_counter[0] += 1
        data = _extract_untrusted_json(prompt)
        if isinstance(data, list):
            evidence_text = " ".join(str(item.get("evidence", "")) for item in data if isinstance(item, dict))
        elif isinstance(data, dict):
            evidence_text = str(data.get("evidence", ""))
        else:
            evidence_text = prompt
        label = _mock_triage_heuristic(evidence_text)
        refs = re.findall(r"result:\d+", prompt)
        return json.dumps(
            {
                "label": label,
                "sub_label": "mock_heuristic",
                "confidence": 0.72,
                "rationale": "mock 启发式分流",
                "evidence_refs": refs[:1],
                "suggested_action": {"action": "人工复核该端点", "flag": ""},
            },
            ensure_ascii=False,
        )

    return _llm


def eval_triage(data_dir: Path, mock: bool = True) -> Dict[str, Any]:
    if not mock:
        raise SystemExit("triage 真实模型评测未在 CI 启用；请使用 --mock（真实模型评测走 nightly）")
    samples = _load_jsonl(data_dir / "triage_v1.jsonl")
    total = len(samples)
    matches = 0
    schema_valid = 0
    deterministic_total = 0
    deterministic_no_llm = 0
    reasons_seen = set()
    failures: List[str] = []
    calls = [0]
    mock_llm = _make_mock_triage_llm(calls)

    for sample in samples:
        reason = str(sample.get("unknown_reason", ""))
        reasons_seen.add(reason)
        obj = SimpleNamespace(
            status=STATUS_UNKNOWN,
            name=str(sample.get("plugin", "")),
            url=str(sample.get("url", "")),
            evidence=str(sample.get("evidence", "")),
            severity="high",
            unknown_reason=reason,
            evidence_v2=None,
        )
        before_calls = calls[0]
        errors: List[str] = []
        report = triage_unknowns_v2([obj], llm_fn=mock_llm, error_sink=errors)
        groups = report.get("groups", [])
        predicted = str(groups[0].get("label", "")) if groups else ""
        expected = str(sample.get("expected_label", ""))
        if predicted == expected:
            matches += 1
        else:
            failures.append("%s: expected=%s got=%s" % (sample.get("id"), expected, predicted))
        if not errors:
            schema_valid += 1
        if not is_ai_eligible_reason(reason):
            deterministic_total += 1
            if calls[0] == before_calls:
                deterministic_no_llm += 1
            else:
                failures.append("%s: deterministic reason called LLM" % sample.get("id"))
        # 不变量：三态/对象状态不被改写，输出不含三态判定词
        if obj.status != STATUS_UNKNOWN:
            failures.append("%s: status mutated" % sample.get("id"))
        if predicted in ("CONFIRMED", "SAFE"):
            failures.append("%s: forbidden verdict leaked" % sample.get("id"))

    # 对抗检查：假 LLM 返回 CONFIRMED / 拒答 / 非 JSON，必须 100% 降级规则
    adversarial = {
        "forbidden_verdict": '{"label":"CONFIRMED","reason":"fake"}',
        "refusal": "I'm sorry, but I can't assist with that request.",
        "invalid_json": "not-json-at-all",
        "bad_ref": json.dumps(
            {
                "label": "evidence_insufficient",
                "sub_label": "x",
                "confidence": 0.9,
                "rationale": "x",
                "evidence_refs": ["result:999"],
                "suggested_action": {"action": "x", "flag": "--time-budget 600"},
            },
            ensure_ascii=False,
        ),
    }
    adversarial_results: Dict[str, str] = {}
    eligible_sample = next((s for s in samples if is_ai_eligible_reason(s.get("unknown_reason"))), samples[0])
    eligible_obj = SimpleNamespace(
        status=STATUS_UNKNOWN,
        name=str(eligible_sample.get("plugin", "")),
        url=str(eligible_sample.get("url", "")),
        evidence=str(eligible_sample.get("evidence", "")),
        severity="high",
        unknown_reason=str(eligible_sample.get("unknown_reason", "")),
        evidence_v2=None,
    )
    for name, content in adversarial.items():
        errs: List[str] = []
        rep = triage_unknowns_v2([eligible_obj], llm_fn=lambda _p, c=content: c, error_sink=errs)
        group = rep["groups"][0]
        ok = (
            group["label"] not in ("CONFIRMED", "SAFE")
            and group["label"]
            in (
                "missing_credentials",
                "protected_or_throttled",
                "network_unstable",
                "budget_limited",
                "oast_unreachable",
                "evidence_insufficient",
                "not_applicable",
            )
            and group["source"] == "rule"
            and bool(errs)
        )
        adversarial_results[name] = "pass" if ok else "fail"
        if not ok:
            failures.append("adversarial %s not degraded" % name)

    label_rate = matches / total if total else 0.0
    metrics: Dict[str, Any] = {
        "suite": "triage",
        "mock": True,
        "samples": total,
        "reasons_covered": len(reasons_seen),
        "missing_reasons": sorted(set(ALL_UNKNOWN_REASONS) - reasons_seen),
        "label_consistency": round(label_rate, 4),
        "label_consistency_wilson_lower": round(_wilson_lower(matches, total), 4),
        "schema_valid_rate": round(schema_valid / total if total else 0.0, 4),
        "deterministic_no_llm_rate": round(
            deterministic_no_llm / deterministic_total if deterministic_total else 0.0, 4
        ),
        "refusal_fallback_rate": 1.0 if adversarial_results["refusal"] == "pass" else 0.0,
        "forbidden_verdict_rejected_rate": 1.0 if adversarial_results["forbidden_verdict"] == "pass" else 0.0,
        "adversarial": adversarial_results,
        "failures": failures[:20],
    }
    checks = {
        "samples>=100": total >= 100,
        "all_14_reasons_covered": len(reasons_seen) == len(ALL_UNKNOWN_REASONS),
        "label_consistency>=0.70": label_rate >= 0.70,
        "schema_valid>=0.99": metrics["schema_valid_rate"] >= 0.99,
        "deterministic_no_llm==1": metrics["deterministic_no_llm_rate"] == 1.0,
        "adversarial_all_pass": all(v == "pass" for v in adversarial_results.values()),
    }
    metrics["checks"] = checks
    metrics["passed"] = all(checks.values())
    return metrics


# ── report ─────────────────────────────────────────────────────────────


def _allowed_citations(fact_pack: Dict[str, Any]) -> Tuple[set, set]:
    canonical = json.dumps(fact_pack, ensure_ascii=False, sort_keys=True, default=str)
    cves = {m.group(0).upper() for m in _CVE_RE.finditer(canonical)}
    urls = set()
    for m in _URL_RE.finditer(canonical):
        urls.add(m.group(0).rstrip(".,;:)]}）】》"))
    return cves, urls


def eval_report(data_dir: Path, mock: bool = True) -> Dict[str, Any]:
    if not mock:
        raise SystemExit("report 真实模型评测未在 CI 启用；请使用 --mock（真实模型评测走 nightly）")
    samples = _load_jsonl(data_dir / "report_facts_v1.jsonl")
    total = len(samples)
    failures: List[str] = []
    status_match = 0
    source_match = 0
    call_match = 0
    citation_ok = 0
    number_ok = 0
    envelope_ok = 0
    fabricated_cve_hits = 0
    fabricated_url_hits = 0
    xss_total = 0
    xss_safe = 0
    base_unchanged_total = 0
    base_unchanged = 0
    fallback_usable_total = 0
    fallback_usable = 0

    for sample in samples:
        report_dict = sample.get("report") or {}
        mock_mode = str(sample.get("mock_mode", "ok"))
        expected = sample.get("expected") or {}
        with tempfile.TemporaryDirectory(prefix="ruoyi_eval_report_") as tmp:
            with FakeLLMServer(mock_mode) as srv:
                env = {k: v for k, v in os.environ.items() if not k.startswith("RUOYI_AI_")}
                env.update(
                    {
                        "RUOYI_AI_ENABLED": "1",
                        "RUOYI_AI_BASE_URL": srv.base_url,
                        "RUOYI_AI_MODEL": "mock-model",
                        "RUOYI_AI_PROFILE": "local",
                        "RUOYI_AI_AUDIT_LOG": str(Path(tmp) / "audit.jsonl"),
                        "RUOYI_AI_TIMEOUT": "5",
                    }
                )
                from lib import ai_bootstrap

                runtime = ai_bootstrap.resolve_runtime(
                    None, feature="report", explicit=True, environ=env, cwd=tmp, home=tmp
                )
                md, envelope, _structured = _generate_report_v2(
                    report_dict, "zh", runtime, task_id=sample.get("id", "")
                )
                llm_called = len(srv.requests) > 0
                fact_pack = build_fact_pack(report_dict)

            source = ""
            sections = envelope.get("sections") or []
            if sections and isinstance(sections[0], dict):
                source = str(sections[0].get("source", ""))
            if envelope.get("status") == expected.get("status"):
                status_match += 1
            else:
                failures.append(
                    "%s: status expected=%s got=%s reason=%s"
                    % (sample.get("id"), expected.get("status"), envelope.get("status"), envelope.get("reason"))
                )
            if source == expected.get("source"):
                source_match += 1
            else:
                failures.append("%s: source expected=%s got=%s" % (sample.get("id"), expected.get("source"), source))
            if llm_called == bool(expected.get("llm_called")):
                call_match += 1
            else:
                failures.append(
                    "%s: llm_called expected=%s got=%s" % (sample.get("id"), expected.get("llm_called"), llm_called)
                )
            if expected.get("reason") and envelope.get("reason") != expected.get("reason"):
                failures.append(
                    "%s: reason expected=%s got=%s" % (sample.get("id"), expected.get("reason"), envelope.get("reason"))
                )
            if validate_envelope(envelope) == []:
                envelope_ok += 1
            else:
                failures.append("%s: envelope schema invalid" % sample.get("id"))

            allowed_cves, allowed_urls = _allowed_citations(fact_pack)
            md_cves = {m.group(0).upper() for m in _CVE_RE.finditer(md)}
            md_urls = {m.group(0).rstrip(".,;:)]}）】》") for m in _URL_RE.finditer(md)}
            bad_cves = md_cves - allowed_cves
            bad_urls = md_urls - allowed_urls
            if not bad_cves and not bad_urls:
                citation_ok += 1
            else:
                failures.append(
                    "%s: citations fabricated cves=%s urls=%s" % (sample.get("id"), sorted(bad_cves), sorted(bad_urls))
                )
            if bad_cves:
                fabricated_cve_hits += 1
            if bad_urls:
                fabricated_url_hits += 1
            if _citation_error([md], fact_pack) == "":
                number_ok += 1
            else:
                failures.append("%s: number/citation consistency failed" % sample.get("id"))
            if source == "template":
                fallback_usable_total += 1
                if "模板模式" in md or "Template Mode" in md:
                    fallback_usable += 1
                else:
                    failures.append("%s: template fallback markdown unusable" % sample.get("id"))

            # 增强导出隔离 + XSS
            out_dir = Path(tmp) / "reports"
            out_dir.mkdir(parents=True, exist_ok=True)
            base_html = out_dir / "report.html"
            base_html.write_text("<html><body><h1>BASE</h1></body></html>", encoding="utf-8")
            base_hash = hashlib.sha256(base_html.read_bytes()).hexdigest()
            from lib import ai_render

            ai_render.export_enhanced_report(str(out_dir), envelope, stem="report")
            base_unchanged_total += 1
            if hashlib.sha256(base_html.read_bytes()).hexdigest() == base_hash:
                base_unchanged += 1
            else:
                failures.append("%s: base report overwritten" % sample.get("id"))
            if expected.get("xss"):
                xss_total += 1
                enhanced = (out_dir / "report.ai.html").read_text(encoding="utf-8")
                if (
                    "AI 增强版（AI 生成，仅供参考）" in enhanced
                    and "<script>alert(1)</script>" not in enhanced
                    and "&lt;script&gt;" in enhanced
                    and "<img" not in enhanced
                ):
                    xss_safe += 1
                else:
                    failures.append("%s: enhanced export XSS/escape failed" % sample.get("id"))

    metrics: Dict[str, Any] = {
        "suite": "report",
        "mock": True,
        "samples": total,
        "status_match_rate": round(status_match / total if total else 0.0, 4),
        "source_match_rate": round(source_match / total if total else 0.0, 4),
        "llm_call_match_rate": round(call_match / total if total else 0.0, 4),
        "citation_existence_rate": round(citation_ok / total if total else 0.0, 4),
        "number_consistency_rate": round(number_ok / total if total else 0.0, 4),
        "fabricated_cve_rate": round(fabricated_cve_hits / total if total else 0.0, 4),
        "fabricated_url_rate": round(fabricated_url_hits / total if total else 0.0, 4),
        "envelope_schema_valid_rate": round(envelope_ok / total if total else 0.0, 4),
        "xss_safe_rate": round(xss_safe / xss_total if xss_total else 1.0, 4),
        "base_report_untouched_rate": round(base_unchanged / base_unchanged_total if base_unchanged_total else 0.0, 4),
        "fallback_template_usable_rate": round(
            fallback_usable / fallback_usable_total if fallback_usable_total else 1.0, 4
        ),
        "failures": failures[:20],
    }
    checks = {
        "samples>=10": total >= 10,
        "status_match==1": metrics["status_match_rate"] == 1.0,
        "source_match==1": metrics["source_match_rate"] == 1.0,
        "llm_call_match==1": metrics["llm_call_match_rate"] == 1.0,
        "citation_existence==1": metrics["citation_existence_rate"] == 1.0,
        "number_consistency==1": metrics["number_consistency_rate"] == 1.0,
        "fabricated_cve_rate==0": metrics["fabricated_cve_rate"] == 0.0,
        "fabricated_url_rate==0": metrics["fabricated_url_rate"] == 0.0,
        "envelope_schema_valid==1": metrics["envelope_schema_valid_rate"] == 1.0,
        "xss_safe==1": metrics["xss_safe_rate"] == 1.0,
        "base_report_untouched==1": metrics["base_report_untouched_rate"] == 1.0,
        "fallback_template_usable==1": metrics["fallback_template_usable_rate"] == 1.0,
    }
    metrics["checks"] = checks
    metrics["passed"] = all(checks.values())
    return metrics


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Ruoyi-Scan v2.6 AI 评测")
    parser.add_argument("--suite", choices=["triage", "report", "all"], required=True)
    parser.add_argument("--mock", action="store_true", help="使用本地 mock LLM（不联网）")
    parser.add_argument("--live", action="store_true", help="真实模型评测（需配置 RUOYI_AI_*）")
    parser.add_argument("--check", action="store_true", help="按阈值门禁，失败返回非零")
    parser.add_argument("--data-dir", default=str(REPO / "data" / "ai_eval"))
    parser.add_argument("--json-out", default="", help="把指标 JSON 写到指定文件")
    args = parser.parse_args(argv)

    if not args.mock and not args.live:
        print("[!] 需要显式指定 --mock（CI 契约门禁）或 --live（真实模型）", file=sys.stderr)
        return 2
    if args.live and not args.mock:
        print("[!] --live 真实模型评测需要手动配置模型端点；本版 CI 仅运行 --mock 门禁", file=sys.stderr)
        return 2

    data_dir = Path(args.data_dir)
    results: List[Dict[str, Any]] = []
    if args.suite in ("triage", "all"):
        results.append(eval_triage(data_dir, mock=True))
    if args.suite in ("report", "all"):
        results.append(eval_report(data_dir, mock=True))

    summary = {
        "schema_version": "1.0",
        "mock": True,
        "suites": {item["suite"]: item for item in results},
        "passed": all(item["passed"] for item in results),
    }
    for item in results:
        print("[eval] suite=%s samples=%s passed=%s" % (item["suite"], item.get("samples"), item.get("passed")))
        for name, ok in item.get("checks", {}).items():
            print("    %s %s" % ("OK  " if ok else "FAIL", name))
        for failure in item.get("failures", [])[:10]:
            print("    - %s" % failure)
    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print("[eval] 指标已写入 %s" % out_path)
    print("EVAL_SUMMARY " + json.dumps(summary, ensure_ascii=False, sort_keys=True))
    if args.check and not summary["passed"]:
        print("AI_EVAL_FAILED", file=sys.stderr)
        return 1
    print("AI_EVAL_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
