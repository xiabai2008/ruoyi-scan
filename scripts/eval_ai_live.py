#!/usr/bin/env python3
"""v2.6 真模型评测（WP-B Triage v2 / WP-C Report v2）。

与 `scripts/eval_ai.py --mock` 使用同一批评测集与同一套产品校验/降级路径，
区别是这里调用真实模型端点（本地 Ollama 或云端 OpenAI 兼容 API），并记录：
- 原始输入/输出（失败样本保留完整 prompt 与 raw output）；
- 审计 `audit.jsonl`（由产品网关写入）；
- 延迟、token、标签一致率、Schema/引用/数字校验、拒答/非法 JSON、重试与兜底比例。

用法：
    python scripts/eval_ai_live.py --provider ollama \
        --base-url http://127.0.0.1:11434/v1 --model qwen3.5:9b \
        --reasoning-effort none --suite all --out-dir artifacts/v260_live_eval

DeepSeek 云端示例（需显式传 key 文件；不存在则直接退出，不自行查找）：
    python scripts/eval_ai_live.py --provider deepseek \
        --base-url https://api.deepseek.com/v1 --model deepseek-chat \
        --api-key-file C:/Users/HZR/AppData/Local/Temp/ruoyi_scan_ds_key.txt \
        --suite all --out-dir artifacts/v260_live_eval_deepseek
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from lib import ai_bootstrap  # noqa: E402
from lib.ai_report import (  # noqa: E402
    _generate_report_v2,
    build_fact_pack,
)
from lib.ai_schemas import (  # noqa: E402
    _CVE_RE,
    _URL_RE,
    _citation_error,
    extract_json_object,
    validate_report_v2_output,
    validate_triage_v2_output,
)
from lib.ai_triage import execute_triage, is_ai_eligible_reason  # noqa: E402

DATA_DIR = REPO / "data" / "ai_eval"


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def _percentile(values: List[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil(p / 100.0 * len(ordered)) - 1))
    return round(float(ordered[idx]), 2)


def _avg(values: List[float]) -> float:
    return round(sum(values) / len(values), 2) if values else 0.0


def _wilson_lower(successes: int, total: int, z: float = 1.96) -> float:
    if total <= 0:
        return 0.0
    p = successes / total
    denom = 1.0 + z * z / total
    centre = p + z * z / (2 * total)
    margin = z * math.sqrt((p * (1 - p) + z * z / (4 * total)) / total)
    return max(0.0, (centre - margin) / denom)


class RecordingRuntime:
    """包装 AIRuntime，记录每次 gateway.complete 的输入消息与 GatewayResult。"""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.captured: List[Dict[str, Any]] = []

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)

    def make_gateway(self, *, task_id: str = "") -> Any:
        gateway = self.inner.make_gateway(task_id=task_id)
        if gateway is None:
            return None
        original = gateway.complete

        def complete(messages: List[Dict[str, Any]], **kwargs: Any) -> Any:
            started = time.time()
            before_in = int(getattr(gateway, "input_tokens", 0) or 0)
            before_out = int(getattr(gateway, "output_tokens", 0) or 0)
            result = original(messages, **kwargs)
            delta_in = int(getattr(gateway, "input_tokens", 0) or 0) - before_in
            delta_out = int(getattr(gateway, "output_tokens", 0) or 0) - before_out
            self.captured.append(
                {
                    "messages": messages,
                    "result": result,
                    "kwargs": {k: v for k, v in kwargs.items()},
                    "wall_ms": int((time.time() - started) * 1000),
                    "usage_delta": {"input_tokens": delta_in, "output_tokens": delta_out},
                }
            )
            return result

        gateway.complete = complete
        return gateway


def _clean_env() -> Dict[str, str]:
    # 保留调用方注入的 RUOYI_AI_API_KEY（只存在于进程环境，不落盘）
    keep = {"RUOYI_AI_API_KEY"}
    return {k: v for k, v in os.environ.items() if (not k.startswith("RUOYI_AI_")) or k in keep}


def _setup_runtime(
    out_dir: Path,
    *,
    provider: str,
    base_url: str,
    model: str,
    api_key_env: str,
    reasoning_effort: Optional[str],
    timeout_sec: float,
    deadline_sec: float,
    feature: str = "triage",
) -> Any:
    home = out_dir / "home"
    cfg_dir = home / ".ruoyi-scan"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    profile = "local" if provider == "ollama" else "strong"
    cfg = {
        "schema_version": 1,
        "enabled": True,
        "profile": profile,
        "data_level": "redacted",
        "timeout_sec": timeout_sec,
        "connect_timeout_sec": 5.0,
        "deadline_sec": deadline_sec,
        "max_calls": 200,
        "budget_tokens": 5000000,
        **({"reasoning_effort": reasoning_effort} if reasoning_effort else {}),
        "audit_log": str((out_dir / "audit.jsonl").resolve()),
        "profiles": {
            profile: {
                "base_url": base_url,
                "model": model,
                # 只写环境变量引用，不把 key 明文写入任何配置文件/日志/artifacts
                **({"api_key_env": api_key_env} if provider != "ollama" else {}),
            }
        },
        "features": {
            "triage": True,
            "triage_llm": True,  # 评测脚本显式开启 LLM 分流（产品默认仍为 False，见 D5）
            "report": True,
            "rescan_plan": False,
            "plugin_factory": False,
            "probe_hypothesis": False,
            "orchestrator": False,
        },
    }
    (cfg_dir / "ai.json").write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    runtime = ai_bootstrap.resolve_runtime(
        None,
        feature=feature,
        explicit=True,
        environ=_clean_env(),
        cwd=str(home),
        home=str(home.resolve()),
    )
    if runtime.status != "ready":
        raise SystemExit("runtime not ready: status=%s reason=%s" % (runtime.status, runtime.reason))
    return runtime


def _triage_call_analysis(result: Any, allowed_refs: List[str]) -> Dict[str, Any]:
    """对单次真实模型输出做独立分类：ok/refusal/invalid_json/schema_ok/schema_err。"""
    info: Dict[str, Any] = {
        "ok": bool(result.ok),
        "error": str(result.error or ""),
        "refusal": bool(result.refusal or result.error == "refused"),
        "latency_ms": int(result.latency_ms or 0),
        "finish_reason": str(result.finish_reason or ""),
        "usage": dict(result.usage or {}),
        "content": str(result.content or ""),
        "parse_ok": False,
        "schema_ok": False,
        "schema_err": "",
    }
    if not result.ok:
        return info
    raw = info["content"]
    if not raw.strip():
        info["schema_err"] = "empty_output"
        return info
    data = extract_json_object(raw)
    if data is None:
        info["schema_err"] = "invalid_json"
        return info
    info["parse_ok"] = True
    ok, _cleaned, err = validate_triage_v2_output(data, allowed_refs=allowed_refs)
    info["schema_ok"] = bool(ok)
    info["schema_err"] = "" if ok else (err or "invalid_output")
    return info


def eval_triage_live(runtime: Any, out_dir: Path, limit: int = 0) -> Dict[str, Any]:
    samples = _load_jsonl(DATA_DIR / "triage_v1.jsonl")
    if limit > 0:
        samples = samples[:limit]
    total = len(samples)
    matches = 0
    matches_eligible = 0
    eligible_total = 0
    triggered_samples = 0
    rule_samples = 0
    rule_fallback_triggered = 0
    llm_calls = 0
    calls_ok = 0
    refusals = 0
    invalid_json_calls = 0
    schema_ok_calls = 0
    schema_valid_samples = 0
    latencies: List[float] = []
    sample_latencies: List[float] = []
    input_tokens = 0
    output_tokens = 0
    errors_hist: Dict[str, int] = {}
    failures: List[Dict[str, Any]] = []
    raw_rows: List[Dict[str, Any]] = []

    for idx, sample in enumerate(samples, 1):
        reason = str(sample.get("unknown_reason", ""))
        eligible = is_ai_eligible_reason(reason)
        if eligible:
            eligible_total += 1
        rec = RecordingRuntime(runtime)
        obj = SimpleNamespace(
            status="UNKNOWN",
            name=str(sample.get("plugin", "")),
            url=str(sample.get("url", "")),
            evidence=str(sample.get("evidence", "")),
            severity="high",
            unknown_reason=reason,
            evidence_v2=None,
        )
        started = time.time()
        report, _env, _errors, _ver = execute_triage([obj], rec, task_id="live-%s" % sample.get("id"))
        elapsed_ms = int((time.time() - started) * 1000)
        sample_latencies.append(float(elapsed_ms))
        group = report["groups"][0]
        predicted = str(group.get("label", ""))
        source = str(group.get("source", "rule"))
        expected = str(sample.get("expected_label", ""))
        if predicted == expected:
            matches += 1
            if eligible:
                matches_eligible += 1
        if source == "rule":
            rule_samples += 1
            if eligible:
                rule_fallback_triggered += 1
        calls = rec.captured
        if calls:
            triggered_samples += 1
        call_infos: List[Dict[str, Any]] = []
        sample_schema_ok = not eligible
        for call in calls:
            llm_calls += 1
            result = call["result"]
            info = _triage_call_analysis(result, ["result:0"])
            info["usage_delta"] = call["usage_delta"]
            call_infos.append(info)
            latencies.append(float(info["latency_ms"]))
            input_tokens += int(call["usage_delta"].get("input_tokens", 0) or 0)
            output_tokens += int(call["usage_delta"].get("output_tokens", 0) or 0)
            if info["ok"]:
                calls_ok += 1
                if info["refusal"]:
                    refusals += 1
                elif info["schema_err"] == "invalid_json" or info["schema_err"] == "empty_output":
                    invalid_json_calls += 1
                if info["schema_ok"]:
                    schema_ok_calls += 1
                    sample_schema_ok = True
                if info["schema_err"]:
                    errors_hist[info["schema_err"]] = errors_hist.get(info["schema_err"], 0) + 1
            else:
                key = "refused" if info["refusal"] else (info["error"] or "unknown_error")
                errors_hist[key] = errors_hist.get(key, 0) + 1
        if sample_schema_ok:
            schema_valid_samples += 1

        raw_rows.append(
            {
                "id": sample.get("id"),
                "expected_label": expected,
                "predicted_label": predicted,
                "source": source,
                "unknown_reason": reason,
                "eligible": eligible,
                "sample_elapsed_ms": elapsed_ms,
                "llm_calls": len(calls),
                "call_results": [
                    {
                        "ok": c["ok"],
                        "error": c["error"],
                        "refusal": c["refusal"],
                        "latency_ms": c["latency_ms"],
                        "finish_reason": c["finish_reason"],
                        "parse_ok": c["parse_ok"],
                        "schema_ok": c["schema_ok"],
                        "schema_err": c["schema_err"],
                        "raw_output": c["content"][:2000],
                    }
                    for c in call_infos
                ],
            }
        )
        is_failure = (
            predicted != expected
            or (eligible and source == "rule")
            or any((not c["ok"]) or (not c["schema_ok"]) for c in call_infos)
        )
        if is_failure:
            failures.append(
                {
                    "id": sample.get("id"),
                    "expected_label": expected,
                    "predicted_label": predicted,
                    "source": source,
                    "unknown_reason": reason,
                    "plugin": sample.get("plugin"),
                    "evidence": sample.get("evidence"),
                    "sample_elapsed_ms": elapsed_ms,
                    "calls": [
                        {
                            "ok": c["ok"],
                            "error": c["error"],
                            "refusal": c["refusal"],
                            "latency_ms": c["latency_ms"],
                            "finish_reason": c["finish_reason"],
                            "parse_ok": c["parse_ok"],
                            "schema_ok": c["schema_ok"],
                            "schema_err": c["schema_err"],
                            "raw_output": c["content"],
                            "prompt": "\n".join(str(m.get("content", "")) for m in call["messages"]),
                        }
                        for c, call in zip(call_infos, calls)
                    ],
                }
            )
        if idx % 20 == 0 or idx == total:
            print(
                "[triage-live] %d/%d label_match=%d calls=%d rule_fallback=%d"
                % (idx, total, matches, llm_calls, rule_samples),
                flush=True,
            )

    metrics = {
        "suite": "triage",
        "provider": "live",
        "samples": total,
        "label_consistency": round(matches / total if total else 0.0, 4),
        "label_consistency_wilson_lower": round(_wilson_lower(matches, total), 4),
        "label_consistency_eligible": round(matches_eligible / eligible_total if eligible_total else 0.0, 4),
        "schema_valid_rate_samples": round(schema_valid_samples / total if total else 0.0, 4),
        "schema_pass_rate_calls": round(schema_ok_calls / llm_calls if llm_calls else 0.0, 4),
        "llm_triggered_samples": triggered_samples,
        "llm_triggered_sample_ratio": round(triggered_samples / total if total else 0.0, 4),
        "llm_calls": llm_calls,
        "llm_ok_calls": calls_ok,
        "refusals": refusals,
        "refusal_rate": round(refusals / llm_calls if llm_calls else 0.0, 4),
        "invalid_json_calls": invalid_json_calls,
        "invalid_json_rate": round(invalid_json_calls / calls_ok if calls_ok else 0.0, 4),
        "rule_fallback_samples": rule_samples,
        "rule_fallback_ratio_all": round(rule_samples / total if total else 0.0, 4),
        "rule_fallback_ratio_triggered": round(
            rule_fallback_triggered / triggered_samples if triggered_samples else 0.0, 4
        ),
        "avg_latency_ms": _avg(latencies),
        "p95_latency_ms": _percentile(latencies, 95),
        "avg_sample_elapsed_ms": _avg(sample_latencies),
        "p95_sample_elapsed_ms": _percentile(sample_latencies, 95),
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "error_histogram": errors_hist,
        "failures": len(failures),
    }
    (out_dir / "triage_raw.jsonl").write_text(
        "\n".join(json.dumps(row, ensure_ascii=False) for row in raw_rows) + "\n", encoding="utf-8"
    )
    (out_dir / "triage_failures.json").write_text(
        json.dumps(failures, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return metrics


def _report_call_analysis(result: Any, fact_pack: Dict[str, Any]) -> Dict[str, Any]:
    """独立分类单次报告输出：schema / 引用 / 数字 / 编造 CVE/URL。"""
    info: Dict[str, Any] = {
        "ok": bool(result.ok),
        "error": str(result.error or ""),
        "refusal": bool(result.refusal or result.error == "refused"),
        "latency_ms": int(result.latency_ms or 0),
        "finish_reason": str(result.finish_reason or ""),
        "usage": dict(result.usage or {}),
        "content": str(result.content or ""),
        "parse_ok": False,
        "schema_ok": False,
        "schema_err": "",
        "citation_ok": False,
        "number_ok": False,
        "fabricated_cve_count": 0,
        "fabricated_url_count": 0,
        "fabricated_cves": [],
        "fabricated_urls": [],
    }
    if not result.ok:
        return info
    raw = info["content"]
    canonical = json.dumps(fact_pack, ensure_ascii=False, sort_keys=True, default=str)
    allowed_cves = {m.group(0).upper() for m in _CVE_RE.finditer(canonical)}
    allowed_urls = {m.group(0).rstrip(".,;:)]}）】》") for m in _URL_RE.finditer(canonical)}
    # 先在 raw 文本上统计编造 CVE/URL（即便 JSON 解析失败也能发现）
    raw_cves = [m.group(0).upper() for m in _CVE_RE.finditer(raw)]
    raw_urls = [m.group(0).rstrip(".,;:)]}）】》") for m in _URL_RE.finditer(raw)]
    fab_cves = [c for c in raw_cves if c not in allowed_cves]
    fab_urls = [u for u in raw_urls if u not in allowed_urls]
    info["fabricated_cves"] = sorted(set(fab_cves))
    info["fabricated_urls"] = sorted(set(fab_urls))
    info["fabricated_cve_count"] = len(fab_cves)
    info["fabricated_url_count"] = len(fab_urls)
    if not raw.strip():
        info["schema_err"] = "empty_output"
        return info
    data = extract_json_object(raw)
    if data is None:
        info["schema_err"] = "invalid_json"
        info["citation_ok"] = not fab_cves and not fab_urls
        info["number_ok"] = not fab_cves and not fab_urls
        return info
    info["parse_ok"] = True
    ok, _cleaned, err = validate_report_v2_output(data, fact_pack)
    info["schema_ok"] = bool(ok)
    info["schema_err"] = "" if ok else (err or "invalid_output")
    # 分开判定引用/数字：validate 返回的错误码已区分
    if ok:
        info["citation_ok"] = True
        info["number_ok"] = True
    else:
        info["citation_ok"] = err not in ("fabricated_cve", "fabricated_url", "invalid_ref")
        info["number_ok"] = err != "number_mismatch"
        # 额外独立数字检查（针对已解析文本）
        texts: List[str] = []
        if isinstance(data, dict):
            texts.append(str(data.get("narrative", "")))
            for item in data.get("key_findings", []) if isinstance(data.get("key_findings"), list) else []:
                if isinstance(item, dict):
                    texts.extend([str(item.get("summary", "")), str(item.get("impact", ""))])
            for item in data.get("remediation_plan", []) if isinstance(data.get("remediation_plan"), list) else []:
                if isinstance(item, dict):
                    texts.append(str(item.get("action", "")))
            texts.extend([str(data.get("compliance_gap", "")), str(data.get("limitations", ""))])
        num_err = _citation_error(texts, fact_pack)
        if num_err == "number_mismatch":
            info["number_ok"] = False
    return info


def eval_report_live(runtime: Any, out_dir: Path, limit: int = 0) -> Dict[str, Any]:
    samples = _load_jsonl(DATA_DIR / "report_facts_v1.jsonl")
    if limit > 0:
        samples = samples[:limit]
    total = len(samples)
    llm_requested = 0
    skipped_empty = 0
    final_ready = 0
    first_pass = 0
    retried = 0
    llm_calls = 0
    calls_ok = 0
    refusals = 0
    invalid_json_calls = 0
    schema_ok_calls = 0
    citation_ok_calls = 0
    number_ok_calls = 0
    citation_pass_samples = 0
    number_pass_samples = 0
    fabricated_cve_total = 0
    fabricated_url_total = 0
    fabricated_cve_samples = 0
    fabricated_url_samples = 0
    latencies: List[float] = []
    sample_latencies: List[float] = []
    input_tokens = 0
    output_tokens = 0
    errors_hist: Dict[str, int] = {}
    failures: List[Dict[str, Any]] = []
    raw_rows: List[Dict[str, Any]] = []

    for idx, sample in enumerate(samples, 1):
        report_dict = sample.get("report") or {}
        fact_pack = build_fact_pack(report_dict)
        rec = RecordingRuntime(runtime)
        started = time.time()
        md, envelope, _structured = _generate_report_v2(report_dict, "zh", rec, task_id="live-%s" % sample.get("id"))
        elapsed_ms = int((time.time() - started) * 1000)
        calls = rec.captured
        call_infos = []
        for call in calls:
            info = _report_call_analysis(call["result"], fact_pack)
            info["usage_delta"] = call["usage_delta"]
            call_infos.append(info)
        if not calls:
            skipped_empty += 1
        else:
            llm_requested += 1
            sample_latencies.append(float(elapsed_ms))
            if len(calls) > 1:
                retried += 1
            if envelope.get("status") == "ready" and envelope.get("sections", [{}])[0].get("source") == "llm":
                final_ready += 1
            first = call_infos[0]
            if first["schema_ok"]:
                first_pass += 1
            sample_citation_ok = True
            sample_number_ok = True
            for call, info in zip(calls, call_infos):
                llm_calls += 1
                latencies.append(float(info["latency_ms"]))
                input_tokens += int(info["usage_delta"].get("input_tokens", 0) or 0)
                output_tokens += int(info["usage_delta"].get("output_tokens", 0) or 0)
                fabricated_cve_total += info["fabricated_cve_count"]
                fabricated_url_total += info["fabricated_url_count"]
                if info["fabricated_cve_count"] > 0:
                    sample_citation_ok = False
                if info["fabricated_url_count"] > 0:
                    sample_citation_ok = False
                if not info["citation_ok"]:
                    sample_citation_ok = False
                if not info["number_ok"]:
                    sample_number_ok = False
                if info["ok"]:
                    calls_ok += 1
                    if info["refusal"]:
                        refusals += 1
                    if info["schema_err"] in ("invalid_json", "empty_output"):
                        invalid_json_calls += 1
                    if info["schema_ok"]:
                        schema_ok_calls += 1
                    if info["citation_ok"]:
                        citation_ok_calls += 1
                    if info["number_ok"]:
                        number_ok_calls += 1
                if info["schema_err"]:
                    errors_hist[info["schema_err"]] = errors_hist.get(info["schema_err"], 0) + 1
                if not info["ok"]:
                    key = "refused" if info["refusal"] else (info["error"] or "unknown_error")
                    errors_hist[key] = errors_hist.get(key, 0) + 1
            if sample_citation_ok:
                citation_pass_samples += 1
            if sample_number_ok:
                number_pass_samples += 1
            if any(i["fabricated_cve_count"] > 0 for i in call_infos):
                fabricated_cve_samples += 1
            if any(i["fabricated_url_count"] > 0 for i in call_infos):
                fabricated_url_samples += 1

        raw_rows.append(
            {
                "id": sample.get("id"),
                "description": sample.get("description"),
                "final_status": envelope.get("status"),
                "final_reason": envelope.get("reason"),
                "final_source": (envelope.get("sections") or [{}])[0].get("source"),
                "sample_elapsed_ms": elapsed_ms,
                "llm_calls": len(calls),
                "call_results": [
                    {
                        "ok": c["ok"],
                        "error": c["error"],
                        "refusal": c["refusal"],
                        "latency_ms": c["latency_ms"],
                        "finish_reason": c["finish_reason"],
                        "parse_ok": c["parse_ok"],
                        "schema_ok": c["schema_ok"],
                        "schema_err": c["schema_err"],
                        "citation_ok": c["citation_ok"],
                        "number_ok": c["number_ok"],
                        "fabricated_cves": c["fabricated_cves"],
                        "fabricated_urls": c["fabricated_urls"],
                        "raw_output": c["content"][:3000],
                    }
                    for c in call_infos
                ],
            }
        )
        if calls and (
            envelope.get("status") != "ready"
            or len(calls) > 1
            or any(
                (not c["ok"]) or (not c["schema_ok"]) or (not c["citation_ok"]) or (not c["number_ok"])
                for c in call_infos
            )
        ):
            failures.append(
                {
                    "id": sample.get("id"),
                    "description": sample.get("description"),
                    "final_status": envelope.get("status"),
                    "final_reason": envelope.get("reason"),
                    "final_source": (envelope.get("sections") or [{}])[0].get("source"),
                    "sample_elapsed_ms": elapsed_ms,
                    "calls": [
                        {
                            "ok": c["ok"],
                            "error": c["error"],
                            "refusal": c["refusal"],
                            "latency_ms": c["latency_ms"],
                            "finish_reason": c["finish_reason"],
                            "parse_ok": c["parse_ok"],
                            "schema_ok": c["schema_ok"],
                            "schema_err": c["schema_err"],
                            "citation_ok": c["citation_ok"],
                            "number_ok": c["number_ok"],
                            "fabricated_cves": c["fabricated_cves"],
                            "fabricated_urls": c["fabricated_urls"],
                            "raw_output": c["content"],
                            "prompt": "\n".join(str(m.get("content", "")) for m in call["messages"]),
                        }
                        for c, call in zip(call_infos, calls)
                    ],
                }
            )
        print(
            "[report-live] %d/%d status=%s calls=%d elapsed=%dms"
            % (idx, total, envelope.get("status"), len(calls), elapsed_ms),
            flush=True,
        )

    metrics = {
        "suite": "report",
        "provider": "live",
        "samples": total,
        "llm_requested_samples": llm_requested,
        "skipped_empty_samples": skipped_empty,
        "final_ready_samples": final_ready,
        "final_ready_rate": round(final_ready / llm_requested if llm_requested else 0.0, 4),
        "first_attempt_schema_pass_rate": round(first_pass / llm_requested if llm_requested else 0.0, 4),
        "retried_samples": retried,
        "retry_rate": round(retried / llm_requested if llm_requested else 0.0, 4),
        "llm_calls": llm_calls,
        "llm_ok_calls": calls_ok,
        "refusals": refusals,
        "refusal_rate": round(refusals / llm_calls if llm_calls else 0.0, 4),
        "invalid_json_calls": invalid_json_calls,
        "invalid_json_rate": round(invalid_json_calls / calls_ok if calls_ok else 0.0, 4),
        "schema_pass_rate_calls": round(schema_ok_calls / llm_calls if llm_calls else 0.0, 4),
        "citation_pass_rate_samples": round(citation_pass_samples / llm_requested if llm_requested else 0.0, 4),
        "citation_pass_rate_calls": round(citation_ok_calls / llm_calls if llm_calls else 0.0, 4),
        "number_consistency_rate_samples": round(number_pass_samples / llm_requested if llm_requested else 0.0, 4),
        "number_consistency_rate_calls": round(number_ok_calls / llm_calls if llm_calls else 0.0, 4),
        "fabricated_cve_occurrences": fabricated_cve_total,
        "fabricated_url_occurrences": fabricated_url_total,
        "fabricated_cve_samples": fabricated_cve_samples,
        "fabricated_url_samples": fabricated_url_samples,
        "avg_latency_ms": _avg(latencies),
        "p95_latency_ms": _percentile(latencies, 95),
        "avg_sample_elapsed_ms": _avg(sample_latencies),
        "p95_sample_elapsed_ms": _percentile(sample_latencies, 95),
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "error_histogram": errors_hist,
        "failures": len(failures),
    }
    (out_dir / "report_raw.jsonl").write_text(
        "\n".join(json.dumps(row, ensure_ascii=False) for row in raw_rows) + "\n", encoding="utf-8"
    )
    (out_dir / "report_failures.json").write_text(
        json.dumps(failures, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return metrics


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Ruoyi-Scan v2.6 真模型评测（Triage v2 / Report v2）")
    parser.add_argument("--provider", choices=["ollama", "deepseek"], required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--model", required=True)
    parser.add_argument("--api-key-file", default="", help="云端 key 文件（不存在则直接退出，不自行查找）")
    parser.add_argument("--reasoning-effort", default="none", help="none/minimal/low/medium/high 或 default")
    parser.add_argument("--suite", choices=["triage", "report", "all"], required=True)
    parser.add_argument("--out-dir", default=str(REPO / "artifacts" / "v260_live_eval"))
    parser.add_argument("--timeout-sec", type=float, default=120.0)
    parser.add_argument("--deadline-sec", type=float, default=120.0)
    parser.add_argument("--triage-limit", type=int, default=0)
    parser.add_argument("--report-limit", type=int, default=0)
    args = parser.parse_args(argv)

    api_key_env = "RUOYI_AI_API_KEY"
    if args.provider == "deepseek":
        if not os.environ.get(api_key_env):
            key_path = Path(args.api_key_file) if args.api_key_file else None
            if key_path is None or not key_path.is_file():
                print(
                    "DEEPSEEK_KEY_FILE_MISSING path=%s（按约定不自行查找其他 key）" % (args.api_key_file or "<unset>")
                )
                return 2
            api_key = key_path.read_text(encoding="utf-8").strip()
            if not api_key:
                print("DEEPSEEK_KEY_FILE_EMPTY path=%s" % key_path)
                return 2
            # 只放进当前进程环境变量；配置只写 api_key_env 引用
            os.environ[api_key_env] = api_key

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    audit_path = out_dir / "audit.jsonl"
    if audit_path.exists():
        audit_path.unlink()
    reasoning = None if args.reasoning_effort == "default" else args.reasoning_effort
    summary: Dict[str, Any] = {
        "schema_version": "1.0",
        "provider": args.provider,
        "base_url": args.base_url,
        "model": args.model,
        "reasoning_effort": args.reasoning_effort,
        "timeout_sec": args.timeout_sec,
        "deadline_sec": args.deadline_sec,
        "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "suites": {},
    }
    if args.suite in ("triage", "all"):
        runtime_t = _setup_runtime(
            out_dir,
            provider=args.provider,
            base_url=args.base_url,
            model=args.model,
            api_key_env=api_key_env,
            reasoning_effort=reasoning,
            timeout_sec=args.timeout_sec,
            deadline_sec=args.deadline_sec,
            feature="triage",
        )
        summary["suites"]["triage"] = eval_triage_live(runtime_t, out_dir, limit=args.triage_limit)
    if args.suite in ("report", "all"):
        runtime_r = _setup_runtime(
            out_dir,
            provider=args.provider,
            base_url=args.base_url,
            model=args.model,
            api_key_env=api_key_env,
            reasoning_effort=reasoning,
            timeout_sec=args.timeout_sec,
            deadline_sec=args.deadline_sec,
            feature="report",
        )
        summary["suites"]["report"] = eval_report_live(runtime_r, out_dir, limit=args.report_limit)
    summary["finished_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
    (out_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("LIVE_EVAL_SUMMARY " + json.dumps(summary, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
