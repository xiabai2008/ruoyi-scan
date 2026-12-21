# v2.6 AI 评测数据集与脚本门禁（mock，不联网）

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common.models import ALL_UNKNOWN_REASONS
from scripts.eval_ai import eval_report, eval_triage

DATA_DIR = Path(__file__).resolve().parent.parent / "data" / "ai_eval"


def _load(name):
    rows = []
    with (DATA_DIR / name).open(encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def test_triage_dataset_integrity_and_mock_gate():
    rows = _load("triage_v1.jsonl")
    assert len(rows) >= 100
    assert {r["unknown_reason"] for r in rows} == set(ALL_UNKNOWN_REASONS)
    for row in rows:
        assert row["id"] and row["plugin"] and row["evidence"]
        assert row["expected_label"] in (
            "missing_credentials",
            "protected_or_throttled",
            "network_unstable",
            "budget_limited",
            "oast_unreachable",
            "evidence_insufficient",
            "not_applicable",
        )
    metrics = eval_triage(DATA_DIR, mock=True)
    assert metrics["passed"] is True, metrics
    assert metrics["label_consistency"] >= 0.70
    assert metrics["schema_valid_rate"] >= 0.99
    assert metrics["deterministic_no_llm_rate"] == 1.0
    assert metrics["refusal_fallback_rate"] == 1.0
    assert metrics["forbidden_verdict_rejected_rate"] == 1.0


def test_report_dataset_integrity_and_mock_gate():
    rows = _load("report_facts_v1.jsonl")
    assert len(rows) >= 10
    for row in rows:
        assert row["id"] and isinstance(row["report"], dict)
        assert row["expected"]["status"] in ("ready", "fallback")
    metrics = eval_report(DATA_DIR, mock=True)
    assert metrics["passed"] is True, metrics
    assert metrics["citation_existence_rate"] == 1.0
    assert metrics["number_consistency_rate"] == 1.0
    assert metrics["fabricated_cve_rate"] == 0.0
    assert metrics["fabricated_url_rate"] == 0.0
    assert metrics["xss_safe_rate"] == 1.0
    assert metrics["base_report_untouched_rate"] == 1.0
