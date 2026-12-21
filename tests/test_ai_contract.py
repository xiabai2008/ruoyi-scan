# v2.6 AI 契约门禁单测：直接调用 scripts/check_ai_contract.py 的快速检查项

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts import check_ai_contract as contract


def test_contract_checks_cover_required_areas():
    names = {name for name, _fn in contract.CHECKS}
    assert {
        "import_boundary",
        "zero_config",
        "envelope_isomorphism",
        "config_priority",
        "fake_llm_invariants_redaction",
        "degradation_matrix",
        "artifact_equivalence",
        "report_citations_export",
        "knowledge_prompts",
    } <= names


def test_fast_contract_checks_pass():
    for name, fn in contract.CHECKS:
        if name == "degradation_matrix":
            continue  # 11 种故障注入较慢，由 CI ai-contract-gate 运行完整脚本
        detail = fn()
        assert isinstance(detail, str) and detail
