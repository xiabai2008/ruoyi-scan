"""第三批：GT v1.2 工具层输出与直接调用引擎输出逐字一致（30 站点 × 3 工具）。"""

from __future__ import annotations

from scripts.check_agent_gt_v12 import check_parity


def test_gt_v12_tool_layer_parity_with_direct_engine():
    sites, comparisons, problems = check_parity()
    assert sites >= 30
    assert comparisons == sites * 3
    assert problems == []
