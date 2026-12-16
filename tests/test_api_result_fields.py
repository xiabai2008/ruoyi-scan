"""API 结果 DTO 与 ScanResult.to_dict() 的字段契约。

v2.5 桌面人工手测发现：`/api/scan/{id}/results` 会过滤到 `ScanResultDTO.model_fields`，
但 DTO 漏了 `next_action` / `next_action_flag`，导致桌面端「为什么是待定 / 带条件重扫」
永远为空。本测试锁住「to_dict 的字段必须全部在 DTO 里有位置」。
"""

from __future__ import annotations

from api.models.schemas import ScanResultDTO
from common.models import STATUS_CONFIRMED, STATUS_UNKNOWN, UNKNOWN_REASON_ACTIONS, ScanResult


def test_scan_result_dto_covers_all_to_dict_keys():
    raw = ScanResult(
        kind="vuln",
        name="部门树越权访问",
        status=STATUS_UNKNOWN,
        unknown_reason="no_lowpriv",
    ).to_dict()
    missing = set(raw) - set(ScanResultDTO.model_fields)
    assert not missing, f"ScanResultDTO 缺少字段：{sorted(missing)}"


def test_scan_result_dto_roundtrip_keeps_next_action():
    raw = ScanResult(
        kind="vuln",
        name="部门树越权访问",
        status=STATUS_UNKNOWN,
        unknown_reason="no_lowpriv",
    ).to_dict()
    dto = ScanResultDTO(**{k: v for k, v in raw.items() if k in ScanResultDTO.model_fields})
    data = dto.model_dump()
    assert data["next_action"] == raw["next_action"] == UNKNOWN_REASON_ACTIONS["no_lowpriv"]["action"]
    assert data["next_action_flag"] == raw["next_action_flag"] == "--surface-account user:pass"


def test_confirmed_result_dto_has_empty_next_action():
    raw = ScanResult(kind="vuln", name="SQL 注入", status=STATUS_CONFIRMED).to_dict()
    dto = ScanResultDTO(**{k: v for k, v in raw.items() if k in ScanResultDTO.model_fields}).model_dump()
    assert dto["next_action"] == ""
    assert dto["next_action_flag"] == ""
