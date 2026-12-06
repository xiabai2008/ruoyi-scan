"""P0 维护门禁回归：离线 CVE 必须覆盖插件编号且不落后。"""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

from scripts.check_plugin_freshness import _parse_range_spec, check

ROOT = Path(__file__).resolve().parent.parent
OFFLINE = ROOT / "data" / "cve_offline.json"


def test_freshness_gate_passes_on_repo() -> None:
    errors, _warnings, summary = check(today=dt.date(2026, 12, 6))
    assert errors == [], errors
    assert summary["missing_cve"] == 0
    assert summary["offline_max_published_year"] >= 2025


def test_offline_library_contains_recent_cves() -> None:
    entries = json.loads(OFFLINE.read_text(encoding="utf-8"))["entries"]
    ids = {str(e["id"]).upper() for e in entries}
    expected = {
        "CVE-2025-46174",
        "CVE-2025-70986",
        "CVE-2026-108825",
        "CVE-2026-132286",
        "CVE-2026-134925",
        "CVE-2026-9580",
        "CVE-2026-9581",
        "CVE-2026-144887",
        "QVD-2026-59388",
    }
    assert expected <= ids


def test_offline_library_covers_every_plugin_cve() -> None:
    """插件引用的 CVE/CNVD 必须都在离线库里（含别名）。"""
    from scripts.check_plugin_freshness import _load_offline

    _entries, offline_ids = _load_offline()
    from core.loader import discover_plugin_packages, load_plugins

    missing = []
    for pkg in discover_plugin_packages():
        for cls in load_plugins(pkg):
            cve = str(getattr(cls, "cve", "") or "").strip()
            if cve and cve.lower() not in {"n/a", ""} and cve.upper() not in offline_ids:
                missing.append(f"{getattr(cls, 'name', cls.__name__)}:{cve}")
    assert missing == []


def test_range_spec_validation() -> None:
    assert _parse_range_spec(">=3.0,<4.7")
    assert _parse_range_spec("<=4.8.0")
    assert _parse_range_spec(">=5.0,<5.6")
    assert not _parse_range_spec("全版本")
    assert not _parse_range_spec(">=3.0,,<4")
