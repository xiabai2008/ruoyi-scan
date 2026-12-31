# -*- coding: utf-8 -*-
"""插件工厂「探针是否依赖靶场布置」检查的测试。"""

from __future__ import annotations

import json

import pytest

from plugin_factory import review, truth, validate
from plugin_factory.drafting import REPO_ROOT, create_draft

SPEC_PATH = REPO_ROOT / "plugin_factory" / "specs" / "cve_2025_46175.json"


def _create(tmp_path, **kwargs):
    drafts_root = tmp_path / "drafts"
    result = create_draft(SPEC_PATH, drafts_root=drafts_root, **kwargs)
    return drafts_root, result


class TestProbeLabDependency:
    """「探针是否依赖靶场布置」检查（插件工厂闸门，2026-12-31）。

    口径：探针端点只由本草稿的 lab_case 建模（框架签名靶场没有建模），
    且草稿没有真实目标双向验证证据 → 命中「依赖靶场布置」，审核闸门拒绝批准。
    """

    def _spec(self, endpoint: str, framework: str = "ruoyi") -> dict:
        return {
            "id": "demo",
            "framework": framework,
            "probe": {"endpoint": endpoint},
        }

    def _lab_case(self, endpoint: str) -> dict:
        return {
            "schema": 1,
            "modes": {
                "vuln": {
                    "expected_status": "CONFIRMED",
                    "routes": [{"method": "POST", "path": endpoint, "status": 500}],
                },
                "safe": {
                    "expected_status": "SAFE",
                    "routes": [{"method": "POST", "path": endpoint, "status": 200}],
                },
            },
        }

    def test_lab_only_endpoint_without_real_target_evidence_is_flagged(self):
        from plugin_factory import lab_dependency

        endpoint = "/monitor/cache/getNames"  # 框架签名靶场未建模的端点
        result = lab_dependency.check_probe_lab_dependency(
            plugin_source="",
            spec=self._spec(endpoint),
            lab_case=self._lab_case(endpoint),
            real_target_verified=False,
            repo_root=REPO_ROOT,
        )
        assert result["depends_on_lab"] is True
        assert result["verdict"] == "lab_dependent"
        assert endpoint in result["lab_only_paths"]
        assert "靶场布置" in result["reason"]

    def test_framework_endpoint_is_not_flagged(self):
        from plugin_factory import lab_dependency

        endpoint = "/system/role/list"  # lab/server.py 原生建模的框架公开端点
        result = lab_dependency.check_probe_lab_dependency(
            plugin_source="",
            spec=self._spec(endpoint),
            lab_case=self._lab_case(endpoint),
            real_target_verified=False,
            repo_root=REPO_ROOT,
        )
        assert result["depends_on_lab"] is False
        assert result["lab_only_paths"] == []

    def test_real_target_evidence_clears_the_flag(self):
        from plugin_factory import lab_dependency

        endpoint = "/monitor/cache/getNames"
        result = lab_dependency.check_probe_lab_dependency(
            plugin_source="",
            spec=self._spec(endpoint),
            lab_case=self._lab_case(endpoint),
            real_target_verified=True,
            repo_root=REPO_ROOT,
        )
        assert result["depends_on_lab"] is False
        assert result["verdict"] == "independent"

    def test_unidentifiable_probe_endpoints_are_not_judged(self):
        from plugin_factory import lab_dependency

        result = lab_dependency.check_probe_lab_dependency(
            plugin_source="",
            spec={"id": "demo", "framework": "ruoyi"},
            lab_case=self._lab_case("/system/user/list"),
            real_target_verified=False,
            repo_root=REPO_ROOT,
        )
        assert result["depends_on_lab"] is False
        assert result["verdict"] == "unknown"

    def test_existing_repo_drafts_keep_their_verdicts(self):
        """既有草稿的既有结论不得被这条新检查改判（不误伤）。"""
        from plugin_factory import lab_dependency

        drafts_root = REPO_ROOT / "plugin_factory" / "drafts"
        checked = 0
        for draft_dir in sorted(drafts_root.iterdir()):
            if not draft_dir.is_dir() or draft_dir.name.startswith("_"):
                continue
            spec_path = draft_dir / "spec.json"
            case_path = draft_dir / "lab_case.json"
            plugin_path = draft_dir / "plugin.py"
            if not (spec_path.is_file() and case_path.is_file()):
                continue
            spec = json.loads(spec_path.read_text(encoding="utf-8"))
            lab_case = json.loads(case_path.read_text(encoding="utf-8"))
            source = plugin_path.read_text(encoding="utf-8") if plugin_path.is_file() else ""
            evidence = truth.verify_lab_case_evidence(lab_case)
            result = lab_dependency.check_probe_lab_dependency(
                plugin_source=source,
                spec=spec,
                lab_case=lab_case,
                real_target_verified=bool(evidence.get("real_target_verified")),
                repo_root=REPO_ROOT,
            )
            assert result["depends_on_lab"] is False, "既有草稿 %s 被新检查误伤：%s" % (
                draft_dir.name,
                result["reason"],
            )
            checked += 1
        assert checked >= 4

    def test_review_gate_refuses_lab_dependent_probe(self, tmp_path, monkeypatch):
        """审核闸门命中「依赖靶场布置」时拒绝批准，并给出可读提示。"""
        drafts_root, _result = _create(tmp_path)
        validation = validate.validate_draft("cve_2025_46175", runs=3, drafts_root=drafts_root)
        cached = validation["truth_verification"]["independent_evidence"]
        # 独立证据齐全（允许入库的那一档），但**没有**真实目标双向抓包：
        monkeypatch.setattr(
            review.truth,
            "verify_lab_case_evidence",
            lambda lab_case, **kwargs: {
                "ok": True,
                "manifest": cached["manifest"],
                "manifest_sha256": cached["manifest_sha256"],
                "kinds": list(cached["kinds"]),
                "independent_source_count": cached["independent_source_count"],
                "sources": cached["sources"],
                "real_target_verified": False,
                "verification_level": "independent_evidence_only",
                "reasons": [],
            },
        )
        with pytest.raises(review.ReviewError, match="靶场布置"):
            review.approve_draft(
                "cve_2025_46175",
                reviewer="tester",
                reason="lab only",
                confirm=True,
                dest_root=tmp_path / "staging",
                drafts_root=drafts_root,
            )
