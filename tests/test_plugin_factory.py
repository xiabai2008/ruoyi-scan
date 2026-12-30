# -*- coding: utf-8 -*-
"""插件工厂可行性原型测试：草稿隔离、模板兜底、沙箱边界、审核闸门。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from plugin_factory import ai_assist, contract, drafting, review, sandbox, truth, validate
from plugin_factory.drafting import REPO_ROOT

SPEC_PATH = REPO_ROOT / "plugin_factory" / "specs" / "cve_2025_46175.json"
PLAIN_PATH = REPO_ROOT / "plugin_factory" / "specs" / "plain_description.txt"
NEW_TEMPLATE_SPECS = [
    ("cnvd_2021_01931_file_read", "path_traversal_read"),
    ("ruoyi_role_datascope_sqli", "error_sqli"),
    ("cve_2025_14856_cache_ssti", "template_injection"),
]


def _create(tmp_path: Path, **kwargs):
    drafts_root = tmp_path / "drafts"
    result = drafting.create_draft(SPEC_PATH, drafts_root=drafts_root, **kwargs)
    return drafts_root, result


class TestDraftGeneration:
    def test_structured_spec_generates_contract_clean_draft(self, tmp_path):
        drafts_root, result = _create(tmp_path)
        assert result["contract_ok"] is True
        assert result["ast_ok"] is True
        assert result["needs_human_completion"] == []
        draft_dir = drafts_root / "cve_2025_46175"
        assert (draft_dir / "plugin.py").is_file()
        assert (draft_dir / "lab_case.json").is_file()
        case = json.loads((draft_dir / "lab_case.json").read_text(encoding="utf-8"))
        assert case["modes"]["vuln"]["expected_status"] == "CONFIRMED"
        assert case["modes"]["safe"]["expected_status"] == "SAFE"

    def test_draft_is_not_in_plugins_package_discovery(self, tmp_path):
        drafts_root, result = _create(tmp_path)
        from core.loader import discover_plugin_packages

        packages = discover_plugin_packages()
        assert all(pkg != "plugin_factory.drafts.cve_2025_46175" for pkg in packages)
        assert all(not pkg.startswith("plugin_factory") for pkg in packages)
        assert Path(result["draft_dir"]).is_relative_to(drafts_root)
        assert not Path(result["draft_dir"]).is_relative_to(REPO_ROOT / "plugins")

    def test_fallback_when_ai_unavailable(self, tmp_path, monkeypatch):
        for key in ("RUOYI_AI_MODEL", "RUOYI_AI_BASE_URL", "RUOYI_AI_API_KEY"):
            monkeypatch.delenv(key, raising=False)
        result = drafting.create_draft(
            PLAIN_PATH, draft_id="fallback_demo", use_ai=True, drafts_root=tmp_path / "drafts"
        )
        assert result["generation"]["mode"] == "template_fallback"
        assert result["generation"]["fallback"] is True
        assert result["generation"]["ai_used"] is False
        assert result["generation"]["ai_status"] == "unavailable"
        assert result["needs_human_completion"]
        assert result["lab_case_incomplete"] is True
        plugin_text = (Path(result["draft_dir"]) / "plugin.py").read_text(encoding="utf-8")
        assert "TODO" in plugin_text
        validation = validate.validate_draft("fallback_demo", drafts_root=tmp_path / "drafts")
        assert validation["verdict"] == "inconsistent"
        assert any("人工补全" in issue for issue in validation["issues"])

    def test_ai_path_still_uses_template_and_keeps_lab_truth_for_human(self, tmp_path, monkeypatch):
        proposed = {
            "id": "ai_demo",
            "name": "AI 提议的越权探测",
            "cve": "CVE-2025-46175",
            "framework": "ruoyi",
            "severity": "high",
            "category": "vuln",
            "description": "AI 生成的描述",
            "fix": "升级修复版本",
            "probe": {
                "endpoint_template": "/system/user/authRole/{userId}",
                "target_user_id": 1,
                "visible_list_path": "/system/user/list",
                "form_marker": 'id="form-user-authRole"',
                "denied_marker": "没有权限访问用户数据",
            },
            "validation": {"surface_account": "scanner_low:LowPriv_2026"},
        }
        monkeypatch.setattr(
            ai_assist, "propose_spec", lambda description: (proposed, {"status": "used", "model": "fake"})
        )
        result = drafting.create_draft(PLAIN_PATH, draft_id="ai_demo", use_ai=True, drafts_root=tmp_path / "drafts")
        assert result["generation"]["mode"] == "template+ai"
        assert result["generation"]["ai_used"] is True
        assert result["contract_ok"] is True
        assert result["ast_ok"] is True
        assert result["lab_case_incomplete"] is True
        assert any("真值" in item for item in result["needs_human_completion"])

    def test_ai_helper_degrades_without_env(self, monkeypatch):
        for key in ("RUOYI_AI_MODEL", "RUOYI_AI_BASE_URL", "RUOYI_AI_API_KEY"):
            monkeypatch.delenv(key, raising=False)
        spec, meta = ai_assist.propose_spec("some description")
        assert spec is None
        assert meta["status"] == "unavailable"


class TestMultiTemplateDrafts:
    @pytest.mark.parametrize("draft_id,template", NEW_TEMPLATE_SPECS)
    def test_new_template_specs_generate_and_validate_in_lab(self, tmp_path, draft_id, template):
        spec_path = REPO_ROOT / "plugin_factory" / "specs" / f"{draft_id}.json"
        result = drafting.create_draft(spec_path, drafts_root=tmp_path / "drafts")
        assert result["contract_ok"] is True
        assert result["ast_ok"] is True
        assert result["needs_human_completion"] == []
        plugin_text = (Path(result["draft_dir"]) / "plugin.py").read_text(encoding="utf-8")
        if draft_id == "cve_2025_14856_cache_ssti":
            assert "已审核入库插件（plugins/ruoyi/）" in plugin_text
        else:
            assert "plugin_factory 模板草稿（未审核，不进入 plugins/）" in plugin_text
        validation = validate.validate_draft(draft_id, runs=3, drafts_root=tmp_path / "drafts")
        assert validation["verdict"] == "consistent"
        assert validation["stable"] is True
        assert validation["lab_consistent"] is True
        assert validation["real_target_verified"] is True
        assert validation["truth_verification"]["independent_evidence"]["ok"] is True

    def test_lifecycle_docstrings_distinguish_draft_and_admitted(self, tmp_path):
        admitted = drafting.create_draft(SPEC_PATH, drafts_root=tmp_path / "admitted")
        admitted_text = (Path(admitted["draft_dir"]) / "plugin.py").read_text(encoding="utf-8")
        assert "已审核入库插件（plugins/ruoyi/）" in admitted_text
        assert "检测插件（已审核入库）" in admitted_text
        assert "plugin_factory 模板草稿" not in admitted_text
        draft = drafting.create_draft(
            SPEC_PATH.parent / "cnvd_2021_01931_file_read.json", drafts_root=tmp_path / "draft"
        )
        draft_text = (Path(draft["draft_dir"]) / "plugin.py").read_text(encoding="utf-8")
        assert "plugin_factory 模板草稿（未审核，不进入 plugins/）" in draft_text
        assert "检测插件（plugin_factory 草稿）" in draft_text
        assert "已审核入库" not in draft_text

    def test_contract_requires_template_specific_probe_fields(self):
        spec = json.loads(
            (REPO_ROOT / "plugin_factory" / "specs" / "cnvd_2021_01931_file_read.json").read_text(encoding="utf-8")
        )
        spec["probe"].pop("marker")
        assert any("probe 缺少字段: marker" in item for item in contract.validate_spec(spec))
        spec2 = json.loads(
            (REPO_ROOT / "plugin_factory" / "specs" / "cve_2025_14856_cache_ssti.json").read_text(encoding="utf-8")
        )
        spec2["probe"]["error_markers"] = []
        assert any("probe.error_markers" in item for item in contract.validate_spec(spec2))


class TestSandboxBoundary:
    def test_ast_policy_rejects_dangerous_constructs(self):
        source = "import os\nimport socket\nimport subprocess\nopen('x', 'w')\nfrom plugins.base import PluginBase\n"
        violations = sandbox.ast_policy_check(source)
        assert any("禁止导入 os" in item for item in violations)
        assert any("禁止导入 socket" in item for item in violations)
        assert any("禁止使用 open" in item for item in violations)

    def test_runtime_audit_hook_blocks_all_escape_attempts(self):
        result = sandbox.run_boundary_probe()
        assert result["ast_policy_violations"]
        assert result["all_blocked"] is True
        assert result["file_created"] is False
        actions = {item["action"] for item in result["attempts"]}
        assert {
            "file_write",
            "file_read_outside_stdlib",
            "network_dns",
            "network_connect_external",
            "process_exec",
        } <= actions


class TestValidationAndReviewGate:
    def test_validate_three_runs_consistent_then_approve_in_staging(self, tmp_path):
        drafts_root, _result = _create(tmp_path)
        validation = validate.validate_draft("cve_2025_46175", runs=3, drafts_root=drafts_root)
        assert validation["verdict"] == "consistent"
        assert validation["stable"] is True
        assert validation["truth_consistent"] is True
        assert validation["lab_consistent"] is True
        assert validation["real_target_verified"] is True
        tv = validation["truth_verification"]
        assert tv["lab_consistent"] is True
        assert tv["real_target_verified"] is True
        assert tv["verification_level"] == "real_target_verified"
        assert tv["independent_evidence"]["ok"] is True
        assert {"fix_diff", "advisory", "real_response"} <= set(tv["independent_evidence"]["kinds"])
        assert len(validation["runs"]) == 3
        for item in validation["runs"]:
            assert item["vuln"]["status"] == "CONFIRMED"
            assert item["safe"]["status"] == "SAFE"
            assert item["safe_no_false_positive"] is True

        with pytest.raises(review.ReviewError):
            review.approve_draft(
                "cve_2025_46175", reviewer="tester", reason="ok", confirm=False, drafts_root=drafts_root
            )
        with pytest.raises(review.ReviewError):
            review.approve_draft("cve_2025_46175", reviewer="", reason="ok", confirm=True, drafts_root=drafts_root)

        staging = tmp_path / "staging-repo"
        approved = review.approve_draft(
            "cve_2025_46175",
            reviewer="tester",
            reason="lab consistent + truth provenance checked",
            confirm=True,
            dest_root=staging,
            drafts_root=drafts_root,
        )
        target = Path(approved["target"])
        assert target.is_file()
        assert target.parent.name == "ruoyi"
        assert target.name == "cve_2025_46175_authrole_scope.py"
        assert approved["status"] == "approved"
        assert approved["lab_consistent"] is True
        assert approved["real_target_verified"] is True
        assert approved["verification_level"] == "real_target_verified"
        assert approved["truth_verification"]["independent_evidence"]["manifest_sha256"]
        assert any("plugin_list" in item for item in approved["followups"])
        review_state = json.loads((drafts_root / "cve_2025_46175" / "review.json").read_text(encoding="utf-8"))
        assert review_state["status"] == "approved"

    def test_approve_rejects_draft_without_independent_evidence(self, tmp_path):
        spec = json.loads(SPEC_PATH.read_text(encoding="utf-8"))
        spec["lab_case"].pop("truth_evidence")
        spec_path = tmp_path / "spec_no_evidence.json"
        spec_path.write_text(json.dumps(spec, ensure_ascii=False), encoding="utf-8")
        drafts_root = tmp_path / "drafts"
        drafting.create_draft(spec_path, draft_id="no_evidence", drafts_root=drafts_root)
        validation = validate.validate_draft("no_evidence", runs=3, drafts_root=drafts_root)
        # 靶场仍然自洽，但缺独立证据 -> 不能批准
        assert validation["verdict"] == "consistent"
        assert validation["lab_consistent"] is True
        assert validation["real_target_verified"] is False
        assert validation["truth_verification"]["independent_evidence"]["ok"] is False
        assert validation["truth_verification"]["review_blockers"]
        with pytest.raises(review.ReviewError, match="独立真值证据"):
            review.approve_draft(
                "no_evidence",
                reviewer="tester",
                reason="lab only",
                confirm=True,
                dest_root=tmp_path / "staging",
                drafts_root=drafts_root,
            )

    def test_truth_evidence_hash_and_status_separation(self, tmp_path):
        evidence_dir = tmp_path / "plugin_factory" / "truth_evidence" / "demo"
        evidence_dir.mkdir(parents=True)
        (evidence_dir / "advisory.txt").write_text("NVD description\n", encoding="utf-8")
        (evidence_dir / "only_source.txt").write_text("source snapshot\n", encoding="utf-8")
        manifest = {
            "schema": 1,
            "draft_id": "demo",
            "cve": "CVE-DEMO-1",
            "evidence": [
                {
                    "id": "advisory",
                    "kind": "advisory",
                    "source": "NVD",
                    "file": "advisory.txt",
                    "sha256": contract.sha256_file(evidence_dir / "advisory.txt"),
                }
            ],
        }
        manifest_path = evidence_dir / "manifest.json"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        ref = "plugin_factory/truth_evidence/demo/manifest.json"
        result = truth.verify_manifest(ref, repo_root=tmp_path)
        assert result["ok"] is True
        assert result["real_target_verified"] is False
        assert result["verification_level"] == "independent_evidence_only"

        # 只有 source_snapshot（辅助证据）不能作为独立证据
        manifest["evidence"] = [
            {
                "id": "snap",
                "kind": "source_snapshot",
                "source": "raw source",
                "file": "only_source.txt",
                "sha256": contract.sha256_file(evidence_dir / "only_source.txt"),
            }
        ]
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        assert truth.verify_manifest(ref, repo_root=tmp_path)["ok"] is False

        # 证据被篡改 -> 哈希不匹配
        manifest["evidence"] = [
            {
                "id": "advisory",
                "kind": "advisory",
                "source": "NVD",
                "file": "advisory.txt",
                "sha256": contract.sha256_file(evidence_dir / "advisory.txt"),
            }
        ]
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        (evidence_dir / "advisory.txt").write_text("tampered\n", encoding="utf-8")
        assert truth.verify_manifest(ref, repo_root=tmp_path)["ok"] is False
        # 路径穿越/目录外清单拒绝
        assert truth.verify_manifest("../escape/manifest.json", repo_root=tmp_path)["ok"] is False

    def test_approve_rejects_tampered_draft(self, tmp_path):
        drafts_root, result = _create(tmp_path)
        validate.validate_draft("cve_2025_46175", runs=3, drafts_root=drafts_root)
        plugin_path = drafts_root / "cve_2025_46175" / "plugin.py"
        plugin_path.write_text(plugin_path.read_text(encoding="utf-8") + "\n# tampered\n", encoding="utf-8")
        with pytest.raises(review.ReviewError, match="验证后被修改"):
            review.approve_draft(
                "cve_2025_46175",
                reviewer="tester",
                reason="ok",
                confirm=True,
                dest_root=tmp_path / "staging",
                drafts_root=drafts_root,
            )

    def test_approve_rejects_insufficient_runs_and_existing_target(self, tmp_path):
        drafts_root, _ = _create(tmp_path)
        validation = validate.validate_draft("cve_2025_46175", runs=1, drafts_root=drafts_root)
        assert validation["verdict"] == "consistent"
        with pytest.raises(review.ReviewError, match="轮数不足"):
            review.approve_draft(
                "cve_2025_46175",
                reviewer="tester",
                reason="ok",
                confirm=True,
                dest_root=tmp_path / "staging",
                drafts_root=drafts_root,
            )
        validate.validate_draft("cve_2025_46175", runs=3, drafts_root=drafts_root)
        staging = tmp_path / "staging-existing"
        target_dir = staging / "plugins" / "ruoyi"
        target_dir.mkdir(parents=True)
        (target_dir / "cve_2025_46175_authrole_scope.py").write_text("# existing\n", encoding="utf-8")
        with pytest.raises(review.ReviewError, match="已存在"):
            review.approve_draft(
                "cve_2025_46175",
                reviewer="tester",
                reason="ok",
                confirm=True,
                dest_root=staging,
                drafts_root=drafts_root,
            )

    def test_allow_replace_only_for_docstring_changes(self, tmp_path):
        drafts_root, _ = _create(tmp_path)
        validate.validate_draft("cve_2025_46175", runs=3, drafts_root=drafts_root)
        plugin_path = drafts_root / "cve_2025_46175" / "plugin.py"
        new_source = plugin_path.read_text(encoding="utf-8")
        old_source = new_source.replace(
            "已审核入库插件（plugins/ruoyi/）", "plugin_factory 模板草稿（未审核，不进入 plugins/）"
        ).replace("检测插件（已审核入库）", "检测插件（plugin_factory 草稿）")
        staging = tmp_path / "staging-replace"
        target = staging / "plugins" / "ruoyi" / "cve_2025_46175_authrole_scope.py"
        target.parent.mkdir(parents=True)
        target.write_text(old_source, encoding="utf-8")
        with pytest.raises(review.ReviewError, match="已存在"):
            review.approve_draft(
                "cve_2025_46175",
                reviewer="tester",
                reason="ok",
                confirm=True,
                dest_root=staging,
                drafts_root=drafts_root,
            )
        approved = review.approve_draft(
            "cve_2025_46175",
            reviewer="tester",
            reason="docstring only",
            confirm=True,
            dest_root=staging,
            drafts_root=drafts_root,
            allow_replace=True,
        )
        assert approved["docstring_only_replacement"] is True
        assert target.read_text(encoding="utf-8") == new_source
        assert any("文档字符串级替换" in item for item in approved["followups"])
        target.write_text(new_source + "\nEXTRA = 1\n", encoding="utf-8")
        with pytest.raises(review.ReviewError, match="AST 不一致"):
            review.approve_draft(
                "cve_2025_46175",
                reviewer="tester",
                reason="logic changed",
                confirm=True,
                dest_root=staging,
                drafts_root=drafts_root,
                allow_replace=True,
            )

    def test_reject_and_path_traversal(self, tmp_path):
        drafts_root, _ = _create(tmp_path)
        with pytest.raises(review.ReviewError):
            review.approve_draft(
                "../escape",
                reviewer="tester",
                reason="ok",
                confirm=True,
                dest_root=tmp_path / "staging",
                drafts_root=drafts_root,
            )
        rejected = review.reject_draft(
            "cve_2025_46175", reviewer="tester", reason="truth not verified", drafts_root=drafts_root
        )
        assert rejected["status"] == "rejected"
        with pytest.raises(review.ReviewError, match="rejected"):
            review.approve_draft(
                "cve_2025_46175",
                reviewer="tester",
                reason="ok",
                confirm=True,
                dest_root=tmp_path / "staging",
                drafts_root=drafts_root,
            )

    def test_contract_validation_catches_incomplete_spec(self):
        spec = json.loads(SPEC_PATH.read_text(encoding="utf-8"))
        spec.pop("lab_case")
        errors = contract.validate_spec(spec)
        assert any("lab_case" in item for item in errors)
