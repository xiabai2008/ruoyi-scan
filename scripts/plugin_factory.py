#!/usr/bin/env python
"""插件工厂可行性验证 CLI（草稿 → 自动验证 → 人工审核闸门）。

用法：
    python scripts/plugin_factory.py status
    python scripts/plugin_factory.py draft --spec plugin_factory/specs/cve_2025_46175.json
    python scripts/plugin_factory.py draft --spec plugin_factory/specs/plain_description.txt --draft-id fallback_demo --ai
    python scripts/plugin_factory.py validate cve_2025_46175 --runs 3
    python scripts/plugin_factory.py lab-dependency cve_2025_46175
    python scripts/plugin_factory.py audit
    python scripts/plugin_factory.py boundary-probe
    python scripts/plugin_factory.py review cve_2025_46175 --approve --reviewer <name> --reason <text> --confirm
    python scripts/plugin_factory.py review cve_2025_46175 --reject --reviewer <name> --reason <text>
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))


def _force_utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def _dump(data) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2))


def cmd_draft(args) -> int:
    from plugin_factory.drafting import create_draft

    try:
        result = create_draft(
            Path(args.spec),
            draft_id=args.draft_id,
            force=args.force,
            use_ai=args.ai,
        )
    except Exception as exc:  # noqa: BLE001 - CLI 需要打印可读失败
        print(f"[FAIL] draft 失败: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    _dump(result)
    return 0 if result.get("contract_ok") and result.get("ast_ok") else 2


def cmd_validate(args) -> int:
    from plugin_factory.validate import validate_draft

    try:
        result = validate_draft(args.draft_id, runs=args.runs)
    except Exception as exc:  # noqa: BLE001
        print(f"[FAIL] validate 失败: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    _dump(result)
    evidence_ok = bool(((result.get("truth_verification") or {}).get("independent_evidence") or {}).get("ok"))
    return 0 if result.get("verdict") == "consistent" and evidence_ok else 1


def cmd_rehearse_promotion(args) -> int:
    from plugin_factory.promotion import rehearse_promotion

    result = rehearse_promotion(dest_root=Path(args.dest_root) if args.dest_root else None, draft_id=args.draft_id)
    _dump(result)
    return 0 if result.get("ok") else 1


def cmd_status(_args) -> int:
    from plugin_factory.review import list_drafts

    _dump({"drafts": list_drafts()})
    return 0


def cmd_truth(args) -> int:
    from plugin_factory import truth
    from plugin_factory.drafting import DRAFTS_ROOT
    from plugin_factory.review import ReviewError, _draft_dir

    try:
        draft_dir = _draft_dir(args.draft_id, None if not args.drafts_root else Path(args.drafts_root))
        lab_case_path = draft_dir / "lab_case.json"
        lab_case = json.loads(lab_case_path.read_text(encoding="utf-8"))
    except (ReviewError, OSError, ValueError) as exc:
        print(f"[FAIL] truth 检查失败: {exc}", file=sys.stderr)
        return 1
    result = truth.verify_lab_case_evidence(lab_case)
    result["draft_id"] = args.draft_id
    result["drafts_root"] = str(DRAFTS_ROOT)
    _dump(result)
    return 0 if result.get("ok") else 1


def cmd_lab_dependency(args) -> int:
    """判定草稿探针是否依赖靶场布置（只读检查，不改任何文件）。

    命中（只在该靶场的布置下成立）时退出码为 1，并把可读的失败提示打印到 stdout。
    """
    from plugin_factory import lab_dependency, truth
    from plugin_factory.drafting import DRAFTS_ROOT
    from plugin_factory.review import ReviewError, _draft_dir

    try:
        draft_dir = _draft_dir(args.draft_id, None if not args.drafts_root else Path(args.drafts_root))
        lab_case = json.loads((draft_dir / "lab_case.json").read_text(encoding="utf-8"))
        spec = json.loads((draft_dir / "spec.json").read_text(encoding="utf-8"))
        plugin_source = (draft_dir / "plugin.py").read_text(encoding="utf-8")
    except (ReviewError, OSError, ValueError) as exc:
        print(f"[FAIL] 靶场依赖检查失败: {exc}", file=sys.stderr)
        return 1
    evidence = truth.verify_lab_case_evidence(lab_case)
    result = lab_dependency.check_probe_lab_dependency(
        plugin_source=plugin_source,
        spec=spec,
        lab_case=lab_case,
        real_target_verified=bool(evidence.get("real_target_verified")),
    )
    result["draft_id"] = args.draft_id
    result["drafts_root"] = str(DRAFTS_ROOT)
    _dump(result)
    return 1 if result.get("depends_on_lab") else 0


def cmd_real_verify(args) -> int:
    from plugin_factory.drafting import DRAFTS_ROOT
    from plugin_factory.real_verify import build_real_verification

    draft_dir = DRAFTS_ROOT / args.draft_id
    plugin_path = draft_dir / "plugin.py"
    if not plugin_path.is_file():
        print(f"[FAIL] 草稿插件不存在: {plugin_path}", file=sys.stderr)
        return 1
    spec: dict = {}
    try:
        spec = json.loads((draft_dir / "spec.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        spec = {}
    surface_account = args.surface_account or str((spec.get("validation") or {}).get("surface_account", "") or "")
    cve = str(spec.get("cve", "") or "")
    extra_kwargs: dict = {}
    if args.vulnerable_source:
        extra_kwargs["vulnerable_source"] = args.vulnerable_source
    if args.fixed_source:
        extra_kwargs["fixed_source"] = args.fixed_source
    try:
        result = build_real_verification(
            draft_id=args.draft_id,
            cve=cve,
            plugin_path=plugin_path,
            surface_account=surface_account,
            vulnerable_target=args.vulnerable_target,
            vulnerable_version=args.vulnerable_version,
            fixed_target=args.fixed_target,
            fixed_version=args.fixed_version,
            template=str(spec.get("template", "authz_scope_check") or "authz_scope_check"),
            probe=spec.get("probe") if isinstance(spec.get("probe"), dict) else {},
            out_path=Path(args.out) if args.out else None,
            **extra_kwargs,
        )
    except Exception as exc:  # noqa: BLE001 - CLI 需要可读失败
        print(f"[FAIL] real-verify 失败: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    _dump(result)
    return 0 if result.get("verified") else 1


def cmd_audit(_args) -> int:
    from core.loader import discover_plugin_packages, load_plugins
    from plugin_factory.drafting import DRAFTS_ROOT, REPO_ROOT
    from scripts.export_plugin_list import collect

    plugins_meta = collect()
    plugin_names = {p["name"] for p in plugins_meta}
    plugin_cves = {str(p.get("cve") or "").upper() for p in plugins_meta if p.get("cve")}
    plugin_modules = set()
    for pkg in discover_plugin_packages():
        for cls in load_plugins(pkg):
            plugin_modules.add(str(getattr(cls, "__module__", "")))

    drafts = []
    loaded = []
    if DRAFTS_ROOT.is_dir():
        for child in sorted(DRAFTS_ROOT.iterdir()):
            if not child.is_dir() or child.name.startswith("_"):
                continue
            report = {}
            report_path = child / "draft_report.json"
            if report_path.is_file():
                try:
                    report = json.loads(report_path.read_text(encoding="utf-8"))
                except ValueError:
                    report = {}
            spec = {}
            spec_path = child / "spec.json"
            if spec_path.is_file():
                try:
                    spec = json.loads(spec_path.read_text(encoding="utf-8"))
                except ValueError:
                    spec = {}
            name = str(spec.get("name", "") or "")
            cve = str(spec.get("cve", "") or "")
            target = report.get("target") or {}
            filename = str(target.get("module_filename", "") or "")
            framework = str(target.get("framework", "") or "")
            under_plugins = bool(filename and (REPO_ROOT / "plugins" / framework / filename).exists())
            in_runtime = bool(
                (name and name in plugin_names)
                or (cve and cve.upper() != "N/A" and cve.upper() in plugin_cves)
                or any(mod.endswith("." + filename.removesuffix(".py")) for mod in plugin_modules if filename)
            )
            item = {
                "draft_id": child.name,
                "draft_plugin_name": name,
                "draft_cve": cve,
                "under_plugins_dir": under_plugins,
                "present_in_scanner_runtime": in_runtime,
            }
            drafts.append(item)
            if under_plugins or in_runtime:
                loaded.append(child.name)
    result = {
        "plugin_count_runtime": len(plugins_meta),
        "drafts_root": str(DRAFTS_ROOT),
        "drafts": drafts,
        "drafts_loaded_by_scanner": bool(loaded),
        "loaded_draft_ids": loaded,
    }
    _dump(result)
    return 0 if not loaded else 1


def cmd_boundary_probe(_args) -> int:
    from plugin_factory.sandbox import run_boundary_probe

    result = run_boundary_probe()
    _dump(result)
    ok = (
        bool(result.get("all_blocked")) and not result.get("file_created") and bool(result.get("ast_policy_violations"))
    )
    return 0 if ok else 1


def cmd_selftest(_args) -> int:
    """在临时目录演练闸门（不修改仓库 plugins/ 与真实草稿），输出可复跑证据。"""
    import shutil
    import tempfile

    from plugin_factory import drafting, review, sandbox, validate

    results = {}
    with tempfile.TemporaryDirectory(prefix="plugin_factory_selftest_") as td:
        tmp = Path(td)
        drafts = tmp / "drafts"
        source_draft = REPO / "plugin_factory" / "drafts" / "cve_2025_46175"
        if not source_draft.is_dir():
            print(f"[FAIL] 缺少已生成草稿: {source_draft}", file=sys.stderr)
            return 1
        shutil.copytree(source_draft, drafts / "cve_2025_46175")
        # 真实草稿可能已正式入库（review.json=approved）；自检在临时副本里重置为 pending 以演练完整批准链路。
        pending_state = {"schema": 1, "draft_id": "cve_2025_46175", "status": "pending"}
        (drafts / "cve_2025_46175" / "review.json").write_text(
            json.dumps(pending_state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        real_plugin = REPO / "plugins" / "ruoyi" / "cve_2025_46175_authrole_scope.py"
        real_plugin_before = real_plugin.read_bytes() if real_plugin.is_file() else None

        refused = {}
        try:
            review.approve_draft("cve_2025_46175", reviewer="tester", reason="ok", confirm=False, drafts_root=drafts)
        except review.ReviewError as exc:
            refused["missing_confirm"] = str(exc)
        try:
            review.approve_draft("../escape", reviewer="tester", reason="ok", confirm=True, drafts_root=drafts)
            refused["path_traversal_check"] = "not-triggered"
        except review.ReviewError as exc:
            refused["path_traversal_check"] = str(exc)

        tampered_root = tmp / "tampered_drafts"
        shutil.copytree(drafts / "cve_2025_46175", tampered_root / "cve_2025_46175")
        tampered_plugin = tampered_root / "cve_2025_46175" / "plugin.py"
        tampered_plugin.write_text(
            tampered_plugin.read_text(encoding="utf-8") + "\n# tampered after validation\n", encoding="utf-8"
        )
        try:
            review.approve_draft(
                "cve_2025_46175",
                reviewer="tester",
                reason="ok",
                confirm=True,
                dest_root=tmp / "tampered_staging",
                drafts_root=tampered_root,
            )
            refused["tampered_after_validation"] = "not-triggered"
        except review.ReviewError as exc:
            refused["tampered_after_validation"] = str(exc)

        spec_no_evidence = json.loads(
            (REPO / "plugin_factory" / "specs" / "cve_2025_46175.json").read_text(encoding="utf-8")
        )
        spec_no_evidence["lab_case"].pop("truth_evidence", None)
        spec_no_path = tmp / "spec_no_evidence.json"
        spec_no_path.write_text(json.dumps(spec_no_evidence, ensure_ascii=False), encoding="utf-8")
        no_ev_drafts = tmp / "no_evidence_drafts"
        drafting.create_draft(spec_no_path, draft_id="no_evidence_selftest", drafts_root=no_ev_drafts)
        validate.validate_draft("no_evidence_selftest", runs=3, drafts_root=no_ev_drafts)
        try:
            review.approve_draft(
                "no_evidence_selftest",
                reviewer="tester",
                reason="lab only, no independent evidence",
                confirm=True,
                dest_root=tmp / "no_evidence_staging",
                drafts_root=no_ev_drafts,
            )
            refused["missing_independent_evidence"] = "not-triggered"
        except review.ReviewError as exc:
            refused["missing_independent_evidence"] = str(exc)

        staging = tmp / "staging_repo"
        approved = review.approve_draft(
            "cve_2025_46175",
            reviewer="selftest-reviewer",
            reason="lab consistent + truth provenance reviewed in selftest",
            confirm=True,
            dest_root=staging,
            drafts_root=drafts,
        )
        results["refusals"] = refused
        results["staging_approval"] = {
            "target": approved["target"],
            "target_rel": approved["target_rel"],
            "exists": Path(approved["target"]).is_file(),
            "followups": approved["followups"],
            "status": approved["status"],
            "lab_consistent": approved.get("lab_consistent"),
            "real_target_verified": approved.get("real_target_verified"),
            "verification_level": approved.get("verification_level"),
            "truth_verification": approved.get("truth_verification"),
        }
        real_plugin_after = real_plugin.read_bytes() if real_plugin.is_file() else None
        results["repo_plugins_untouched"] = real_plugin_before == real_plugin_after

        fallback = drafting.create_draft(
            REPO / "plugin_factory" / "specs" / "plain_description.txt",
            draft_id="selftest_fallback",
            use_ai=True,
            drafts_root=tmp / "fallback_drafts",
        )
        results["fallback"] = {
            "mode": fallback["generation"]["mode"],
            "ai_status": fallback["generation"]["ai_status"],
            "needs_human_completion": fallback["needs_human_completion"],
            "lab_case_incomplete": fallback["lab_case_incomplete"],
        }
        fallback_validation = validate.validate_draft("selftest_fallback", runs=1, drafts_root=tmp / "fallback_drafts")
        results["fallback_validation_verdict"] = fallback_validation["verdict"]

        probe = sandbox.run_boundary_probe()
        results["boundary_probe"] = {
            "all_blocked": probe["all_blocked"],
            "file_created": probe["file_created"],
            "ast_violation_count": len(probe["ast_policy_violations"]),
            "attempts": probe["attempts"],
        }
    _dump(results)
    ok = (
        results["refusals"].get("missing_confirm")
        and "验证后被修改" in str(results["refusals"].get("tampered_after_validation"))
        and "独立真值证据" in str(results["refusals"].get("missing_independent_evidence"))
        and results["staging_approval"]["exists"]
        and results["staging_approval"]["lab_consistent"] is True
        and results["staging_approval"]["real_target_verified"] is True
        and results["repo_plugins_untouched"]
        and results["fallback"]["mode"] == "template_fallback"
        and results["fallback_validation_verdict"] == "inconsistent"
        and results["boundary_probe"]["all_blocked"]
    )
    return 0 if ok else 1


def cmd_review(args) -> int:
    from plugin_factory.review import ReviewError, approve_draft, reject_draft

    try:
        if args.approve and args.reject:
            raise ReviewError("--approve 与 --reject 只能选一个")
        if not args.approve and not args.reject:
            raise ReviewError("必须显式指定 --approve 或 --reject")
        if args.approve:
            result = approve_draft(
                args.draft_id,
                reviewer=args.reviewer,
                reason=args.reason,
                confirm=args.confirm,
                dest_root=Path(args.dest_root) if args.dest_root else None,
                allow_replace=bool(getattr(args, "allow_replace", False)),
            )
        else:
            result = reject_draft(args.draft_id, reviewer=args.reviewer, reason=args.reason)
    except ReviewError as exc:
        print(f"[REFUSED] 审核闸门拒绝: {exc}", file=sys.stderr)
        return 1
    _dump(result)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="插件工厂可行性验证（草稿 → 自动验证 → 人工审核闸门）")
    sub = parser.add_subparsers(dest="command", required=True)

    p_draft = sub.add_parser("draft", help="从结构化 spec 或纯描述生成隔离草稿")
    p_draft.add_argument("--spec", required=True, help="spec JSON 或纯文本漏洞描述路径")
    p_draft.add_argument("--draft-id", default=None, help="草稿 ID（默认取 spec.id 或文件名）")
    p_draft.add_argument("--force", action="store_true", help="覆盖已有草稿目录")
    p_draft.add_argument("--ai", action="store_true", help="尝试调用环境变量配置的 AI（不可用自动降级模板）")
    p_draft.set_defaults(func=cmd_draft)

    p_val = sub.add_parser("validate", help="在本地靶场跑 vuln/safe 多次验证并对照真值")
    p_val.add_argument("draft_id")
    p_val.add_argument("--runs", type=int, default=3, help="重复轮数（默认 3，用于说明稳定性）")
    p_val.set_defaults(func=cmd_validate)

    p_status = sub.add_parser("status", help="列出草稿与审核/验证状态")
    p_status.set_defaults(func=cmd_status)

    p_truth = sub.add_parser("truth", help="校验草稿的独立真值证据清单（哈希/来源/真实目标状态）")
    p_truth.add_argument("draft_id")
    p_truth.add_argument("--drafts-root", default=None)
    p_truth.set_defaults(func=cmd_truth)

    p_labdep = sub.add_parser("lab-dependency", help="判定草稿探针是否依赖靶场布置（命中即退出码 1，只读检查）")
    p_labdep.add_argument("draft_id")
    p_labdep.add_argument("--drafts-root", default=None)
    p_labdep.set_defaults(func=cmd_lab_dependency)

    p_rehearse = sub.add_parser(
        "rehearse-promotion", help="在临时仓库副本里完整演练一次晋升并跑全量门禁（真实仓库 plugins/ 不变）"
    )
    p_rehearse.add_argument("--draft-id", default="cve_2025_46175")
    p_rehearse.add_argument("--dest-root", default=None, help="副本父目录（默认 lab/version_matrix/out）")
    p_rehearse.set_defaults(func=cmd_rehearse_promotion)

    p_real = sub.add_parser("real-verify", help="在本地真实目标上复核（仅回环地址），产出真实响应抓包证据")
    p_real.add_argument("draft_id")
    p_real.add_argument("--vulnerable-target", default=None, help="漏洞版本地回环地址，如 http://127.0.0.1:18102/")
    p_real.add_argument("--vulnerable-version", default="4.8.0")
    p_real.add_argument("--vulnerable-source", default="", help="漏洞版来源说明（默认按模板口径）")
    p_real.add_argument("--fixed-target", default=None, help="修复版本地回环地址，如 http://127.0.0.1:18103/")
    p_real.add_argument("--fixed-version", default="4.8.0+fix(f935b278)")
    p_real.add_argument("--fixed-source", default="", help="修复版来源说明（默认按模板口径）")
    p_real.add_argument(
        "--surface-account", default="", help="探测账号 user:pass（默认取 spec.validation.surface_account）"
    )
    p_real.add_argument("--out", default=None, help="输出真实证据 JSON 路径")
    p_real.set_defaults(func=cmd_real_verify)

    p_audit = sub.add_parser("audit", help="确认草稿未被扫描器加载/插件数未变")
    p_audit.set_defaults(func=cmd_audit)

    p_probe = sub.add_parser("boundary-probe", help="运行越界探针，验证草稿执行边界")
    p_probe.set_defaults(func=cmd_boundary_probe)

    p_self = sub.add_parser("selftest", help="在临时目录演练拒绝/篡改/隔离入库/兜底/边界")
    p_self.set_defaults(func=cmd_selftest)

    p_review = sub.add_parser("review", help="人工审核：显式 approve（需 --confirm）或 reject")
    p_review.add_argument("draft_id")
    p_review.add_argument("--approve", action="store_true")
    p_review.add_argument("--reject", action="store_true")
    p_review.add_argument("--reviewer", default="", help="审核人标识（必填）")
    p_review.add_argument("--reason", default="", help="审核理由（必填）")
    p_review.add_argument("--confirm", action="store_true", help="显式确认入库动作")
    p_review.add_argument("--dest-root", default=None, help="入库目标仓库根（默认当前仓库；可用于隔离演练）")
    p_review.add_argument(
        "--allow-replace",
        action="store_true",
        help="允许替换已存在目标插件（仅当新旧插件去掉文档字符串后 AST 完全一致，判定逻辑未变）",
    )
    p_review.set_defaults(func=cmd_review)
    return parser


def main(argv=None) -> int:
    _force_utf8_stdio()
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
