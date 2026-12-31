"""人工审核闸门：草稿默认隔离；只有显式审核动作通过后才允许写入 plugins/。

硬约束（代码强制）：
  1. 草稿未审核前只在 plugin_factory/drafts/<id>/，扫描器 loader 不扫描该目录；
  2. approve 必须同时满足：显式 --confirm、非空 --reviewer/--reason、validation 结论 consistent、
     至少 3 轮重复且稳定、真值与哈希未被篡改、contract/AST 通过、无待人工补全项；
  3. 目标文件已存在时拒绝覆盖；draft_id 不允许路径穿越；
  4. 审核通过只复制插件源码并记录审核工件，不自动改 plugins/<framework>/__init__.py；
     注册与门禁同步是显式后续人工步骤（approve 返回 followups）。
"""

from __future__ import annotations

import ast
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from plugin_factory import contract, lab_dependency, sandbox, truth
from plugin_factory.drafting import DRAFTS_ROOT, REPO_ROOT
from plugin_factory.validate import REQUIRED_RUNS_FOR_STABILITY

_SAFE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_]{0,63}$")


class ReviewError(Exception):
    """审核闸门拒绝（CLI 捕获后返回非 0）。"""


def _ast_without_docstrings(source: str) -> str:
    """去掉模块/类/函数文档字符串后的 AST dump（用于判定「仅文案修正」）。"""
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = getattr(node, "body", None)
            if (
                body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                node.body = body[1:]
    return ast.dump(tree, include_attributes=False)


def _require_safe_id(draft_id: str) -> str:
    if not _SAFE_ID_RE.match(str(draft_id or "")):
        raise ReviewError(f"非法 draft_id（拒绝路径穿越/空值）: {draft_id!r}")
    return str(draft_id)


def _draft_dir(draft_id: str, drafts_root: Optional[Path]) -> Path:
    did = _require_safe_id(draft_id)
    root = Path(drafts_root) if drafts_root is not None else DRAFTS_ROOT
    draft_dir = root / did
    if not contract.is_within_root(draft_dir, root):
        raise ReviewError("草稿目录逃逸 drafts 根目录")
    if not draft_dir.is_dir():
        raise ReviewError(f"草稿不存在: {draft_dir}")
    return draft_dir


def _read_json(path: Path, label: str) -> Dict[str, Any]:
    if not path.is_file():
        raise ReviewError(f"缺少{label}: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ReviewError(f"{label}解析失败: {exc}") from exc
    if not isinstance(data, dict):
        raise ReviewError(f"{label}不是 JSON 对象")
    return data


def _offline_cve_ids() -> set:
    path = REPO_ROOT / "data" / "cve_offline.json"
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        entries = doc.get("entries") or []
        return {str(item.get("id", "")).upper() for item in entries if isinstance(item, dict)}
    except (OSError, ValueError):
        return set()


def list_drafts(drafts_root: Optional[Path] = None) -> List[Dict[str, Any]]:
    root = Path(drafts_root) if drafts_root is not None else DRAFTS_ROOT
    items: List[Dict[str, Any]] = []
    if not root.is_dir():
        return items
    for child in sorted(root.iterdir()):
        if not child.is_dir() or child.name.startswith("_"):
            continue
        report = {}
        review = {}
        validation = {}
        for name, target in (("draft_report.json", report), ("review.json", review), ("validation.json", validation)):
            path = child / name
            if path.is_file():
                try:
                    target.update(json.loads(path.read_text(encoding="utf-8")))
                except (OSError, ValueError):
                    pass
        items.append(
            {
                "draft_id": child.name,
                "path": str(child),
                "generation_mode": (report.get("generation") or {}).get("mode", ""),
                "needs_human_completion": report.get("needs_human_completion") or [],
                "review_status": review.get("status", "pending"),
                "validation_verdict": validation.get("verdict", "not_validated"),
                "lab_consistent": validation.get("lab_consistent", validation.get("verdict") == "consistent"),
                "real_target_verified": bool(
                    (validation.get("truth_verification") or {}).get(
                        "real_target_verified", validation.get("real_target_verified", False)
                    )
                ),
                "verification_level": (validation.get("truth_verification") or {}).get(
                    "verification_level", validation.get("verification_level", "")
                ),
                "independent_evidence_ok": bool(
                    ((validation.get("truth_verification") or {}).get("independent_evidence") or {}).get("ok", False)
                ),
                "probe_depends_on_lab": bool((validation.get("lab_dependency") or {}).get("depends_on_lab", False)),
                "stable": validation.get("stable", None),
                "runs": len(validation.get("runs") or []),
                "cve": ((report.get("target") or {}).get("framework", ""), report.get("draft_id", child.name)),
            }
        )
    return items


def approve_draft(
    draft_id: str,
    *,
    reviewer: str,
    reason: str,
    confirm: bool,
    dest_root: Optional[Path] = None,
    drafts_root: Optional[Path] = None,
    allow_replace: bool = False,
) -> Dict[str, Any]:
    draft_dir = _draft_dir(draft_id, drafts_root)
    if confirm is not True:
        raise ReviewError("缺少 --confirm 显式确认，拒绝入库")
    reviewer = str(reviewer or "").strip()
    reason = str(reason or "").strip()
    if not reviewer:
        raise ReviewError("缺少 --reviewer（审核人）")
    if not reason:
        raise ReviewError("缺少 --reason（审核理由）")

    review_state = _read_json(draft_dir / "review.json", "review.json")
    if review_state.get("status") == "rejected":
        raise ReviewError("草稿已被拒绝（rejected），不能直接批准；请重新起草新草稿")
    if review_state.get("status") == "approved" and not allow_replace:
        raise ReviewError("草稿已批准过，拒绝重复入库")

    report = _read_json(draft_dir / "draft_report.json", "draft_report.json")
    needs = report.get("needs_human_completion") or []
    if needs:
        raise ReviewError("草稿仍有待人工补全项，拒绝批准: " + "; ".join(str(x) for x in needs))

    validation = _read_json(draft_dir / "validation.json", "validation.json")
    if str(validation.get("draft_id", "")) != draft_id:
        raise ReviewError(f"validation.json 的 draft_id 与当前草稿不一致（{validation.get('draft_id')!r}）")
    if validation.get("verdict") != "consistent":
        raise ReviewError(f"自动验证结论不是 consistent（当前 {validation.get('verdict')!r}），拒绝批准")
    if validation.get("stable") is not True or validation.get("truth_consistent") is not True:
        raise ReviewError("自动验证未证明稳定/与真值一致，拒绝批准")
    runs = validation.get("runs") or []
    if len(runs) < REQUIRED_RUNS_FOR_STABILITY:
        raise ReviewError(f"重复验证轮数不足（{len(runs)} < {REQUIRED_RUNS_FOR_STABILITY}），无法证明稳定性，拒绝批准")

    plugin_path = draft_dir / "plugin.py"
    lab_case_path = draft_dir / "lab_case.json"
    spec_path = draft_dir / "spec.json"
    for path in (plugin_path, lab_case_path, spec_path):
        if not path.is_file():
            raise ReviewError(f"草稿文件缺失: {path.name}")
    current_hashes = {
        "plugin_sha256": contract.sha256_file(plugin_path),
        "lab_case_sha256": contract.sha256_file(lab_case_path),
        "spec_sha256": contract.sha256_file(spec_path),
    }
    for key, value in current_hashes.items():
        if str(validation.get(key, "")) != value:
            raise ReviewError(f"草稿内容在验证后被修改（{key} 不匹配），拒绝批准；请重新运行 validate")

    # 独立真值证据强制核对：缺独立证据、或验证后证据被改动的草稿一律拒绝批准。
    lab_case = _read_json(lab_case_path, "lab_case.json")
    fresh_truth = truth.verify_lab_case_evidence(lab_case)
    tv = validation.get("truth_verification") if isinstance(validation.get("truth_verification"), dict) else {}
    cached_evidence = (tv.get("independent_evidence") or {}) if isinstance(tv, dict) else {}
    if not cached_evidence.get("ok"):
        raise ReviewError(
            "验证记录缺独立真值证据核对（请用新版 validate 重跑），拒绝批准："
            + "; ".join(fresh_truth.get("reasons") or [])
        )
    if not fresh_truth.get("ok"):
        raise ReviewError(
            "缺少独立真值证据（需补丁 diff / 公告 / 真实响应抓包来源），拒绝批准："
            + "; ".join(fresh_truth.get("reasons") or [])
        )
    if str(cached_evidence.get("manifest_sha256", "")) != str(fresh_truth.get("manifest_sha256", "")):
        raise ReviewError("独立真值证据在验证后被修改（manifest 哈希不匹配），拒绝批准；请重新运行 validate")
    if list(cached_evidence.get("kinds") or []) != list(fresh_truth.get("kinds") or []):
        raise ReviewError("独立真值证据条目与验证记录不一致，拒绝批准；请重新运行 validate")

    source = plugin_path.read_text(encoding="utf-8")
    ast_violations = sandbox.ast_policy_check(source, str(plugin_path))
    if ast_violations:
        raise ReviewError("AST 策略复核未通过: " + "; ".join(ast_violations))
    static = contract.validate_plugin_static(plugin_path)
    if not static["ok"]:
        raise ReviewError("插件契约复核未通过: " + "; ".join(static["errors"]))

    spec = _read_json(spec_path, "spec.json")
    framework = str(spec.get("framework", "") or "")
    from core.loader import known_categories

    if framework not in known_categories():
        raise ReviewError(f"framework 非法: {framework!r}")
    filename = str((report.get("target") or {}).get("module_filename") or spec.get("module_filename") or "")
    if not filename:
        from lib.plugin_sdk import _to_filename

        filename = _to_filename(str(spec.get("id") or draft_id)) + ".py"
    if "/" in filename or "\\" in filename or ".." in filename or not filename.endswith(".py"):
        raise ReviewError(f"目标插件文件名非法: {filename!r}")

    # 探针是否依赖靶场布置：只在该靶场的布置下成立的探针，必须先有真实目标双向证据。
    # 命中即拒绝批准（靶场自洽 ≠ 真实目标已验证）。
    lab_dep = lab_dependency.check_probe_lab_dependency(
        plugin_source=source,
        spec=spec,
        lab_case=lab_case,
        real_target_verified=bool(fresh_truth.get("real_target_verified")),
        repo_root=REPO_ROOT,
    )
    if lab_dep.get("depends_on_lab"):
        raise ReviewError(
            "探针依赖靶场布置（只在该靶场的布置下成立），拒绝批准："
            + str(lab_dep.get("reason") or "")
            + "；请补真实目标双向抓包证据（truth_evidence 的 real_response 条目）后重新 validate"
        )

    dest = Path(dest_root) if dest_root is not None else REPO_ROOT
    plugins_root = dest / "plugins"
    target_dir = plugins_root / framework
    target_path = target_dir / filename
    if not contract.is_within_root(target_path, plugins_root):
        raise ReviewError("目标路径逃逸 plugins 目录")
    replaced_existing = False
    if target_path.exists():
        if not allow_replace:
            raise ReviewError(f"目标插件已存在，拒绝覆盖: {target_path}")
        try:
            existing_source = target_path.read_text(encoding="utf-8")
            same_logic = _ast_without_docstrings(existing_source) == _ast_without_docstrings(source)
        except (OSError, SyntaxError) as exc:
            raise ReviewError(f"无法比较已存在插件与新草稿 AST，拒绝覆盖: {exc}") from exc
        if not same_logic:
            raise ReviewError(
                "目标插件已存在且除文档字符串外 AST 不一致（判定逻辑有改动），拒绝覆盖；"
                "请先人工审核并显式删除旧文件或改用新插件名"
            )
        replaced_existing = True
    target_dir.mkdir(parents=True, exist_ok=True)
    try:
        if replaced_existing:
            target_path.write_text(source, encoding="utf-8")
        else:
            with open(target_path, "x", encoding="utf-8") as fh:
                fh.write(source)
    except FileExistsError as exc:
        raise ReviewError(f"目标插件已存在（并发写入），拒绝覆盖: {target_path}") from exc

    cve = str(spec.get("cve", "") or "").strip()
    offline_ids = _offline_cve_ids()
    followups = [
        f"在 plugins/{framework}/__init__.py 的 plugin_list 显式登记该插件类（批准本身不会自动注册加载）",
        "更新插件清单与口径：python scripts/export_plugin_list.py；必要时同步插件数量 SSOT 文档",
        "按仓库流程补充验证证据（tests/acceptance/verification_matrix）并跑全量门禁",
        "在真实/隔离目标上复核 lab_case 真值来源，确认不是仅靶场自洽",
    ]
    if cve and cve.upper() not in ("N/A", "NA", "NONE") and cve.upper() not in offline_ids:
        followups.append(
            f"离线 CVE 库未收录 {cve}：晋升前需补录 data/cve_offline.json 并重建，否则 check_plugin_freshness 会失败"
        )
    real_target_verified = bool(fresh_truth.get("real_target_verified"))
    verification_level = str(fresh_truth.get("verification_level", "none"))
    if replaced_existing:
        followups.append("本次为已存在插件的文档字符串级替换（AST 去 docstring 后一致），判定逻辑未变")
    if real_target_verified:
        followups.append("真实目标双向验证证据已随清单哈希锁定；入库后仍须同步测试与验证矩阵")
    else:
        followups.append("尚未在真实目标上双向验证：当前只有独立来源证据 + 靶场自洽，不能对外声称「真实目标已验证」")

    snapshot = {
        "plugin_sha256": current_hashes["plugin_sha256"],
        "lab_case_sha256": current_hashes["lab_case_sha256"],
        "spec_sha256": current_hashes["spec_sha256"],
    }
    approved = {
        "schema": 1,
        "draft_id": draft_id,
        "status": "approved",
        "reviewer": reviewer,
        "reason": reason,
        "approved_at": datetime.now(timezone.utc).isoformat(),
        "target": str(target_path),
        "target_rel": os.path.relpath(str(target_path), str(dest)).replace("\\", "/"),
        "hashes": snapshot,
        "validation_verdict": validation.get("verdict"),
        "validation_runs": len(runs),
        "docstring_only_replacement": replaced_existing,
        # 两个状态分开记录：靶场自洽 与 真实目标已验证
        "lab_consistent": True,
        "real_target_verified": real_target_verified,
        "verification_level": verification_level,
        "truth_provenance": validation.get("truth_provenance", ""),
        "truth_verification": {
            "lab_consistent": True,
            "real_target_verified": real_target_verified,
            "verification_level": verification_level,
            "independent_evidence": {
                "manifest": fresh_truth.get("manifest", ""),
                "manifest_sha256": fresh_truth.get("manifest_sha256", ""),
                "kinds": fresh_truth.get("kinds", []),
                "independent_source_count": fresh_truth.get("independent_source_count", 0),
                "sources": fresh_truth.get("sources", []),
            },
        },
        "probe_depends_on_lab": bool(lab_dep.get("depends_on_lab")),
        "lab_dependency": lab_dep,
        "followups": followups,
    }
    (draft_dir / "review.json").write_text(json.dumps(approved, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return approved


def reject_draft(
    draft_id: str,
    *,
    reviewer: str,
    reason: str,
    drafts_root: Optional[Path] = None,
) -> Dict[str, Any]:
    draft_dir = _draft_dir(draft_id, drafts_root)
    reviewer = str(reviewer or "").strip()
    reason = str(reason or "").strip()
    if not reviewer or not reason:
        raise ReviewError("reject 需要非空 --reviewer 与 --reason")
    state = {
        "schema": 1,
        "draft_id": draft_id,
        "status": "rejected",
        "reviewer": reviewer,
        "reason": reason,
        "rejected_at": datetime.now(timezone.utc).isoformat(),
    }
    (draft_dir / "review.json").write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return state
