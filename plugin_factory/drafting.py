"""草稿生成：结构化 spec / 纯描述 → 隔离目录中的插件草稿 + lab_case 草稿。"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from plugin_factory import ai_assist, contract, sandbox, templates

REPO_ROOT = Path(__file__).resolve().parent.parent
DRAFTS_ROOT = Path(__file__).resolve().parent / "drafts"
_SAFE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_]{0,63}$")


def _safe_id(raw: str) -> str:
    cleaned = re.sub(r"[^a-z0-9_]+", "_", str(raw or "").strip().lower()).strip("_")
    if not cleaned or not _SAFE_ID_RE.match(cleaned):
        raise ValueError(f"非法 draft_id: {raw!r}")
    return cleaned


def _load_input(spec_path: Path) -> Dict[str, Any]:
    text = spec_path.read_text(encoding="utf-8")
    if spec_path.suffix.lower() == ".json":
        data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError("spec 顶层必须是 JSON 对象")
        return data
    return {"__unstructured__": True, "description": text}


def _classify_structured(data: Dict[str, Any]) -> bool:
    return bool(data.get("probe")) and bool(data.get("lab_case")) and bool(data.get("template"))


def _build_from_unstructured(description: str, draft_id: str, use_ai: bool) -> Dict[str, Any]:
    """纯描述输入：AI 可选；无论 AI 成败都经过模板骨架与契约校验。"""
    ai_meta: Dict[str, Any] = {"status": "not_requested", "detail": "未显式传入 --ai，使用确定性模板草稿"}
    needs: List[str] = []
    spec_for_report: Dict[str, Any] = {
        "id": draft_id,
        "unstructured_description": description,
    }
    if use_ai:
        proposed, ai_meta = ai_assist.propose_spec(description)
        if proposed is not None:
            # AI 只填槽位：补默认值并强制走模板，不信任 AI 自行决定模板/真值
            proposed = dict(proposed)
            proposed.setdefault("id", draft_id)
            proposed.setdefault("template", "authz_scope_check")
            proposed["id"] = draft_id
            proposed.setdefault("severity", "medium")
            proposed.setdefault("category", "vuln")
            proposed.setdefault("name", draft_id)
            proposed.setdefault("cve", "N/A")
            proposed.setdefault("framework", "ruoyi")
            proposed.setdefault("description", description[:200])
            proposed.setdefault("fix", "待人工补充修复建议")
            proposed.setdefault("validation", {})
            probe = proposed.get("probe")
            if (
                isinstance(probe, dict)
                and probe.get("endpoint_template")
                and proposed.get("template") == "authz_scope_check"
                and ":" in str((proposed.get("validation") or {}).get("surface_account", ""))
            ):
                proposed["lab_case"] = templates.render_fallback_lab_case(draft_id)
                proposed["lab_case"]["truth_provenance"] = "AI 提案，真值尚未人工确认"
                source = templates.render_authz_plugin(proposed)
                needs = [
                    "人工审核 AI 生成的元信息与探针端点",
                    "人工补全 lab_case vuln/safe 响应与 expected_status（靶场真值不得由 AI 自产自证）",
                    "在真实/隔离目标上复核判定逻辑与误报边界",
                ]
                spec_for_report = proposed
                return {
                    "source": source,
                    "lab_case": proposed["lab_case"],
                    "spec": spec_for_report,
                    "needs_human_completion": needs,
                    "generation": {
                        "mode": "template+ai",
                        "ai_used": True,
                        "ai_status": "used",
                        "ai_detail": ai_meta,
                        "fallback": False,
                        "template_version": "v1",
                    },
                }
            ai_meta = {
                "status": "invalid",
                "reason": "ai_output_not_usable",
                "detail": "AI 输出缺 probe/surface_account，降级模板草稿",
            }
        if ai_meta.get("status") != "used":
            needs = templates.fallback_completion_items(description)
            source = templates.render_fallback_plugin(description, draft_id)
            lab_case = templates.render_fallback_lab_case(draft_id)
            return {
                "source": source,
                "lab_case": lab_case,
                "spec": spec_for_report,
                "needs_human_completion": needs,
                "generation": {
                    "mode": "template_fallback",
                    "ai_used": False,
                    "ai_status": str(ai_meta.get("status", "unavailable")),
                    "ai_detail": ai_meta,
                    "fallback": True,
                    "template_version": "v1",
                },
            }
    needs = templates.fallback_completion_items(description)
    source = templates.render_fallback_plugin(description, draft_id)
    lab_case = templates.render_fallback_lab_case(draft_id)
    return {
        "source": source,
        "lab_case": lab_case,
        "spec": spec_for_report,
        "needs_human_completion": needs,
        "generation": {
            "mode": "template_fallback",
            "ai_used": False,
            "ai_status": str(ai_meta.get("status", "unavailable")),
            "ai_detail": ai_meta,
            "fallback": True,
            "template_version": "v1",
        },
    }


def create_draft(
    spec_path: Path,
    *,
    draft_id: Optional[str] = None,
    force: bool = False,
    use_ai: bool = False,
    drafts_root: Optional[Path] = None,
) -> Dict[str, Any]:
    spec_path = Path(spec_path)
    root = Path(drafts_root) if drafts_root is not None else DRAFTS_ROOT
    data = _load_input(spec_path)

    if _classify_structured(data):
        spec = dict(data)
        spec.setdefault("id", draft_id or spec_path.stem)
        did = _safe_id(draft_id or spec["id"])
        spec["id"] = did
        spec_errors = contract.validate_spec(spec)
        if spec_errors:
            raise ValueError("spec 契约校验失败: " + "; ".join(spec_errors))
        if spec.get("template") != "authz_scope_check":
            raise ValueError(f"暂不支持的模板: {spec.get('template')!r}")
        source = templates.render_authz_plugin(spec)
        lab_case = templates.render_lab_case(spec)
        needs = list(spec.get("needs_human_completion") or [])
        generation = {
            "mode": "template",
            "ai_used": False,
            "ai_status": "not_requested" if not use_ai else "skipped_structured_spec",
            "ai_detail": {"status": "not_requested" if not use_ai else "skipped_structured_spec"},
            "fallback": False,
            "template_version": "v1",
        }
        spec_for_report = spec
    else:
        description = str(
            data.get("description", "") if data.get("__unstructured__") else json.dumps(data, ensure_ascii=False)
        )
        did = _safe_id(draft_id or spec_path.stem)
        built = _build_from_unstructured(description, did, use_ai)
        source = built["source"]
        lab_case = built["lab_case"]
        needs = built["needs_human_completion"]
        generation = built["generation"]
        spec_for_report = built["spec"]
        spec_for_report["id"] = did

    draft_dir = root / did
    if not contract.is_within_root(draft_dir, root):
        raise ValueError("草稿目录逃逸 drafts 根目录")
    if draft_dir.exists() and not force:
        raise FileExistsError(f"草稿已存在: {draft_dir}（使用 --force 覆盖）")
    draft_dir.mkdir(parents=True, exist_ok=True)

    module_filename = ""
    if isinstance(spec_for_report, dict):
        module_filename = str(spec_for_report.get("module_filename", "") or "")
    if not module_filename:
        from lib.plugin_sdk import _to_filename

        module_filename = _to_filename(did) + ".py"
    if (
        "/" in module_filename
        or "\\" in module_filename
        or ".." in module_filename
        or not module_filename.endswith(".py")
    ):
        raise ValueError(f"非法 module_filename: {module_filename!r}")

    plugin_path = draft_dir / "plugin.py"
    lab_case_path = draft_dir / "lab_case.json"
    spec_out_path = draft_dir / "spec.json"
    plugin_path.write_text(source, encoding="utf-8")
    lab_case_path.write_text(json.dumps(lab_case, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    spec_out_path.write_text(json.dumps(spec_for_report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    static = contract.validate_plugin_static(plugin_path)
    ast_violations = sandbox.ast_policy_check(source, str(plugin_path))
    hashes = contract.compute_hashes(draft_dir, ("plugin.py", "lab_case.json", "spec.json"))
    target_info = {}
    if isinstance(spec_for_report, dict):
        class_name = str(spec_for_report.get("class_name") or templates.derive_class_name(did))
        target_info = {
            "framework": str(spec_for_report.get("framework", "ruoyi")),
            "module_filename": module_filename,
            "class_name": class_name,
        }
    report = {
        "schema": 1,
        "draft_id": did,
        "status": "draft",
        "generation": generation,
        "needs_human_completion": needs,
        "contract": static,
        "ast_policy": {"ok": not ast_violations, "violations": ast_violations},
        "files": hashes,
        "target": target_info,
        "lab_case_incomplete": bool(isinstance(lab_case, dict) and lab_case.get("incomplete")),
        "notes": [
            "草稿位于 plugin_factory/drafts/，不进入 plugins/，扫描器不会加载",
            "自动验证只能证明与 lab_case 真值一致；真值本身需人工审核（不得把靶场能报等同于真实可复现）",
        ],
    }
    (draft_dir / "draft_report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    review = {"schema": 1, "draft_id": did, "status": "pending"}
    (draft_dir / "review.json").write_text(json.dumps(review, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    return {
        "draft_id": did,
        "draft_dir": str(draft_dir),
        "plugin": str(plugin_path),
        "lab_case": str(lab_case_path),
        "contract_ok": static["ok"],
        "contract_errors": static["errors"],
        "contract_warnings": static["warnings"],
        "ast_ok": not ast_violations,
        "ast_violations": ast_violations,
        "needs_human_completion": needs,
        "generation": generation,
        "lab_case_incomplete": report["lab_case_incomplete"],
        "hashes": hashes,
    }
