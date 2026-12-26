"""独立真值证据校验（插件工厂审核闸门专用）。

区分两个状态，禁止互相冒充：
  1. 靶场自洽（lab_consistent）：自动验证里草稿插件与 lab_case 真值一致；
  2. 真实目标已验证（real_target_verified）：存在真实目标双向验证抓包证据。

独立证据来源（三者有几项用几项，均需哈希锁定）：
  - fix_diff       上游修复提交的实际补丁 diff；
  - advisory       公开公告 / NVD 描述；
  - real_response  真实目标响应抓包（漏洞版 + 修复版双向）；
  - source_snapshot 真实源码快照（辅助证据，不能单独作为独立证据）。

缺独立证据的草稿：validate 仍可给出「靶场自洽」结论，但 review 闸门必须拒绝批准。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from plugin_factory import contract

TRUTH_ROOT = Path(__file__).resolve().parent / "truth_evidence"
TRUTH_ROOT_REL = "plugin_factory/truth_evidence"
INDEPENDENT_KINDS = ("fix_diff", "advisory", "real_response")
ALLOWED_KINDS = ("fix_diff", "advisory", "real_response", "source_snapshot")


def _invalid(reason: str, *, manifest: str = "") -> Dict[str, Any]:
    return {
        "ok": False,
        "manifest": manifest,
        "manifest_sha256": "",
        "evidence_count": 0,
        "kinds": [],
        "sources": [],
        "independent_source_count": 0,
        "real_target_verified": False,
        "verification_level": "none",
        "reasons": [reason],
    }


def _check_real_response(path: Path) -> List[str]:
    """校验真实响应抓包文件本身声明为已验证且双向成立。"""
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return [f"真实响应抓包无法解析: {exc}"]
    if not isinstance(doc, dict):
        return ["真实响应抓包不是 JSON 对象"]
    problems: List[str] = []
    if doc.get("verified") is not True:
        problems.append("真实响应抓包未标记 verified=true")
    vuln = doc.get("vulnerable") if isinstance(doc.get("vulnerable"), dict) else {}
    fixed = doc.get("fixed") if isinstance(doc.get("fixed"), dict) else {}
    if str(vuln.get("plugin_status", "")) != "CONFIRMED":
        problems.append("真实响应抓包缺少漏洞版 CONFIRMED 结论")
    if str(fixed.get("plugin_status", "")) != "SAFE":
        problems.append("真实响应抓包缺少修复版 SAFE 结论")
    return problems


def verify_manifest(manifest_ref: str, *, repo_root: Optional[Path] = None) -> Dict[str, Any]:
    """校验独立真值证据清单：路径安全、文件存在、哈希一致、来源齐全。"""
    root = Path(repo_root) if repo_root is not None else Path(__file__).resolve().parent.parent
    ref = str(manifest_ref or "").strip().replace("\\", "/")
    if not ref:
        return _invalid("缺少 truth_evidence.manifest（独立真值证据清单）")
    if ref.startswith("/") or ":" in ref or ".." in Path(ref).parts:
        return _invalid(f"truth_evidence.manifest 路径非法（拒绝绝对路径/路径穿越）: {ref!r}", manifest=ref)
    truth_root = (root / TRUTH_ROOT_REL).resolve()
    manifest_path = (root / ref).resolve()
    if not contract.is_within_root(manifest_path, truth_root):
        return _invalid(f"truth_evidence.manifest 不在受控证据目录内: {ref!r}", manifest=ref)
    if not manifest_path.is_file():
        return _invalid(f"缺少独立真值证据清单文件: {ref}", manifest=ref)
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return _invalid(f"独立真值证据清单解析失败: {exc}", manifest=ref)
    if not isinstance(manifest, dict):
        return _invalid("独立真值证据清单顶层必须是 JSON 对象", manifest=ref)
    items = manifest.get("evidence")
    if not isinstance(items, list) or not items:
        return _invalid("独立真值证据清单没有任何证据条目", manifest=ref)

    errors: List[str] = []
    sources: List[Dict[str, str]] = []
    kinds: List[str] = []
    real_target_verified = False
    evidence_dir = manifest_path.parent
    seen_ids = set()
    for idx, item in enumerate(items):
        label = f"evidence[{idx}]"
        if not isinstance(item, dict):
            errors.append(f"{label} 不是对象")
            continue
        item_id = str(item.get("id", "") or "").strip()
        if not item_id:
            errors.append(f"{label} 缺少 id")
        elif item_id in seen_ids:
            errors.append(f"{label} id 重复: {item_id}")
        seen_ids.add(item_id)
        kind = str(item.get("kind", "") or "").strip()
        if kind not in ALLOWED_KINDS:
            errors.append(f"{label} kind 非法: {kind!r}")
        source = str(item.get("source", "") or "").strip()
        if not source:
            errors.append(f"{label} 缺少来源说明 source")
        rel_file = str(item.get("file", "") or "").strip().replace("\\", "/")
        if not rel_file or rel_file.startswith("/") or ":" in rel_file or ".." in Path(rel_file).parts:
            errors.append(f"{label} 证据文件路径非法: {rel_file!r}")
            continue
        file_path = (evidence_dir / rel_file).resolve()
        if not contract.is_within_root(file_path, evidence_dir):
            errors.append(f"{label} 证据文件逃逸清单目录: {rel_file!r}")
            continue
        if not file_path.is_file():
            errors.append(f"{label} 证据文件缺失: {rel_file}")
            continue
        actual = contract.sha256_file(file_path)
        declared = str(item.get("sha256", "") or "").strip().lower()
        if not declared:
            errors.append(f"{label} 缺少 sha256")
        elif declared != actual:
            errors.append(f"{label} 文件哈希不匹配（证据被修改）: {rel_file}")
        if kind == "real_response":
            problems = _check_real_response(file_path)
            if problems:
                errors.extend(f"{label} {'; '.join(problems)}")
            else:
                real_target_verified = True
        kinds.append(kind or "unknown")
        sources.append(
            {
                "id": item_id,
                "kind": kind,
                "source": source,
                "url": str(item.get("url", "") or ""),
                "file": rel_file,
                "sha256": actual,
                "fetched_at": str(item.get("fetched_at", "") or ""),
                "summary": str(item.get("summary", "") or ""),
            }
        )

    independent_count = sum(1 for k in kinds if k in INDEPENDENT_KINDS)
    if independent_count == 0:
        errors.append("缺少独立来源证据（需至少一项 fix_diff / advisory / real_response）")
    if errors:
        result = _invalid("; ".join(errors), manifest=ref)
        result["manifest_sha256"] = contract.sha256_file(manifest_path)
        result["evidence_count"] = len(items)
        result["kinds"] = kinds
        result["sources"] = sources
        result["independent_source_count"] = independent_count
        result["real_target_verified"] = bool(real_target_verified and not errors)
        result["verification_level"] = "invalid"
        return result

    level = "real_target_verified" if real_target_verified else "independent_evidence_only"
    return {
        "ok": True,
        "manifest": ref,
        "manifest_sha256": contract.sha256_file(manifest_path),
        "evidence_count": len(items),
        "kinds": kinds,
        "sources": sources,
        "independent_source_count": independent_count,
        "real_target_verified": bool(real_target_verified),
        "verification_level": level,
        "reasons": [],
    }


def verify_lab_case_evidence(lab_case: Any, *, repo_root: Optional[Path] = None) -> Dict[str, Any]:
    """从 lab_case 的 truth_evidence 引用校验独立证据。"""
    if not isinstance(lab_case, dict):
        return _invalid("lab_case 不是对象")
    ref_obj = lab_case.get("truth_evidence")
    if not isinstance(ref_obj, dict):
        return _invalid("lab_case 缺少 truth_evidence（独立真值证据清单），缺独立证据的草稿不能批准")
    return verify_manifest(str(ref_obj.get("manifest", "") or ""), repo_root=repo_root)
