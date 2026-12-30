"""草稿契约校验（结构化 spec + 仓库插件契约 + 文件哈希）。"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any, Dict, List

SEVERITIES = ("high", "medium", "low")
CATEGORIES = ("vuln", "brute", "recon", "info")
EXPECTED_STATUSES = ("CONFIRMED", "SAFE", "UNKNOWN")
_SUPPORTED_TEMPLATES = ("authz_scope_check", "path_traversal_read", "error_sqli", "template_injection")


def validate_spec(spec: Any) -> List[str]:
    errors: List[str] = []
    if not isinstance(spec, dict):
        return ["spec 顶层必须是 JSON 对象"]
    for key in (
        "id",
        "name",
        "cve",
        "framework",
        "severity",
        "category",
        "description",
        "fix",
        "probe",
        "lab_case",
        "validation",
    ):
        if key not in spec or spec.get(key) in (None, "", {}, []):
            errors.append(f"spec 缺少字段: {key}")
    if errors:
        return errors
    template = str(spec.get("template", "") or "")
    if template not in _SUPPORTED_TEMPLATES:
        errors.append(f"不支持的模板类型: {template!r}（支持 {_SUPPORTED_TEMPLATES}）")
    from core.loader import known_categories

    if spec.get("framework") not in known_categories():
        errors.append(f"framework 不在仓库插件包派生列表: {spec.get('framework')!r}")
    if spec.get("severity") not in SEVERITIES:
        errors.append(f"severity 非法: {spec.get('severity')!r}")
    if spec.get("category") not in CATEGORIES:
        errors.append(f"category 非法: {spec.get('category')!r}")
    module_filename = str(spec.get("module_filename", "") or "")
    if module_filename and (
        not module_filename.endswith(".py")
        or "/" in module_filename
        or "\\" in module_filename
        or ".." in module_filename
    ):
        errors.append(f"module_filename 非法: {module_filename!r}")

    probe = spec.get("probe")
    if isinstance(probe, dict):
        required_probe_keys = {
            "authz_scope_check": ("endpoint_template", "visible_list_path", "form_marker", "denied_marker"),
            "path_traversal_read": ("endpoint", "param_name", "payload", "marker"),
            "error_sqli": ("endpoint", "param_name", "payload", "error_markers"),
            "template_injection": (
                "endpoint",
                "param_name",
                "baseline_value",
                "invalid_value",
                "payload",
                "error_markers",
            ),
        }.get(template, ())
        for key in required_probe_keys:
            value = probe.get(key)
            if key == "error_markers":
                if not isinstance(value, list) or not value or not all(str(x).strip() for x in value):
                    errors.append("probe.error_markers 必须是非空字符串列表")
            elif not str(value or "").strip():
                errors.append(f"probe 缺少字段: {key}")
        if template == "authz_scope_check" and not isinstance(probe.get("target_user_id", 0), int):
            errors.append("probe.target_user_id 必须是整数")
    else:
        errors.append("spec.probe 必须是对象")

    validation = spec.get("validation")
    if isinstance(validation, dict):
        account = str(validation.get("surface_account", "") or "")
        if ":" not in account:
            errors.append("validation.surface_account 需为 user:pass（需登录探针的账号验证依赖）")
    else:
        errors.append("spec.validation 必须是对象")

    lab_case = spec.get("lab_case")
    if isinstance(lab_case, dict):
        if lab_case.get("incomplete"):
            errors.append("lab_case 标记为 incomplete，需人工补全后才能自动验证")
        modes = lab_case.get("modes")
        if not isinstance(modes, dict):
            errors.append("lab_case.modes 缺失")
        else:
            for mode in ("vuln", "safe"):
                mode_data = modes.get(mode)
                if not isinstance(mode_data, dict):
                    errors.append(f"lab_case.modes.{mode} 缺失")
                    continue
                expected = str(mode_data.get("expected_status", "") or "")
                if expected not in EXPECTED_STATUSES:
                    errors.append(f"lab_case.modes.{mode}.expected_status 非法: {expected!r}")
                routes = mode_data.get("routes")
                if not isinstance(routes, list) or not routes:
                    errors.append(f"lab_case.modes.{mode}.routes 不能为空")
                else:
                    for idx, route in enumerate(routes):
                        if not isinstance(route, dict) or not route.get("path") or not route.get("method"):
                            errors.append(f"lab_case.modes.{mode}.routes[{idx}] 缺 path/method")
        if not str(lab_case.get("truth_provenance", "") or "").strip():
            errors.append("lab_case.truth_provenance 不能为空（真值必须可追溯）")
        truth_evidence = lab_case.get("truth_evidence")
        if truth_evidence is not None:
            if not isinstance(truth_evidence, dict):
                errors.append("lab_case.truth_evidence 必须是对象（含 manifest 路径）")
            elif not str(truth_evidence.get("manifest", "") or "").strip():
                errors.append("lab_case.truth_evidence.manifest 不能为空")
    else:
        errors.append("spec.lab_case 必须是对象")
    return errors


def validate_plugin_static(plugin_path: Path) -> Dict[str, Any]:
    from lib.plugin_sdk import check_plugin

    ok, errors, warnings = check_plugin(str(plugin_path))
    return {"ok": ok, "errors": list(errors), "warnings": list(warnings)}


def sha256_file(path: Path) -> str:
    """哈希文本文件时归一化 CRLF→LF，避免 Windows 工作树与 git blob（LF）哈希漂移。"""
    data = Path(path).read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def compute_hashes(draft_dir: Path, filenames) -> Dict[str, str]:
    hashes: Dict[str, str] = {}
    for name in filenames:
        path = draft_dir / name
        if path.is_file():
            hashes[name] = sha256_file(path)
    return hashes


def is_within_root(path: Path, root: Path) -> bool:
    try:
        real_root = os.path.realpath(str(root))
        real_path = os.path.realpath(str(path))
        return os.path.commonpath([real_root, real_path]) == real_root
    except (OSError, ValueError):
        return False
