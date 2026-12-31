"""探针是否依赖靶场布置（插件工厂审核闸门专用）。

判定口径（2026-12-31 定稿）
==========================
「探针依赖靶场布置」= 同时满足下面三条才命中（少一条都不命中，避免误伤）：

  1. **端点只由本草稿的 lab_case 建模**：探针请求的端点路径出现在
     lab_case.modes.vuln.routes 里（判 CONFIRMED 的那个模式），
     而对应的框架签名靶场（lab/<框架>.py）**没有**建模它 ——
     即真实目标上未必存在这个端点，探针「只在这个靶场才有意义」；
  2. **该端点确实是探针要打的点**：它出现在探针声明的端点集合里
     （spec.probe 的端点字段，或插件源码里的路径字面量）；
  3. **没有真实目标双向验证证据**：real_target_verified=False ——
     即没有独立证据证明同一探针在真实目标上同样成立。

命中 → 结论只在该靶场的布置下成立（靶场自洽 ≠ 真实目标已验证）：
审核闸门**拒绝批准**，并给出可读提示：必须补真实目标双向抓包证据（real_response）。

不命中（既有判定保持不变，不误伤）：
  · 探针端点是框架签名靶场已建模的公开端点 → 对真实目标同样有意义；
  · 草稿已有真实目标双向验证证据 → 已在真实目标上复现，不算依赖靶场布置；
  · 探针端点无法静态识别（动态拼接 / 未声明）→ 不判定（宁可漏标，不误伤）。

本模块只做**识别与判定**，不改任何判定口径：引擎的判定权不变，
这里只决定「这份草稿的证据够不够支撑入库」。
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent

# 框架签名靶场：这些脚本建模的是**框架公开端点**（真实目标上同样存在）。
# 探针端点若出现在这里，就不是「只有靶场才有」的端点。
FRAMEWORK_LAB_BY_FRAMEWORK = {
    "ruoyi": "lab/server.py",
    "spring": "lab/spring_server.py",
    "jeecgboot": "lab/real-jeecg/server.py",
    "yudao": "lab/real-yudao/server.py",
}

# spec.probe 里可能声明端点的字段
PROBE_ENDPOINT_KEYS = ("endpoint", "endpoint_template", "visible_list_path")


def _looks_like_path(text: str) -> bool:
    """像不像一个端点路径（排除 URL、含空白的自由文本）。"""
    if not isinstance(text, str) or not text.startswith("/") or len(text) < 2:
        return False
    if "://" in text or any(ch.isspace() for ch in text):
        return False
    return True


def _docstring_constants(tree: ast.AST) -> Set[int]:
    """收集文档字符串常量节点的 id（文档字符串里的路径不算探针端点）。"""
    ids: Set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = getattr(node, "body", None)
            if (
                body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                ids.add(id(body[0].value))
    return ids


def _paths_in_source(source: str) -> Set[str]:
    """源码里出现的「像路径的字面量」（跳过文档字符串）。"""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return set()
    skip = _docstring_constants(tree)
    found: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in skip:
            if _looks_like_path(node.value):
                found.add(node.value)
    return found


def _case_paths(lab_case: Any, mode: str) -> Set[str]:
    """lab_case 某个模式建模的路径集合。"""
    if not isinstance(lab_case, dict):
        return set()
    modes = lab_case.get("modes") or {}
    mode_data = modes.get(mode) or {}
    if not isinstance(mode_data, dict):
        return set()
    paths: Set[str] = set()
    for route in mode_data.get("routes") or []:
        if isinstance(route, dict):
            path = str(route.get("path", "") or "")
            if path:
                paths.add(path)
    return paths


def _matches(probe_path: str, other: str) -> bool:
    """端点匹配：精确相等，或带 {占位符} 的模板按静态前缀匹配。"""
    if probe_path == other:
        return True
    for a, b in ((probe_path, other), (other, probe_path)):
        if "{" in a:
            prefix = a.split("{", 1)[0]
            if prefix and b.startswith(prefix):
                return True
    return False


def _framework_lab_paths(framework: str, repo_root: Path) -> Tuple[Set[str], str, bool]:
    """框架签名靶场建模的端点集合。"""
    rel = FRAMEWORK_LAB_BY_FRAMEWORK.get(str(framework or "").strip().lower(), "")
    if not rel:
        return set(), "", False
    path = repo_root / rel
    if not path.is_file():
        return set(), rel, False
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return set(), rel, False
    return _paths_in_source(source), rel, True


def check_probe_lab_dependency(
    *,
    plugin_source: str,
    spec: Dict[str, Any],
    lab_case: Dict[str, Any],
    real_target_verified: bool,
    repo_root: Optional[Path] = None,
) -> Dict[str, Any]:
    """判定草稿探针是否依赖靶场布置（口径见模块 docstring）。"""
    root = Path(repo_root) if repo_root is not None else REPO_ROOT
    spec = spec if isinstance(spec, dict) else {}

    probe_paths: Set[str] = set()
    probe = spec.get("probe")
    if isinstance(probe, dict):
        for key in PROBE_ENDPOINT_KEYS:
            value = probe.get(key)
            if isinstance(value, str) and _looks_like_path(value):
                probe_paths.add(value)
    probe_paths |= _paths_in_source(plugin_source or "")

    framework = str(spec.get("framework", "") or "")
    framework_paths, lab_rel, lab_found = _framework_lab_paths(framework, root)
    vuln_paths = _case_paths(lab_case, "vuln")

    matched: List[str] = sorted(p for p in probe_paths if any(_matches(p, c) for c in vuln_paths))
    lab_only: List[str] = [p for p in matched if not any(_matches(p, f) for f in framework_paths)]
    depends = bool(lab_only) and not real_target_verified

    if not probe_paths:
        verdict = "unknown"
        reason = (
            "探针端点无法静态识别（spec.probe 未声明端点、源码里也没有路径字面量）："
            "不做靶场依赖判定——宁可漏标，不误伤。"
        )
    elif depends:
        verdict = "lab_dependent"
        reason = (
            "探针依赖靶场布置：探针端点 %s 只由本草稿的 lab_case 建模"
            "（框架签名靶场 %s 未建模该端点），且该草稿没有真实目标双向验证证据"
            "——结论只在该靶场的布置下成立，属「靶场自洽」而非「真实目标已验证」。"
            % (
                "、".join(lab_only),
                lab_rel or "（未找到对应框架签名靶场）",
            )
        )
    elif real_target_verified:
        verdict = "independent"
        reason = "该草稿已有真实目标双向验证证据，探针不依赖靶场布置。"
    else:
        verdict = "independent"
        reason = "探针端点属于框架签名靶场已建模的公开端点（或未落在靶场专有端点上），不依赖靶场布置。"

    return {
        "depends_on_lab": depends,
        "verdict": verdict,
        "probe_paths": sorted(probe_paths),
        "lab_case_vuln_paths": sorted(vuln_paths),
        "matched_paths": matched,
        "lab_only_paths": sorted(lab_only),
        "framework": framework,
        "framework_lab": lab_rel,
        "framework_lab_found": lab_found,
        "real_target_verified": bool(real_target_verified),
        "reason": reason,
    }
