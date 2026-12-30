"""晋升演练：在仓库临时副本里完整走通插件入库链路。

流程（全部只在副本里执行，真实仓库 plugins/ 与草稿 review.json 不变）：
  1. 复制当前工作树到 gitignored 临时副本并建立本地 git 基线提交；
  2. 走审核闸门 CLI 批准草稿（校验独立真值与真实目标证据、确认、哈希等）；
  3. 注册 plugins/<framework>/__init__.py 的 plugin_list；
  4. 补录离线 CVE 库（data/component_cve_map.json + build_offline_cve.py --merge）；
  5. 更新插件清单（export_plugin_list.py）、SSOT 计数、测试断言与验证矩阵；
  6. 提交副本并跑全量门禁（静态门禁 + 全量 pytest/覆盖率 + 桌面端 lint/test/build）。
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DRAFT_ID = "cve_2025_46175"
_CVE_RE = re.compile(r"^(?:CVE|CNVD|CNNVD|QVD|XVE)-\d{4}-\d{4,}$", re.IGNORECASE)


def _load_plan(draft_id: str) -> Dict[str, Any]:
    """从草稿 spec（优先 draft 目录）读取晋升所需元数据，支持任意模板草稿。"""
    draft_dir = REPO_ROOT / "plugin_factory" / "drafts" / str(draft_id)
    spec_path = draft_dir / "spec.json"
    if not spec_path.is_file():
        spec_path = REPO_ROOT / "plugin_factory" / "specs" / f"{draft_id}.json"
    if not spec_path.is_file():
        raise RuntimeError(f"找不到草稿 spec: {draft_id}")
    spec = json.loads(_read_text(spec_path))
    filename = str(spec.get("module_filename") or f"{draft_id}.py").strip()
    class_name = str(spec.get("class_name") or "").strip()
    framework = str(spec.get("framework") or "ruoyi").strip()
    if not class_name:
        raise RuntimeError(f"草稿 spec 缺少 class_name: {spec_path}")
    cve = str(spec.get("cve") or "").strip()
    return {
        "draft_id": str(draft_id),
        "template": str(spec.get("template") or "authz_scope_check"),
        "framework": framework,
        "filename": filename,
        "stem": Path(filename).stem,
        "class_name": class_name,
        "name": str(spec.get("name") or draft_id),
        "cve": cve,
        "cve_published": str(spec.get("cve_published") or ""),
        "severity": str(spec.get("severity") or "medium"),
        "source": str(spec.get("source") or "NVD"),
        "affected_versions": str(spec.get("affected_versions") or ""),
        "cvss_vector": str(spec.get("cvss_vector") or ""),
        "fix": str(spec.get("fix") or ""),
        "description": str(spec.get("description") or ""),
    }


def _is_real_cve(cve: str) -> bool:
    return bool(_CVE_RE.match(str(cve or "").strip()))


def _offline_cvss(plan: Dict[str, Any]) -> float:
    """离线条目 CVSS 数值：优先按 CVSS 3.1 向量计算，否则按 severity 映射演练值。"""
    try:
        from plugins.base import cvss_score

        score = float(cvss_score(plan.get("cvss_vector", "")))
    except Exception:
        score = 0.0
    if score > 0:
        return score
    return {"low": 2.1, "medium": 5.3, "high": 7.5, "critical": 9.8}.get(str(plan.get("severity", "")).lower(), 5.0)


def _newline_of(text: str) -> str:
    return "\r\n" if "\r\n" in text else "\n"


def _read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)


def _edit_text(path: Path, old: str, new: str, *, count: int = 1) -> None:
    text = _read_text(path)
    if old not in text:
        raise RuntimeError(f"副本晋升步骤找不到替换锚点: {path}: {old[:80]!r}")
    _write_text(path, text.replace(old, new, count))


def _copy_repo(dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    top_ignore = {
        ".git",
        ".venv",
        "venv",
        "env",
        ".pytest_cache",
        ".ruff_cache",
        ".benchmarks",
        "reports",
        "dist",
        "build",
        "site",
        "artifacts",
        ".ci_tmp",
        ".mimosa",
        ".ruoyi-scan",
        ".worktrees",
        "coverage.xml",
        ".coverage",
        "__pycache__",
    }
    nested_ignore = {
        "lab/version_matrix",
        "desktop/dist",
        "desktop/src-tauri/target",
        "desktop/engine/build",
        "desktop/engine/dist",
        "desktop/engine/.venv-build",
        "desktop/artifacts",
        "tools/cli_build/build",
        "tools/cli_build/dist",
        "tools/cli_build/.venv-build",
        "plugin_factory/staging",
    }

    def ignore(src: str, names: List[str]) -> set:
        rel_dir = os.path.relpath(src, str(REPO_ROOT)).replace("\\", "/")
        skipped = set()
        for name in names:
            rel = name if rel_dir == "." else f"{rel_dir}/{name}"
            if name == "deepseek_API.txt" or name in top_ignore or name == "node_modules":
                skipped.add(name)
                continue
            if name == "__pycache__" or name.endswith((".pyc", ".pyo")):
                skipped.add(name)
                continue
            if rel in nested_ignore or any(rel.startswith(item + "/") for item in nested_ignore):
                skipped.add(name)
                continue
        return skipped

    shutil.copytree(REPO_ROOT, dest, ignore=ignore)


def _run(
    name: str,
    cmd: List[str],
    *,
    cwd: Path,
    log_dir: Path,
    env: Optional[Dict[str, str]] = None,
    timeout: int = 1800,
) -> Dict[str, Any]:
    started = time.monotonic()
    merged_env = os.environ.copy()
    merged_env.setdefault("PYTHONIOENCODING", "utf-8")
    merged_env.setdefault("PYTHONUTF8", "1")
    if env:
        merged_env.update(env)
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            env=merged_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        exit_code = proc.returncode
        stdout = proc.stdout or ""
        stderr = proc.stderr or ""
    except subprocess.TimeoutExpired as exc:
        exit_code = 124
        stdout = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
        stderr = f"TIMEOUT after {timeout}s\n" + ((exc.stderr or "") if isinstance(exc.stderr, str) else "")
    duration = round(time.monotonic() - started, 2)
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / f"{name}.log"
    log_path.write_text(
        f"$ {' '.join(cmd)}\nexit={exit_code}\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}\n",
        encoding="utf-8",
    )
    return {
        "name": name,
        "cmd": cmd,
        "exit": exit_code,
        "duration_s": duration,
        "stdout_tail": stdout[-1800:],
        "stderr_tail": stderr[-1200:],
        "log": str(log_path),
    }


def _git(copy_root: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args],
        cwd=str(copy_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def _init_git_copy(copy_root: Path) -> Dict[str, Any]:
    _git(copy_root, "init", "-q")
    _git(copy_root, "config", "user.email", "rehearsal@local")
    _git(copy_root, "config", "user.name", "promotion-rehearsal")
    _git(copy_root, "add", "-A")
    add = _git(copy_root, "commit", "-q", "-m", "rehearsal: baseline copy")
    head = _git(copy_root, "rev-parse", "--short", "HEAD")
    return {"commit_exit": add.returncode, "head": head.stdout.strip(), "stderr": add.stderr.strip()[-500:]}


def _register_plugin_list(copy_root: Path, plan: Dict[str, Any]) -> None:
    path = copy_root / "plugins" / plan["framework"] / "__init__.py"
    text = _read_text(path)
    nl = _newline_of(text)
    module = f"plugins.{plan['framework']}.{plan['stem']}"
    import_line = f"from {module} import {plan['class_name']}"
    if import_line not in text:
        lines = text.splitlines()
        import_indices = [i for i, line in enumerate(lines) if line.startswith("from plugins.")]
        insert_at = None
        for idx in import_indices:
            if lines[idx] > import_line:
                insert_at = idx
                break
        if insert_at is None:
            insert_at = (import_indices[-1] + 1) if import_indices else 0
        lines.insert(insert_at, import_line)
        had_trailing = text.endswith(("\n", "\r"))
        _write_text(path, nl.join(lines) + (nl if had_trailing else ""))
    text = _read_text(path)
    anchor = f"    {plan['class_name']},"
    if anchor not in text:
        entry = (
            f"    {plan['class_name']},  # {plan['cve']} {plan['name']}"
            f"（{plan['severity']}，影响 {plan['affected_versions']}）"
        )
        lines = text.splitlines()
        start = next(i for i, line in enumerate(lines) if line.strip().startswith("plugin_list = ["))
        end = next(i for i in range(start + 1, len(lines)) if lines[i].strip() == "]")
        lines.insert(end, entry)
        had_trailing = text.endswith(("\n", "\r"))
        _write_text(path, nl.join(lines) + (nl if had_trailing else ""))


def _add_offline_cve(copy_root: Path, py: str, log_dir: Path, plan: Dict[str, Any]) -> List[Dict[str, Any]]:
    cve = str(plan.get("cve") or "").strip()
    if not _is_real_cve(cve):
        return []
    map_path = copy_root / "data" / "component_cve_map.json"
    doc = json.loads(_read_text(map_path))
    pkg_entries = doc.get(plan["framework"])
    if not isinstance(pkg_entries, list):
        pkg_entries = []
        doc[plan["framework"]] = pkg_entries
    if not any(str(item.get("cve", "")).upper() == cve.upper() for item in pkg_entries if isinstance(item, dict)):
        new_entry = {
            "range": plan.get("affected_versions") or "*",
            "cve": cve,
            "fix": plan.get("fix") or "",
            "cvss": _offline_cvss(plan),
            "published": plan.get("cve_published") or "",
            "source": plan.get("source") or "NVD",
            "note": (plan.get("description") or plan.get("name") or "")[:240],
        }
        # 同一版本区间先插在同组件末尾之前（兜底提示项 range='*' 保持在最后）
        insert_at = len(pkg_entries)
        for idx, item in enumerate(pkg_entries):
            if isinstance(item, dict) and item.get("range") == "*":
                insert_at = idx
                break
        pkg_entries.insert(insert_at, new_entry)
        _write_text(map_path, json.dumps(doc, ensure_ascii=False, indent=2) + "\n")
    build_step = _run(
        "build_offline_cve",
        [py, "scripts/build_offline_cve.py", "--merge"],
        cwd=copy_root,
        log_dir=log_dir,
    )
    offline_doc = json.loads(_read_text(copy_root / "data" / "cve_offline.json"))
    ids = {str(e.get("id", "")).upper() for e in offline_doc.get("entries", []) if isinstance(e, dict)}
    if cve.upper() not in ids:
        raise RuntimeError(f"build_offline_cve.py 后离线库仍缺 {cve}")
    return [build_step]


_TOTAL_PATTERNS = [
    re.compile(r"(\d+)\s*个\s*(?:检测\s*)?POC\s*插件"),
    re.compile(r"(\d+)\s*个\s*(?:检测\s*)?插件(?!文件)"),
    re.compile(r"(\d+)\s*检测插件"),
    re.compile(r"共\s*(\d+)\s*个插件(?!文件)"),
    re.compile(r"(\d+)\s*POCs?\b", re.IGNORECASE),
    re.compile(r"(\d+)\s*(?:POC\s*)?plugins?\b", re.IGNORECASE),
    re.compile(r"检测插件数\s*\|\s*(\d+)"),
]


def _sub_count_token(line: str, old: str, new: str) -> str:
    for pattern in _TOTAL_PATTERNS:
        parts: List[str] = []
        last = 0
        changed = False
        for match in pattern.finditer(line):
            if match.group(1) == old:
                parts.append(line[last : match.start(1)])
                parts.append(new)
                last = match.end(1)
                changed = True
        if changed:
            parts.append(line[last:])
            line = "".join(parts)
    return line


def _ssot_doc_files(copy_root: Path) -> List[Path]:
    files = [
        copy_root / name
        for name in ("README.md", "README_EN.md", "ROADMAP.md", "pyproject.toml", "desktop/src/data/mock.ts")
    ]
    for name in ("index", "community", "usage", "plugin_dev", "desktop", "api", "quickstart", "devsecops"):
        files.append(copy_root / "docs" / f"{name}.md")
    files.extend(sorted((copy_root / "docs" / "wiki").glob("*.md")))
    files.extend(p for p in sorted((copy_root / "docs" / "promo").glob("*.txt")) if p.name != "ruoyi-scan-plugins.txt")
    return [p for p in files if p.is_file()]


def _bump_ssot(
    copy_root: Path,
    old_total: int,
    new_total: int,
    old_ruoyi: int,
    new_ruoyi: int,
) -> None:
    old_total_s, new_total_s = str(old_total), str(new_total)
    for path in _ssot_doc_files(copy_root):
        text = _read_text(path)
        lines = text.splitlines(keepends=True)
        new_lines = []
        for line in lines:
            new_line = _sub_count_token(line, old_total_s, new_total_s)
            if old_ruoyi != new_ruoyi:
                for prefix in ("若依", "ruoyi", "RuoYi"):
                    new_line = new_line.replace(f"{prefix} {old_ruoyi}", f"{prefix} {new_ruoyi}")
            new_lines.append(new_line)
        new_text = "".join(new_lines)
        if new_text != text:
            _write_text(path, new_text)
    ssot_script = copy_root / "scripts" / "check_plugin_count_ssot.py"
    text = _read_text(ssot_script)
    text = text.replace(
        f"当前为 {old_total}：ruoyi {old_ruoyi}",
        f"当前为 {new_total}：ruoyi {new_ruoyi}",
    )
    _write_text(ssot_script, text)


def _update_test_counts(copy_root: Path) -> None:
    """新晋升一个影响各版本的通用若依插件时，同步测试中的插件数量断言。"""

    def bump(pattern: str, path: Path, label: str) -> None:
        text = _read_text(path)

        def repl(match: "re.Match[str]") -> str:
            old = int(match.group(1))
            return match.group(0).replace(str(old), str(old + 1))

        new_text, count = re.subn(pattern, repl, text)
        if count != 1:
            raise RuntimeError(f"副本晋升更新测试断言找不到唯一锚点: {label} (count={count})")
        _write_text(path, new_text)

    vm = copy_root / "tests" / "test_version_matrix.py"
    text = _read_text(vm)
    new_text, count = re.subn(
        r'assert len\(plugins\) == (\d+), f"应有 \1 个若依插件（(\d+) 基础 \+ F6 Plus 专属 2）',
        lambda m: (
            f"assert len(plugins) == {int(m.group(1)) + 1}, "
            f'f"应有 {int(m.group(1)) + 1} 个若依插件（{int(m.group(2)) + 1} 基础 + F6 Plus 专属 2）'
        ),
        text,
    )
    if count != 1:
        raise RuntimeError(f"副本晋升更新测试断言找不到唯一锚点: 若依插件总数 (count={count})")
    _write_text(vm, new_text)
    bump(
        r'assert len\(plugins\) == (\d+), f"v4\.5 通用扫描应 \1 个插件（Plus 专属不执行）',
        vm,
        "v4.5 通用扫描",
    )
    bump(
        r'assert len\(plugins\) == (\d+), f"通用 ruoyi 应 \1 个插件（F6 Plus 专属 2 个仅 plus 变体执行）',
        copy_root / "tests" / "test_fingerprint.py",
        "通用 ruoyi 插件数",
    )
    rv = copy_root / "tests" / "test_ruoyi_versions.py"
    bump(r'self\.assertEqual\(len\(plugins\), (\d+), f"4\.2\.0 应跑全部 \1 个 POC', rv, "4.2.0")
    bump(r'self\.assertEqual\(len\(plugins\), (\d+), f"4\.7\.8 应过滤掉 1 个已修 POC，剩 \1 个', rv, "4.7.8")
    bump(r'self\.assertEqual\(len\(plugins\), (\d+), f"4\.6\.0 应跑全部 \1 个 POC', rv, "4.6.0")
    bump(r'self\.assertEqual\(len\(plugins\), (\d+), f"版本未识别应跑全部 \1 个 POC', rv, "版本未识别")


def _update_acceptance_baseline(copy_root: Path, plugin_name: str) -> None:
    """晋升后插件必须在验收基线登记，否则 test_baseline_covers_all_applicable_ruoyi_plugins 会失败。

    未在 signature lab 建模（需要登录态的越权插件在签名靶场无对应路由）时登记进
    allowed_confirmed，而不是 expected_confirmed（避免 nightly 漏报门禁误伤）。
    """
    path = copy_root / "data" / "acceptance_baseline.json"
    doc = json.loads(_read_text(path))
    targets = doc.get("targets") or []
    changed = False
    for target in targets:
        if (
            isinstance(target, dict)
            and target.get("mode") == "vuln"
            and str(target.get("name", "")).startswith("lab-ruoyi")
        ):
            allowed = target.setdefault("allowed_confirmed", [])
            expected_names = target.setdefault("expected_confirmed", [])
            if plugin_name not in allowed and plugin_name not in expected_names:
                allowed.append(plugin_name)
                changed = True
            break
    if changed:
        _write_text(path, json.dumps(doc, ensure_ascii=False, indent=2) + "\n")


def _add_promotion_test(copy_root: Path, plan: Dict[str, Any]) -> None:
    path = copy_root / "tests" / f"test_{plan['stem']}_plugin.py"
    module = f"plugins.{plan['framework']}.{plan['stem']}"

    def q(value: Any) -> str:
        return json.dumps(str(value), ensure_ascii=False)

    cve_line = f"    assert inst.cve == {q(plan['cve'])}\n" if plan.get("cve") else ""
    body = f'''"""晋升演练：{plan["cve"] or plan["name"]} 插件契约（仅在晋升副本中存在）。"""

from {module} import {plan["class_name"]}


def test_{plan["stem"]}_metadata():
    inst = {plan["class_name"]}()
{cve_line}    assert inst.severity == {q(plan["severity"])}
    assert inst.affected_versions == {q(plan["affected_versions"])}
'''
    _write_text(path, body)


def _update_verification_matrix(copy_root: Path, py: str, log_dir: Path, plan: Dict[str, Any]) -> List[Dict[str, Any]]:
    script = copy_root / "scripts" / "verification_matrix.py"
    text = _read_text(script)
    nl = _newline_of(text)
    anchor = f"_L3_PLUGINS = {{{nl}"
    rel = f"plugins/{plan['framework']}/{plan['filename']}"
    new_line = f'    "{rel}",{nl}'
    if f'"{rel}"' not in text:
        _edit_text(script, anchor, anchor + new_line)
    proc = subprocess.run(
        [py, "scripts/verification_matrix.py"],
        cwd=str(copy_root),
        capture_output=True,
        check=False,
        timeout=120,
    )
    log_dir.mkdir(parents=True, exist_ok=True)
    (log_dir / "verification_matrix_generate.log").write_text(
        f"exit={proc.returncode}\nstderr={proc.stderr.decode('utf-8', 'replace')[-1000:]}", encoding="utf-8"
    )
    if proc.returncode != 0:
        raise RuntimeError("生成验证矩阵失败: " + proc.stderr.decode("utf-8", "replace")[-500:])
    (copy_root / "docs" / "verification-matrix.md").write_bytes(proc.stdout)
    return [{"name": "regenerate_verification_matrix", "exit": proc.returncode}]


def _desktop_node_modules(copy_root: Path, source_node_modules: Optional[Path]) -> Dict[str, Any]:
    dst = copy_root / "desktop" / "node_modules"
    if dst.exists():
        return {"status": "already_present"}
    if source_node_modules is None or not source_node_modules.is_dir():
        return {"status": "missing_source", "path": str(dst)}
    dst.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(dst), str(source_node_modules)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return {
        "status": "junction" if proc.returncode == 0 else "failed",
        "stdout": proc.stdout[-300:],
        "stderr": proc.stderr[-300:],
    }


def _matrix_docs_match(copy_root: Path, py: str) -> Dict[str, Any]:
    proc = subprocess.run(
        [py, "scripts/verification_matrix.py"],
        cwd=str(copy_root),
        capture_output=True,
        check=False,
        timeout=120,
    )
    current = (copy_root / "docs" / "verification-matrix.md").read_bytes()
    expected = proc.stdout

    def normalize(data: bytes) -> bytes:
        return data.replace(b"\r\n", b"\n").lstrip(b"\xef\xbb\xbf")

    ok = proc.returncode == 0 and normalize(current) == normalize(expected)
    return {
        "name": "verification_matrix_docs_consistent",
        "exit": 0 if ok else 1,
        "stdout_tail": "docs 与脚本输出一致" if ok else "不一致",
    }


def _plugin_counts(py: str, copy_root: Path) -> Dict[str, Any]:
    code = (
        "import json; from collections import Counter; from scripts.export_plugin_list import collect; "
        "ps = collect(); print(json.dumps({'total': len(ps), 'counts': dict(Counter(p['package'] for p in ps))}))"
    )
    env = os.environ.copy()
    env.setdefault("PYTHONIOENCODING", "utf-8")
    env.setdefault("PYTHONUTF8", "1")
    env["PYTHONPATH"] = str(copy_root)
    proc = subprocess.run(
        [py, "-c", code],
        cwd=str(copy_root),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError("统计副本插件数量失败: " + (proc.stderr or proc.stdout or "")[-500:])
    return json.loads(proc.stdout.strip().splitlines()[-1])


def rehearse_promotion(
    *,
    dest_root: Optional[Path] = None,
    draft_id: str = DEFAULT_DRAFT_ID,
    python_exe: Optional[str] = None,
) -> Dict[str, Any]:
    py = python_exe or sys.executable
    plan = _load_plan(draft_id)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base_dir = dest_root if dest_root is not None else REPO_ROOT / "lab" / "version_matrix" / "out"
    copy_root = Path(base_dir) / f"promotion_rehearsal_{stamp}"
    log_dir = copy_root / "promotion_gate_logs"
    started = datetime.now(timezone.utc).isoformat()
    steps: List[Dict[str, Any]] = []
    gates: List[Dict[str, Any]] = []

    _copy_repo(copy_root)
    git_info = _init_git_copy(copy_root)
    steps.append({"name": "copy_repo_and_git_init", "ok": git_info["commit_exit"] == 0, **git_info})
    before_counts = _plugin_counts(py, copy_root)
    before_total = int(before_counts.get("total", 0))
    before_pkg = dict(before_counts.get("counts") or {})
    after_total = before_total + 1
    after_pkg = dict(before_pkg)
    after_pkg[plan["framework"]] = int(after_pkg.get(plan["framework"], 0)) + 1

    # 1) 审核闸门批准（只在副本中执行）
    approve = _run(
        "approve_via_review_gate",
        [
            py,
            "scripts/plugin_factory.py",
            "review",
            draft_id,
            "--approve",
            "--reviewer",
            "rehearsal-reviewer",
            "--reason",
            f"晋升演练：{plan['template']} 草稿独立真值证据齐全 + 真实双向复核通过（{plan['cve'] or plan['name']}）",
            "--confirm",
            "--dest-root",
            str(copy_root),
        ],
        cwd=copy_root,
        log_dir=log_dir,
    )
    approved_doc: Dict[str, Any] = {}
    try:
        approved_doc = json.loads(approve["stdout_tail"] if approve["stdout_tail"].strip().startswith("{") else "{}")
    except ValueError:
        approved_doc = {}
    if not approved_doc:
        log_text = Path(approve["log"]).read_text(encoding="utf-8")
        out_part = log_text.split("--- stdout ---", 1)[-1].split("--- stderr ---", 1)[0].strip()
        try:
            approved_doc = json.loads(out_part)
        except ValueError:
            approved_doc = {}
    target_rel = approved_doc.get("target_rel", "")
    steps.append(
        {
            "name": "approve_via_review_gate",
            "ok": approve["exit"] == 0
            and approved_doc.get("status") == "approved"
            and bool(target_rel)
            and (copy_root / target_rel).is_file(),
            "exit": approve["exit"],
            "status": approved_doc.get("status"),
            "target_rel": target_rel,
            "lab_consistent": approved_doc.get("lab_consistent"),
            "real_target_verified": approved_doc.get("real_target_verified"),
            "verification_level": approved_doc.get("verification_level"),
            "followups": approved_doc.get("followups", []),
        }
    )

    # 2) 注册 plugin_list
    _register_plugin_list(copy_root, plan)
    init_text = _read_text(copy_root / "plugins" / plan["framework"] / "__init__.py")
    steps.append(
        {
            "name": "register_plugin_list",
            "ok": plan["class_name"] in init_text and f"plugins.{plan['framework']}.{plan['stem']}" in init_text,
        }
    )

    # 3) 补录离线 CVE 库
    offline_steps = _add_offline_cve(copy_root, py, log_dir, plan)
    offline_doc = json.loads(_read_text(copy_root / "data" / "cve_offline.json"))
    entry = (
        next(
            (
                e
                for e in offline_doc.get("entries", [])
                if isinstance(e, dict) and str(e.get("id", "")).upper() == plan["cve"].upper()
            ),
            None,
        )
        if _is_real_cve(plan["cve"])
        else None
    )
    steps.append(
        {
            "name": "add_offline_cve",
            "ok": (offline_steps[0]["exit"] == 0 and entry is not None) if offline_steps else True,
            "entry": entry,
            "build_exit": offline_steps[0]["exit"] if offline_steps else 0,
        }
    )

    # 4) 更新插件清单
    export_step = _run("export_plugin_list", [py, "scripts/export_plugin_list.py"], cwd=copy_root, log_dir=log_dir)
    plugin_list_text = _read_text(copy_root / "docs" / "promo" / "ruoyi-scan-plugins.txt")
    list_token = plan["cve"] if _is_real_cve(plan["cve"]) else plan["name"]
    steps.append(
        {
            "name": "export_plugin_list",
            "ok": export_step["exit"] == 0
            and list_token in plugin_list_text
            and f"{after_total} 个" in plugin_list_text,
            "exit": export_step["exit"],
            "stdout_tail": export_step["stdout_tail"][-300:],
        }
    )

    # 5) 更新 SSOT 计数、测试断言、验证矩阵与晋升测试
    _bump_ssot(
        copy_root,
        before_total,
        after_total,
        int(before_pkg.get("ruoyi", 0)),
        int(after_pkg.get("ruoyi", 0)),
    )
    _update_test_counts(copy_root)
    _update_acceptance_baseline(copy_root, plan["name"])
    _add_promotion_test(copy_root, plan)
    matrix_steps = _update_verification_matrix(copy_root, py, log_dir, plan)
    matrix_text = _read_text(copy_root / "docs" / "verification-matrix.md")
    steps.append(
        {
            "name": "update_docs_ssot_matrix",
            "ok": plan["filename"] in matrix_text and str(after_total) in _read_text(copy_root / "README.md"),
            "matrix_exit": matrix_steps[0]["exit"],
        }
    )

    # 6) 副本内提交晋升改动
    _git(copy_root, "add", "-A")
    commit = _git(
        copy_root,
        "commit",
        "-q",
        "-m",
        f"feat(rehearsal): promote {plan['cve'] or plan['name']} via review gate",
    )
    promotion_head = _git(copy_root, "rev-parse", "--short", "HEAD").stdout.strip()
    steps.append(
        {
            "name": "commit_promotion_changes",
            "ok": commit.returncode == 0,
            "head": promotion_head,
            "stderr": commit.stderr.strip()[-500:],
        }
    )

    # 7) 全量门禁
    static_common_env = {"PYTHONPATH": str(copy_root)}
    gates.append(
        _run(
            "check_toolchain_pins",
            [py, "scripts/check_toolchain_pins.py"],
            cwd=copy_root,
            log_dir=log_dir,
            env=static_common_env,
        )
    )
    lint_targets = [
        "common/",
        "core/",
        "lib/",
        "api/",
        "plugins/",
        "chains/",
        "cli/",
        "tests/",
        "scripts/",
        "plugin_factory/",
        "main.py",
    ]
    gates.append(
        _run(
            "ruff_check",
            [py, "-m", "ruff", "check", *lint_targets],
            cwd=copy_root,
            log_dir=log_dir,
            env=static_common_env,
        )
    )
    gates.append(
        _run(
            "ruff_format_check",
            [py, "-m", "ruff", "format", "--check", *lint_targets],
            cwd=copy_root,
            log_dir=log_dir,
            env=static_common_env,
        )
    )
    gates.append(
        _run(
            "mypy_common",
            [py, "-m", "mypy", "common/", "--strict", "--ignore-missing-imports", "--no-warn-unused-ignores"],
            cwd=copy_root,
            log_dir=log_dir,
            env=static_common_env,
        )
    )
    gates.append(
        _run(
            "mypy_core",
            [py, "-m", "mypy", "core/", "--strict", "--ignore-missing-imports", "--no-warn-unused-ignores"],
            cwd=copy_root,
            log_dir=log_dir,
            env=static_common_env,
        )
    )
    gates.append(
        _run(
            "mypy_lib_strict", [py, "scripts/run_mypy_strict.py"], cwd=copy_root, log_dir=log_dir, env=static_common_env
        )
    )
    gates.append(
        _run(
            "verification_matrix_check",
            [py, "scripts/verification_matrix.py", "--check", "--max-none", "0"],
            cwd=copy_root,
            log_dir=log_dir,
            env=static_common_env,
        )
    )
    gates.append(_matrix_docs_match(copy_root, py))
    gates.append(
        _run(
            "export_plugin_list_check",
            [py, "scripts/export_plugin_list.py", "--check"],
            cwd=copy_root,
            log_dir=log_dir,
            env=static_common_env,
        )
    )
    gates.append(
        _run(
            "check_framework_registration",
            [py, "scripts/check_framework_registration.py"],
            cwd=copy_root,
            log_dir=log_dir,
            env=static_common_env,
        )
    )
    gates.append(
        _run(
            "check_plugin_count_ssot",
            [py, "scripts/check_plugin_count_ssot.py"],
            cwd=copy_root,
            log_dir=log_dir,
            env=static_common_env,
        )
    )
    gates.append(
        _run(
            "export_capability_levels_check",
            [py, "scripts/export_capability_levels.py", "--check"],
            cwd=copy_root,
            log_dir=log_dir,
            env=static_common_env,
        )
    )
    gates.append(
        _run("check_version", [py, "scripts/check_version.py"], cwd=copy_root, log_dir=log_dir, env=static_common_env)
    )
    gates.append(
        _run("check_deps", [py, "scripts/check_deps.py"], cwd=copy_root, log_dir=log_dir, env=static_common_env)
    )
    gates.append(
        _run(
            "check_plugin_freshness",
            [py, "scripts/check_plugin_freshness.py"],
            cwd=copy_root,
            log_dir=log_dir,
            env=static_common_env,
        )
    )
    gates.append(
        _run(
            "check_ai_contract",
            [py, "scripts/check_ai_contract.py", "--check"],
            cwd=copy_root,
            log_dir=log_dir,
            env=static_common_env,
            timeout=900,
        )
    )
    gates.append(
        _run(
            "eval_ai_triage_mock",
            [py, "scripts/eval_ai.py", "--suite", "triage", "--mock", "--check"],
            cwd=copy_root,
            log_dir=log_dir,
            env=static_common_env,
        )
    )
    gates.append(
        _run(
            "eval_ai_report_mock",
            [py, "scripts/eval_ai.py", "--suite", "report", "--mock", "--check"],
            cwd=copy_root,
            log_dir=log_dir,
            env=static_common_env,
        )
    )

    pytest_env = {"PYTHONPATH": str(copy_root), "RUOYI_SCAN_TEST_STRICT_NETWORK": "1"}
    pytest_step = _run(
        "pytest_full_with_coverage",
        [
            py,
            "-m",
            "pytest",
            "-q",
            "--timeout-method=thread",
            "--timeout=120",
            "--cov=core",
            "--cov=common",
            "--cov=lib",
            "--cov=api",
            "--cov=plugins",
            "--cov=chains",
            "--cov-report=xml:coverage.xml",
            "--cov-report=term-missing",
        ],
        cwd=copy_root,
        log_dir=log_dir,
        env=pytest_env,
        timeout=2400,
    )
    gates.append(pytest_step)
    for ratio_name, include, threshold in (
        ("cov_core", "*/core/*", "78"),
        ("cov_common", "*/common/*", "84"),
        ("cov_lib", "*/lib/*", "72"),
        ("cov_api", "*/api/*", "85"),
        ("cov_plugins", "*/plugins/*", "75"),
        ("cov_chains", "*/chains/*", "90"),
    ):
        gates.append(
            _run(
                f"coverage_ratchet_{ratio_name}",
                [py, "-m", "coverage", "report", f"--include={include}", f"--fail-under={threshold}"],
                cwd=copy_root,
                log_dir=log_dir,
                env=static_common_env,
            )
        )
    gates.append(
        _run(
            "regression_ruoyi",
            [py, "tests/regression_ruoyi.py"],
            cwd=copy_root,
            log_dir=log_dir,
            env=static_common_env,
            timeout=900,
        )
    )
    gates.append(
        _run(
            "regression_spring",
            [py, "tests/regression_spring.py"],
            cwd=copy_root,
            log_dir=log_dir,
            env=static_common_env,
            timeout=900,
        )
    )
    gates.append(
        _run(
            "verdict_experiment_check",
            [py, "scripts/verdict_experiment.py", "--check"],
            cwd=copy_root,
            log_dir=log_dir,
            env=static_common_env,
        )
    )

    source_node_modules = None
    candidates = [
        REPO_ROOT / "desktop" / "node_modules",
        REPO_ROOT.parent.parent / "desktop" / "node_modules",
    ]
    for candidate in candidates:
        if candidate.is_dir():
            source_node_modules = candidate
            break
    junction = _desktop_node_modules(copy_root, source_node_modules)
    junction_ok = junction.get("status") in ("junction", "already_present")
    steps.append({"name": "desktop_node_modules", "ok": junction_ok, **junction})
    if junction_ok:
        desktop = copy_root / "desktop"
        for script_name in ("lint", "test", "build"):
            gates.append(
                _run(
                    f"desktop_{script_name}",
                    ["cmd", "/c", "npm", "run", script_name],
                    cwd=desktop,
                    log_dir=log_dir,
                    timeout=1200,
                )
            )

    # 8) 真实仓库未被改动校验
    real_plugin = REPO_ROOT / "plugins" / plan["framework"] / plan["filename"]
    review_state_path = REPO_ROOT / "plugin_factory" / "drafts" / draft_id / "review.json"
    real_review = json.loads(_read_text(review_state_path))
    untouched = {
        "real_plugins_unchanged": not real_plugin.exists(),
        "real_draft_review_status": real_review.get("status"),
        "real_draft_still_pending": real_review.get("status") == "pending",
    }

    all_gates_green = all(g.get("exit") == 0 for g in gates)
    result = {
        "schema": 1,
        "rehearsal_at": started,
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "draft_id": draft_id,
        "template": plan["template"],
        "cve": plan["cve"],
        "plugin_filename": plan["filename"],
        "plugin_class": plan["class_name"],
        "plugin_count_before": before_total,
        "plugin_count_after": after_total,
        "repo_copy": str(copy_root),
        "copy_baseline_commit": git_info.get("head", ""),
        "copy_promotion_commit": promotion_head,
        "python": py,
        "steps": steps,
        "gates": gates,
        "all_gates_green": all_gates_green,
        "failed_gates": [g["name"] for g in gates if g.get("exit") != 0],
        "real_repo_untouched": untouched,
        "ok": all(bool(s.get("ok")) for s in steps)
        and all_gates_green
        and bool(untouched["real_plugins_unchanged"])
        and bool(untouched["real_draft_still_pending"]),
    }
    return result
