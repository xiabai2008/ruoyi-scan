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
PLUGIN_FILENAME = "cve_2025_46175_authrole_scope.py"
PLUGIN_CLASS = "Cve202546175AuthRoleScopePlugin"
RUNTIME_COUNT_FROM = "82"
RUNTIME_COUNT_TO = "83"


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


def _register_plugin_list(copy_root: Path) -> None:
    path = copy_root / "plugins" / "ruoyi" / "__init__.py"
    text = _read_text(path)
    nl = _newline_of(path.read_text(encoding="utf-8"))
    anchor_import = "from plugins.ruoyi.cve_2025_46174_resetpwd_scope import Cve202546174ResetPwdScopePlugin"
    if f"from plugins.ruoyi.cve_2025_46175_authrole_scope import {PLUGIN_CLASS}" not in text:
        insert = anchor_import + nl + f"from plugins.ruoyi.cve_2025_46175_authrole_scope import {PLUGIN_CLASS}"
        _edit_text(path, anchor_import, insert)
    text = _read_text(path)
    anchor_list = "    Cve202546174ResetPwdScopePlugin,  # CVE-2025-46174 重置密码页数据权限绕过（high，影响 <=4.8.0）"
    if f"    {PLUGIN_CLASS}," not in text:
        insert = (
            anchor_list + nl + f"    {PLUGIN_CLASS},  # CVE-2025-46175 角色分配页数据权限绕过（high，影响 <=4.8.0）"
        )
        _edit_text(path, anchor_list, insert)


def _add_offline_cve(copy_root: Path, py: str, log_dir: Path) -> List[Dict[str, Any]]:
    map_path = copy_root / "data" / "component_cve_map.json"
    doc = json.loads(_read_text(map_path))
    ruoyi_entries = doc.get("ruoyi")
    if not isinstance(ruoyi_entries, list):
        raise RuntimeError("component_cve_map.json 缺少 ruoyi 数组")
    if not any(
        str(item.get("cve", "")).upper() == "CVE-2025-46175" for item in ruoyi_entries if isinstance(item, dict)
    ):
        new_entry = {
            "range": "<=4.8.0",
            "cve": "CVE-2025-46175",
            "fix": "升级至包含修复提交 f935b278 的 RuoYi 版本",
            "cvss": 7.5,
            "published": "2025-11-26",
            "source": "NVD",
            "note": "RuoYi <=4.8.0 authRole 缺少 checkUserDataScope 数据权限校验，可越权读取不可见用户登录名",
        }
        insert_at = len(ruoyi_entries)
        for idx, item in enumerate(ruoyi_entries):
            if isinstance(item, dict) and str(item.get("cve", "")).upper() == "CVE-2025-46174":
                insert_at = idx + 1
                break
        ruoyi_entries.insert(insert_at, new_entry)
        _write_text(map_path, json.dumps(doc, ensure_ascii=False, indent=2) + "\n")
    build_step = _run(
        "build_offline_cve",
        [py, "scripts/build_offline_cve.py", "--merge"],
        cwd=copy_root,
        log_dir=log_dir,
    )
    offline_doc = json.loads(_read_text(copy_root / "data" / "cve_offline.json"))
    ids = {str(e.get("id", "")).upper() for e in offline_doc.get("entries", []) if isinstance(e, dict)}
    if "CVE-2025-46175" not in ids:
        raise RuntimeError("build_offline_cve.py 后离线库仍缺 CVE-2025-46175")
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


def _bump_ssot(copy_root: Path) -> None:
    for path in _ssot_doc_files(copy_root):
        text = _read_text(path)
        lines = text.splitlines(keepends=True)
        new_lines = []
        for line in lines:
            new_line = _sub_count_token(line, RUNTIME_COUNT_FROM, RUNTIME_COUNT_TO)
            new_line = (
                new_line.replace("若依 25", "若依 26").replace("ruoyi 25", "ruoyi 26").replace("RuoYi 25", "RuoYi 26")
            )
            new_lines.append(new_line)
        new_text = "".join(new_lines)
        if new_text != text:
            _write_text(path, new_text)
    ssot_script = copy_root / "scripts" / "check_plugin_count_ssot.py"
    text = _read_text(ssot_script)
    text = text.replace(
        "当前为 82：ruoyi 25 / spring 14 / common 16 / jeecgboot 20 / yudao 2",
        "当前为 83：ruoyi 26 / spring 14 / common 16 / jeecgboot 20 / yudao 2",
    )
    _write_text(ssot_script, text)


def _update_test_counts(copy_root: Path) -> None:
    replacements: Dict[str, List[tuple]] = {
        "tests/test_version_matrix.py": [
            (
                'assert len(plugins) == 25, f"应有 25 个若依插件（23 基础 + F6 Plus 专属 2），实际 {len(plugins)}"',
                'assert len(plugins) == 26, f"应有 26 个若依插件（24 基础 + F6 Plus 专属 2），实际 {len(plugins)}"',
            ),
            (
                'assert len(plugins) == 22, f"v4.5 通用扫描应 22 个插件（Plus 专属不执行），实际 {len(plugins)}"',
                'assert len(plugins) == 23, f"v4.5 通用扫描应 23 个插件（Plus 专属不执行），实际 {len(plugins)}"',
            ),
        ],
        "tests/test_fingerprint.py": [
            (
                'assert len(plugins) == 23, f"通用 ruoyi 应 23 个插件（F6 Plus 专属 2 个仅 plus 变体执行），实际 {len(plugins)}"',
                'assert len(plugins) == 24, f"通用 ruoyi 应 24 个插件（F6 Plus 专属 2 个仅 plus 变体执行），实际 {len(plugins)}"',
            ),
        ],
        "tests/test_ruoyi_versions.py": [
            (
                'self.assertEqual(len(plugins), 22, f"4.2.0 应跑全部 22 个 POC，实际 {len(plugins)}")',
                'self.assertEqual(len(plugins), 23, f"4.2.0 应跑全部 23 个 POC，实际 {len(plugins)}")',
            ),
            (
                'self.assertEqual(len(plugins), 21, f"4.7.8 应过滤掉 1 个已修 POC，剩 21 个，实际 {len(plugins)}")',
                'self.assertEqual(len(plugins), 22, f"4.7.8 应过滤掉 1 个已修 POC，剩 22 个，实际 {len(plugins)}")',
            ),
            (
                'self.assertEqual(len(plugins), 22, f"4.6.0 应跑全部 22 个 POC，实际 {len(plugins)}")',
                'self.assertEqual(len(plugins), 23, f"4.6.0 应跑全部 23 个 POC，实际 {len(plugins)}")',
            ),
            (
                'self.assertEqual(len(plugins), 23, f"版本未识别应跑全部 23 个 POC，实际 {len(plugins)}")',
                'self.assertEqual(len(plugins), 24, f"版本未识别应跑全部 24 个 POC，实际 {len(plugins)}")',
            ),
        ],
    }
    for rel, pairs in replacements.items():
        path = copy_root / rel
        text = _read_text(path)
        for old, new in pairs:
            if old in text:
                text = text.replace(old, new)
        _write_text(path, text)


def _update_acceptance_baseline(copy_root: Path) -> None:
    """晋升后插件必须在验收基线登记，否则 test_baseline_covers_all_applicable_ruoyi_plugins 会失败。

    未在 signature lab 建模（需要登录态的越权插件在签名靶场无对应路由）时登记进
    allowed_confirmed，而不是 expected_confirmed（避免 nightly 漏报门禁误伤）。
    """
    path = copy_root / "data" / "acceptance_baseline.json"
    doc = json.loads(_read_text(path))
    plugin_name = "角色分配页数据权限绕过（authRole）"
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


def _add_promotion_test(copy_root: Path) -> None:
    path = copy_root / "tests" / "test_cve_2025_46175_plugin.py"
    _write_text(
        path,
        '''"""晋升演练：CVE-2025-46175 插件契约（仅在晋升副本中存在）。"""

from plugins.ruoyi.cve_2025_46175_authrole_scope import Cve202546175AuthRoleScopePlugin


def test_cve_2025_46175_metadata():
    inst = Cve202546175AuthRoleScopePlugin()
    assert inst.cve == "CVE-2025-46175"
    assert inst.severity == "high"
    assert inst.affected_versions == "<=4.8.0"
''',
    )


def _update_verification_matrix(copy_root: Path, py: str, log_dir: Path) -> List[Dict[str, Any]]:
    script = copy_root / "scripts" / "verification_matrix.py"
    text = _read_text(script)
    anchor = "_L3_PLUGINS = {\n"
    nl = _newline_of(text)
    anchor = f"_L3_PLUGINS = {{{nl}"
    new_line = f'    "plugins/ruoyi/{PLUGIN_FILENAME}",{nl}'
    if f'"plugins/ruoyi/{PLUGIN_FILENAME}"' not in text:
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


def rehearse_promotion(
    *,
    dest_root: Optional[Path] = None,
    draft_id: str = DEFAULT_DRAFT_ID,
    python_exe: Optional[str] = None,
) -> Dict[str, Any]:
    py = python_exe or sys.executable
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
            "晋升演练：独立真值证据齐全 + 真实 RuoYi 4.8.0 双向复核通过",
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
    _register_plugin_list(copy_root)
    init_text = _read_text(copy_root / "plugins" / "ruoyi" / "__init__.py")
    steps.append(
        {
            "name": "register_plugin_list",
            "ok": PLUGIN_CLASS in init_text and f"plugins.ruoyi.{PLUGIN_FILENAME[:-3]}" in init_text,
        }
    )

    # 3) 补录离线 CVE 库
    offline_steps = _add_offline_cve(copy_root, py, log_dir)
    offline_doc = json.loads(_read_text(copy_root / "data" / "cve_offline.json"))
    entry = next(
        (
            e
            for e in offline_doc.get("entries", [])
            if isinstance(e, dict) and str(e.get("id", "")).upper() == "CVE-2025-46175"
        ),
        None,
    )
    steps.append(
        {
            "name": "add_offline_cve",
            "ok": offline_steps[0]["exit"] == 0 and entry is not None,
            "entry": entry,
            "build_exit": offline_steps[0]["exit"],
        }
    )

    # 4) 更新插件清单
    export_step = _run("export_plugin_list", [py, "scripts/export_plugin_list.py"], cwd=copy_root, log_dir=log_dir)
    plugin_list_text = _read_text(copy_root / "docs" / "promo" / "ruoyi-scan-plugins.txt")
    steps.append(
        {
            "name": "export_plugin_list",
            "ok": export_step["exit"] == 0 and "CVE-2025-46175" in plugin_list_text and "83 个" in plugin_list_text,
            "exit": export_step["exit"],
            "stdout_tail": export_step["stdout_tail"][-300:],
        }
    )

    # 5) 更新 SSOT 计数、测试断言、验证矩阵与晋升测试
    _bump_ssot(copy_root)
    _update_test_counts(copy_root)
    _update_acceptance_baseline(copy_root)
    _add_promotion_test(copy_root)
    matrix_steps = _update_verification_matrix(copy_root, py, log_dir)
    matrix_text = _read_text(copy_root / "docs" / "verification-matrix.md")
    steps.append(
        {
            "name": "update_docs_ssot_matrix",
            "ok": "cve_2025_46175_authrole_scope.py" in matrix_text
            and RUNTIME_COUNT_TO in _read_text(copy_root / "README.md"),
            "matrix_exit": matrix_steps[0]["exit"],
        }
    )

    # 6) 副本内提交晋升改动
    _git(copy_root, "add", "-A")
    commit = _git(copy_root, "commit", "-q", "-m", "feat(rehearsal): promote CVE-2025-46175 via review gate")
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
    lint_targets = ["common/", "core/", "lib/", "api/", "plugins/", "chains/", "cli/", "tests/", "scripts/", "main.py"]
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
    real_plugin = REPO_ROOT / "plugins" / "ruoyi" / PLUGIN_FILENAME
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
