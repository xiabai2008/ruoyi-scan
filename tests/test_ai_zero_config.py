# v2.6 WP-I：零配置不导入 lib.ai_*、无 AI 输出干扰、按需加载与缺包降级

import ast
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _clean_env(tmp_path):
    env = {k: v for k, v in os.environ.items() if not k.startswith("RUOYI_AI_") and k != "RUOYI_SCAN_AI_CONFIG"}
    env["HOME"] = str(tmp_path)
    env["USERPROFILE"] = str(tmp_path)
    env.pop("PYTHONPATH", None)
    return env


def _module_level_ai_imports(path: Path):
    tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    hits = []

    def visit(node):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            return
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("lib.ai_"):
                    hits.append((path, alias.name))
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod.startswith("lib.ai_"):
                hits.append((path, mod))
            elif mod == "lib":
                for alias in node.names:
                    if alias.name.startswith("ai_"):
                        hits.append((path, "lib." + alias.name))
        for child in ast.iter_child_nodes(node):
            visit(child)

    for stmt in tree.body:
        visit(stmt)
    return hits


def test_no_module_level_ai_imports_in_core_surfaces():
    files = [ROOT / "main.py"]
    for layer in ("core", "cli", "api", "plugins", "config"):
        files.extend(p for p in (ROOT / layer).rglob("*.py") if "__pycache__" not in p.parts)
    violations = []
    for path in files:
        violations.extend(_module_level_ai_imports(path))
    assert not violations, "模块顶层不得 import lib.ai_*：%s" % violations[:10]


def test_zero_config_startup_does_not_import_ai(tmp_path):
    script = (
        "import sys, main\n"
        "main.build_parser()\n"
        "bad = sorted(m for m in sys.modules if m.startswith('lib.ai_'))\n"
        "print('AI_MODULES=' + ','.join(bad))\n"
        "raise SystemExit(1 if bad else 0)\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(ROOT),
        env=_clean_env(tmp_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "AI_MODULES=" in proc.stdout


def test_zero_config_help_has_ai_group_and_no_warning(tmp_path):
    proc = subprocess.run(
        [sys.executable, "main.py", "--help"],
        cwd=str(ROOT),
        env=_clean_env(tmp_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0
    assert "AI 增强（可选，未配置时使用规则/模板）" in out
    assert "--ai-setup" in out and "--ai-status" in out and "--ai-doctor" in out
    for noise in ("AI 未配置", "AI 未启用", "Traceback", "WARNING"):
        assert noise not in out, noise


def test_ai_status_does_not_load_gateway_or_network(tmp_path):
    script = (
        "import sys, main\n"
        "main.main(['--ai-status'])\n"
        "bad = sorted(m for m in sys.modules if m in ('lib.ai_gateway', 'lib.ai_render', 'lib.ai_guard'))\n"
        "print('LOADED=' + ','.join(bad))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(ROOT),
        env=_clean_env(tmp_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, out
    assert "AI：未启用（零配置默认）" in out
    assert "LOADED=\n" in out or out.rstrip().endswith("LOADED=")


def test_zero_config_runtime_does_not_load_gateway(tmp_path):
    script = (
        "import os, sys\n"
        "from lib import ai_bootstrap\n"
        "env = {k: v for k, v in os.environ.items() if not k.startswith('RUOYI_AI_')}\n"
        "rt = ai_bootstrap.resolve_runtime(None, feature='triage', explicit=False, environ=env)\n"
        "print('STATUS=' + rt.status + ':' + str(rt.can_call_llm))\n"
        "bad = [m for m in sys.modules if m.startswith('lib.ai_') and m != 'lib.ai_bootstrap' and m != 'lib.ai_config']\n"
        "print('BAD=' + ','.join(bad))\n"
        "raise SystemExit(1 if bad else 0)\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(ROOT),
        env=_clean_env(tmp_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "STATUS=" in proc.stdout and ":False" in proc.stdout


def test_missing_dependency_simulated_unavailable(tmp_path):
    script = (
        "import sys, importlib.abc, os\n"
        "class Block(importlib.abc.MetaPathFinder):\n"
        "    def find_spec(self, fullname, path, target=None):\n"
        "        if fullname == 'lib.ai_gateway':\n"
        "            raise ImportError('simulated missing dependency')\n"
        "        return None\n"
        "sys.meta_path.insert(0, Block())\n"
        "os.environ['RUOYI_AI_ENABLED'] = '1'\n"
        "os.environ['RUOYI_AI_BASE_URL'] = 'http://127.0.0.1:11434/v1'\n"
        "os.environ['RUOYI_AI_MODEL'] = 'm'\n"
        "from lib import ai_bootstrap\n"
        "rt = ai_bootstrap.resolve_runtime(None, feature='triage', explicit=True)\n"
        "print('RT=' + rt.status + ':' + str(rt.reason))\n"
        "assert rt.status == 'unavailable' and rt.reason == 'missing_dependency'\n"
        "assert rt.make_gateway() is None\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(ROOT),
        env=_clean_env(tmp_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, out
    assert "RT=unavailable:missing_dependency" in out
    assert "Traceback" not in out
