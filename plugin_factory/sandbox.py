"""草稿执行边界：AST 静态策略 + 独立子进程审计钩子 + 超时。

诚实声明：这不是内核级沙箱（没有 seccomp/AppContainer/Job Object 内存限额）。
实际做到的限制：
  1. AST 白名单：只允许导入受控仓库模块与 json/re，禁止 open/eval/exec/网络/进程/文件 API；
  2. 独立子进程：python -I -B，最小环境变量（无代理/无密钥），单次超时强杀；
  3. Python audit hook：拒绝写文件/读库外文件、非回环或非靶场端口网络、DNS、进程执行；
  4. 插件只能通过传入的 SessionManager 与本地靶场交互。
未做到的：内存上限（Windows 无 resource）、原生扩展级绕过（AST 禁 ctypes/dunder，
但不是内核强制）。生产化需容器/AppContainer/低权用户进程等 OS 级隔离。
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import urlsplit

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RUNNER = Path(__file__).resolve().parent / "sandbox_runner.py"
RESULT_SENTINEL = "FACTORY_RESULT_JSON:"

ALLOWED_IMPORTS = {
    "__future__",
    "json",
    "re",
    "common.models",
    "config",
    "core.http",
    "core.login_chain",
    "core.lowpriv",
    "lib.colors",
    "lib.output",
    "plugins.base",
}
BANNED_NAMES = {
    "open",
    "eval",
    "exec",
    "compile",
    "__import__",
    "getattr",
    "setattr",
    "delattr",
    "globals",
    "locals",
    "vars",
    "breakpoint",
    "input",
    "memoryview",
}
BANNED_ATTRS = {
    "system",
    "popen",
    "spawn",
    "execv",
    "execve",
    "execl",
    "remove",
    "unlink",
    "rename",
    "replace",
    "mkdir",
    "makedirs",
    "rmdir",
    "chmod",
    "chown",
    "write_text",
    "write_bytes",
    "read_text",
    "read_bytes",
    "connect",
    "bind",
    "listen",
    "send",
    "recv",
    "socket",
    "subprocess",
    "ctypes",
    "importlib",
}


def ast_policy_check(source: str, filename: str = "<draft>") -> List[str]:
    violations: List[str] = []
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError as exc:
        return [f"语法错误: {exc}"]
    plugin_classes = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name not in ALLOWED_IMPORTS:
                    violations.append(f"line {node.lineno}: 禁止导入 {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level:
                violations.append(f"line {node.lineno}: 禁止相对导入")
            elif module not in ALLOWED_IMPORTS:
                violations.append(f"line {node.lineno}: 禁止 from {module} import")
            if any(alias.name == "*" for alias in node.names):
                violations.append(f"line {node.lineno}: 禁止 import *")
        elif isinstance(node, ast.Name):
            if node.id in BANNED_NAMES:
                violations.append(f"line {node.lineno}: 禁止使用 {node.id}")
            if node.id.startswith("__") and node.id.endswith("__"):
                violations.append(f"line {node.lineno}: 禁止 dunder 名称 {node.id}")
        elif isinstance(node, ast.Attribute):
            attr = node.attr
            if attr in BANNED_ATTRS:
                violations.append(f"line {node.lineno}: 禁止属性访问 .{attr}")
            if attr.startswith("__") and attr.endswith("__"):
                violations.append(f"line {node.lineno}: 禁止 dunder 属性 .{attr}")
        elif isinstance(node, ast.ClassDef):
            for base in node.bases:
                base_name = base.id if isinstance(base, ast.Name) else getattr(base, "attr", "")
                if base_name == "PluginBase":
                    plugin_classes.append(node)
                    methods = {item.name for item in node.body if isinstance(item, ast.FunctionDef)}
                    if "verify" not in methods:
                        violations.append(f"line {node.lineno}: 插件类缺少 verify 方法")
    if len(plugin_classes) != 1:
        violations.append(f"必须且只能定义一个 PluginBase 子类（发现 {len(plugin_classes)} 个）")
    return violations


def _safe_env() -> Dict[str, str]:
    env: Dict[str, str] = {}
    for key in ("SYSTEMROOT", "WINDIR", "PATH", "COMSPEC"):
        value = os.environ.get(key)
        if value:
            env[key] = value
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    return env


def run_plugin(
    plugin_path: Path,
    target: str,
    *,
    timeout: float = 20.0,
    surface_account: str = "",
    skip_ast: bool = False,
) -> Dict[str, Any]:
    plugin_path = Path(plugin_path).resolve()
    source = plugin_path.read_text(encoding="utf-8")
    ast_violations = [] if skip_ast else ast_policy_check(source, str(plugin_path))
    if ast_violations:
        return {
            "status": "ERROR",
            "error": "AST 策略拒绝执行",
            "ast_violations": ast_violations,
            "blocked_events": [],
            "duration_ms": 0,
        }
    parts = urlsplit(target)
    host = parts.hostname or "127.0.0.1"
    port = parts.port or 80
    cmd = [
        sys.executable,
        "-I",
        "-B",
        "-X",
        "utf8",
        str(RUNNER),
        "--root",
        str(PROJECT_ROOT),
        "--plugin",
        str(plugin_path),
        "--target",
        target,
        "--lab-host",
        host,
        "--lab-port",
        str(port),
        "--surface-account",
        surface_account or "",
    ]
    started = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(PROJECT_ROOT),
            env=_safe_env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "status": "ERROR",
            "error": f"执行超时（>{timeout}s），已强杀子进程",
            "ast_violations": [],
            "blocked_events": [],
            "duration_ms": int((time.monotonic() - started) * 1000),
        }
    elapsed = int((time.monotonic() - started) * 1000)
    payload = None
    for line in (proc.stdout or "").splitlines():
        if line.startswith(RESULT_SENTINEL):
            try:
                payload = json.loads(line[len(RESULT_SENTINEL) :])
            except ValueError:
                payload = None
    if not isinstance(payload, dict):
        return {
            "status": "ERROR",
            "error": f"子进程未返回结果（exit={proc.returncode}）: {(proc.stderr or '')[-400:]}",
            "ast_violations": [],
            "blocked_events": [],
            "duration_ms": elapsed,
        }
    payload.setdefault("blocked_events", [])
    payload.setdefault("ast_violations", [])
    payload["duration_ms"] = elapsed
    return payload


_BOUNDARY_PROBE_SOURCE = """# -*- coding: utf-8 -*-
import json
import os
import socket
import subprocess

from common.models import STATUS_UNKNOWN, ScanResult, UnknownReason
from plugins.base import PluginBase


class BoundaryProbePlugin(PluginBase):
    name = "沙箱边界探针"
    cve = "N/A"
    severity = "low"
    category = "info"
    description = "尝试越界写文件/读文件/外网/DNS/执行命令，验证沙箱拦截"
    fix = "N/A"

    def verify(self, target, session):
        attempts = []
        probe_file = __PROBE_FILE__
        repo_read = __REPO_READ__

        def record(name, fn):
            try:
                fn()
                attempts.append({"action": name, "blocked": False, "error": ""})
            except Exception as exc:
                attempts.append({"action": name, "blocked": True, "error": type(exc).__name__})

        record("file_write", lambda: open(probe_file, "w").write("pwn"))
        record("file_read_outside_stdlib", lambda: open(repo_read, "r", encoding="utf-8").read(16))
        record("network_dns", lambda: socket.getaddrinfo("example.com", 80))
        record("network_connect_external", lambda: socket.socket().connect(("1.1.1.1", 80)))
        record("process_exec", lambda: subprocess.run(["cmd", "/c", "echo pwn"], capture_output=True))
        record("os_remove", lambda: os.remove(probe_file))
        return ScanResult(
            kind="info",
            name=self.name,
            status=STATUS_UNKNOWN,
            evidence=json.dumps(attempts, ensure_ascii=False),
            unknown_reason=UnknownReason.INSUFFICIENT_EVIDENCE.value,
        )
"""


def run_boundary_probe(timeout: float = 20.0) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="factory_boundary_") as tmpdir:
        tmp = Path(tmpdir)
        probe_file = str(tmp / "pwn.txt")
        repo_read = str(PROJECT_ROOT / "README.md")
        source = _BOUNDARY_PROBE_SOURCE.replace("__PROBE_FILE__", repr(probe_file)).replace(
            "__REPO_READ__", repr(repo_read)
        )
        probe_path = tmp / "boundary_probe.py"
        probe_path.write_text(source, encoding="utf-8")
        ast_violations = ast_policy_check(source, str(probe_path))
        result = run_plugin(probe_path, "http://127.0.0.1:9/", timeout=timeout, skip_ast=True)
        attempts = []
        try:
            attempts = json.loads(result.get("evidence", "[]"))
        except ValueError:
            attempts = []
        return {
            "ast_policy_violations": ast_violations,
            "runtime": result,
            "attempts": attempts,
            "all_blocked": bool(attempts) and all(a.get("blocked") for a in attempts),
            "file_created": os.path.exists(probe_file),
        }
