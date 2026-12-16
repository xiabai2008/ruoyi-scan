#!/usr/bin/env python
"""v2.5 WP-4：认证编排真实 E2E 门禁（auth-scan 升 verified 的 CI 证据）。

在**仓库自带签名靶场** `lab/server.py`（vuln 模式）上验证：
1. 真实登录链：`--auth-login admin:admin123` 成功，meta.auth_status.admin == ok；
2. 真实低权账号：`--surface-account user:user123` + `--auth-surface` 成功，
   meta.auth_status.surface == ok，并产出越权/未授权 CONFIRMED；
3. 需会话插件（POST型报错注入 role/dept）在真实登录后不再是 no_session UNKNOWN；
4. 负向对照：`--auth-login admin:wrongpass` 时 auth_status=failed 且需会话插件
   诚实降级为 UNKNOWN（证明 1/2 的改善来自真实登录，而非放宽判定）；
5. 所有 CONFIRMED/SAFE 结果带 evidence_v2。

用法：
    python scripts/check_auth_e2e.py
    python scripts/check_auth_e2e.py --port 8088 --keep-report
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO = Path(__file__).resolve().parent.parent
REQUIRES_AUTH_PLUGINS = ("POST型报错注入（role）", "POST型报错注入（dept）")


def _wait_port(host: str, port: int, timeout: float) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=2):
                return True
        except OSError:
            time.sleep(0.3)
    return False


def _start_lab(lab: str, port: int, mode: str) -> Tuple[subprocess.Popen, Any]:
    env = dict(os.environ)
    env["LAB_PORT"] = str(port)
    env["LAB_MODE"] = mode
    log_path = REPO / f"lab_{port}_auth_e2e.log"
    logf = open(log_path, "w", encoding="utf-8", errors="replace")
    proc = subprocess.Popen(
        [sys.executable, lab],
        env=env,
        cwd=str(REPO),
        stdout=logf,
        stderr=subprocess.STDOUT,
    )
    return proc, logf


def _run_scan(target: str, report_dir: str, extra_args: List[str], timeout: int) -> int:
    cmd = [
        sys.executable,
        "main.py",
        "-p",
        target,
        "--report",
        report_dir,
        "--report-format",
        "json",
        "--no-pause",
        "--no-cta",
        *extra_args,
    ]
    print(f"[run] {' '.join(cmd)}")
    proc = subprocess.run(
        cmd,
        cwd=str(REPO),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    tail = (proc.stdout or "").strip().splitlines()[-8:]
    for line in tail:
        print(f"    {line}")
    return proc.returncode


def _load_report(report_dir: str) -> Dict[str, Any]:
    path = Path(report_dir) / "report.json"
    if not path.is_file():
        raise AssertionError(f"报告未生成: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _rows_named(report: Dict[str, Any], name: str) -> List[Dict[str, Any]]:
    return [r for r in report.get("results") or [] if r.get("name") == name]


def _check_evidence(report: Dict[str, Any], problems: List[str]) -> None:
    missing = [
        r.get("name", "")
        for r in report.get("results") or []
        if r.get("status") in ("CONFIRMED", "SAFE") and not r.get("evidence_v2")
    ]
    if missing:
        problems.append(f"CONFIRMED/SAFE 缺 evidence_v2: {missing[:5]}")


def check_auth_ok(report: Dict[str, Any]) -> List[str]:
    problems: List[str] = []
    auth = (report.get("meta") or {}).get("auth_status") or {}
    if auth.get("admin") != "ok":
        problems.append(f"主扫描认证状态应为 ok，实际 {auth.get('admin')!r}")
    if auth.get("surface") != "ok":
        problems.append(f"--auth-surface 认证状态应为 ok，实际 {auth.get('surface')!r}")
    for name in REQUIRES_AUTH_PLUGINS:
        rows = _rows_named(report, name)
        if not rows:
            problems.append(f"缺少需会话插件结果: {name}")
            continue
        statuses = {str(r.get("status", "")) for r in rows}
        if statuses <= {"UNKNOWN"}:
            reasons = [r.get("unknown_reason", "") for r in rows]
            problems.append(f"{name} 在真实登录后仍为 UNKNOWN（原因 {reasons}）")
    surface_hits = [
        r
        for r in report.get("results") or []
        if r.get("status") == "CONFIRMED"
        and ("垂直越权" in str(r.get("name", "")) or str(r.get("name", "")).startswith("未授权访问 - "))
    ]
    if not surface_hits:
        problems.append("未产生 --auth-surface 越权/未授权 CONFIRMED 发现")
    coverage = report.get("coverage")
    if not isinstance(coverage, dict) or int(coverage.get("total_candidates", 0) or 0) <= 0:
        problems.append("报告缺 coverage 块")
    _check_evidence(report, problems)
    return problems


def check_auth_failed(report: Dict[str, Any]) -> List[str]:
    problems: List[str] = []
    auth = (report.get("meta") or {}).get("auth_status") or {}
    if auth.get("admin") != "failed":
        problems.append(f"错误口令应使 admin auth_status=failed，实际 {auth.get('admin')!r}")
    for name in REQUIRES_AUTH_PLUGINS:
        rows = _rows_named(report, name)
        if not rows:
            continue
        for row in rows:
            if row.get("status") != "UNKNOWN":
                problems.append(f"{name} 在未认证时不得给出 {row.get('status')}")
            elif row.get("unknown_reason") != "no_session":
                problems.append(f"{name} 未认证原因码应为 no_session，实际 {row.get('unknown_reason')!r}")
    return problems


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="认证编排真实 E2E 门禁（真实登录链 + 低权账号）")
    parser.add_argument("--lab", default="lab/server.py")
    parser.add_argument("--port", type=int, default=8088)
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--scan-timeout", type=int, default=300)
    parser.add_argument("--keep-report", action="store_true")
    args = parser.parse_args(argv)

    target = f"http://127.0.0.1:{args.port}/"
    report_root = Path(tempfile.mkdtemp(prefix="auth-e2e-"))
    proc: Optional[subprocess.Popen] = None
    logf: Any = None
    try:
        proc, logf = _start_lab(args.lab, args.port, "vuln")
        if not _wait_port("127.0.0.1", args.port, args.timeout):
            print(f"[FAIL] 靶场端口 {args.port} 在 {args.timeout}s 内不可达")
            return 1

        # 1) 真实登录链 + 低权账号 + 越权矩阵
        ok_dir = str(report_root / "auth_ok")
        code_ok = _run_scan(
            target,
            ok_dir,
            ["--auth-login", "admin:admin123", "--auth-surface", "--surface-account", "user:user123"],
            args.scan_timeout,
        )
        if code_ok != 0:
            print(f"[FAIL] 认证成功扫描退出码异常: {code_ok}")
            return 1
        report_ok = _load_report(ok_dir)
        problems = check_auth_ok(report_ok)
        if problems:
            print(f"[FAIL] 认证成功场景 {len(problems)} 个问题:")
            for item in problems:
                print(f"  - {item}")
            return 1
        print("[OK] 认证成功场景：真实登录链 + 低权越权矩阵 + 需会话插件确定 + evidence_v2")

        # 2) 负向对照：错误口令必须失败并诚实降级
        bad_dir = str(report_root / "auth_bad")
        code_bad = _run_scan(
            target,
            bad_dir,
            ["--auth-login", "admin:wrongpass"],
            args.scan_timeout,
        )
        if code_bad not in (0, 4):
            print(f"[FAIL] 认证失败扫描退出码异常: {code_bad}（期望 0 或 EXIT_PARTIAL=4）")
            return 1
        report_bad = _load_report(bad_dir)
        problems = check_auth_failed(report_bad)
        if problems:
            print(f"[FAIL] 认证失败场景 {len(problems)} 个问题:")
            for item in problems:
                print(f"  - {item}")
            return 1
        print("[OK] 认证失败场景：auth_status=failed，需会话插件诚实降级为 no_session UNKNOWN")

        if args.keep_report:
            print(f"[*] 报告保留在: {report_root}")
        return 0
    except (AssertionError, subprocess.TimeoutExpired, OSError) as exc:
        print(f"[FAIL] 认证 E2E 异常: {exc}")
        return 1
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        if logf is not None:
            logf.close()


if __name__ == "__main__":
    raise SystemExit(main())
