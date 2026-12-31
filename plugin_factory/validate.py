"""自动验证：本地靶场 vuln/safe 双模式 + 多次重复 + 真值对照 + 沙箱执行。"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from plugin_factory import contract, lab_dependency, sandbox, truth
from plugin_factory.drafting import DRAFTS_ROOT, REPO_ROOT

LAB_RUNNER = Path(__file__).resolve().parent / "lab_runner.py"
REQUIRED_RUNS_FOR_STABILITY = 3


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _lab_env() -> Dict[str, str]:
    env: Dict[str, str] = {}
    for key in ("SYSTEMROOT", "WINDIR", "PATH", "COMSPEC"):
        value = os.environ.get(key)
        if value:
            env[key] = value
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    return env


def start_lab(case_path: Optional[Path], mode: str, port: int, timeout: float = 10.0) -> subprocess.Popen:
    cmd = [
        sys.executable,
        "-B",
        "-X",
        "utf8",
        str(LAB_RUNNER),
        "--root",
        str(REPO_ROOT),
        "--mode",
        mode,
        "--port",
        str(port),
    ]
    if case_path is not None:
        cmd.extend(["--case", str(case_path)])
    proc = subprocess.Popen(
        cmd,
        cwd=str(REPO_ROOT),
        env=_lab_env(),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"靶场进程提前退出（mode={mode}, exit={proc.returncode}）")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return proc
        except OSError:
            time.sleep(0.1)
    proc.terminate()
    raise RuntimeError(f"靶场启动超时（mode={mode}, port={port}）")


def stop_lab(proc: subprocess.Popen) -> None:
    try:
        proc.terminate()
        proc.wait(timeout=3)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _run_mode(
    lab_case_path: Path,
    mode: str,
    plugin_path: Path,
    surface_account: str,
    timeout: float = 20.0,
) -> Dict[str, Any]:
    port = free_port()
    proc = None
    try:
        proc = start_lab(lab_case_path, mode, port)
        target = f"http://127.0.0.1:{port}/"
        result = sandbox.run_plugin(
            plugin_path,
            target,
            timeout=timeout,
            surface_account=surface_account,
        )
        result["mode"] = mode
        result["target"] = target
        return result
    except Exception as exc:  # noqa: BLE001 - 靶场失败要变成结构化结果
        return {
            "mode": mode,
            "status": "ERROR",
            "error": f"{type(exc).__name__}: {exc}",
            "evidence": "",
            "unknown_reason": "",
            "blocked_events": [],
            "duration_ms": 0,
        }
    finally:
        if proc is not None:
            stop_lab(proc)


def validate_draft(
    draft_id: str,
    *,
    runs: int = REQUIRED_RUNS_FOR_STABILITY,
    drafts_root: Optional[Path] = None,
    plugin_timeout: float = 20.0,
) -> Dict[str, Any]:
    root = Path(drafts_root) if drafts_root is not None else DRAFTS_ROOT
    draft_dir = root / draft_id
    if not contract.is_within_root(draft_dir, root) or not draft_dir.is_dir():
        raise FileNotFoundError(f"草稿不存在或越界: {draft_dir}")

    plugin_path = draft_dir / "plugin.py"
    lab_case_path = draft_dir / "lab_case.json"
    spec_path = draft_dir / "spec.json"
    report_path = draft_dir / "draft_report.json"
    for path in (plugin_path, lab_case_path, spec_path, report_path):
        if not path.is_file():
            raise FileNotFoundError(f"草稿缺少文件: {path}")
    if runs < 1:
        raise ValueError("--runs 必须 >= 1")

    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    lab_case = json.loads(lab_case_path.read_text(encoding="utf-8"))
    draft_report = json.loads(report_path.read_text(encoding="utf-8"))

    issues: List[str] = []
    if draft_report.get("needs_human_completion"):
        issues.append("草稿存在未完成的人工补全项: " + "; ".join(draft_report["needs_human_completion"]))
    if lab_case.get("incomplete"):
        issues.append("lab_case 标记为 incomplete，无法自动验证")
    spec_errors = contract.validate_spec(spec)
    if spec_errors:
        issues.extend(f"spec: {err}" for err in spec_errors)
    static = contract.validate_plugin_static(plugin_path)
    if not static["ok"]:
        issues.extend(f"contract: {err}" for err in static["errors"])
    ast_violations = sandbox.ast_policy_check(plugin_path.read_text(encoding="utf-8"), str(plugin_path))
    if ast_violations:
        issues.extend(f"ast: {item}" for item in ast_violations)

    modes = lab_case.get("modes") or {}
    expected = {
        "vuln": str(((modes.get("vuln") or {}).get("expected_status") or "")),
        "safe": str(((modes.get("safe") or {}).get("expected_status") or "")),
    }
    if expected["vuln"] != "CONFIRMED":
        issues.append(f"真值口径要求 vuln 期望 CONFIRMED，实际 {expected['vuln']!r}")
    if expected["safe"] == "CONFIRMED":
        issues.append("真值口径要求 safe 不得期望 CONFIRMED")

    evidence_check = truth.verify_lab_case_evidence(lab_case)
    # 探针是否依赖靶场布置：只在该靶场的布置下成立的探针，不能只凭靶场自洽就入库。
    lab_dependency_check = lab_dependency.check_probe_lab_dependency(
        plugin_source=plugin_path.read_text(encoding="utf-8"),
        spec=spec,
        lab_case=lab_case,
        real_target_verified=bool(evidence_check.get("real_target_verified")),
        repo_root=REPO_ROOT,
    )
    validation: Dict[str, Any] = {
        "schema": 1,
        "draft_id": draft_id,
        "validated_at": datetime.now(timezone.utc).isoformat(),
        "runs_planned": runs,
        "plugin_sha256": contract.sha256_file(plugin_path),
        "lab_case_sha256": contract.sha256_file(lab_case_path),
        "spec_sha256": contract.sha256_file(spec_path),
        "expected": expected,
        "truth_provenance": str(lab_case.get("truth_provenance", "") or ""),
        "contract": static,
        "ast_policy": {"ok": not ast_violations, "violations": ast_violations},
        "lab_dependency": lab_dependency_check,
        "issues": issues,
        "runs": [],
        "verdict": "inconsistent",
        "stable": False,
        "truth_consistent": False,
        # 两个状态严格分开：靶场自洽 != 真实目标已验证
        "lab_consistent": False,
        "real_target_verified": bool(evidence_check.get("real_target_verified")),
        "truth_verification": {
            "lab_consistent": False,
            "real_target_verified": bool(evidence_check.get("real_target_verified")),
            "verification_level": str(evidence_check.get("verification_level", "none")),
            "independent_evidence": evidence_check,
            "review_blockers": [],
        },
        "note": "自动验证只证明与 lab_case 真值一致（靶场自洽）；不证明真实目标可复现，真值需人工审核独立证据",
    }

    surface_account = ""
    if isinstance(spec.get("validation"), dict):
        surface_account = str(spec["validation"].get("surface_account", "") or "")

    if not issues:
        for index in range(1, runs + 1):
            vuln_res = _run_mode(lab_case_path, "vuln", plugin_path, surface_account, timeout=plugin_timeout)
            safe_res = _run_mode(lab_case_path, "safe", plugin_path, surface_account, timeout=plugin_timeout)
            vuln_ok = vuln_res.get("status") == expected["vuln"]
            safe_ok = safe_res.get("status") == expected["safe"]
            safe_no_fp = safe_res.get("status") != "CONFIRMED"
            validation["runs"].append(
                {
                    "run": index,
                    "vuln": vuln_res,
                    "safe": safe_res,
                    "vuln_match": vuln_ok,
                    "safe_match": safe_ok,
                    "safe_no_false_positive": safe_no_fp,
                }
            )
        vuln_statuses = {str(item["vuln"].get("status")) for item in validation["runs"]}
        safe_statuses = {str(item["safe"].get("status")) for item in validation["runs"]}
        stable = len(vuln_statuses) == 1 and len(safe_statuses) == 1
        all_blocked_empty = all(
            not (item["vuln"].get("blocked_events") or []) and not (item["safe"].get("blocked_events") or [])
            for item in validation["runs"]
        )
        all_match = all(item["vuln_match"] and item["safe_match"] for item in validation["runs"])
        no_fp = all(item["safe_no_false_positive"] for item in validation["runs"])
        validation["stable"] = stable
        validation["truth_consistent"] = bool(stable and all_match and no_fp and all_blocked_empty)
        if all_blocked_empty and stable and all_match and no_fp:
            validation["verdict"] = "consistent"
        else:
            validation["verdict"] = "inconsistent"
            if not all_blocked_empty:
                issues.append("执行期间触发沙箱拦截事件（草稿试图越界）")
            if not stable:
                issues.append(f"多次运行结果不稳定: vuln={sorted(vuln_statuses)} safe={sorted(safe_statuses)}")
            if not all_match:
                issues.append(f"与真值不一致: 期望 vuln={expected['vuln']} safe={expected['safe']}")
            if not no_fp:
                issues.append("safe 靶场出现 CONFIRMED 误报")
    else:
        validation["verdict"] = "inconsistent"

    lab_consistent = validation["verdict"] == "consistent"
    validation["lab_consistent"] = lab_consistent
    validation["truth_verification"]["lab_consistent"] = lab_consistent
    blockers = validation["truth_verification"]["review_blockers"]
    if not evidence_check.get("ok"):
        blockers.append(
            "缺少独立真值证据（补丁 diff / 公告 / 真实响应抓包），审核闸门将拒绝批准："
            + "; ".join(evidence_check.get("reasons") or [])
        )
    if lab_dependency_check.get("depends_on_lab"):
        blockers.append(
            "探针依赖靶场布置（只在该靶场的布置下成立），审核闸门将拒绝批准："
            + str(lab_dependency_check.get("reason") or "")
            + "；需补真实目标双向抓包证据（truth_evidence 的 real_response 条目）"
        )
    if not validation["real_target_verified"]:
        validation["truth_verification"]["real_target_verified_note"] = (
            "尚未在真实目标上完成双向验证：当前只有独立来源证据 + 靶场自洽，不能声称真实目标已验证"
        )

    out_path = draft_dir / "validation.json"
    out_path.write_text(json.dumps(validation, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    validation["validation_path"] = str(out_path)
    return validation
