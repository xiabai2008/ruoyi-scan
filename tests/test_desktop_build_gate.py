"""桌面端发布门禁契约：引擎重建前置步骤 + build_info 壳/引擎同构建校验。"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
VERIFY = REPO / "scripts" / "verify_desktop_build_info.py"


def _git_head() -> str:
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(REPO), text=True).strip()


def test_build_flow_rebuilds_engine_before_tauri_and_packages_build_info():
    conf = json.loads((REPO / "desktop" / "src-tauri" / "tauri.conf.json").read_text(encoding="utf-8"))
    pkg = json.loads((REPO / "desktop" / "package.json").read_text(encoding="utf-8"))
    assert conf["build"]["beforeBuildCommand"] == "npm run build:desktop"
    assert "engine:build" in pkg["scripts"]
    assert "build_desktop_engine.py" in pkg["scripts"]["engine:build"]
    assert "engine:build" in pkg["scripts"]["build:desktop"]
    assert "resources/build_info.json" in conf["bundle"]["resources"]
    builder = (REPO / "scripts" / "build_desktop_engine.py").read_text(encoding="utf-8")
    for token in ("git_head", "engine_build_time", "engine_sha256", "RESOURCE_BUILD_INFO", "RUOYI_ENGINE_PREBUILT"):
        assert token in builder, f"build_desktop_engine.py missing {token}"
    workflow = (REPO / ".github" / "workflows" / "desktop-release.yml").read_text(encoding="utf-8")
    assert "python scripts/build_desktop_engine.py" in workflow
    assert "verify_desktop_build_info.py" in workflow
    assert "RUOYI_ENGINE_PREBUILT" in workflow
    assert "/api/ai/status" in workflow
    assert "installed-build-info" in workflow


def test_engine_spec_bundles_m1_ai_modules_and_prompts():
    spec = (REPO / "desktop" / "engine" / "ruoyi-scan-engine.spec").read_text(encoding="utf-8")
    assert 'os.path.join(REPO, "prompts")' in spec
    for mod in (
        "lib.ai_bootstrap",
        "lib.ai_config",
        "lib.ai_gateway",
        "lib.ai_guard",
        "lib.ai_knowledge",
        "lib.ai_setup",
        "api.routes.ai",
    ):
        assert f'"{mod}"' in spec, f"engine spec missing hiddenimport {mod}"


def test_build_rs_and_lib_rs_gate_and_version_warning():
    build_rs = (REPO / "desktop" / "src-tauri" / "build.rs").read_text(encoding="utf-8")
    for token in (
        "engine_sha256",
        "git_head",
        "build-gate",
        "embedded_build_info.json",
        "resources/build_info.json",
        "engine_version 与当前源码不一致",
        "shell_version 与当前壳版本不一致",
        "read_engine_version",
    ):
        assert token in build_rs, f"build.rs missing {token}"
    lib_rs = (REPO / "desktop" / "src-tauri" / "src" / "lib.rs").read_text(encoding="utf-8")
    assert "EMBEDDED_BUILD_INFO" in lib_rs
    assert "engine_version_warning" in lib_rs
    assert "低于桌面壳版本" in lib_rs
    assert "startup.log" in lib_rs


def _current_versions() -> tuple[str, str]:
    import re

    settings = (REPO / "config" / "settings.py").read_text(encoding="utf-8")
    engine = re.search(r'^VERSION\s*=\s*"([^"]+)"', settings, re.M).group(1)
    conf = json.loads((REPO / "desktop" / "src-tauri" / "tauri.conf.json").read_text(encoding="utf-8"))
    return engine, str(conf["version"])


def _make_fixture(tmp_path: Path) -> tuple[Path, Path, Path, dict]:
    engine_version, shell_version = _current_versions()
    engine = tmp_path / "ruoyi-scan-engine.exe"
    engine.write_bytes(b"MZ" + b"engine-bytes" * 128)
    digest = hashlib.sha256(engine.read_bytes()).hexdigest()
    info = {
        "schema_version": 1,
        "git_head": _git_head(),
        "git_dirty": False,
        "git_branch": "main",
        "engine_version": engine_version,
        "shell_version": shell_version,
        "engine_build_time": "2026-12-20T00:00:00Z",
        "engine_build_timestamp": 1,
        "engine_file": engine.name,
        "engine_size": engine.stat().st_size,
        "engine_sha256": digest,
        "pyinstaller_version": "6.22.3",
    }
    payload = json.dumps(info, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    build_info = tmp_path / "build_info.json"
    build_info.write_text(payload, encoding="utf-8")
    resources = tmp_path / "resources_build_info.json"
    resources.write_text(payload, encoding="utf-8")
    shell = tmp_path / "ruoyi-scan-desktop.exe"
    shell.write_bytes(b"MZ" + payload.encode("utf-8") + b"\x00")
    return engine, build_info, resources, info


def _run_verify(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(VERIFY), *args],
        cwd=str(REPO),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def test_verify_gate_passes_and_fails_on_engine_shell_or_git_mismatch(tmp_path):
    engine, build_info, resources, info = _make_fixture(tmp_path)
    shell = tmp_path / "ruoyi-scan-desktop.exe"
    common = ["--engine", str(engine), "--build-info", str(build_info), "--resources", str(resources)]
    ok = _run_verify(*common, "--shell", str(shell))
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert "BUILD_INFO_GATE_OK" in ok.stdout

    # 旧壳/未嵌入 build_info 的壳 -> 失败
    stale_shell = tmp_path / "stale-shell.exe"
    stale_shell.write_bytes(b"MZ-old-shell-without-build-info")
    bad_shell = _run_verify(*common, "--shell", str(stale_shell))
    assert bad_shell.returncode != 0
    assert "BUILD_INFO_GATE_FAILED" in bad_shell.stderr
    assert "未嵌入匹配的 build_info" in bad_shell.stderr

    # 引擎被替换 -> SHA256 不一致 -> 失败
    tampered_engine = tmp_path / "tampered-engine.exe"
    tampered_engine.write_bytes(engine.read_bytes() + b"x")
    bad_engine = _run_verify(
        "--engine", str(tampered_engine), "--build-info", str(build_info), "--resources", str(resources), "--skip-shell"
    )
    assert bad_engine.returncode != 0
    assert "SHA256 不一致" in bad_engine.stderr

    # 元数据 git HEAD 非当前提交 -> 失败
    bad_info = tmp_path / "bad_info.json"
    bad = dict(info)
    bad["git_head"] = "0" * 40
    bad_info.write_text(json.dumps(bad, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    bad_res = tmp_path / "bad_res.json"
    bad_res.write_text(bad_info.read_text(encoding="utf-8"), encoding="utf-8")
    bad_git = _run_verify(
        "--engine", str(engine), "--build-info", str(bad_info), "--resources", str(bad_res), "--skip-shell"
    )
    assert bad_git.returncode != 0
    assert "git HEAD 不一致" in bad_git.stderr

    # 资源副本缺失/不一致 -> 失败
    bad_res.write_text("{}", encoding="utf-8")
    bad_resource = _run_verify(
        "--engine", str(engine), "--build-info", str(build_info), "--resources", str(bad_res), "--skip-shell"
    )
    assert bad_resource.returncode != 0
    assert "资源 build_info" in bad_resource.stderr or "不一致" in bad_resource.stderr

    # 版本门禁：旧版本（2.5.0）build_info 在当前源码版本下必须被拦截
    old_ver = tmp_path / "old_ver_info.json"
    old_info = dict(info, engine_version="2.5.0", shell_version="2.5.0")
    old_ver.write_text(json.dumps(old_info, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    old_res = tmp_path / "old_ver_res.json"
    old_res.write_text(old_ver.read_text(encoding="utf-8"), encoding="utf-8")
    old_shell = tmp_path / "old_ver_shell.exe"
    old_shell.write_bytes(b"MZ" + old_ver.read_text(encoding="utf-8").encode("utf-8"))
    bad_ver = _run_verify(
        "--engine",
        str(engine),
        "--build-info",
        str(old_ver),
        "--resources",
        str(old_res),
        "--shell",
        str(old_shell),
    )
    assert bad_ver.returncode != 0
    assert "engine_version 与当前源码不一致" in bad_ver.stderr
    assert "shell_version 与当前源码不一致" in bad_ver.stderr
    assert "BUILD_INFO_GATE_FAILED" in bad_ver.stderr
