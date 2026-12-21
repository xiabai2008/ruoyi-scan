#!/usr/bin/env python3
"""构建桌面端嵌入引擎（PyInstaller）并写入可校验的 build_info.json。

用法（仓库根或 desktop 目录均可）：
    python scripts/build_desktop_engine.py
    npm --prefix desktop run engine:build

设计：
- 复用既有 spec：desktop/engine/ruoyi-scan-engine.spec（不另造打包体系）；
- 优先使用本地 desktop/engine/.venv-build 解释器；CI 中不存在该 venv 时退回当前
  解释器（CI 已按 desktop-release.yml 安装固定版本 PyInstaller 与运行依赖）；
- 每次构建刷新 desktop/engine/dist/build_info.json 与
  desktop/src-tauri/resources/build_info.json（供 Tauri bundle.resources 打进安装包）；
- build_info 含 git HEAD / 引擎构建时间 / 引擎 SHA256，供 build.rs 编译期门禁与
  scripts/verify_desktop_build_info.py 发布门禁校验壳与引擎来自同一次构建。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
ENGINE_DIR = REPO / "desktop" / "engine"
SPEC = ENGINE_DIR / "ruoyi-scan-engine.spec"
DIST_DIR = ENGINE_DIR / "dist"
WORK_DIR = ENGINE_DIR / "build"
ENGINE_EXE = DIST_DIR / "ruoyi-scan-engine.exe"
BUILD_INFO = DIST_DIR / "build_info.json"
RESOURCE_BUILD_INFO = REPO / "desktop" / "src-tauri" / "resources" / "build_info.json"
TAURI_CONF = REPO / "desktop" / "src-tauri" / "tauri.conf.json"
SETTINGS_PY = REPO / "config" / "settings.py"
MIN_ENGINE_BYTES = 1_000_000


def _log(msg: str) -> None:
    print(f"[engine-build] {msg}", flush=True)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _git(args: list[str]) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(REPO),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        raise SystemExit(f"git {' '.join(args)} 失败：{proc.stderr.strip()}")
    return proc.stdout.strip()


def _git_state() -> tuple[str, bool, str]:
    head = _git(["rev-parse", "HEAD"])
    dirty = bool(_git(["status", "--porcelain"]))
    try:
        branch = _git(["rev-parse", "--abbrev-ref", "HEAD"])
    except SystemExit:
        branch = ""
    return head, dirty, branch


def _project_versions() -> tuple[str, str]:
    try:
        settings_text = SETTINGS_PY.read_text(encoding="utf-8")
        m = re.search(r'^VERSION\s*=\s*"([^"]+)"', settings_text, re.M)
        engine_version = m.group(1) if m else ""
    except OSError:
        engine_version = ""
    try:
        conf = json.loads(TAURI_CONF.read_text(encoding="utf-8"))
        shell_version = str(conf.get("version") or "")
    except (OSError, ValueError) as exc:
        raise SystemExit(f"读取 tauri.conf.json 版本失败：{exc}") from exc
    if not engine_version or not shell_version:
        raise SystemExit(f"无法解析版本号：engine={engine_version!r} shell={shell_version!r}")
    # 版本一致性前置校验：避免打出「壳 2.6.0 / 引擎 2.5.0」这类不一致安装包
    try:
        cargo_text = (REPO / "desktop" / "src-tauri" / "Cargo.toml").read_text(encoding="utf-8")
        cargo_sec = cargo_text.split("[package]", 1)[1] if "[package]" in cargo_text else cargo_text
        cm = re.search(r'^version\s*=\s*"([^"]+)"', cargo_sec, re.M)
        cargo_version = cm.group(1) if cm else ""
        pkg = json.loads((REPO / "desktop" / "package.json").read_text(encoding="utf-8"))
        pkg_version = str(pkg.get("version") or "")
    except (OSError, ValueError) as exc:
        raise SystemExit(f"读取壳版本来源失败：{exc}") from exc
    versions = {
        "settings.VERSION": engine_version,
        "tauri.conf.json": shell_version,
        "Cargo.toml": cargo_version,
        "desktop/package.json": pkg_version,
    }
    if len(set(versions.values())) != 1:
        raise SystemExit(f"版本号不一致，拒绝构建：{versions}")
    return engine_version, shell_version


def _select_python(explicit: str | None) -> Path:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    env_py = os.environ.get("RUOYI_ENGINE_PYTHON")
    if env_py:
        candidates.append(Path(env_py))
    if os.name == "nt":
        candidates.append(ENGINE_DIR / ".venv-build" / "Scripts" / "python.exe")
    else:
        candidates.append(ENGINE_DIR / ".venv-build" / "bin" / "python")
    candidates.append(Path(sys.executable))
    for cand in candidates:
        if cand.is_file():
            return cand
    raise SystemExit("找不到可用的构建 Python 解释器")


def _pyinstaller_version(py: Path) -> str:
    proc = subprocess.run(
        [str(py), "-m", "PyInstaller", "--version"],
        cwd=str(REPO),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        raise SystemExit(
            f"构建解释器 {py} 未安装 PyInstaller（{proc.stderr.strip() or proc.stdout.strip()}）。\n"
            "本地请运行 desktop/engine/build-engine.cmd 或 pip install pyinstaller；CI 见 desktop-release.yml。"
        )
    return proc.stdout.strip().splitlines()[-1].strip()


def _load_build_info() -> dict:
    try:
        return json.loads(BUILD_INFO.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SystemExit(f"build_info.json 缺失或损坏（{BUILD_INFO}）：{exc}") from exc


def _verify_prebuilt() -> None:
    """RUOYI_ENGINE_PREBUILT=1：复用刚构建好的引擎，但仍严格执行一致性校验。"""
    if not ENGINE_EXE.is_file():
        raise SystemExit(f"RUOYI_ENGINE_PREBUILT=1 但引擎产物不存在：{ENGINE_EXE}")
    info = _load_build_info()
    size = ENGINE_EXE.stat().st_size
    digest = _sha256(ENGINE_EXE)
    head, _dirty, _branch = _git_state()
    errors = []
    if info.get("engine_size") != size:
        errors.append(f"engine_size 不一致：build_info={info.get('engine_size')} 实际={size}")
    if info.get("engine_sha256") != digest:
        errors.append("engine_sha256 不一致（引擎文件与 build_info 不匹配）")
    if info.get("git_head") != head:
        errors.append(f"git_head 不一致：build_info={info.get('git_head')} 当前={head}")
    if not RESOURCE_BUILD_INFO.is_file() or RESOURCE_BUILD_INFO.read_bytes() != BUILD_INFO.read_bytes():
        errors.append(f"资源副本缺失或与构建信息不一致：{RESOURCE_BUILD_INFO}")
    if errors:
        raise SystemExit("预构建引擎门禁失败：\n  - " + "\n  - ".join(errors))
    _log(f"复用预构建引擎：{ENGINE_EXE.name} ({size} bytes, sha256={digest})")


def build(skip_prebuilt_check: bool = False) -> None:
    if os.environ.get("RUOYI_ENGINE_PREBUILT") == "1" and not skip_prebuilt_check:
        _verify_prebuilt()
        return

    py = _select_python(None)
    pyinstaller_ver = _pyinstaller_version(py)
    head, dirty, branch = _git_state()
    engine_version, shell_version = _project_versions()
    _log(f"解释器：{py}")
    _log(f"源码版本：engine={engine_version} shell={shell_version} git={head[:12]} dirty={dirty} branch={branch}")

    # 任何构建前清理旧 build_info，避免构建失败后残留的旧元数据被误当成新产物
    for stale in (BUILD_INFO, RESOURCE_BUILD_INFO):
        try:
            stale.unlink()
        except FileNotFoundError:
            pass

    cmd = [
        str(py),
        "-m",
        "PyInstaller",
        str(SPEC),
        "--noconfirm",
        "--distpath",
        str(DIST_DIR),
        "--workpath",
        str(WORK_DIR),
    ]
    _log("执行：" + " ".join(cmd))
    proc = subprocess.run(cmd, cwd=str(REPO))
    if proc.returncode != 0:
        raise SystemExit(f"PyInstaller 构建失败，退出码 {proc.returncode}")

    if not ENGINE_EXE.is_file():
        raise SystemExit(f"构建完成但未找到引擎产物：{ENGINE_EXE}")
    size = ENGINE_EXE.stat().st_size
    if size < MIN_ENGINE_BYTES:
        raise SystemExit(f"引擎产物疑似不完整：{size} bytes < {MIN_ENGINE_BYTES}")
    digest = _sha256(ENGINE_EXE)
    build_time = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    info = {
        "schema_version": 1,
        "git_head": head,
        "git_dirty": dirty,
        "git_branch": branch,
        "engine_version": engine_version,
        "shell_version": shell_version,
        "engine_build_time": build_time,
        "engine_build_timestamp": int(time.time()),
        "engine_file": ENGINE_EXE.name,
        "engine_size": size,
        "engine_sha256": digest,
        "pyinstaller_version": pyinstaller_ver,
    }
    payload = json.dumps(info, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    BUILD_INFO.write_text(payload, encoding="utf-8", newline="\n")
    RESOURCE_BUILD_INFO.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(BUILD_INFO, RESOURCE_BUILD_INFO)
    _log(f"产物：{ENGINE_EXE} ({size} bytes, sha256={digest})")
    _log(f"构建信息：{BUILD_INFO} / {RESOURCE_BUILD_INFO}")
    _log(f"构建时间：{build_time}  git_head={head} dirty={dirty}")


def main() -> int:
    parser = argparse.ArgumentParser(description="构建桌面嵌入引擎并生成 build_info.json")
    parser.add_argument("--verify-prebuilt", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    build(skip_prebuilt_check=bool(args.verify_prebuilt))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
