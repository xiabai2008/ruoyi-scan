#!/usr/bin/env python3
"""发布门禁：校验桌面壳与嵌入引擎来自同一次构建（build_info.json 一致性）。

检查项：
1. build_info.json 必填字段与格式；
2. 引擎 exe 的 SHA256 / 大小与 build_info 完全一致；
3. git HEAD 与当前工作区一致（防止拿旧引擎/旧元数据打包）；
4. 资源副本 desktop/src-tauri/resources/build_info.json 与 build_info 一致；
5. 桌面壳 exe 内确实嵌入了同一份 build_info（engine_sha256 / git_head / engine_build_time）；
6. 可选：安装目录中的 build_info.json 与自解压引擎 hash 一致（NSIS 安装包冒烟用）。

任一项不一致直接非零退出。CI 见 desktop-release.yml；本地用于发布前自检。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def _force_utf8_stdio() -> None:
    """Windows CI 默认 cp1252：中文 stderr 会被写成字面 \\uXXXX，测试断言与日志不可读。

    与 export_plugin_list.py 同样的处理：本地（UTF-8 控制台）与 CI（cp1252）输出一致。
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors="replace")


_force_utf8_stdio()

REQUIRED_KEYS = (
    "schema_version",
    "git_head",
    "engine_build_time",
    "engine_sha256",
    "engine_size",
    "engine_version",
    "shell_version",
    "git_dirty",
)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _git_head() -> str:
    proc = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=str(REPO),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git rev-parse HEAD 失败：{proc.stderr.strip()}")
    return proc.stdout.strip()


def _expected_versions() -> tuple[str, str]:
    """读取当前源码期望的引擎/壳版本（config/settings.py 与 tauri.conf.json）。"""
    import re

    settings = (REPO / "config" / "settings.py").read_text(encoding="utf-8")
    m = re.search(r'^VERSION\s*=\s*"([^"]+)"', settings, re.M)
    engine_version = m.group(1) if m else ""
    try:
        conf = json.loads((REPO / "desktop" / "src-tauri" / "tauri.conf.json").read_text(encoding="utf-8"))
        shell_version = str(conf.get("version") or "")
    except (OSError, ValueError):
        shell_version = ""
    return engine_version, shell_version


def _load_json(path: Path, label: str) -> dict:
    if not path.is_file():
        raise RuntimeError(f"{label} 不存在：{path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"{label} 解析失败（{path}）：{exc}") from exc
    if not isinstance(data, dict):
        raise RuntimeError(f"{label} 不是 JSON 对象：{path}")
    return data


def verify(args: argparse.Namespace) -> list[str]:
    errors: list[str] = []
    checks: list[str] = []

    info = _load_json(Path(args.build_info), "build_info.json")
    missing = [k for k in REQUIRED_KEYS if k not in info]
    if missing:
        errors.append(f"build_info 缺少字段：{missing}")
        return errors
    if info.get("schema_version") != 1:
        errors.append(f"build_info.schema_version 非法：{info.get('schema_version')!r}")
    # 版本门禁：旧版本引擎/build_info 即使 git/SHA 一致也不得在新版本源码下打包
    expected_engine, expected_shell = _expected_versions()
    expected_engine = args.expected_engine_version or expected_engine
    expected_shell = args.expected_shell_version or expected_shell
    if expected_engine and info.get("engine_version") != expected_engine:
        errors.append(
            f"engine_version 与当前源码不一致：build_info={info.get('engine_version')!r} 期望={expected_engine!r}"
            "（旧引擎/旧 build_info，请重新运行 scripts/build_desktop_engine.py）"
        )
    if expected_shell and info.get("shell_version") != expected_shell:
        errors.append(
            f"shell_version 与当前源码不一致：build_info={info.get('shell_version')!r} 期望={expected_shell!r}"
            "（请重新构建桌面壳/安装包）"
        )
    checks.append(
        f"build_info: git_head={str(info.get('git_head'))[:12]} "
        f"engine_version={info.get('engine_version')} shell_version={info.get('shell_version')} "
        f"build_time={info.get('engine_build_time')}"
    )

    # 2. 引擎 exe 与 build_info
    engine = Path(args.engine)
    if not engine.is_file():
        errors.append(f"引擎 exe 不存在：{engine}")
    else:
        actual_size = engine.stat().st_size
        actual_sha = _sha256(engine)
        if actual_size != info.get("engine_size"):
            errors.append(f"引擎大小不一致：build_info={info.get('engine_size')} 实际={actual_size}")
        if actual_sha != info.get("engine_sha256"):
            errors.append(f"引擎 SHA256 不一致：build_info={info.get('engine_sha256')} 实际={actual_sha}")
        if not errors:
            checks.append(f"engine: {engine} ({actual_size} bytes, sha256={actual_sha})")

    # 3. git HEAD
    try:
        head = _git_head()
        if head != info.get("git_head"):
            errors.append(f"git HEAD 不一致：build_info={info.get('git_head')} 当前={head}（引擎不是当前提交构建）")
        else:
            checks.append(f"git HEAD: {head}")
    except RuntimeError as exc:
        errors.append(str(exc))

    # 4. 资源副本
    resources = Path(args.resources)
    if not resources.is_file():
        errors.append(f"资源 build_info 不存在：{resources}（tauri 打包会漏带 build_info.json）")
    else:
        try:
            res_info = _load_json(resources, "资源 build_info")
            if res_info != info:
                errors.append(f"资源 build_info 与引擎 build_info 不一致：{resources}")
            else:
                checks.append(f"resources build_info: {resources}")
        except RuntimeError as exc:
            errors.append(str(exc))

    # 5. 壳内嵌 build_info 标记
    if not args.skip_shell:
        shell = Path(args.shell)
        if not shell.is_file():
            errors.append(f"桌面壳 exe 不存在：{shell}")
        else:
            raw = shell.read_bytes()
            markers = {
                "engine_sha256": f'"engine_sha256": "{info.get("engine_sha256")}"'.encode(),
                "engine_build_time": f'"engine_build_time": "{info.get("engine_build_time")}"'.encode(),
                "git_head": f'"git_head": "{info.get("git_head")}"'.encode(),
            }
            missing_markers = [k for k, needle in markers.items() if needle not in raw]
            if missing_markers:
                errors.append(
                    f"桌面壳未嵌入匹配的 build_info 标记（{missing_markers}）："
                    f"壳可能是旧构建或未通过 build.rs 门禁：{shell}"
                )
            else:
                checks.append(f"shell embedded build_info: {shell}")

    # 6. 安装目录校验（可选）
    if args.installed_build_info:
        try:
            inst_info = _load_json(Path(args.installed_build_info), "安装目录 build_info")
            if inst_info != info:
                errors.append(f"安装包内 build_info 与构建产物不一致：{args.installed_build_info}")
            else:
                checks.append(f"installed build_info: {args.installed_build_info}")
        except RuntimeError as exc:
            errors.append(str(exc))
    if args.installed_engine:
        inst_engine = Path(args.installed_engine)
        if not inst_engine.is_file():
            errors.append(f"安装/自解压引擎不存在：{inst_engine}")
        else:
            inst_sha = _sha256(inst_engine)
            inst_size = inst_engine.stat().st_size
            if inst_sha != info.get("engine_sha256") or inst_size != info.get("engine_size"):
                errors.append(f"安装/自解压引擎与 build_info 不一致：sha256={inst_sha} size={inst_size}")
            else:
                checks.append(f"installed/extracted engine: {inst_engine} ({inst_size} bytes, sha256={inst_sha})")

    for line in checks:
        print(f"[OK] {line}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="校验桌面壳与引擎 build_info 来自同一次构建")
    parser.add_argument("--build-info", default=str(REPO / "desktop" / "engine" / "dist" / "build_info.json"))
    parser.add_argument("--engine", default=str(REPO / "desktop" / "engine" / "dist" / "ruoyi-scan-engine.exe"))
    parser.add_argument("--resources", default=str(REPO / "desktop" / "src-tauri" / "resources" / "build_info.json"))
    parser.add_argument(
        "--shell", default=str(REPO / "desktop" / "src-tauri" / "target" / "release" / "ruoyi-scan-desktop.exe")
    )
    parser.add_argument("--skip-shell", action="store_true", help="仅校验引擎与 build_info（门禁失败演示用）")
    parser.add_argument("--installed-build-info", default="", help="安装目录中的 build_info.json 路径")
    parser.add_argument("--installed-engine", default="", help="安装后自解压引擎 exe 路径")
    parser.add_argument("--expected-engine-version", default="", help="覆盖期望引擎版本（默认读 config/settings.py）")
    parser.add_argument("--expected-shell-version", default="", help="覆盖期望壳版本（默认读 tauri.conf.json）")
    args = parser.parse_args()
    errors = verify(args)
    if errors:
        for err in errors:
            print(f"[FAIL] {err}", file=sys.stderr)
        print("BUILD_INFO_GATE_FAILED", file=sys.stderr)
        return 1
    print("BUILD_INFO_GATE_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
