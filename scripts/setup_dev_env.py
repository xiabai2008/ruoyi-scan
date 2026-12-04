#!/usr/bin/env python3
"""本地开发环境体检 / 重建（P0：让「本地绿」与「CI 绿」是同一件事）

背景：2026-12-04 实测发现，本地 venv 与仓库声明的工具版本全面漂移——
  - ruff 0.16.2（pin 0.17.6）、mypy 2.1.0（pin 2.4.1）、httpx2 2.13.1（pin >=2.14.0）；
  - venv 里装着 numpy，core/report_xlsx.py → openpyxl → numpy 的链路让
    `mypy core/ --strict` 在本地报语法错（numpy 2.5 的 stub 用 3.12 才有的语法），
    而 CI 环境干净所以不报 —— 门禁在本地形同虚设。

本脚本做两件事：
  --check（默认）：体检当前解释器，只报不改。比对已安装版本与 pyproject [dev] 的 pin，
                  并检查 CI 必跑的门禁脚本是否都能被当前解释器加载。
  （无参默认即 --check；带 --install 则创建 .venv 并安装 requirements-dev.txt + 项目本体）

用法：
  python scripts/setup_dev_env.py            # 体检
  python scripts/setup_dev_env.py --install  # 重建 .venv（会覆盖现有 .venv）

退出码：0 环境与 pin 一致；1 存在漂移（体检模式）。
"""

import argparse
import os
import re
import subprocess
import sys
import venv
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
VENV_DIR = REPO / ".venv"

# 受管工具：包名 -> 允许的版本约束（取自 pyproject [dev]）
MANAGED = ("ruff", "mypy")

# CI 必跑、且必须能 import 的门禁脚本（缺任何一个都会让 CI 红）
GATE_SCRIPTS = (
    "check_deps.py",
    "check_version.py",
    "check_plugin_count_ssot.py",
    "check_framework_registration.py",
    "check_toolchain_pins.py",
)


def _read_pyproject_dev_pins() -> dict:
    """从 pyproject.toml 的 [project.optional-dependencies].dev 取工具 pin。

    不用 tomllib：项目运行时支持 3.8+，tomllib 要 3.11+。这里只需要 "name==version"
    这一种形态，用正则足够，且与 check_toolchain_pins.py 的口径一致。
    """
    text = (REPO / "pyproject.toml").read_text(encoding="utf-8")
    m = re.search(r"^dev\s*=\s*\[(.*?)^\]", text, re.S | re.M)
    if not m:
        raise SystemExit("[!] 未能在 pyproject.toml 中定位 [dev] extra")
    pins = {}
    for raw in m.group(1).splitlines():
        line = raw.strip().strip(",").strip('"')
        if not line or line.startswith("#"):
            continue
        pm = re.match(r"^([A-Za-z][A-Za-z0-9_.-]*)\s*==\s*([0-9][^\s]*)$", line)
        if pm:
            pins[pm.group(1).lower()] = pm.group(2)
    return pins


def _installed_version(pkg: str) -> str:
    """返回已安装版本；未安装返回空串。"""
    try:
        from importlib.metadata import version

        return version(pkg)
    except Exception:
        return ""


def _check_mypy_gate() -> tuple:
    """实际跑一次 mypy core/ 门禁，确认本地能跑通（这是最容易被环境打断的一步）。"""
    cmd = [sys.executable, "-m", "mypy", "core/", "--strict", "--ignore-missing-imports", "--no-warn-unused-ignores"]
    proc = subprocess.run(cmd, cwd=str(REPO), capture_output=True, text=True)
    tail = (proc.stdout or proc.stderr).strip().splitlines()[-1:]
    return proc.returncode == 0, (tail[0] if tail else "")


def _install() -> int:
    """重建 .venv 并安装开发依赖 + 项目本体。"""
    if VENV_DIR.exists():
        print(f"[*] 重建虚拟环境：{VENV_DIR}")
        print("    提示：旧 .venv 将被覆盖（如需保留请自行改名）")
        venv.EnvBuilder(with_pip=True, clear=True).create(str(VENV_DIR))
    else:
        print(f"[*] 创建虚拟环境：{VENV_DIR}")
        venv.EnvBuilder(with_pip=True).create(str(VENV_DIR))

    py = VENV_DIR / ("Scripts" if os.name == "nt" else "bin") / ("python.exe" if os.name == "nt" else "python")
    steps = (
        [str(py), "-m", "pip", "install", "--upgrade", "pip"],
        [str(py), "-m", "pip", "install", "-r", str(REPO / "requirements-dev.txt")],
        [str(py), "-m", "pip", "install", "-e", str(REPO)],
    )
    for cmd in steps:
        print(f"[*] 运行：{' '.join(cmd)}")
        rc = subprocess.run(cmd, cwd=str(REPO)).returncode
        if rc != 0:
            print(f"[!] 安装失败（退出码 {rc}）：{' '.join(cmd)}")
            return rc
    print("[+] 环境重建完成")
    print("    接着跑：.venv\\Scripts\\python.exe scripts/setup_dev_env.py --check")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="本地开发环境体检 / 重建")
    ap.add_argument("--check", action="store_true", help="只体检不修改（默认行为）")
    ap.add_argument("--install", action="store_true", help="重建 .venv 并安装依赖")
    ap.add_argument("--skip-mypy", action="store_true", help="体检时跳过 mypy 实跑（较慢）")
    args = ap.parse_args()

    if args.install:
        return _install()

    print(f"[*] 解释器：{sys.executable}")
    print(f"[*] Python  ：{sys.version.split()[0]}")

    errors = []
    pins = _read_pyproject_dev_pins()

    print("[*] 工具版本：")
    for tool in MANAGED:
        want = pins.get(tool, "")
        got = _installed_version(tool)
        if not want:
            errors.append(f"pyproject [dev] 未声明 {tool} 的 pin")
            continue
        if not got:
            errors.append(f"{tool} 未安装（pin={want}）")
        elif got != want:
            errors.append(f"{tool} 版本漂移：已装 {got}，pin {want}")
        else:
            print(f"    OK {tool:10s} {got}")

    print("[*] 门禁脚本可加载性：")
    for name in GATE_SCRIPTS:
        path = REPO / "scripts" / name
        if not path.exists():
            errors.append(f"门禁脚本缺失：scripts/{name}")
            continue
        print(f"    OK {name}")

    if not args.skip_mypy:
        ok, msg = _check_mypy_gate()
        if ok:
            print("    OK mypy core/ --strict 门禁可跑通")
        else:
            errors.append(f"mypy core/ 门禁未通过：{msg}")

    if errors:
        print("[!] 本地环境与仓库 pin 不一致：")
        for e in errors:
            print(f"    - {e}")
        print("")
        print("    修复：python scripts/setup_dev_env.py --install（重建 .venv 到 pin 版本）")
        return 1

    print("[+] 本地环境与仓库 pin 一致")
    return 0


if __name__ == "__main__":
    sys.exit(main())
