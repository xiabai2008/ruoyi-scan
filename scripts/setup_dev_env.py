#!/usr/bin/env python3
"""本地开发环境体检 / 重建（让「本地绿」与「CI 绿」是同一件事）

背景：2026-12-04 实测发现，本地 venv 与仓库声明全面漂移——
  - ruff 0.16.2（pin 0.17.6）、mypy 2.1.0（pin 2.4.1）、httpx2 2.13.1（pin >=2.14.0）；
  - venv 里装着 numpy，core/report_xlsx.py → openpyxl -> numpy 的链路让
    mypy core/ --strict 在本地报语法错（numpy 2.5 的 stub 用 3.12 才有的语法），
    而 CI 环境干净所以不报 —— 门禁在本地形同虚设。

子命令：
  --check（默认）：体检当前解释器，只报不改。检查三类——
      1) requirements-dev.txt 里的每个包是否装齐（== 约束的还比版本号）；
      2) CI 门禁脚本是否齐备；
      3) 实跑一次 mypy core/ --strict（最容易被环境打断的一步）。
  --install：创建虚拟环境并安装 requirements-dev.txt + 项目本体。
      默认不动已存在的 .venv（避免手一滑把调好的环境清空）；
      要覆盖必须显式加 --force。

用法：
  python scripts/setup_dev_env.py                    # 体检
  python scripts/setup_dev_env.py --install          # 在不存在的 venv 上安装
  python scripts/setup_dev_env.py --install --force  # 覆盖已存在的 .venv（危险）

退出码：0 体检通过；1 存在漂移 / 安装失败。
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import venv
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DEFAULT_VENV_DIR = REPO / ".venv"
REQUIREMENTS_DEV = REPO / "requirements-dev.txt"

# 受管工具：版本必须与 pyproject [dev] 完全一致（由 scripts/check_toolchain_pins.py 在 CI 断言）
MANAGED = ("ruff", "mypy")

# CI 必跑、且必须存在的门禁脚本（缺任何一个都会让 CI 红）
GATE_SCRIPTS = (
    "check_deps.py",
    "check_version.py",
    "check_plugin_count_ssot.py",
    "check_framework_registration.py",
    "check_toolchain_pins.py",
    "verification_matrix.py",
    "export_plugin_list.py",
)


def _read_pyproject_dev_pins() -> dict:
    """从 pyproject.toml 的 [project.optional-dependencies].dev 取 name==version 形态的 pin。

    不用 tomllib：项目运行时支持 3.8+，tomllib 要 3.11+。这里只需要这一种形态，
    用正则足够，且与 check_toolchain_pins.py 的口径一致。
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


def _read_requirements_dev() -> list:
    """读 requirements-dev.txt 的依赖行，返回 [(包名, 约束)]。

    约束形如 ==0.17.6 / >=2.14.0 / 空串（无约束）。extras（uvicorn[standard]）取包名。
    """
    out = []
    for raw in REQUIREMENTS_DEV.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("-r ") or line.startswith("--"):
            continue
        m = re.match(r"^([A-Za-z][A-Za-z0-9_.-]*)\s*(\[[^\]]*\])?\s*([<>=!~][^\s]*)?$", line)
        if not m:
            continue
        out.append((m.group(1).lower().replace("_", "-"), (m.group(3) or "").strip()))
    return out


def _installed_version(pkg: str) -> str:
    """返回已安装版本；未安装返回空串。"""
    try:
        from importlib.metadata import version

        return version(pkg)
    except Exception:
        return ""


def _check_mypy_gate() -> tuple:
    """实跑一次 mypy core/ 门禁，确认本地能跑通（最容易被环境打断的一步）。"""
    cmd = [
        sys.executable,
        "-m",
        "mypy",
        "core/",
        "--strict",
        "--ignore-missing-imports",
        "--no-warn-unused-ignores",
    ]
    proc = subprocess.run(cmd, cwd=str(REPO), capture_output=True, text=True)
    lines = (proc.stdout or proc.stderr).strip().splitlines()
    return proc.returncode == 0, (lines[-1] if lines else "")


def _venv_python(venv_dir: Path) -> Path:
    """返回虚拟环境里的解释器路径（跨平台）。"""
    if os.name == "nt":
        return venv_dir / "Scripts" / "python.exe"
    return venv_dir / "bin" / "python"


def _install(venv_dir: Path, force: bool) -> int:
    """创建虚拟环境并安装开发依赖 + 项目本体。"""
    if venv_dir.exists():
        if not force:
            print("[!] {} 已存在，未做任何改动。".format(venv_dir))
            print("    确认要覆盖（会删除该目录下的全部内容）请加 --force。")
            return 1
        print("[*] 覆盖虚拟环境：{}".format(venv_dir))
        shutil.rmtree(venv_dir)
    else:
        print("[*] 创建虚拟环境：{}".format(venv_dir))
    venv.EnvBuilder(with_pip=True).create(str(venv_dir))

    py = _venv_python(venv_dir)
    steps = (
        [str(py), "-m", "pip", "install", "--upgrade", "pip"],
        [str(py), "-m", "pip", "install", "-r", str(REQUIREMENTS_DEV)],
        [str(py), "-m", "pip", "install", "-e", str(REPO)],
    )
    for cmd in steps:
        print("[*] 运行：{}".format(" ".join(cmd)))
        rc = subprocess.run(cmd, cwd=str(REPO)).returncode
        if rc != 0:
            print("[!] 安装失败（退出码 {}）：{}".format(rc, " ".join(cmd)))
            return rc
    print("[+] 环境重建完成")
    print("    接着跑：{} scripts/setup_dev_env.py --check".format(_venv_python(venv_dir)))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="本地开发环境体检 / 重建")
    ap.add_argument("--check", action="store_true", help="只体检不修改（默认行为）")
    ap.add_argument("--install", action="store_true", help="创建虚拟环境并安装依赖")
    ap.add_argument("--force", action="store_true", help="--install 时允许覆盖已存在的虚拟环境")
    ap.add_argument("--venv-dir", default=None, help="--install 目标目录（默认 .venv）")
    ap.add_argument("--skip-mypy", action="store_true", help="体检时跳过 mypy 实跑（较慢）")
    args = ap.parse_args()

    if args.install:
        target = Path(args.venv_dir).resolve() if args.venv_dir else DEFAULT_VENV_DIR
        return _install(target, args.force)

    print("[*] 解释器：{}".format(sys.executable))
    print("[*] Python  ：{}".format(sys.version.split()[0]))

    errors = []
    pins = _read_pyproject_dev_pins()

    print("[*] 1/3 开发依赖是否装齐（requirements-dev.txt）：")
    for name, constraint in _read_requirements_dev():
        got = _installed_version(name)
        if not got:
            errors.append("{} 未安装（requirements-dev.txt 要求 {}）".format(name, constraint or "任意版本"))
            continue
        if constraint.startswith("==") and got != constraint[2:]:
            errors.append("{} 版本漂移：已装 {}，要求 {}".format(name, got, constraint))
            continue
        print("    OK {:22s} {}".format(name, got))

    print("[*] 2/3 受管工具版本（ruff / mypy，须与 pyproject [dev] 一致）：")
    for tool in MANAGED:
        want = pins.get(tool, "")
        got = _installed_version(tool)
        if not want:
            errors.append("pyproject [dev] 未声明 {} 的 pin".format(tool))
        elif not got:
            errors.append("{} 未安装（pin={}）".format(tool, want))
        elif got != want:
            errors.append("{} 版本漂移：已装 {}，pin {}".format(tool, got, want))
        else:
            print("    OK {:22s} {}".format(tool, got))

    print("[*] 3/3 门禁脚本齐备性：")
    for name in GATE_SCRIPTS:
        if not (REPO / "scripts" / name).exists():
            errors.append("门禁脚本缺失：scripts/{}".format(name))
        else:
            print("    OK {}".format(name))

    if not args.skip_mypy:
        ok, msg = _check_mypy_gate()
        if ok:
            print("    OK mypy core/ --strict 门禁可跑通")
        else:
            errors.append("mypy core/ 门禁未通过：{}".format(msg))

    if errors:
        print("[!] 本地环境与仓库声明不一致：")
        for e in errors:
            print("    - {}".format(e))
        print("")
        print("    修复：python scripts/setup_dev_env.py --install --force（重建 .venv 到 pin 版本）")
        return 1

    print("[+] 本地环境与仓库声明一致（依赖齐备 / 工具版本一致 / 门禁脚本齐备 / mypy 门禁可跑）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
