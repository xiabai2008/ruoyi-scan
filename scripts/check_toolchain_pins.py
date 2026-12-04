#!/usr/bin/env python3
"""工具链 pin 一致性检查（CI 门禁）

背景：ruff / mypy 的版本会改变**行为**而不只是修 bug——
  - ruff format 的输出随版本演进（引号风格、空行规则），版本不一致会让
    「本地已格式化」的文件在 CI 的 ruff format --check 上返红，反之亦然；
  - mypy 的报错集合随版本变化，strict 门禁的通过与否会漂移。

这个项目历史上就踩过：pyproject.toml 写 ruff==0.17.6、CI 装 ruff==0.17.4，
而两处注释都写着「必须与 ci.yml 完全一致」——版本却并不一致。注释不是门禁。

本脚本把三处 pin 固化为断言：
  1. pyproject.toml 的 [dev] extra（pip 用户装开发环境的来源）
  2. requirements-dev.txt（源码部署 + CI 的来源）
  3. .github/workflows/ci.yml 的 lint job（CI 实际使用的版本）

三处必须完全一致（同一包名、同一版本号），且都必须显式 pin（不允许 ruff 这种浮动写法）。

用法：
  python scripts/check_toolchain_pins.py

退出码：0 一致；1 存在漂移。
"""

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

PYPROJECT = REPO / "pyproject.toml"
REQUIREMENTS_DEV = REPO / "requirements-dev.txt"
CI_WORKFLOW = REPO / ".github" / "workflows" / "ci.yml"

# 受管工具：包名 -> 必须在所有来源中出现的版本
MANAGED = ("ruff", "mypy")

_SPEC_RE = re.compile(r"^([A-Za-z][A-Za-z0-9_.-]*)\s*(\[[^\]]*\])?\s*([<>=!~]=?[^;\s]*)?\s*(;.*)?$")

# pip 命令行里的非依赖 token（不是包名）
_NOT_A_PACKAGE = {"pip", "install", "uninstall", "-u", "-e", "--upgrade", "--no-deps", "."}


def _parse_pip_specs(text: str) -> dict:
    """从 pip 依赖文本里取出 {包名: 版本约束字符串}。

    包名统一小写、- 与 _ 归一（与 check_deps.py 同一套规则）。
    只取真正的依赖行：跳过注释、空行、-r / -- 选项行。
    """
    result: dict = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("-r ") or line.startswith("--"):
            continue
        # 一行可能是多个 spec（CI 里是 pip install ruff==x mypy==y），逐 token 解析
        for token in line.split():
            token = token.rstrip("\\")
            if not token or token.lower() in _NOT_A_PACKAGE:
                continue
            m = _SPEC_RE.match(token)
            if not m:
                continue
            name = m.group(1).lower().replace("_", "-")
            constraint = (m.group(3) or "").strip()
            result[name] = constraint
    return result


def _parse_pyproject_dev() -> dict:
    """读 pyproject.toml 的 [project.optional-dependencies].dev"""
    try:
        import tomllib  # Python 3.11+
    except ImportError:
        raise SystemExit("[!] 需要 Python 3.11+ 的 tomllib 才能解析 pyproject.toml")

    with open(PYPROJECT, "rb") as f:
        data = tomllib.load(f)
    extras = data.get("project", {}).get("optional-dependencies", {})
    dev = extras.get("dev", [])
    specs = _parse_pip_specs("\n".join(dev))
    return {name: specs.get(name, "") for name in MANAGED}


def _parse_ci_pins() -> dict:
    """从 ci.yml 的 pip install 行里取 ruff / mypy 的 pin。

    CI 只在 lint job 里装这两个工具，形式如：
        pip install ruff==0.17.6 mypy==2.4.1
    """
    text = CI_WORKFLOW.read_text(encoding="utf-8")
    for raw in text.splitlines():
        line = raw.strip()
        if "pip install" not in line:
            continue
        if "ruff" not in line and "mypy" not in line:
            continue
        line = line.split("#")[0].strip()
        specs = _parse_pip_specs(line.replace("pip install", ""))
        found = {name: specs.get(name, "") for name in MANAGED}
        if found.get("ruff") or found.get("mypy"):
            return found
    return {name: "" for name in MANAGED}


def main() -> int:
    sources = {
        "pyproject.toml [dev]": _parse_pyproject_dev(),
        "requirements-dev.txt": _parse_pip_specs(REQUIREMENTS_DEV.read_text(encoding="utf-8")),
        ".github/workflows/ci.yml": _parse_ci_pins(),
    }

    errors = []
    for tool in MANAGED:
        values = {}
        for label, specs in sources.items():
            value = specs.get(tool, "")
            if not value:
                errors.append(f"{label} 未声明 {tool}（必须显式 pin，不允许浮动版本）")
            else:
                values[label] = value
        if len(set(values.values())) > 1:
            detail = "；".join(f"{label} = {value}" for label, value in sorted(values.items()))
            errors.append(f"{tool} 版本在三处不一致：{detail}")

    if errors:
        print("[!] 工具链 pin 存在漂移：")
        for e in errors:
            print(f"    - {e}")
        print("")
        print("    修复：把三处（pyproject [dev] / requirements-dev.txt / ci.yml）改成同一个版本号")
        print("    升级 ruff 后必须本地重跑 ruff format --check 全仓（输出随版本演进）")
        return 1

    print("[+] 工具链 pin 一致：")
    for tool in MANAGED:
        version = sources["pyproject.toml [dev]"][tool]
        print(f"    OK {tool:10s} {version}（pyproject [dev] / requirements-dev.txt / ci.yml 三处一致）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
