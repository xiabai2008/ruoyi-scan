#!/usr/bin/env python3
# 依赖清单一致性检查（CI 门禁）
#
# 背景：本项目有两份依赖声明——pyproject.toml（权威，pip 分发用）与
# requirements.txt / requirements-dev.txt（源码部署与 CI 用）。两份手工维护，
# 历史上漂移过：requests-mock（测试专用 mock 库）被列进 requirements.txt 的
# 「核心必装」段，陌生用户检查依赖卫生时第一眼就看出管理松散。
#
# 本脚本校验五件事：
#   1. requirements.txt 的**可安装依赖行**必须与 pyproject 核心依赖一致
#      （其余内容只能是注释，且需指向 pip extras 的安装方式）
#   2. requests-mock 之类的测试依赖不得出现在 requirements.txt（只能在 dev 里）
#   3. requirements-dev.txt 必须覆盖 CI 实际用到的依赖（fastapi/uvicorn 等）
#   4. **开发依赖必须精确锁版**（==）：浮动约束让 CI 变成不可复现的实验——
#      2026-12-04 实测，opentelemetry-api 1.46.0 与 fastapi 0.165.1 不兼容，
#      CI 全线 TypeError，而本地（1.45.1）完全正常、无法复现。
#      唯一例外见 RANGE_PIN_EXCEPTIONS（jsonschema：mcp 的元数据要求下限 >=4.20.0，
#      锁死会被 pip 判 ResolutionImpossible）。
#   5. pyproject [dev] 与 requirements-dev.txt 的**包集合与版本必须逐项一致**：
#      两处手工维护的清单迟早漂移（ruff pin 已经漂过一次）。
#
# 用法：
#   python scripts/check_deps.py
#
# 退出码：0 一致；1 存在漂移。

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

PYPROJECT = REPO / "pyproject.toml"
REQUIREMENTS = REPO / "requirements.txt"
REQUIREMENTS_DEV = REPO / "requirements-dev.txt"

# 测试专用依赖：只能出现在 requirements-dev.txt，绝不能进 requirements.txt
TEST_ONLY = {"requests-mock", "requests_mock", "pytest", "pytest-cov", "pytest-timeout", "pytest-asyncio"}

# CI 实际执行的工作流需要这些依赖（见 .github/workflows/ci.yml 的测试步骤）：
# fastapi/uvicorn → test_api_* / test_metrics / test_api_ws
# flask → lab/ 靶场冒烟
DEV_REQUIRED = {"fastapi", "uvicorn", "flask", "requests-mock", "pytest"}

# 开发依赖精确锁版的**唯一例外**：包名 -> 允许的约束（两处清单必须逐字一致）。
# jsonschema：mcp==1.23.3 的元数据要求 jsonschema>=4.20.0，若像其他开发依赖那样
# 逐位锁死（如 4.17.3），pip 会判 ResolutionImpossible，所有
# `pip install -r requirements-dev.txt` 的 CI job 在安装阶段即失败（2026-12-30 实测）。
RANGE_PIN_EXCEPTIONS = {"jsonschema": ">=4.20.0"}


def _strip_extras(spec: str) -> str:
    """去掉版本号与 extras，返回包名（小写，- 与 _ 归一）"""
    name = re.split(r"[<>=!~\[]", spec.strip(), 1)[0]
    return name.lower().replace("_", "-")


def _constraint(spec: str) -> str:
    """取出版本约束部分（去 extras 与包名）

    例："uvicorn[standard]>=0.23" -> ">=0.23"；"pytest==9.2.0" -> "==9.2.0"；无约束 -> ""
    """
    spec = re.sub(r"\[[^\]]*\]", "", spec.strip())
    m = re.search(r"[<>=!~].*$", spec)
    return m.group(0).strip() if m else ""


def _spec_map(specs) -> dict:
    """依赖列表 -> {包名: 版本约束}"""
    return {_strip_extras(s): _constraint(s) for s in specs}


def parse_pyproject() -> tuple:
    """读 pyproject：返回 (核心依赖列表, {extras名: [依赖...]})"""
    try:
        import tomllib  # Python 3.11+

        with open(PYPROJECT, "rb") as f:
            data = tomllib.load(f)
    except ImportError:
        raise SystemExit("[!] 需要 Python 3.11+ 的 tomllib 才能解析 pyproject.toml")

    project = data.get("project", {})
    core = project.get("dependencies", [])
    extras = project.get("optional-dependencies", {})
    return core, extras


def parse_requirements(path: Path) -> list:
    """读 requirements 文件，返回其中真正会被 pip 安装的依赖 spec 列表"""
    specs = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("-r ") or line.startswith("--"):
            continue
        specs.append(line)
    return specs


def main() -> int:
    errors = []

    core, extras = parse_pyproject()

    # ── 1. requirements.txt 的依赖行必须等于 pyproject 核心依赖 ──────────────
    req_specs = parse_requirements(REQUIREMENTS)
    core_names = {_strip_extras(s) for s in core}
    req_names = {_strip_extras(s) for s in req_specs}

    if req_names != core_names:
        missing = core_names - req_names
        extra = req_names - core_names
        if missing:
            errors.append(f"requirements.txt 缺少核心依赖：{', '.join(sorted(missing))}")
        if extra:
            errors.append(f"requirements.txt 多出非核心依赖：{', '.join(sorted(extra))}")

    # ── 2. 测试专用依赖不得出现在 requirements.txt ──────────────────────────
    for name in sorted(TEST_ONLY & req_names):
        errors.append(f"requirements.txt 不应包含测试专用依赖：{name}（应只在 requirements-dev.txt）")

    # ── 3. requirements-dev.txt 必须覆盖 CI 所需依赖 ─────────────────────────
    dev_specs_req = parse_requirements(REQUIREMENTS_DEV)
    dev_names = {_strip_extras(s) for s in dev_specs_req}
    for name in sorted(DEV_REQUIRED - dev_names):
        errors.append(f"requirements-dev.txt 缺少 CI 所需依赖：{name}")

    # ── 4. requirements.txt 必须给出 extras 安装方式（供不懂 extras 的用户） ──
    req_text = REQUIREMENTS.read_text(encoding="utf-8")
    for extra_name in ("report", "serve", "distributed", "async", "yaml", "lab", "dev"):
        if extra_name not in extras:
            continue
        if f"[{extra_name}]" not in req_text:
            errors.append(f'requirements.txt 未提示 extras 安装方式：pip install "ruoyi-scan[{extra_name}]"')

    # ── 5. 开发依赖必须精确锁版，且两处清单逐项一致 ──────────────────
    dev_map = _spec_map(extras.get("dev", []))
    req_dev_map = _spec_map(dev_specs_req)

    for name, expected in RANGE_PIN_EXCEPTIONS.items():
        for label, mapping in (("pyproject [dev]", dev_map), ("requirements-dev.txt", req_dev_map)):
            if name in mapping and mapping[name] != expected:
                errors.append(
                    f"{name} 的约束必须是 {expected}（{label} 当前 = {mapping[name]}）："
                    "mcp==1.23.3 的元数据要求 jsonschema>=4.20.0，锁死会被 pip 判 ResolutionImpossible"
                )

    floating = sorted(
        name for name, cons in dev_map.items() if not cons.startswith("==") and name not in RANGE_PIN_EXCEPTIONS
    )
    if floating:
        errors.append(
            "pyproject [dev] 里的开发依赖必须精确锁版（==），浮动约束会让 CI 不可复现："
            + ", ".join(floating)
            + "（背景：opentelemetry-api 1.46.0 与 fastapi 0.165.1 不兼容，"
            "CI 全线 TypeError 而本地无法复现）"
        )
    floating_req = sorted(
        name for name, cons in req_dev_map.items() if not cons.startswith("==") and name not in RANGE_PIN_EXCEPTIONS
    )
    if floating_req:
        errors.append(
            "requirements-dev.txt 里的开发依赖必须精确锁版（==），浮动约束会让 CI 不可复现：" + ", ".join(floating_req)
        )

    only_py = sorted(set(dev_map) - set(req_dev_map))
    only_req = sorted(set(req_dev_map) - set(dev_map))
    if only_py:
        errors.append("requirements-dev.txt 缺少 pyproject [dev] 里的依赖：" + ", ".join(only_py))
    if only_req:
        errors.append("pyproject [dev] 缺少 requirements-dev.txt 里的依赖：" + ", ".join(only_req))
    for name in sorted(set(dev_map) & set(req_dev_map)):
        if dev_map[name] != req_dev_map[name]:
            errors.append(
                f"{name} 版本两处不一致：pyproject [dev] = {dev_map[name]}，requirements-dev.txt = {req_dev_map[name]}"
            )

    if errors:
        print("[!] 依赖清单存在漂移：")
        for e in errors:
            print(f"    - {e}")
        print("\n    修复：让 requirements*.txt 与 pyproject.toml 的依赖声明保持一致")
        return 1

    print("[+] 依赖清单一致：")
    print(f"    OK {REQUIREMENTS.name}      核心 {len(req_specs)} 项，与 pyproject 一致")
    print(
        f"    OK {REQUIREMENTS_DEV.name}  {len(dev_specs_req)} 项，精确锁版（jsonschema 例外："
        f"{RANGE_PIN_EXCEPTIONS['jsonschema']}），与 pyproject [dev] 一致"
    )
    print(f"    OK pyproject extras       {', '.join(sorted(extras))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
