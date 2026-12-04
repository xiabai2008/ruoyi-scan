#!/usr/bin/env python3
"""按清单对 lib/ 模块跑 mypy strict（CI 硬门禁）

为什么需要这个脚本
==================

项目配置（pyproject.toml）里对 `lib.*` / `api.*` 设了 `ignore_errors = true`（全量 strict 化尚未完成）。
这个豁免有个**致命副作用**：任何「点名检查某个 lib 模块」的命令都会被豁免吞掉错误，
于是 `mypy lib/output.py --strict ...` 永远返回 Success——门禁形同虚设。

实测确认（2026-12-05）：往 lib/output.py 里塞一个未标注类型的函数，CI 那条命令依然报 Success；
把豁免去掉后才报出 no-untyped-def。也就是说，项目声称「lib/output.py、lib/soft404.py 已按
strict 清零并纳入 CI 硬门禁」的那道门禁，**从来没有真正生效过**。

本脚本的做法
============

1. 模块清单是**单一事实源**：pyproject.toml 的 `[tool.mypy-strict].modules`。
   清单不写在 ci.yml 里，避免「两处清单漂移」（本项目在 ruff pin 上已经吃过一次亏）。
2. 用**独立配置**（从 pyproject 的 [tool.mypy] 基线生成，不含任何 ignore_errors 豁免），
   再叠加 --strict 检查这批模块——豁免再也够不着它们。
3. 顺带把 lab/ / tools/ / build/ 这些非分发代码显式豁免写清楚，而不是靠「恰好没被 import 到」。

用法：
    python scripts/run_mypy_strict.py                    # 检查清单里的全部模块
    python scripts/run_mypy_strict.py --only lib.colors  # 只检查某一个模块（新增模块时先跑这个）
    python scripts/run_mypy_strict.py --list             # 只打印清单

退出码：0 全部通过；1 有类型错误或配置问题。
"""

import argparse
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PYPROJECT = REPO / "pyproject.toml"

# 从项目配置继承的基线选项（与 pyproject [tool.mypy] 保持一致）
BASE_OPTIONS = {
    "python_version": "3.10",
    "ignore_missing_imports": True,
    "warn_unused_ignores": False,
    "warn_redundant_casts": True,
    # 不从 site-packages 找 PEP 561 stub：类型检查只取决于仓库内容，
    # 不取决于本地 venv 碰巧装了什么（numpy 经 openpyxl 进链曾打断整个 core/ 门禁）。
    "no_site_packages": True,
}


def _load_pyproject() -> dict:
    try:
        import tomllib  # Python 3.11+
    except ImportError:
        raise SystemExit("[!] 需要 Python 3.11+ 的 tomllib 才能解析 pyproject.toml")
    with open(PYPROJECT, "rb") as f:
        return tomllib.load(f)


def _modules() -> list:
    data = _load_pyproject()
    mods = data.get("tool", {}).get("mypy-strict", {}).get("modules", [])
    if not mods:
        raise SystemExit("[!] pyproject.toml 的 [tool.mypy-strict].modules 为空")
    return [str(m) for m in mods]


def _write_config(tmp_dir: str) -> str:
    """生成一份不带任何 ignore_errors 豁免的 mypy 配置。

    只继承基线选项，**刻意不带 overrides**——豁免正是让门禁空转的元凶。
    """
    lines = ["[mypy]"]
    for key, value in BASE_OPTIONS.items():
        if isinstance(value, bool):
            lines.append(f"{key} = {'True' if value else 'False'}")
        else:
            lines.append(f"{key} = {value}")
    # 非分发代码（本地靶场 / 构建脚本）显式豁免：它们会被 import 链带进来，
    # 但不属于要 strict 的范围——豁免写清楚，而不是靠「恰好没被 import 到」。
    for pattern in ("lab.*", "tools.*", "build.*"):
        lines.append("")
        lines.append(f"[mypy-{pattern}]")
        lines.append("ignore_errors = True")
    path = Path(tmp_dir) / "mypy-strict.ini"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(path)


def main() -> int:
    ap = argparse.ArgumentParser(description="按清单对 lib/ 模块跑 mypy strict")
    ap.add_argument("--only", default=None, help="只检查这一个模块（新增模块时先跑这个）")
    ap.add_argument("--list", action="store_true", help="只打印清单")
    args = ap.parse_args()

    modules = _modules()
    if args.list:
        for m in modules:
            print(m)
        print(f"共 {len(modules)} 个模块")
        return 0

    if args.only:
        modules = [args.only]

    # mypy 需要文件路径而不是点分模块名（否则会把它当成 __main__ 重复模块）
    targets = []
    for mod in modules:
        candidate = REPO / (mod.replace(".", "/") + ".py")
        targets.append(str(candidate.relative_to(REPO)) if candidate.exists() else mod)

    with tempfile.TemporaryDirectory(prefix="mypy-strict-") as tmp:
        config = _write_config(tmp)
        cmd = [
            sys.executable,
            "-m",
            "mypy",
            *targets,
            "--strict",
            "--config-file",
            config,
            "--ignore-missing-imports",
            "--no-warn-unused-ignores",
        ]
        proc = subprocess.run(cmd, cwd=str(REPO))
        if proc.returncode != 0:
            print("[!] strict 检查未通过（模块清单见 pyproject [tool.mypy-strict].modules）")
            return proc.returncode
    print(f"[+] strict 检查通过：{len(modules)} 个模块")
    return 0


if __name__ == "__main__":
    sys.exit(main())
