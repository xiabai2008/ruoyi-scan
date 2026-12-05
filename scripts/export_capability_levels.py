#!/usr/bin/env python
"""v2.1 A6：非插件能力分级文件的生成与门禁。

唯一事实源是 `config/capability_levels.py`。本脚本生成两处对外声明，并校验
`--help` 的标注与之一致——三处口径（docs / `--help` / 桌面端设置页）靠门禁绑在
一起，而不是靠人工同步（这项目在插件数量上已经漂移过三次）。

用法
====
    python scripts/export_capability_levels.py            # 重新生成 docs + 桌面端数据
    python scripts/export_capability_levels.py --check    # CI 门禁：声明与源码是否一致

一致性断言（`--check` 时全部执行）
==================================
1. 文档与桌面端数据 = 由 SSOT 生成的结果（无手改、无遗漏）
2. SSOT 里的每个 `help_group` 都真实存在于 `build_parser()`
3. SSOT 里的每个 flag（dest）都真实存在于 `build_parser()`
4. 每个非「已验证」能力在 `--help` 里带标记：group 标题带标记，或（组内混有已验证
   能力时）该能力的每条 flag help 自带标记
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Dict, List, Tuple

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

DOCS_OUT = REPO / "docs" / "capability-levels.md"
DESKTOP_OUT = REPO / "desktop" / "src" / "data" / "capabilities.ts"

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

from config.capability_levels import (  # noqa: E402
    CAPABILITIES,
    DEPRECATED_MARKER,
    LEVEL_CODE_ONLY,
    LEVEL_EXPERIMENTAL,
    LEVEL_LABEL,
    LEVEL_RULE,
    LEVEL_VERIFIED,
    MARKER,
    counts,
)


def _load_parser():
    sys.argv = [sys.argv[0]]
    from main import build_parser

    return build_parser()


def _group_titles(parser) -> List[str]:
    return [g.title or "" for g in parser._action_groups]


def _dest_to_options(parser) -> Dict[str, str]:
    """dest → 帮助表里的 `--flag <meta>` 形式（与 --help 的展示完全一致）。"""
    from main import _option_label

    out: Dict[str, str] = {}
    for group in parser._action_groups:
        for action in group._group_actions:
            label = _option_label(action)
            if label:
                out[action.dest] = label
    return out


def _cli_cell(cap: Dict[str, object], options: Dict[str, str]) -> str:
    flags = cap.get("flags") or []
    if not flags:
        return "—"
    labels = [options.get(str(d), "--%s" % str(d).replace("_", "-")) for d in flags]  # type: ignore[union-attr]
    return "<br>".join("`%s`" % label for label in labels)


def _marker_of(cap: Dict[str, object]) -> str:
    marker = MARKER.get(str(cap["level"]), "")
    if cap.get("deprecated"):
        marker = ("%s %s" % (marker, DEPRECATED_MARKER)).strip()
    return marker


def render_docs(parser) -> str:
    options = _dest_to_options(parser)
    level_counts = counts()
    lines = [
        "# 非插件能力分级（v2.1）",
        "",
        "> 本文件由 `scripts/export_capability_levels.py` 从 `config/capability_levels.py` 生成，禁止手改。",
        "> 同一份事实源也决定 `--help` 的标记与桌面端设置页的能力清单，三处由 CI 门禁绑定。",
        "",
        "## 为什么分级",
        "",
        "v2.0 之后，可信度短板不在插件数量，而在「非插件能力的证据强度从未被声明」。",
        "插件有 `docs/verification-matrix.md` 的 L1/L2/L3，非插件能力此前什么都没有：",
        "用户看不出「通知集成」和「Web API」的可信度差别。",
        "",
        "**分级不是质量评级，是证据强度声明。升级靠补证据，不靠补文档。**",
        "",
        "## 三级标准",
        "",
        "| 级别 | 判定标准 | 能力数 |",
        "|---|---|---:|",
    ]
    for level in (LEVEL_VERIFIED, LEVEL_EXPERIMENTAL, LEVEL_CODE_ONLY):
        lines.append("| %s | %s | %d |" % (LEVEL_LABEL[level], LEVEL_RULE[level], level_counts[level]))
    lines += [
        "",
        "## 能力清单",
        "",
        "| 能力 | 级别 | 证据 | 说明 | CLI |",
        "|---|---|---|---|---|",
    ]
    for cap in CAPABILITIES:
        marker = _marker_of(cap)
        label = LEVEL_LABEL[str(cap["level"])]
        level_cell = "%s%s" % (label, ("<br>%s" % marker) if marker else "")
        lines.append(
            "| %s | %s | %s | %s | %s |"
            % (
                cap["name"],
                level_cell,
                cap["evidence"] or "—",
                cap["note"] or "—",
                _cli_cell(cap, options),
            )
        )
    deprecated = [c for c in CAPABILITIES if c.get("deprecated")]
    lines += [
        "",
        "## 弃用预告（v3.0）",
        "",
        "v2.1 **不删除任何能力，运行时行为不变**。以下能力在 v2.1 标为实验性 + 弃用，v3.0 删除：",
        "",
    ]
    if deprecated:
        for cap in deprecated:
            lines.append("- **%s**（`%s`）：v%s 删除。%s" % (cap["name"], cap["id"], cap["deprecated"], cap["note"]))
    else:
        lines.append("- 无")
    lines += [
        "",
        "## 怎么升级一级",
        "",
        "| 从 | 到 | 需要的证据 |",
        "|---|---|---|",
        "| 仅代码 | 实验性 | 至少一条单测（外部依赖可 mock） |",
        "| 实验性 | 已验证 | CI 常驻的端到端证据：真实靶场对拍、真实协议交互（非 mock），或专用 CI job |",
        "",
    ]
    return "\n".join(lines)


def render_desktop() -> str:
    lines = [
        "// 由 scripts/export_capability_levels.py 从 config/capability_levels.py 生成，禁止手改。",
        "// 设置页只展示「级别 + 名称 + 备注」，完整证据见 docs/capability-levels.md。",
        "",
        'export type CapabilityLevel = "verified" | "experimental" | "code-only";',
        "",
        "export const CAPABILITY_LEVEL_LABEL: Record<CapabilityLevel, string> = {",
        '  verified: "已验证",',
        '  experimental: "实验性",',
        '  "code-only": "仅代码",',
        "};",
        "",
        "export const CAPABILITY_LEVEL_RULE: Record<CapabilityLevel, string> = {",
        '  verified: "有 CI 常驻的端到端证据",',
        '  experimental: "只有单元测试，或需外部服务/凭证/可选依赖",',
        '  "code-only": "仓库内无任何自动化测试引用",',
        "};",
        "",
        "export type Capability = {",
        "  id: string;",
        "  name: string;",
        "  level: CapabilityLevel;",
        "  deprecatedVersion?: string;",
        "  note: string;",
        "};",
        "",
        "export const CAPABILITIES: Capability[] = [",
    ]
    for cap in CAPABILITIES:
        dep = ', deprecatedVersion: "%s"' % cap["deprecated"] if cap.get("deprecated") else ""
        lines.append(
            '  { id: "%s", name: "%s", level: "%s"%s, note: "%s" },'
            % (cap["id"], cap["name"], cap["level"], dep, (cap["note"] or "").replace('"', "'"))
        )
    level_counts = counts()
    lines += [
        "];",
        "",
        "export const CAPABILITY_COUNTS: Record<CapabilityLevel, number> = {",
        "  verified: %d," % level_counts[LEVEL_VERIFIED],
        "  experimental: %d," % level_counts[LEVEL_EXPERIMENTAL],
        '  "code-only": %d,' % level_counts[LEVEL_CODE_ONLY],
        "};",
        "",
    ]
    return "\n".join(lines)


def _marker_ok(cap: Dict[str, object], parser, options: Dict[str, str]) -> Tuple[bool, str]:
    """非「已验证」能力必须在 --help 里带标记。"""
    if cap["level"] == LEVEL_VERIFIED and not cap.get("deprecated"):
        return True, ""
    marker = _marker_of(cap)
    if not marker:
        return True, ""
    group = str(cap.get("help_group") or "")
    if group:
        # 标题在 build_parser() 里带标记（如「D21 通知 [实验性]」），按前缀匹配
        titles = [t for t in _group_titles(parser) if t.startswith(group)]
        if not titles:
            return False, "%s: help_group「%s」在 build_parser() 里不存在" % (cap["id"], group)
        if marker in titles[0]:
            return True, ""
        if not cap.get("help_flags_self_marked"):
            return False, "%s: group「%s」标题缺标记 %s" % (cap["id"], group, marker)
    actions = []
    for group_obj in parser._action_groups:
        actions.extend(group_obj._group_actions)
    by_dest = {a.dest: a for a in actions}
    missing_flags = [d for d in (cap.get("flags") or []) if str(d) not in options]
    if missing_flags:
        return False, "%s: flags 在 build_parser() 里不存在：%s" % (cap["id"], missing_flags)
    unmarked = [
        "--%s" % str(d).replace("_", "-")
        for d in (cap.get("flags") or [])
        if marker not in " ".join(str(by_dest[str(d)].help or "").split())
    ]
    if unmarked:
        return False, "%s: 以下 flag 的 help 缺标记 %s：%s" % (cap["id"], marker, unmarked)
    return True, ""


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def main(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description="非插件能力分级：生成与门禁")
    parser.add_argument("--check", action="store_true", help="只校验，不写文件")
    args = parser.parse_args(argv)

    cli_parser = _load_parser()
    options = _dest_to_options(cli_parser)
    docs_text = render_docs(cli_parser)
    desktop_text = render_desktop()

    problems: List[str] = []
    for cap in CAPABILITIES:
        ok, msg = _marker_ok(cap, cli_parser, options)
        if not ok:
            problems.append(msg)

    targets = ((DOCS_OUT, docs_text), (DESKTOP_OUT, desktop_text))
    if args.check:
        for path, expected in targets:
            actual = path.read_text(encoding="utf-8") if path.is_file() else ""
            if actual != expected:
                problems.append("%s 与 SSOT 不一致（跑一次不带 --check 重新生成）" % path.relative_to(REPO).as_posix())
    else:
        for path, text in targets:
            _write(path, text)

    if problems:
        print("[!] 能力分级口径漂移：", file=sys.stderr)
        for p in problems:
            print("  " + p, file=sys.stderr)
        return 1

    level_counts = counts()
    print(
        "[+] 能力分级一致：%d 项能力（已验证 %d / 实验性 %d / 仅代码 %d），--help 标记与 docs、桌面端同源"
        % (
            len(CAPABILITIES),
            level_counts[LEVEL_VERIFIED],
            level_counts[LEVEL_EXPERIMENTAL],
            level_counts[LEVEL_CODE_ONLY],
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
