# v2.1 A6 能力分级门禁（config/capability_levels.py + scripts/export_capability_levels.py）
#
# 为什么要这些用例：分级数据的价值全在「三处口径不会各自漂移」。历史上插件数量在
# README / ROADMAP / pyproject 三处漂移过三次，靠人工同步从来没成功过——所以这里
# 把「SSOT 完整」「--help 带标记」「生成物与 SSOT 一致」「运行时提示行为」都固化成断言。

import io
from contextlib import redirect_stdout
from pathlib import Path

import pytest

from config.capability_levels import (
    CAPABILITIES,
    DEPRECATED_MARKER,
    LEVEL_CODE_ONLY,
    LEVEL_EXPERIMENTAL,
    LEVEL_LABEL,
    LEVEL_VERIFIED,
    counts,
)
from main import _announce_capability_levels, build_parser


def _options(parser):
    from main import _option_label

    out = {}
    for group in parser._action_groups:
        for action in group._group_actions:
            label = _option_label(action)
            if label:
                out[action.dest] = label
    return out


def _group_titles(parser):
    return [g.title or "" for g in parser._action_groups]


def test_ids_unique_and_levels_valid():
    """SSOT 自身的基本完整性：id 唯一、级别合法、证据非空。"""
    ids = [cap["id"] for cap in CAPABILITIES]
    assert len(ids) == len(set(ids)), "能力 id 重复"
    for cap in CAPABILITIES:
        assert cap["level"] in LEVEL_LABEL, cap["id"]
        assert cap["name"] and cap["evidence"], cap["id"]


def test_every_flag_exists_in_parser():
    """SSOT 里的 flag 必须真实存在于 build_parser()——否则运行时提示永远不触发。"""
    options = _options(build_parser())
    missing = [(cap["id"], dest) for cap in CAPABILITIES for dest in cap.get("flags") or [] if dest not in options]
    assert not missing, "SSOT 里的 flag 在 build_parser() 里不存在：%s" % missing


def test_help_group_exists():
    titles = _group_titles(build_parser())
    missing = [
        (cap["id"], cap["help_group"])
        for cap in CAPABILITIES
        if cap.get("help_group") and not any(t.startswith(cap["help_group"]) for t in titles)
    ]
    assert not missing, "--help 分组不存在：%s" % missing


def test_non_verified_capabilities_marked_in_help():
    """非「已验证」能力必须在 --help 里可见——这是 G6 三处一致的其中一处。"""
    for cap in CAPABILITIES:
        if cap["level"] == LEVEL_VERIFIED and not cap.get("deprecated"):
            continue
        marker = LEVEL_LABEL[cap["level"]]
        if cap.get("deprecated"):
            assert DEPRECATED_MARKER in str(cap["note"]) or cap["deprecated"] == "3.0"
        group = cap.get("help_group")
        if group:
            title = next(t for t in _group_titles(build_parser()) if t.startswith(group))
            assert "[%s]" % marker in title, "%s 的 --help 分组缺 [%s]：%s" % (cap["id"], marker, title)


def test_generated_artifacts_match_ssot():
    """docs 与桌面端数据必须等于由 SSOT 重新生成的结果（等价于 --check 的核心断言）。"""
    from scripts.export_capability_levels import render_desktop, render_docs

    repo = Path(__file__).resolve().parent.parent
    parser = build_parser()
    assert render_docs(parser) == (repo / "docs" / "capability-levels.md").read_text(encoding="utf-8")
    assert render_desktop() == (repo / "desktop" / "src" / "data" / "capabilities.ts").read_text(encoding="utf-8")


def _run_announce(argv, ack=False):
    parser = build_parser()
    args = parser.parse_args(argv)
    if ack:
        args.experimental_ack = True
    from lib.config_loader import explicit_keys_from_argv

    buf = io.StringIO()
    with redirect_stdout(buf):
        _announce_capability_levels(args, parser, explicit_keys_from_argv(argv))
    return buf.getvalue()


def test_verified_only_scan_prints_no_notice():
    """只用已验证能力（综合扫描）时不该有提示——否则提示会变成噪音。"""
    assert _run_announce(["-u", "http://127.0.0.1:1"]) == ""


def test_experimental_flag_prints_notice_and_experimental_silences_it():
    out = _run_announce(["--siem-export", "cef", "-u", "http://127.0.0.1:1"])
    assert "能力分级" in out and "SIEM" in out, out
    assert "v3.0 删除" in out, out
    assert _run_announce(["--siem-export", "cef", "-u", "http://127.0.0.1:1"], ack=True) == ""


def test_defaults_do_not_trigger_notice():
    """带默认值的参数（--ai-retries 等）不应被当成「使用了 AI 能力」。"""
    assert _run_announce(["-u", "http://127.0.0.1:1"]) == ""
    assert _run_announce(["--ai-retries", "3", "-u", "http://127.0.0.1:1"]).count("能力分级") == 1


def test_counts_add_up():
    level_counts = counts()
    assert sum(level_counts.values()) == len(CAPABILITIES)
    assert level_counts[LEVEL_CODE_ONLY] >= 1
    assert level_counts[LEVEL_EXPERIMENTAL] >= 1


@pytest.mark.parametrize("cap_id", ["siem-export", "distributed"])
def test_deprecated_capabilities_are_experimental(cap_id):
    """弃用能力必须是「实验性」或更弱：弃用一个自称已验证的能力是自相矛盾。"""
    cap = next(c for c in CAPABILITIES if c["id"] == cap_id)
    assert cap["level"] != LEVEL_VERIFIED
    assert cap["deprecated"] == "3.0"


def test_v3_notice_consistent():
    """v2.1 B1：v3.0 破坏项预告三处一致（README / --help / 发布说明）。

    三处手写最容易只改一处——发布说明说「3.8 仍支持」而 README 说「提到 3.10」
    这种自相矛盾，用户只会信最不利的那条。
    """
    repo = Path(__file__).resolve().parent.parent
    places = {
        "README.md": (repo / "README.md").read_text(encoding="utf-8"),
        "release-notes/v2.1.0.md": (repo / "release-notes" / "v2.1.0.md").read_text(encoding="utf-8"),
    }
    buf = io.StringIO()
    with redirect_stdout(buf):
        from main import print_help

        print_help()
    places["--help"] = buf.getvalue()

    for name, text in places.items():
        assert "3.10" in text, "%s 缺 Python 3.10 下限预告" % name
        assert "--siem-export" in text, "%s 缺 SIEM 删除预告" % name
        assert "--distributed" in text, "%s 缺分布式删除预告" % name
    # 预告必须写清「现在不变」，否则会被读成立即破坏
    assert "行为不变" in places["README.md"] or "运行时行为与 2.0 一致" in places["README.md"]
