# v1.7 WP-3 插件数门禁（scripts/check_plugin_count_ssot.py）的豁免边界测试
#
# 为什么需要：该门禁原先对「含中文引号的行」整行豁免，导致 README「口径声明」一行
# 引号内的旧说法把引号外的旧总数（56）一起带过去了，门禁长期报绿。
# 这里锁定收窄后的行为：只豁免引号内部，引号外的数字照样检查。

from scripts.check_plugin_count_ssot import _check_line
from scripts.export_plugin_list import collect

# 运行时口径动态取，不在测试里硬编码数字：此前写死 62/21/14/13/8/2，插件涨到 63 后
# 这些用例仍在「验证」一个已经不存在的口径（v2.1 C5 的一类静默漂移）。
_PLUGINS = collect()
RUNTIME = len(_PLUGINS)
_COUNTS: dict = {}
for _p in _PLUGINS:
    _COUNTS[_p["package"]] = _COUNTS.get(_p["package"], 0) + 1
PKG = set(_COUNTS.values())


def _errors(line: str):
    return _check_line("T.md", 1, line, RUNTIME, PKG, False)


def test_stale_total_in_quote_line_is_caught():
    """引号外的旧总数必须报错——这是曾经的真实漏检点。"""
    line = "> **口径声明**：上表是「覆盖率代理指标」，也不覆盖 v1.6.0 之后的 56 个插件。"
    errs = _errors(line)
    assert len(errs) == 1
    assert "56" in errs[0]


def test_historical_phrase_inside_quote_is_allowed():
    """引号内的历史表述不判错（wiki 的「已修正」表依赖此行为）。"""
    assert _errors("wiki 表：README「若依 18 个插件」已修正为 20") == []


def test_current_total_is_allowed():
    assert _errors("引擎与 %d 个 POC 全部编译进同一个可执行文件" % RUNTIME) == []


def test_package_level_counts_are_allowed():
    """分项行允许出现包级数字（与运行时各包数量一致）。"""
    line = " / ".join("%s %d" % (k, v) for k, v in sorted(_COUNTS.items()))
    assert _errors(line) == []


def test_ratio_with_wrong_denominator_is_caught():
    errs = _errors("本轮产出 46/54 插件命中")
    assert len(errs) == 1
    assert "54" in errs[0]


def test_history_context_line_is_exempt():
    """带明确历史上下文的整行豁免仍然保留（盲测基线表依赖此行为）。"""
    assert _errors("盲测 v3 产出 46/54，也不覆盖 56 个插件") == []


# ── v2.1 C5：门禁自身的两个边界 ─────────────────────────────────────
# 一次误报（把「插件文件数」当登记插件数）和一次真实漂移（docstring 停在 62）
# 同时被 CI 抓到时，才发现门禁只有「正例」用例、没有边界用例。


def test_plugin_file_count_is_not_registered_count():
    """`plugins/` 下 66 个源码文件（含 3 个链步骤类）≠ 63 个登记插件。

    docs/wiki/README.md:94 曾因此整行报错，把门禁从「校验」变成「噪音」。
    """
    line = "| `plugins/` | 63 个已登记插件 | 5 个框架包 + 1 个链步骤包，共 66 个插件文件 |"
    assert _errors(line) == []


def test_registered_count_drift_still_caught():
    """收窄正则后，真正的总数漂移必须照旧被抓到（防止把门禁改哑）。"""
    errs = _errors("覆盖共 %d 个插件" % (RUNTIME - 1))
    assert len(errs) == 1 and str(RUNTIME - 1) in errs[0]


def test_docstring_matches_runtime():
    """docstring 长期写 62、运行时是 63：这类漂移不会让任何测试失败，只会误导维护者。"""
    import scripts.check_plugin_count_ssot as mod
    from scripts.export_plugin_list import collect

    runtime = len(collect())
    assert ("当前为 %d：" % runtime) in (mod.__doc__ or ""), "SSOT docstring 的插件总数与运行时不一致"
