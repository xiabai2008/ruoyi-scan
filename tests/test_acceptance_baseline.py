# F4 验收基线测试：schema 校验 + 插件元信息对照（无靶场也能跑）
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _baseline_path():
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "acceptance_baseline.json")


# 插件结果名可以按检测标签动态生成（GenericParamInjectionPlugin 的 name=f"业务端点{label}"），
# 这类名字不会等于插件类的静态 name。显式登记「结果名 → 所属插件静态名」，避免把动态命名
# 误判成插件已改名/删除，同时不放松对静态插件名字的看门狗。
_DYNAMIC_RESULT_OWNERS = {
    "业务端点SQL 注入（报错差分）": "通用参数注入",
    "业务端点路径穿越（文件读取）": "通用参数注入",
}


def test_baseline_schema():
    """基线 schema 完整（schema/version/targets）"""
    with open(_baseline_path(), encoding="utf-8") as f:
        baseline = json.load(f)
    assert baseline["schema"] == "ruoyi-scan-acceptance-baseline"
    assert baseline["version"]
    assert len(baseline["targets"]) >= 2, "应至少含 vuln + safe 两个目标"
    for t in baseline["targets"]:
        assert t["url"], "目标缺少 url"
        assert t["mode"] in ("vuln", "safe")
        assert "expected_confirmed" in t
    print("PASS test_baseline_schema")


def test_baseline_confirmed_matches_plugins():
    """vuln 基线预期命中项都能在所有插件包中找到对应插件名"""
    from core.loader import discover_plugin_packages, load_plugins

    # v2.4.0 后基线 expected 同时包含 common 包插件（业务端点SQL 注入/调试端点暴露），
    # 不能只看 plugins.ruoyi；否则真实签名一进入基线就会让本测试误报。
    plugin_names = set()
    for package in discover_plugin_packages():
        plugin_names.update(getattr(cls, "name", "") for cls in load_plugins(package))
    with open(_baseline_path(), encoding="utf-8") as f:
        baseline = json.load(f)
    vuln = [t for t in baseline["targets"] if t["mode"] == "vuln"][0]
    for name in vuln["expected_confirmed"]:
        owner = _DYNAMIC_RESULT_OWNERS.get(name)
        if owner is not None:
            assert owner in plugin_names, f"动态结果名 {name} 的所属插件 {owner} 不在插件包中"
            continue
        assert name in plugin_names, f"基线预期项 {name} 不在任何插件包中（插件已改名/删除？）"
    print("PASS test_baseline_confirmed_matches_plugins: %d 项全部匹配" % len(vuln["expected_confirmed"]))


def test_baseline_covers_all_applicable_ruoyi_plugins():
    """vuln 基线必须登记所有「非变体限定」的 ruoyi 插件

    为什么要这条看门狗：插件加入了插件包却漏登记基线时，它在靶场上的 CONFIRMED 会以
    「误报」（unexpected）形态呈现并阻塞 nightly。历史事故：CVE-2025-46174 / CVE-2025-70986
    于 2026-09-19 起连续 16 天阻塞 nightly，根因只是漏登记两行；而同期 job 恒为绿，
    没有任何红色信号，只能靠人工翻 issue 列表才看得见。
    有了这条断言，漏登记在单测阶段就暴露，不必等 nightly 跑完。

    变体限定插件（variant 非空，如 ruoyi-plus）由 router 按 variant 过滤，不参与标准靶场
    路由，故豁免。默认关闭的显式开关插件（如 --time-based 的时间盲注）在基线里永不执行，
    同理豁免。
    """
    from core.loader import load_plugins

    with open(_baseline_path(), encoding="utf-8") as f:
        baseline = json.load(f)
    vuln = [t for t in baseline["targets"] if t["mode"] == "vuln"][0]
    registered = set(vuln["expected_confirmed"]) | set(vuln["allowed_confirmed"])

    unregistered = []
    for cls in load_plugins("plugins.ruoyi"):
        if getattr(cls, "variant", ""):
            continue
        # 默认关闭的显式开关插件（orchestrator 按模块路径过滤，需 --time-based 才执行）
        if getattr(cls, "__module__", "").endswith("sql_blind_time"):
            continue
        name = getattr(cls, "name", "")
        if name and name not in registered:
            unregistered.append("%s (%s)" % (name, cls.__name__))
    assert not unregistered, (
        "以下 ruoyi 插件既不在 expected_confirmed 也不在 allowed_confirmed，"
        "其命中靶场后会被判为误报并阻塞 nightly：\n  - " + "\n  - ".join(unregistered)
    )
    print("PASS test_baseline_covers_all_applicable_ruoyi_plugins")


def test_baseline_safe_zero():
    """safe 基线开启零误报门禁"""
    with open(_baseline_path(), encoding="utf-8") as f:
        baseline = json.load(f)
    safe = [t for t in baseline["targets"] if t["mode"] == "safe"][0]
    assert safe.get("expected_safe_all") is True, "safe 模式应开启 expected_safe_all 门禁"
    assert safe["expected_confirmed"] == []
    print("PASS test_baseline_safe_zero")


def test_check_target_logic():
    """对拍判定逻辑：漏报/误报检测 + allowed_confirmed 豁免"""
    from lab.run_acceptance import check_target

    cfg = {
        "name": "t",
        "url": "http://x/",
        "mode": "vuln",
        "expected_confirmed": ["A", "B"],
        "allowed_confirmed": ["C"],
    }
    # 完全命中 → 通过
    r = check_target(cfg, ["A", "B"])
    assert r["passed"] and r["missing"] == [] and r["unexpected"] == [], r
    # 预期外但豁免命中 → 通过
    r = check_target(cfg, ["A", "B", "C"])
    assert r["passed"], r
    # 非豁免误报 → 失败
    r = check_target(cfg, ["A", "B", "X"])
    assert not r["passed"] and r["unexpected"] == ["X"], r
    # 漏报 → 失败
    r = check_target(cfg, ["A"])
    assert not r["passed"] and r["missing"] == ["B"], r
    # safe 模式：豁免外任何命中都是误报
    cfg_safe = {
        "name": "s",
        "url": "http://x/",
        "mode": "safe",
        "expected_confirmed": [],
        "allowed_confirmed": ["C"],
        "expected_safe_all": True,
    }
    r = check_target(cfg_safe, ["A"])
    assert not r["passed"] and r["unexpected"] == ["A"], r
    r = check_target(cfg_safe, ["C"])
    assert r["passed"], r
    r = check_target(cfg_safe, [])
    assert r["passed"], r
    print("PASS test_check_target_logic")


if __name__ == "__main__":
    test_baseline_schema()
    test_baseline_confirmed_matches_plugins()
    test_baseline_covers_all_applicable_ruoyi_plugins()
    test_baseline_safe_zero()
    test_check_target_logic()
    print("ALL_F4_TESTS_PASS")
