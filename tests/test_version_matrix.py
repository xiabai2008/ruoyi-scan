# E3 POC 版本适配矩阵测试：版本过滤 + v3.9.x 回归 + 版本对照报告
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common.models import FingerprintResult
from core.loader import load_plugins
from core.router import Router
from core.ruoyi_versions import version_in_range


def _ruoyi_plugins():
    """加载全部若依插件（与 plugin_list 声明一致）"""
    return load_plugins("plugins.ruoyi")


def test_all_ruoyi_plugins_have_versions():
    """17 个基础 ruoyi POC + 2 个 Plus 专属 + 1 个时间盲注（dept），全部携带 affected_versions"""
    plugins = _ruoyi_plugins()
    assert len(plugins) == 27, f"应有 27 个若依插件（25 基础 + F6 Plus 专属 2），实际 {len(plugins)}"
    for cls in plugins:
        # 类属性必须存在（None 视为未定义 → 失败）
        assert hasattr(cls, "affected_versions"), f"{cls.__name__} 缺少 affected_versions"
    print("PASS test_all_ruoyi_plugins_have_versions: %d 个插件均有 affected_versions" % len(plugins))


def test_versioned_pocs_defined():
    """已知有版本限制的 9 个 POC 范围正确

    v1.6 调整：下界从 4.0 放宽到 3.0。RuoYi-Vue（3.x）与单机版（4.x）是
    **两条并行的版本线**，不是前后代关系——3.8.9/3.9.2 的
    /common/download/resource、/monitor/job/edit、/common/upload 实测全部存在。
    原 `>=4.0` 把这条线上最常见的分支整片跳过（盲测 v4：R6/R7 各 9 个插件
    被 version_matrix 标为 applicable=False）。
    上界不变（<4.7 已修复的仍然跳过）。
    """
    expected = {
        # v1.6：这两个不再设版本门——实测 4.5.1/4.6.2/4.7.8/4.8.x 的
        # FileUtils.checkAllowDownload() 全部含 '..' 拦截，该漏洞在可验证范围内
        # 不存在。错误的版本区间会让插件在真实受影响目标上反被跳过。
        "任意文件读取": "",
        "定时任务调用目标未校验": ">=3.0,<4.7",
        # 2026-12-30 实测+源码复核：v4.6.2 起 clearDataScope 清空 params[dataScope]，
        # v4.6.0/v4.6.1 仍受影响；v4.8.0/v4.8.3 实测 SAFE。
        "POST型报错注入（role）": ">=3.0,<4.6.2",
        "POST型报错注入（dept）": ">=3.0,<4.6.2",
        "时间盲注（dept）": ">=3.0,<4.6.2",
        "缓存监控片段模板表达式注入（SSTI 风险面）": "<=4.8.2",
        "任意文件上传": ">=3.0",
        "任意文件读取（路径穿越）": "",
        "定时任务 RCE（未授权访问）": ">=3.0",
    }
    plugins = {getattr(cls, "name", ""): cls for cls in _ruoyi_plugins()}
    for name, spec in expected.items():
        cls = plugins.get(name)
        assert cls is not None, f"缺少插件 {name}"
        assert getattr(cls, "affected_versions", "") == spec, (
            f"{name} 版本范围应为 {spec}，实际 {getattr(cls, 'affected_versions', '')}"
        )
    print("PASS test_versioned_pocs_defined: 9 个带版本范围的 POC 校验通过")


def test_old_version_filter():
    """检测到 v4.5（旧版）→ 全部 POC 适用（在 >=4.0,<4.6 区间内）"""
    fp = FingerprintResult(cms="ruoyi", version="4.5.0", confidence=1.0, matched=["test"])
    plugins = Router().resolve(fp)
    assert len(plugins) == 24, f"v4.5 通用扫描应 24 个插件（Plus 专属不执行），实际 {len(plugins)}"
    print("PASS test_old_version_filter: v4.5 → %d 个插件" % len(plugins))


def test_new_version_skip_old_pocs():
    """v4.7.8 / v4.8.3 跳过实测已修的 POC（含 sql_inject_role 与 sql_inject_dept）

    2026-12-30 实测修正：SysRoleServiceImpl.selectRoleList / SysDeptServiceImpl.selectDeptList
    均带 @DataScope，v4.6.2 起 DataScopeAspect.clearDataScope 会清空外部 params[dataScope]；
    官方 RuoYi 4.6.2 / 4.7.8 / 4.8.0 / 4.8.3 上 role/dept 均判 SAFE（无 XPATH 报错差分）。
    故两者范围均收窄到 >=3.0,<4.6.2，并在 4.7.8/4.8.3 被版本过滤跳过。
    """
    fp = FingerprintResult(cms="ruoyi", version="4.7.8", confidence=1.0, matched=["test"])
    names = [getattr(cls, "name", "") for cls in Router().resolve(fp)]
    assert "POST型报错注入（role）" not in names, f"v4.7.8 已修复，不应包含 role 注入 POC: {names}"
    assert "POST型报错注入（dept）" not in names, f"v4.7.8 已修复，不应包含 dept 注入 POC: {names}"
    assert "时间盲注（dept）" not in names, f"v4.7.8 已修复，不应包含 dept 时间盲注 POC: {names}"
    assert "任意文件上传" in names
    assert "定时任务 RCE（未授权访问）" in names
    # 任务调用目标类 4.7.8 已修，应跳过（该判定有源码依据）
    assert "定时任务调用目标未校验" not in names
    # 任意文件读取不再设版本门（v1.6）：实测各版本都有 '..' 拦截，
    # 与其写错误的区间，不如让插件自己测、测不到判 SAFE。
    # 这里只断言它**会执行**，不断言结论。
    # 全版本 POC 保留
    assert "后台默认口令" in "".join(names), names

    fp2 = FingerprintResult(cms="ruoyi", version="4.8.3", confidence=1.0, matched=["test"])
    names2 = [getattr(cls, "name", "") for cls in Router().resolve(fp2)]
    assert "POST型报错注入（role）" not in names2, f"v4.8.3 已修复，不应包含 role 注入 POC: {names2}"
    assert "POST型报错注入（dept）" not in names2, f"v4.8.3 已修复，不应包含 dept 注入 POC: {names2}"
    assert "时间盲注（dept）" not in names2, f"v4.8.3 已修复，不应包含 dept 时间盲注 POC: {names2}"
    for kept in ("任意文件上传", "定时任务 RCE（未授权访问）"):
        assert kept in names2, f"v4.8.3 应包含 {kept}: {names2}"
    print("PASS test_new_version_skip_old_pocs: v4.7.8 → %d 个插件, v4.8.3 → %d 个" % (len(names), len(names2)))


def test_sql_inject_role_range_matches_real_versions():
    """回归：sql_inject_role 的版本范围与真实复核/源码边界一致

    2026-12-30 真实 RuoYi（官方标签自编译）：v4.6.0 / v4.6.1 CONFIRMED；
    v4.6.2 / v4.7.8 / v4.8.0 / v4.8.3 SAFE。
    源码：v4.6.0/v4.6.1 的 DataScopeAspect.doBefore 无 clearDataScope，v4.6.2+ 有。
    """
    plugins = {getattr(cls, "name", ""): cls for cls in _ruoyi_plugins()}
    cls = plugins["POST型报错注入（role）"]
    assert getattr(cls, "affected_versions", "") == ">=3.0,<4.6.2"
    expectations = {
        "3.9.2": True,
        "4.6.0": True,
        "4.6.1": True,
        "4.6.2": False,
        "4.7.0": False,
        "4.7.8": False,
        "4.8.0": False,
        "4.8.3": False,
    }
    for version, applicable in expectations.items():
        fp = FingerprintResult(cms="ruoyi", version=version, confidence=1.0, matched=[])
        names = [getattr(c, "name", "") for c in Router().resolve(fp)]
        assert ("POST型报错注入（role）" in names) is applicable, (
            f"sql_inject_role 在 {version} 的适用性应为 {applicable}: {names}"
        )


def test_sql_inject_dept_range_matches_real_versions():
    """回归：sql_inject_dept 的版本范围与真实复核/源码边界一致

    2026-12-30 真实 RuoYi（官方标签自编译）：v4.6.0 / v4.6.1 CONFIRMED；
    v4.6.2 / v4.7.8 / v4.8.0 / v4.8.3 SAFE。
    源码：v4.6.0/v4.6.1 的 DataScopeAspect.doBefore 无 clearDataScope，v4.6.2+ 有。
    """
    plugins = {getattr(cls, "name", ""): cls for cls in _ruoyi_plugins()}
    cls = plugins["POST型报错注入（dept）"]
    assert getattr(cls, "affected_versions", "") == ">=3.0,<4.6.2"
    expectations = {
        "3.9.2": True,
        "4.6.0": True,
        "4.6.1": True,
        "4.6.2": False,
        "4.7.0": False,
        "4.7.8": False,
        "4.8.0": False,
        "4.8.3": False,
    }
    for version, applicable in expectations.items():
        fp = FingerprintResult(cms="ruoyi", version=version, confidence=1.0, matched=[])
        names = [getattr(c, "name", "") for c in Router().resolve(fp)]
        assert ("POST型报错注入（dept）" in names) is applicable, (
            f"sql_inject_dept 在 {version} 的适用性应为 {applicable}: {names}"
        )


def test_sql_blind_time_range_matches_real_versions():
    """回归：sql_blind_time 的版本范围与真实计时复核/源码边界一致

    2026-12-30 真实 RuoYi（官方标签自编译）：v4.6.0/v4.6.1 探针约 30.09s（注入存在，
    默认 10s 会话超时下插件 UNKNOWN）；v4.6.2/v4.7.8/v4.8.0/v4.8.3 探针约 0.02s，插件 SAFE。
    """
    plugins = {getattr(cls, "name", ""): cls for cls in _ruoyi_plugins()}
    cls = plugins["时间盲注（dept）"]
    assert getattr(cls, "affected_versions", "") == ">=3.0,<4.6.2"
    expectations = {
        "3.9.2": True,
        "4.6.0": True,
        "4.6.1": True,
        "4.6.2": False,
        "4.7.0": False,
        "4.7.8": False,
        "4.8.0": False,
        "4.8.3": False,
    }
    for version, applicable in expectations.items():
        fp = FingerprintResult(cms="ruoyi", version=version, confidence=1.0, matched=[])
        names = [getattr(c, "name", "") for c in Router().resolve(fp)]
        assert ("时间盲注（dept）" in names) is applicable, (
            f"sql_blind_time 在 {version} 的适用性应为 {applicable}: {names}"
        )


def test_latest_version_matrix():
    """v3.9.2（RuoYi-Vue 最新版）→ 路径类 POC 必须执行，CVE 类按版本跳过

    v1.6 修正：原断言是「3.x 不在 >=4.0 区间 → 全部跳过」，把 RuoYi-Vue
    当成了 4.x 的后代。实际两条线并行，3.9.2 的接口路径与 4.x 一致
    （实测 /common/download/resource、/monitor/job/edit 均 200），
    跳过等于对最常见的现场分支完全不检测。

    CVE 类仍按版本跳过：CVE 编号绑定特定版本区间，放宽会失真。
    """
    fp = FingerprintResult(cms="ruoyi", version="3.9.2", confidence=1.0, matched=["test"])
    plugins = Router().resolve(fp)
    names = [getattr(cls, "name", "") for cls in plugins]
    # 路径类 POC 在 3.x 上必须执行（这些接口 3.x 与 4.x 同形）
    assert "任意文件读取" in names, f"v3.9.2 应包含路径类 POC: {names}"
    assert "后台默认口令（admin/admin123）" in names or any("默认口令" in n for n in names), names
    # CVE 类绑定 4.x 区间，3.x 上仍应跳过
    assert "重置密码页数据权限绕过" not in names, f"CVE-2025-46174 上限 4.8.0，3.x 不应执行: {names}"
    print("PASS test_latest_version_matrix: v3.9.2 → %d 个插件（路径类执行、CVE 类跳过）" % len(plugins))


def test_version_in_range_semantics():
    """版本区间语义：空串=全版本；未识别版本=不过滤"""
    assert version_in_range("3.9.2", "") is True
    assert version_in_range("", ">=4.0,<4.7") is True  # 版本未识别不过滤
    assert version_in_range("4.5.0", ">=4.0,<4.6") is True
    assert version_in_range("4.7.8", ">=4.0,<4.7") is False
    assert version_in_range("4.7.8", ">=4.0,<4.6") is False
    print("PASS test_version_in_range_semantics")


def test_version_range_spec_format_is_valid():
    """回归：affected_versions 的运算符与版本号之间**不得有空格**

    `core.ruoyi_versions.version_in_range` 的解析正则为 `(>=|<=|>|<)(\\d+(?:\\.\\d+)*)`，
    写成 `"<= 4.8.0"` 时 `re.match` 失败 → 该条件被 `continue` 跳过 →
    **静默退化为「全版本适用」**，不报错也不过滤。

    2026-09-17 实际踩到：新增的 CVE-2025-46174 插件写了 `"<= 4.8.0"`，
    结果它在 4.8.2 / 4.8.3（已修复、判定为 SAFE 的版本）上仍被调度执行。
    本用例对所有插件包做格式校验，防止同类问题再次静默发生。
    """
    import re

    bad = []
    for pkg in ("plugins.ruoyi", "plugins.spring", "plugins.jeecgboot", "plugins.common"):
        for cls in load_plugins(pkg):
            spec = getattr(cls, "affected_versions", "") or ""
            for cond in spec.split(","):
                cond = cond.strip()
                if cond and not re.match(r"^(>=|<=|>|<)\d+(?:\.\d+)*$", cond):
                    bad.append(f"{cls.__name__}: {spec!r}")
    assert not bad, f"affected_versions 格式不合法（运算符与版本号之间不能有空格，也不支持 '==' 等写法）: {bad}"
    print("PASS test_version_range_spec_format_is_valid")


def test_report_version_matrix_field():
    """JSON 报告含 version_matrix（版本对照矩阵）"""
    from core.report import ReportBuilder

    summary = {
        "fingerprint": {"cms": "ruoyi", "version": "4.7.8", "confidence": 1.0, "matched": []},
        "version_matrix": [
            {"name": "任意文件读取", "category": "vuln", "affected_versions": ">=4.0,<4.7", "applicable": False},
            {"name": "后台默认口令", "category": "brute", "affected_versions": "全版本", "applicable": True},
        ],
    }
    builder = ReportBuilder(results=[], target="http://target/", summary=summary)
    data = json.loads(builder.to_json())
    assert data["fingerprint"]["version"] == "4.7.8"
    vm = data["version_matrix"]
    assert len(vm) == 2
    assert vm[0]["applicable"] is False and vm[1]["applicable"] is True
    print("PASS test_report_version_matrix_field")


def test_report_html_version_table():
    """HTML 报告含版本对照表（检测版本 + 适用/跳过标记）"""
    from core.report import ReportBuilder

    summary = {
        "fingerprint": {"cms": "ruoyi", "version": "4.7.8", "confidence": 1.0, "matched": []},
        "version_matrix": [
            {"name": "任意文件读取", "category": "vuln", "affected_versions": ">=4.0,<4.7", "applicable": False},
        ],
    }
    builder = ReportBuilder(results=[], target="http://target/", summary=summary)
    html = builder.to_html()
    assert "版本对照" in html
    assert "检测版本：4.7.8" in html
    assert "任意文件读取" in html
    assert "跳过" in html
    print("PASS test_report_html_version_table")


if __name__ == "__main__":
    test_all_ruoyi_plugins_have_versions()
    test_versioned_pocs_defined()
    test_old_version_filter()
    test_new_version_skip_old_pocs()
    test_latest_version_matrix()
    test_version_in_range_semantics()
    test_report_version_matrix_field()
    test_report_html_version_table()
    print("ALL_E3_TESTS_PASS")
