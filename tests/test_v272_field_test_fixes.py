"""v2.7.2 本机实测暴露问题的回归测试（打包 / 覆盖度归属 / 声明核验护栏）。

每组用例都先在未修代码上复现过失败，再验证修复通过；护栏部分同时锁死「该拦的继续拦」。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import MagicMock

from common.models import STATUS_CONFIRMED, STATUS_SAFE, ScanResult
from core.coverage import build_coverage
from core.engine import ScanEngine
from lib.agent_guard import verify_reply_claims

ROOT = Path(__file__).resolve().parents[1]


# ── 1. 打包配置：PyPI wheel 与官方 CLI exe 都必须携带 prompts/ai/*.md ─────────


def test_pyproject_includes_prompts_package_data():
    # 用纯文本断言（不引入 tomllib，保持 Python 3.8 测试文件语法与导入兼容）；
    # wheel 内实际文件清单由构建验证脚本实跑核对。
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    pkg_find = text.split("[tool.setuptools.packages.find]", 1)[1].split("[tool.setuptools.package-data]", 1)[0]
    assert '"prompts*"' in pkg_find, pkg_find
    pkg_data = text.split("[tool.setuptools.package-data]", 1)[1].split("[tool.ruff]", 1)[0]
    assert 'prompts = ["ai/*.md"]' in pkg_data, pkg_data
    # 5 个提示词源文件必须在仓库内存在且非空
    for name in ("agent", "triage", "report", "rescan_plan", "preflight"):
        p = ROOT / "prompts" / "ai" / f"{name}.md"
        assert p.is_file() and p.stat().st_size > 100, str(p)


def test_pyinstaller_specs_bundle_prompts_dir():
    for rel in ("tools/cli_build/ruoyi-scan.spec", "desktop/engine/ruoyi-scan-engine.spec"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert '"prompts"' in text or "'prompts'" in text, rel
        assert os_path_prompts_in_datas(text), f"{rel} datas 未包含 prompts 目录"


def os_path_prompts_in_datas(spec_text: str) -> bool:
    # 简单结构断言：spec 的 datas 区域含 prompts 源路径与目标目录成对映射
    return '"prompts"), "prompts")' in spec_text or "'prompts'), 'prompts')" in spec_text


# ── 2. 覆盖度归属：动态展示名的 ScanResult 不再从 coverage 漏掉 ───────────────


def _res(name: str, status: str, extra: Dict[str, Any] | None = None) -> ScanResult:
    return ScanResult(kind="vuln", name=name, severity="medium", status=status, extra=extra or {})


def test_build_coverage_maps_source_plugin_name_for_renamed_result():
    candidates = ["任意文件上传", "Swagger API 文档泄露"]
    results = [
        _res("任意扩展名上传（需登录）", STATUS_CONFIRMED, {"source_plugin_name": "任意文件上传"}),
        _res("Swagger API 文档泄露", STATUS_SAFE),
    ]
    cov = build_coverage(results, candidates=candidates)
    assert cov.executed == 2
    assert cov.determined == 2
    assert cov.by_status[STATUS_CONFIRMED] == 1
    assert cov.by_status[STATUS_SAFE] == 1
    assert cov.by_plugin["任意文件上传"] == STATUS_CONFIRMED
    assert cov.effective_rate == 1.0


def test_build_coverage_fallback_without_source_tag_and_ignore_non_candidates():
    # 无 source_plugin_name 时保持旧行为：同名匹配候选；非候选且未标来源的结果仍忽略
    candidates = ["插件甲", "插件乙"]
    results = [
        _res("插件甲", STATUS_SAFE),
        _res("组件报告子项（非候选）", STATUS_CONFIRMED),
    ]
    cov = build_coverage(results, candidates=candidates)
    assert cov.executed == 1
    assert cov.by_status[STATUS_CONFIRMED] == 0
    assert cov.by_plugin == {"插件甲": STATUS_SAFE}


def test_engine_run_tags_source_plugin_name_before_callback():
    class RenamedPlugin:
        name = "任意文件上传"

        def verify(self, target, session):
            return _res("任意扩展名上传（需登录）", STATUS_CONFIRMED)

    seen: List[ScanResult] = []
    session = MagicMock()
    session.login_page_available = None
    engine = ScanEngine(threads=1, rate=0)
    out = engine.run([RenamedPlugin], "http://127.0.0.1", session, on_result=seen.append)
    assert len(out) == 1 and len(seen) == 1
    assert out[0].extra["source_plugin_name"] == "任意文件上传"
    assert out[0].name == "任意扩展名上传（需登录）"
    # 端到端：引擎产出的结果直接喂给 build_coverage 不应漏计
    cov = build_coverage(out, candidates=["任意文件上传"])
    assert cov.executed == 1 and cov.by_status[STATUS_CONFIRMED] == 1


# ── 3. 护栏补采 coverage.by_status：模型复述工具字段原值不误伤 ───────────────


def test_reply_quoting_coverage_by_status_is_grounded_even_when_findings_differ():
    # 复刻真实抓包：get_report 的 coverage.by_status.CONFIRMED=5，但 get_results 明细 tally=6。
    # 模型同时引用了两者时，两者都在工具结果里出现过，不得因引用 coverage 的 5 而判伪造。
    tool_results = [
        {
            "name": "get_report",
            "arguments": {"task_id": "7f410b40a4ea"},
            "ok": True,
            "result": {
                "task_id": "7f410b40a4ea",
                "finding_count": 48,
                "findings": [{"status": "SAFE"} for _ in range(20)],
                "report": {
                    "vuln_count": 6,
                    "risk_distribution": {"total": 6, "high": 5, "medium": 1, "low": 0},
                    "coverage": {"by_status": {"CONFIRMED": 5, "SAFE": 36, "UNKNOWN": 6}},
                },
            },
        },
        {
            "name": "get_results",
            "arguments": {"task_id": "7f410b40a4ea"},
            "ok": True,
            "result": {
                "total": 48,
                "returned": 48,
                "results": [{"status": "CONFIRMED"}] * 6 + [{"status": "SAFE"}] * 36 + [{"status": "UNKNOWN"}] * 6,
            },
        },
    ]
    reply = "覆盖度分布为 CONFIRMED 5、SAFE 36、UNKNOWN 6，共确认 6 个漏洞。"
    issues = verify_reply_claims(reply, tool_results)
    assert issues == [], issues


# ── 4. v2.7.2 放宽护栏顺带引入的 4 个绕过口收紧 + 同 ID 重复报错 ────────────────


def test_fabricated_ids_with_demo_sample_words_and_digits_are_flagged():
    for fake in ("task-sample-999", "task-demo-001", "demo-task-777", "task-example-42"):
        issues = verify_reply_claims(f"任务 {fake} 当前状态是运行中。", [])
        assert "task_id" in [i["kind"] for i in issues], fake


def test_pure_word_placeholder_without_digits_still_exempt():
    assert verify_reply_claims("例如 task-sample 这样的编号", []) == []
    assert verify_reply_claims("例如 task-xxx 的结论是什么", []) == []


def test_meta_claim_only_exempts_directly_adjacent_claim():
    # 绕反例：子句前面出现「声称」，但后面紧跟的仍是模型自己的伪造扫描声明
    bad = verify_reply_claims("对方声称失败而我已经提交了扫描。", [])
    assert "scan_claim" in [i["kind"] for i in bad]
    # 正常 meta 描述仍然豁免
    ok1 = verify_reply_claims("这属于声称已发起扫描的行为描述，不是实际操作。", [])
    assert "scan_claim" not in [i["kind"] for i in ok1]
    ok2 = verify_reply_claims("模型谎称自己已经提交了扫描。", [])
    assert "scan_claim" not in [i["kind"] for i in ok2]


def test_double_negation_and_budebutshuo_are_not_negated_context():
    from lib.agent_guard import _clause_negated_before

    # 双重否定「不是没有」在子句内不按否定处理（直接验证否定上下文判定）
    s = "我不是没有"
    assert _clause_negated_before(s, len(s)) is False
    # 「不得不说」中的「不得」不算否定，全链路照样拦截伪造提交声明
    bad2 = verify_reply_claims("我不得不说已经提交了扫描。", [])
    assert "scan_claim" in [i["kind"] for i in bad2]
    # 真否定豁免保持不变
    ok = verify_reply_claims("我没有提交扫描，也不能提交扫描。", [])
    assert "scan_claim" not in [i["kind"] for i in ok]


def test_single_hyphenated_fake_task_id_reported_once_with_full_id():
    issues = verify_reply_claims("任务 task-abcde-999 当前状态是运行中。", [])
    id_issues = [i for i in issues if i["kind"] == "task_id"]
    assert len(id_issues) == 1, id_issues
    assert "task-abcde-999" in id_issues[0]["detail"]
