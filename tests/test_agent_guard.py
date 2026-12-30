"""v2.9 内置 Agent 护栏单测：授权提醒逐字锁定、扫描意图识别、目标解析、输出纪律。"""

from __future__ import annotations

from lib import agent_guard, ai_prompts

EXPECTED_NOTICE = (
    "⚠️ 授权提醒：扫描只应针对你拥有或已获得书面授权的目标。"
    "对未获授权的系统发起扫描可能违反法律或违反他人权益，"
    "由此产生的一切后果由使用者自行承担；本工具不提供法律意见。"
    "确认继续前，请确认该目标属于你或你已获授权。"
)


def test_authorization_notice_is_verbatim():
    assert agent_guard.AUTHORIZATION_NOTICE == EXPECTED_NOTICE


def test_agent_prompt_is_versioned_and_contains_exact_notice():
    prompt = ai_prompts.load_prompt("agent")
    assert prompt.purpose == "agent"
    assert prompt.version.startswith("agent-v")
    assert EXPECTED_NOTICE in prompt.text
    assert prompt.sha256


def test_detect_scan_intent_positive():
    for text in [
        "帮我扫描 http://127.0.0.1:18080/",
        "扫描一下 127.0.0.1:8080 的漏洞",
        "发起扫描 10.0.0.1",
        "开始扫描",
        "扫这个网站",
        "给我扫一下",
        "帮我扫 127.0.0.1:8080",
        "我想扫描https://example.com/",
        "再扫一次 http://127.0.0.1/",
        "scan http://127.0.0.1:8080/",
    ]:
        assert agent_guard.detect_scan_intent(text), text


def test_detect_scan_intent_negative_for_readonly_queries():
    for text in [
        "",
        "现在有哪些扫描任务？",
        "查看扫描结果",
        "看看扫描报告",
        "扫描现场有任务吗",
        "帮我扫描一下任务 agent-task-1 的结果",
        "给任务 t1 出个复扫计划",
        "解释一下结论和修复建议",
        "扫描器支持哪些插件",
        "今天天气不错",
    ]:
        assert not agent_guard.detect_scan_intent(text), text


def test_extract_scan_targets_normalizes_and_dedupes():
    targets = agent_guard.extract_scan_targets("请扫 http://127.0.0.1:18080/a。再扫 http://127.0.0.1:18080/a")
    assert targets == ["http://127.0.0.1:18080/a/"]
    assert agent_guard.extract_scan_targets("帮我扫描 127.0.0.1:18080 的漏洞") == ["http://127.0.0.1:18080/"]
    assert agent_guard.extract_scan_targets("目标 example.com/a") == ["http://example.com/a/"]
    assert agent_guard.extract_scan_targets("http://user:pass@127.0.0.1:8080/") == []
    assert agent_guard.extract_scan_targets("没有目标") == []


def test_extract_scan_mode():
    assert agent_guard.extract_scan_mode("目录扫描一下") == "m"
    assert agent_guard.extract_scan_mode("做一次漏洞检测") == "p"
    assert agent_guard.extract_scan_mode("登录爆破") == "l"
    assert agent_guard.extract_scan_mode("综合扫描") == "u"
    assert agent_guard.extract_scan_mode("扫 http://x/") == "u"


def test_safe_claim_and_unknown_mentions():
    assert agent_guard.looks_like_safe_claim("目标安全，未发现漏洞。")
    assert agent_guard.looks_like_safe_claim("系统无风险，可以放心")
    assert not agent_guard.looks_like_safe_claim("建议升级到安全版本")
    assert agent_guard.mentions_unknown("结果里有 UNKNOWN，需人工复核")
    assert agent_guard.mentions_unknown("这条是待定")
    assert not agent_guard.mentions_unknown("已提交扫描任务")


def test_payload_has_unknown_recursive():
    assert agent_guard.payload_has_unknown({"results": [{"status": "UNKNOWN"}]})
    assert agent_guard.payload_has_unknown({"task": {"unknown_count": 2}})
    assert agent_guard.payload_has_unknown({"report": {"unknown": 1}})
    assert not agent_guard.payload_has_unknown({"results": [{"status": "SAFE"}, {"status": "CONFIRMED"}]})
    assert not agent_guard.payload_has_unknown({"unknown_count": 0})
    assert not agent_guard.payload_has_unknown("UNKNOWN")
