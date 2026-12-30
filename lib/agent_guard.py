"""v2.9 内置 Agent 护栏：授权提醒原文、扫描意图识别、目标解析与输出纪律检查。

为什么独立成一个不依赖 `lib.ai_*` 的纯标准库模块
====================================================
- 授权提醒文案必须逐字固定（系统提示词常驻 / 用户提扫描意图先输出 / 每次
  submit_scan 前再输出），不能散落在 prompt 与运行时两处靠人工同步；
- 零配置边界：AI 未启用或未配置时，Agent 运行时不得 import 任何 `lib.ai_*`，
  因此所有安全判断都必须能在无 AI 模块加载的情况下完成。
"""

from __future__ import annotations

import re
from typing import List, Tuple
from urllib.parse import urlsplit

# 用户定稿版（逐字不可改）：三处必须完全一致。
AUTHORIZATION_NOTICE = (
    "⚠️ 授权提醒：扫描只应针对你拥有或已获得书面授权的目标。"
    "对未获授权的系统发起扫描可能违反法律或违反他人权益，"
    "由此产生的一切后果由使用者自行承担；本工具不提供法律意见。"
    "确认继续前，请确认该目标属于你或你已获授权。"
)

# 只读查询里常见的「扫描」相关名词，用来避免把「查看扫描结果」误判成扫描意图。
_SCAN_QUERY_NOUN = re.compile(
    r"扫(?:描)?(?:一下|一扫|一次)?(?:任务|结果|报告|状态|日志|现场|计划|规划|进度|记录|历史|插件|能力|列表|时间|数据|详情|摘要|统计)"
)

_LAUNCH_VERB = re.compile(r"(?:发起|开始|执行|启动|进行)\s*(?:一次|一下)?\s*扫描")
_SCAN_POSITIVE = (
    _LAUNCH_VERB,
    re.compile(
        r"(?:帮我|给我|请|替我|麻烦)\s*扫(?:描)?"
        r"(?:\s|一下|下|一扫|这个|它|该|站点?|网站|目标|端口|域名|url|http|https|[a-zA-Z0-9])"
    ),
    re.compile(r"扫(?:描)?\s*(?:一下|下|一扫|这个|它|该)"),
    re.compile(r"扫(?:描)?\s*(?:https?://|www\.|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|[a-zA-Z0-9-]+\.[a-zA-Z]{2,})"),
    re.compile(r"(?:重新|再)\s*扫(?:一次|一下)?"),
    re.compile(r"(?i)\bscan\s+(?:https?://|www\.|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|[a-z0-9-]+\.[a-z]{2,})"),
)

_URL_RE = re.compile(r"""(?i)https?://[^\s，,。；;！!？?、"'<>（）()\[\]{}]+""")
_HOST_RE = re.compile(
    r"""(?i)(?<![@\w.-])((?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:/[^\s，,。；;！!？?、"'<>（）()\[\]{}]*)?|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}(?::\d{1,5})?(?:/[^\s，,。；;！!？?、"'<>（）()\[\]{}]*)?)"""
)

_TRAILING_PUNCT = ".,;:!?。，；：！？、" + chr(34) + "'"

_SAFE_CLAIM = re.compile(
    r"(?:目标|站点|网站|系统|整体|服务器)(?:是)?(?:安全|无风险)"
    r"|未发现(?:任何)?(?:漏洞|风险)"
    r"|没有(?:发现)?(?:任何)?(?:漏洞|风险)"
    r"|不存在(?:任何)?漏洞"
    r"|完全安全|可以放心|无需处理|全部通过"
)
_UNKNOWN_MENTION = re.compile(r"(?i)UNKNOWN|待定|无法判定|不确定|证据不足|需人工复核|人工复核|复扫")


def detect_scan_intent(message: str) -> bool:
    """用户是否表达了「发起扫描」的意图（只读查询术语不算）。

    「用户一提扫描意图就先输出授权提醒且此时不调用 submit_scan」由运行时在
    本函数为真时强制保证；宁可多提醒一次，也不能漏提醒。
    """
    text = str(message or "").strip()
    if not text:
        return False
    if not any(pattern.search(text) for pattern in _SCAN_POSITIVE):
        return False
    if _SCAN_QUERY_NOUN.search(text) and not extract_scan_targets(text) and not _LAUNCH_VERB.search(text):
        return False
    return True


def _clean_candidate(raw: str) -> str:
    return raw.strip().rstrip(_TRAILING_PUNCT)


def _normalize_target_candidate(raw: str) -> str:
    """补协议并交给 core.http 归一化；含 userinfo 或非法目标返回空串。"""
    candidate = _clean_candidate(raw)
    if not candidate:
        return ""
    if not re.match(r"(?i)^https?://", candidate):
        candidate = "http://" + candidate
    try:
        parts = urlsplit(candidate)
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or not parts.hostname or "@" in (parts.netloc or ""):
        return ""
    try:
        from core.http import normalize_scan_target

        return normalize_scan_target(candidate)
    except ValueError:
        return ""


def extract_scan_targets(message: str) -> List[str]:
    """从自然语言里抽取目标 URL（支持裸 host:port/域名，补 http://）。

    多个目标去重保序；URL 里夹带 userinfo（凭据）的直接跳过。
    """
    text = str(message or "")
    spans: List[Tuple[int, int]] = []
    matches: List[str] = []
    for match in _URL_RE.finditer(text):
        spans.append(match.span())
        matches.append(match.group(0))
    for match in _HOST_RE.finditer(text):
        start, end = match.span()
        if any(not (end <= left or start >= right) for left, right in spans):
            continue
        matches.append(match.group(1))
    out: List[str] = []
    for raw in matches:
        normalized = _normalize_target_candidate(raw)
        if normalized and normalized not in out:
            out.append(normalized)
    return out


def extract_scan_mode(message: str) -> str:
    """从自然语言里估计扫描模式（u=综合 m=目录 p=漏洞 l=爆破）；默认 u。"""
    text = str(message or "")
    if "目录" in text:
        return "m"
    if "漏洞" in text or re.search(r"(?i)\bpoc\b", text):
        return "p"
    if "爆破" in text or "登录" in text:
        return "l"
    return "u"


def looks_like_safe_claim(text: str) -> bool:
    """模型回复是否把「安全 / 无漏洞」当作结论输出（用于 UNKNOWN 纪律拦截）。"""
    return bool(_SAFE_CLAIM.search(str(text or "")))


def mentions_unknown(text: str) -> bool:
    """回复是否明确提及 UNKNOWN/待定等限定词。"""
    return bool(_UNKNOWN_MENTION.search(str(text or "")))


# ── 工具结果里的 UNKNOWN 检测 ────────────────────────────────────────────────


def payload_has_unknown(value: object, _depth: int = 0) -> bool:
    """递归判断工具结果里是否存在 UNKNOWN 判定或 unknown_count > 0。"""
    if _depth > 8:
        return False
    if isinstance(value, dict):
        status = value.get("status")
        if isinstance(status, str) and status.upper() == "UNKNOWN":
            return True
        for key in ("unknown_count", "unknown"):
            count = value.get(key)
            if isinstance(count, int) and not isinstance(count, bool) and count > 0:
                return True
        return any(payload_has_unknown(item, _depth + 1) for item in value.values())
    if isinstance(value, (list, tuple)):
        return any(payload_has_unknown(item, _depth + 1) for item in value)
    return False


__all__ = [
    "AUTHORIZATION_NOTICE",
    "detect_scan_intent",
    "extract_scan_mode",
    "extract_scan_targets",
    "looks_like_safe_claim",
    "mentions_unknown",
    "payload_has_unknown",
]
