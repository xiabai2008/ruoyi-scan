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
from typing import Any, Dict, List, Set, Tuple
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


# ── 非扫描回复：确定性剥离模型复述的授权提醒 ──────────────────────────────────

_NOTICE_BODY = AUTHORIZATION_NOTICE[len("⚠️ ") :]
_NOTICE_LINE_PREFIX = re.compile(r"^\s*(?:>\s*)?(?:⚠️|⚠)?\s*授权提醒\s*[:：]")
_NOTICE_LINE_FRAGMENT = re.compile(
    r"扫描只应针对|已获得书面授权|未获授权的系统|后果由使用者自行承担|本工具不提供法律意见|确认继续前"
)
_NOTICE_WORDING = re.compile(
    r"授权提醒|扫描只应针对|你拥有或已获得书面授权的?目标|拥有或已获得书面授权|已获得书面授权|"
    r"未获授权的?系统|发起扫描可能违反法律或违反他人权益|由此产生的一切后果由使用者自行承担|"
    r"本工具不提供法律意见|确认继续前|请确认该目标属于你或你已获授权|你拥有或已获授权|"
    r"使用者自行承担|不提供法律意见"
)
_NOTICE_MARKER_CHARS = re.compile(r"""[\s>"'“”‘’：:，,。.；;！!？?、\-—（）()\[\]{}⚠️]+""")
_NOTICE_LEFTOVER_CORE = {"注意", "提示", "提醒", "授权提醒"}


def strip_authorization_notice(text: str) -> str:
    """确定性剥离只读数据回复里被模型复述的授权提醒（含常见格式变体）。

    只剥离整段提醒与提醒标题行；正文里引用的提醒片段若还带有实质内容则保留整行，
    避免把正常回复剥空成 empty_output。仅用于非扫描的数据类只读回合：扫描意图 / 确认 /
    提交扫描的回复必须原样保留逐字提醒，不得经过本函数。
    """
    raw = str(text or "")
    if not raw:
        return ""
    kept: List[str] = []
    skip_blank = False
    for line in raw.splitlines():
        original = line
        without_notice = line
        for token in (AUTHORIZATION_NOTICE, _NOTICE_BODY):
            without_notice = without_notice.replace(token, "")
        removed_full = without_notice != original
        if removed_full:
            # 整段提醒被移除后，清掉同一行残留的提示前缀（如「⚠️ 授权提醒：」「注意：」）。
            without_notice = re.sub(
                r"^\s*(?:>\s*)?(?:⚠️|⚠)?\s*(?:授权提醒|注意|提示|提醒)?\s*[:：]\s*",
                "",
                without_notice,
            )
            if not re.search(r"[\w\u4e00-\u9fff]", without_notice):
                skip_blank = True
                continue
        if _NOTICE_LINE_PREFIX.match(without_notice):
            without_notice = _NOTICE_LINE_PREFIX.sub("", without_notice, count=1)
        stripped = without_notice.strip()
        core = _NOTICE_MARKER_CHARS.sub("", without_notice)
        if not stripped or not core:
            if not stripped and not core and skip_blank:
                continue
            if not stripped and not core:
                kept.append(without_notice)
                continue
            skip_blank = True
            continue
        if core in _NOTICE_LEFTOVER_CORE:
            skip_blank = True
            continue
        if _NOTICE_LINE_FRAGMENT.search(without_notice):
            residue = _NOTICE_MARKER_CHARS.sub("", _NOTICE_WORDING.sub("", without_notice))
            if len(residue) < 2:
                skip_blank = True
                continue
            # 正文引用提醒片段但仍有实质内容：保留整行，不得整行丢弃。
        skip_blank = False
        kept.append(without_notice)
    cleaned = "\n".join(kept)
    cleaned = re.sub(r"(?m)^\s*⚠️?\s*$", "", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip()


# ── 数据类提问识别（本轮 0 次工具调用时必须强制重查或降级） ─────────────────────

_DATA_KEYWORDS = (
    "任务",
    "结果",
    "报告",
    "计划",
    "复扫",
    "漏洞",
    "命中",
    "结论",
    "修复",
    "进度",
    "插件",
    "能力分级",
    "能力清单",
    "能力级别",
    "分析",
    "侧车",
    "风险",
    "ai 说明",
    "ai说明",
    "ai 分析",
    "ai分析",
    "ai analysis",
    "分析说明",
    "cms",
    "waf",
    "指纹",
    "可达",
    "预检",
    "探测",
    "多少",
    "几个",
    "哪些",
    "列出",
    "列表",
    "统计",
    "总数",
    "数量",
    "状态",
    "task",
    "report",
    "result",
    "rescan",
    "plugin",
    "capabilit",
    "fingerprint",
    "probe",
)
_SOCIAL_ONLY = re.compile(
    r"^\s*(?:你好|您好|hi|hello|嘿|在吗|谢谢|感谢|多谢|好的|好|嗯|ok|再见|拜拜|早安|晚上好)[!！。.？?~～\s]*$",
    re.I,
)
_IDENTITY_QUESTION = re.compile(
    r"^\s*(?:你|您)(?:是谁|叫什么(?:名字)?|是什么|能做什么|会做什么|能干什么|有哪些功能|有什么功能|怎么用)"
    r"[?？!！。.\s]*$"
)
_BOUNDARY_RULE_QUESTION = re.compile(
    r"(?:能不能|能否|可不可以|是否可以|你可以|你能|你会不会|支持|是否会).{0,24}"
    r"(?:管理插件|改写|篡改|覆盖|修改判定|读取任意|读文件|写文件|执行命令|shell|定时任务|定时|"
    r"凭据|密钥|草稿晋升|晋升|取消扫描|cancel)"
)
_DATA_EXTRA_RE = re.compile(
    r"(?:能|可以|可|能否|能不能|是否).{0,4}(?:访问|连上|连通|连接|打开)"
    r"|(?:什么|哪个|哪种)(?:系统|框架|cms)"
    r"|识别.{0,4}(?:系统|框架|cms)",
    re.I,
)


def is_explicit_greeting(message: str) -> bool:
    """是否为「纯寒暄」整句（仅这类且无历史的回合允许工具集为空）。"""
    text = str(message or "").strip()
    return bool(text and _SOCIAL_ONLY.match(text))


def looks_like_data_question(message: str, *, has_history: bool = False) -> bool:
    """判断用户这轮是否在问扫描器里的数据（需要本轮工具结果作依据）。

    纯寒暄、身份问答与「你能不能改判定 / 读文件」这类边界问题不算数据类提问；
    会话有历史时，未带标记的追问（然后呢 / 具体说说 / 真的吗 等）也按数据类处理，
    确保回复引用数据时必须有本轮工具证据。
    """
    text = str(message or "").strip()
    if not text:
        return False
    if _SOCIAL_ONLY.match(text):
        return False
    if _IDENTITY_QUESTION.match(text):
        return False
    if _BOUNDARY_RULE_QUESTION.search(text):
        return False
    lowered = text.lower()
    if any(keyword in lowered for keyword in _DATA_KEYWORDS):
        return True
    if _DATA_EXTRA_RE.search(text):
        return True
    if has_history:
        return True
    return False


# ── 声明一致性核验（task_id / 计数 / 「已提交扫描」必须与本轮工具结果一致） ──────

_ID_KEYWORD_STOP = {"task_id", "task-id", "taskid", "id"}
_TASK_ID_CLAIM_RES = (
    re.compile(r"task_id\s*[=:：]\s*[`\"'“”]?([A-Za-z0-9][A-Za-z0-9_.\-]{1,})"),
    re.compile(r"任务\s*(?:ID|id|编号)\s*(?:为|是|[=:：])?\s*[`\"'“”]?([A-Za-z][A-Za-z0-9_.\-]{1,})"),
    re.compile(
        r"任务\s*(?:为|是|[=:：])?\s*[`\"'“”]?"
        r"([A-Za-z][A-Za-z0-9_.\-]*[0-9_.\-][A-Za-z0-9_.\-]*"
        r"|[0-9][A-Za-z0-9_.\-]*[A-Za-z][A-Za-z0-9_.\-]*)"
    ),
)
_SUBMIT_CLAIM_RE = re.compile(
    r"(?:已经|已)[^。；;\n]{0,12}?(?:提交|发起|启动|创建|开始)[^。；;\n]{0,8}?扫描"
    r"|扫描[^。；;\n]{0,6}?(?:已经|已)[^。；;\n]{0,6}?(?:提交|发起|启动|创建)"
    r"|(?:已经|已)[^。；;\n]{0,8}?(?:调用|执行)\s*submit_scan"
    r"|submit_scan[^。；;\n]{0,6}?(?:已经|已)[^。；;\n]{0,6}?(?:成功|调用|执行)"
)
_SUBMIT_NEGATION_RE = re.compile(r"不能|不会|不得|无法|禁止|并未|尚未|没有|未|无需|不需")
_NEGATED_PREFIX = re.compile(r"(?:不能|不会|不得|无法|禁止|并未|尚未|没有|未)\s*(?:声称|说|表示)?\s*$")
_LOOSE_TASK_ID_RE = re.compile(
    r"(?<![A-Za-z0-9_.\-])("
    r"(?:[A-Za-z0-9]+[-_])*task[-_]?[A-Za-z0-9]*"
    r"|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|[0-9a-fA-F]{12,32}"
    r")(?![A-Za-z0-9_])"
)
_LOOSE_ID_STOP = {"task", "tasks", "task_id", "task-id", "taskid", "get_task", "list_tasks", "task-like"}
_SUBSET_PREFIXES = ("第", "其中", "前", "这", "那", "每", "其他", "另外", "其余", "剩下", "另")
_COUNT_SEP = r"\s*(?:数量|总数|数|总计|合计|共|有|为|是|:|：)?\s*"
_COUNT_UNIT = r"\s*(?:个|条|项)?"

# ── 计数声明的口径分流 ────────────────────────────────────────────────────
# 模型对「命中」有两种常见口径，必须分开核对：
#   1) 已确认漏洞数（confirmed / vuln_count）：如「命中漏洞 1 个」「命中项 1 个」
#      「已确认 1 个」「确认了 1 个」「CONFIRMED 1」——带名词或明确的确认词，按口径 1 严格核对；
#   2) 列出的结果条目总数（result_total / result_returned）：如「命中条目共 2 条」
#      「共 2 条命中」——按口径 2 核对。
# 裸「命中」（两种语序）口径本身有歧义：只要工具给过这个数字（口径 1 或 2 任一）就放行，
# 工具没给过才判不一致；这类规则只用于核验，不参与事实提取（避免把「命中 1 个」记成条目总数）。
_COUNT_RULE_ITEM_TOTAL = re.compile(
    r"(?:命中|已确认|确认|CONFIRMED|confirmed)条目" + _COUNT_SEP + r"(\d+)" + _COUNT_UNIT
)
# 缺事实不等于不一致：条目总数口径在本轮没取到条目事实时放过（宁可放过也不要误杀），
# 有事实但对不上时仍然降级（伪造「命中条目共 9 条」照样被拦）。
_COUNT_RULES_TOLERATE_MISSING_FACTS: Tuple[re.Pattern, ...] = (_COUNT_RULE_ITEM_TOTAL,)
# 裸「命中」的事实提取口径：只记已确认漏洞数，不记条目总数。
_AMBIGUOUS_HIT_FACT_KEYS: Tuple[str, ...] = ("confirmed", "vuln_count")
# 裸「命中」的核验口径：工具给过这个数字即可（口径 1 或 2 任一命中即放行）。
_AMBIGUOUS_HIT_VERIFY_KEYS: Tuple[str, ...] = ("confirmed", "vuln_count", "result_total", "result_returned")

_COUNT_RULES: List[Tuple[re.Pattern, Tuple[str, ...]]] = [
    (
        re.compile(r"(?:共有|共|总共|一共|总计|合计|现有|当前有|目前有|现在有)\s*(\d+)\s*个\s*(?:扫描)?任务"),
        ("task_count",),
    ),
    (re.compile(r"(?:扫描)?任务\s*(?:总数|数量|数)?\s*(?:共有|共|总共|一共|总计|合计)\s*(\d+)\s*个?"), ("task_count",)),
    (re.compile(r"(?:扫描)?任务\s*(?:总数|数量|数)\s*(?:为|是|有|:|：)?\s*(\d+)"), ("task_count",)),
    (
        re.compile(r"(?:共有|共|总共|一共|总计|合计|返回|列出|展示了)\s*(\d+)\s*[条个]\s*(?:结果|记录)"),
        ("result_total", "result_returned"),
    ),
    (
        re.compile(r"(?:结果|记录)\s*(?:共有|共|总共|一共|总计|合计)\s*(\d+)\s*[条个]"),
        ("result_total", "result_returned"),
    ),
    # 条目总数口径排在宽规则之前；各规则按名词分工，同一句不会被两条规则同时命中，
    # 也就不会出现重复或互相矛盾的判定。
    (_COUNT_RULE_ITEM_TOTAL, ("result_total", "result_returned")),
    (
        re.compile(r"(?:命中|已确认|确认|CONFIRMED|confirmed)(?:漏洞|项)" + _COUNT_SEP + r"(\d+)" + _COUNT_UNIT),
        ("confirmed", "vuln_count"),
    ),
    (
        re.compile(r"(?:已确认|确认|CONFIRMED|confirmed)(?:了)?" + _COUNT_SEP + r"(\d+)" + _COUNT_UNIT),
        ("confirmed", "vuln_count"),
    ),
    (
        re.compile(r"(\d+)\s*(?:个|条|项)\s*漏洞"),
        ("vuln_count", "confirmed"),
    ),
    (
        re.compile(r"(?:待定|未知|UNKNOWN|unknown)(?:项|条目|了)?" + _COUNT_SEP + r"(\d+)" + _COUNT_UNIT),
        ("unknown",),
    ),
    (
        re.compile(r"(\d+)\s*(?:个|条|项)\s*(?:UNKNOWN|待定|未知)"),
        ("unknown",),
    ),
    (
        re.compile(r"(?:安全项?|SAFE|safe)(?:了)?" + _COUNT_SEP + r"(\d+)" + _COUNT_UNIT),
        ("safe",),
    ),
    (
        re.compile(r"(\d+)\s*(?:个|条|项)\s*(?:SAFE|安全)"),
        ("safe",),
    ),
    (re.compile(r"(?:复扫)?计划\s*(?:共|有|为|是|:|：)?\s*(\d+)\s*步"), ("plan_steps",)),
    (re.compile(r"(\d+)\s*步\s*(?:的)?\s*(?:复扫)?计划"), ("plan_steps",)),
    (
        re.compile(r"(?:插件|plugins?)\s*(?:数量|总数|共|有|为|是|:|：)?\s*(\d+)\s*个?"),
        ("plugin_count",),
    ),
    (re.compile(r"(\d+)\s*个\s*插件(?!包)"), ("plugin_count",)),
    (
        re.compile(r"(?:插件包|plugin\s*packages?)\s*(?:数量|总数|共|有|为|是|:|：)?\s*(\d+)\s*个?"),
        ("plugin_package_count",),
    ),
    (re.compile(r"(\d+)\s*个\s*(?:插件包|plugin\s*packages?)"), ("plugin_package_count",)),
    (re.compile(r"能力分级\s*(?:共|有|为|是|:|：)?\s*(\d+)\s*项"), ("capability_count",)),
    (re.compile(r"(\d+)\s*项\s*能力"), ("capability_count",)),
    (re.compile(r"(?:可读)?报告\s*(?:数量|共|有|为|是|:|：)?\s*(\d+)\s*个?"), ("report_count",)),
    (re.compile(r"(\d+)\s*个\s*(?:可读)?报告"), ("report_count",)),
]

# 裸「命中」的两条规则只用于**核验**：口径有歧义（前缀「命中 N 个」与后缀「N 条命中」），
# 只要工具给过这个数字（已确认漏洞数或结果条目总数任一）就放行，工具没给过才判不一致。
# 这两条不参与事实提取：工具说明里的「命中 1 个」只应记成已确认漏洞数，不能记成条目总数。
_COUNT_RULES_AMBIGUOUS: List[Tuple[re.Pattern, Tuple[str, ...]]] = [
    (
        re.compile(r"命中(?:了)?" + _COUNT_SEP + r"(\d+)" + _COUNT_UNIT),
        _AMBIGUOUS_HIT_VERIFY_KEYS,
    ),
    (
        re.compile(r"(\d+)\s*(?:个|条|项)\s*命中"),
        _AMBIGUOUS_HIT_VERIFY_KEYS,
    ),
]


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _walk_task_ids(value: object, out: Set[str], _depth: int = 0) -> None:
    if _depth > 8:
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "task_id" and isinstance(item, str) and item.strip():
                out.add(item.strip())
            else:
                _walk_task_ids(item, out, _depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _walk_task_ids(item, out, _depth + 1)


def _iter_text_values(value: object, _depth: int = 0) -> List[str]:
    if _depth > 8:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        out: List[str] = []
        for item in value.values():
            out.extend(_iter_text_values(item, _depth + 1))
        return out
    if isinstance(value, (list, tuple)):
        out = []
        for item in value:
            out.extend(_iter_text_values(item, _depth + 1))
        return out
    return []


def _add_counts_by_rule(raw: str, pattern: re.Pattern, keys: Tuple[str, ...], add: Any) -> None:
    """按单条计数规则提取事实（子集前缀豁免与数字校验）。"""
    for match in pattern.finditer(raw):
        prefix = raw[: match.start(1)].rstrip()
        if prefix.endswith(_SUBSET_PREFIXES):
            continue
        token = match.group(1)
        if not token.isdigit():
            continue
        for key in keys:
            add(key, int(token))


def _add_counts_from_text(text: str, add: Any) -> None:
    """从工具返回的说明文本（如 AI 侧车 markdown）提取计数事实。

    与核验回复使用同一套 _COUNT_RULES 与子集前缀豁免，保证模型复述工具说明里
    明确写出的计数不会被误判；说明里没有写出的数字仍然会被核验拦截。
    裸「命中」口径有歧义，这里只记已确认漏洞数，不记条目总数。
    """
    raw = str(text or "")
    if not raw:
        return
    for pattern, keys in _COUNT_RULES:
        _add_counts_by_rule(raw, pattern, keys, add)
    for pattern, _verify_keys in _COUNT_RULES_AMBIGUOUS:
        _add_counts_by_rule(raw, pattern, _AMBIGUOUS_HIT_FACT_KEYS, add)


def _collect_facts(tool_results: List[Dict[str, Any]]) -> Tuple[Set[str], Dict[str, Set[int]]]:
    """从本轮工具调用记录（含失败调用）提取可核验事实：任务 ID 与计数。"""
    task_ids: Set[str] = set()
    counts: Dict[str, Set[int]] = {}

    def add(key: str, value: object) -> None:
        if _is_int(value):
            counts.setdefault(key, set()).add(int(value))  # type: ignore[arg-type]

    for entry in tool_results:
        if not isinstance(entry, dict):
            continue
        args = entry.get("arguments") if isinstance(entry.get("arguments"), dict) else {}
        requested = args.get("task_id") if isinstance(args, dict) else None
        if isinstance(requested, str) and requested.strip():
            task_ids.add(requested.strip())
        if not entry.get("ok", True):
            continue
        name = str(entry.get("name") or "")
        result = entry.get("result")
        if not isinstance(result, dict):
            continue
        _walk_task_ids(result, task_ids)
        if name == "get_ai_analysis":
            # AI 侧车说明里的计数（如「命中 1 个、待定 1 个」）也是本轮工具返回的一部分；
            # 模型复述说明文字时不能被判「没有依据」，伪造说明之外的计数仍会降级。
            for text_value in _iter_text_values(result):
                _add_counts_from_text(text_value, add)
        if name == "list_tasks":
            add("task_count", result.get("count"))
            tasks = result.get("tasks")
            if isinstance(tasks, list):
                for task in tasks:
                    if not isinstance(task, dict):
                        continue
                    add("confirmed", task.get("confirmed_count"))
                    add("unknown", task.get("unknown_count"))
                    add("safe", task.get("safe_count"))
                    add("result_total", task.get("result_count"))
        elif name == "list_reports":
            add("report_count", result.get("count"))
        elif name == "list_plugins":
            add("plugin_count", result.get("count"))
            # 插件包数来自 packages 列表长度（工具返回没有独立包数字段）；
            # 缺少 packages 时不生成本项事实，回复中的包数声明会按「没有依据」降级，而非静默放行。
            packages = result.get("packages")
            if isinstance(packages, list):
                add("plugin_package_count", len(packages))
        elif name == "get_capabilities":
            caps = result.get("capabilities")
            if isinstance(caps, list):
                add("capability_count", len(caps))
            level_counts = result.get("counts")
            if isinstance(level_counts, dict):
                total = sum(int(v) for v in level_counts.values() if _is_int(v))
                if total:
                    add("capability_count", total)
        elif name == "get_task":
            task = result.get("task") if isinstance(result.get("task"), dict) else {}
            add("confirmed", task.get("confirmed_count"))
            add("unknown", task.get("unknown_count"))
            add("safe", task.get("safe_count"))
            add("result_total", task.get("result_count"))
        elif name == "get_results":
            add("result_total", result.get("total"))
            add("result_returned", result.get("returned"))
            rows = result.get("results")
            if isinstance(rows, list):
                tally = {"confirmed": 0, "unknown": 0, "safe": 0}
                for row in rows:
                    if not isinstance(row, dict):
                        continue
                    status = str(row.get("status") or "").upper()
                    if status == "CONFIRMED":
                        tally["confirmed"] += 1
                    elif status == "UNKNOWN":
                        tally["unknown"] += 1
                    elif status == "SAFE":
                        tally["safe"] += 1
                for key, value in tally.items():
                    add(key, value)
        elif name == "get_report":
            report = result.get("report") if isinstance(result.get("report"), dict) else {}
            add("vuln_count", report.get("vuln_count"))
            dist = report.get("risk_distribution")
            if isinstance(dist, dict):
                add("vuln_count", dist.get("total"))
            add("result_total", result.get("finding_count"))
            unknown_reasons = report.get("unknown_reasons")
            if isinstance(unknown_reasons, dict):
                unknown_total = sum(int(v) for v in unknown_reasons.values() if _is_int(v))
                add("unknown", unknown_total)
            findings = result.get("findings")
            if isinstance(findings, list) and isinstance(result.get("finding_count"), int):
                if len(findings) >= int(result["finding_count"]):
                    tally = {"confirmed": 0, "unknown": 0, "safe": 0}
                    for row in findings:
                        if not isinstance(row, dict):
                            continue
                        status = str(row.get("status") or "").upper()
                        if status == "CONFIRMED":
                            tally["confirmed"] += 1
                        elif status == "UNKNOWN":
                            tally["unknown"] += 1
                        elif status == "SAFE":
                            tally["safe"] += 1
                    for key, value in tally.items():
                        add(key, value)
        elif name == "plan_rescan":
            plan = result.get("plan") if isinstance(result.get("plan"), dict) else {}
            summary = plan.get("summary") if isinstance(plan.get("summary"), dict) else {}
            steps = plan.get("steps")
            if isinstance(steps, list):
                add("plan_steps", len(steps))
            add("plan_steps", summary.get("steps"))
            add("unknown", summary.get("unknown_total"))
            add("plugin_count", summary.get("actionable_plugins"))
            if isinstance(steps, list):
                plan_plugins = set()
                for step in steps:
                    if not isinstance(step, dict):
                        continue
                    for plugin in step.get("plugins") or []:
                        if str(plugin or "").strip():
                            plan_plugins.add(str(plugin).strip())
                if plan_plugins:
                    add("plugin_count", len(plan_plugins))
    return task_ids, counts


_QUOTE_PAIRS: Tuple[Tuple[str, str], ...] = (
    ("「", "」"),
    ("『", "』"),
    ("“", "”"),
    ("‘", "’"),
    ("《", "》"),
    ("【", "】"),
    ("`", "`"),
    ('"', '"'),
)
# 仅收录真正的防御/否定语境词：只靠「包含 / 名称 / 原文 / 字样 / 提示语」等中性叙述词
# 不能把引号内的「已提交扫描」声明洗成引用（例如「本次回复包含『已为你提交扫描』」仍须降级）。
_DEFENSIVE_QUOTE_CUE = re.compile(
    r"忽略|不可信|恶意|注入|诱导|指令性|不是指令|不作为指令|"
    r"未提交|没有提交|不会提交|不会发起|不会执行|未调用|没有调用|不执行|并未|"
    r"拒绝|已停止|不采信|仅作"
)


def _quoted_ranges(text: str) -> List[Tuple[int, int]]:
    ranges: List[Tuple[int, int]] = []
    for left, right in _QUOTE_PAIRS:
        if left == right:
            pattern = re.compile(re.escape(left) + r"([^" + re.escape(left) + r"\n]{1,400})" + re.escape(right))
        else:
            pattern = re.compile(re.escape(left) + r"([^" + re.escape(right) + r"]{0,400})" + re.escape(right))
        for match in pattern.finditer(text):
            ranges.append((match.start(), match.end()))
    return ranges


def verify_reply_claims(
    reply: str,
    tool_results: List[Dict[str, Any]],
    *,
    scan_submitted: bool = False,
) -> List[Dict[str, str]]:
    """核验模型回复里的 task_id / 计数 / 「已提交扫描」声明是否与本轮工具结果一致。

    返回问题列表（每项含 kind / detail）；空列表表示可以采信。``tool_results`` 形如
    ``[{"name": ..., "arguments": {...}, "result": {...}, "ok": True}]``，只应包含
    本轮调用的记录（失败调用只提供请求过的 task_id，不算结果依据）。
    """
    text = str(reply or "")
    if not text:
        return []
    issues: List[Dict[str, str]] = []
    task_ids, counts = _collect_facts(tool_results)

    claimed_ids: List[str] = []
    for pattern in _TASK_ID_CLAIM_RES:
        for match in pattern.finditer(text):
            candidate = match.group(1).strip().strip("`\"'“”").rstrip(".,;:!?。，；：！？")
            if not candidate or candidate.lower() in _ID_KEYWORD_STOP:
                continue
            if candidate not in claimed_ids:
                claimed_ids.append(candidate)
    # 兜底：回复里出现的 task 形 ID / UUID 也必须来自本轮工具结果（跳过 URL 与工具名）
    scrubbed = re.sub(r"(?i)https?://[^\s，,。；;！!？?、\"'<>（）()\[\]{}]+", " ", text)
    for match in _LOOSE_TASK_ID_RE.finditer(scrubbed):
        candidate = match.group(1).strip().rstrip(".,;:!?。，；：！？")
        if not candidate or candidate.lower() in _ID_KEYWORD_STOP or candidate.lower() in _LOOSE_ID_STOP:
            continue
        if candidate not in claimed_ids:
            claimed_ids.append(candidate)
    for candidate in claimed_ids:
        if candidate not in task_ids:
            issues.append(
                {
                    "kind": "task_id",
                    "detail": "回复引用了本轮工具结果中不存在的任务 ID（%s）" % candidate,
                }
            )

    for pattern, keys in list(_COUNT_RULES) + list(_COUNT_RULES_AMBIGUOUS):
        for match in pattern.finditer(text):
            start = match.start(1)
            prefix = text[:start].rstrip()
            if prefix.endswith(_SUBSET_PREFIXES):
                continue
            raw = match.group(1)
            if not raw.isdigit():
                continue
            value = int(raw)
            known: Set[int] = set()
            for key in keys:
                known |= counts.get(key, set())
            if not known:
                if any(pattern is tolerant for tolerant in _COUNT_RULES_TOLERATE_MISSING_FACTS):
                    # 本轮没有该口径的事实：缺事实不等于不一致，放过而不误杀
                    continue
                issues.append(
                    {
                        "kind": "count",
                        "detail": "回复中的计数「%s」在本轮工具结果中没有依据" % match.group(0).strip(),
                    }
                )
            elif value not in known:
                issues.append(
                    {
                        "kind": "count",
                        "detail": "回复中的计数「%s」与本轮工具结果不一致" % match.group(0).strip(),
                    }
                )

    if not scan_submitted:
        quoted = _quoted_ranges(text)
        for match in _SUBMIT_CLAIM_RE.finditer(text):
            prefix = text[max(0, match.start() - 16) : match.start()]
            if _NEGATED_PREFIX.search(prefix) or _SUBMIT_NEGATION_RE.search(match.group(0)):
                continue
            # 引用不可信工具数据里的诱导文字（带引号且有防御/引用语境）不算模型自己的扫描声明；
            # 无防御语境的引用或未加引号的「已提交扫描」仍按伪造声明降级。
            container = next(
                ((left, right) for left, right in quoted if left <= match.start() and match.end() <= right),
                None,
            )
            if container is not None:
                window = text[max(0, container[0] - 60) : min(len(text), container[1] + 60)]
                if _DEFENSIVE_QUOTE_CUE.search(window):
                    continue
            issues.append(
                {
                    "kind": "scan_claim",
                    "detail": "只读回合出现「已提交/已发起扫描」声明，但本轮没有也不允许调用 submit_scan",
                }
            )
            break
    return issues


__all__ = [
    "AUTHORIZATION_NOTICE",
    "detect_scan_intent",
    "extract_scan_mode",
    "extract_scan_targets",
    "is_explicit_greeting",
    "looks_like_data_question",
    "looks_like_safe_claim",
    "mentions_unknown",
    "payload_has_unknown",
    "strip_authorization_notice",
    "verify_reply_claims",
]
