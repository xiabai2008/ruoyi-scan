# common/models.py — 扫描结果数据模型（共享基础层，供 core/lib/api/cli/plugins 共同依赖）
# ScanResult / FingerprintResult
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

# 判定三态（agents.md §5）：网络异常归 UNKNOWN，绝不判 SAFE
STATUS_CONFIRMED = "CONFIRMED"  # 确认存在
STATUS_SAFE = "SAFE"  # 确认不存在
STATUS_UNKNOWN = "UNKNOWN"  # 无法判定（网络异常等）


class UnknownReason(str, Enum):
    """UNKNOWN 的结构化原因码（v1.7 WP-1）。

    为什么是一等字段而不是从 evidence 猜：
      v1.6 复盘证明「按证据文本关键字事后归类」会把正确的登录墙降级误判成误降级。
      原因必须由产生点在写 status=UNKNOWN 的同时写入，报告只做展示。

    值是可序列化的短字符串，JSON/CSV/SARIF 直接输出；新增原因码只允许追加，
    不允许改动既有值（旧报告与旧消费者依赖它做统计）。
    """

    AUTH_WALL = "auth_wall"  # 登录墙拦截（302→/login 或 200 登录页）
    NO_SESSION = "no_session"  # 声明 requires_auth 但未取得高权会话
    NO_LOWPRIV = "no_lowpriv"  # 越权类缺低权账号（--surface-account）
    DENIED = "denied"  # 401/403/429，端点存在但拒绝
    UNREACHABLE = "unreachable"  # 网络异常/超时
    OAST_NO_CALLBACK = "oast_no_callback"  # 带外 payload 已发出但未收到回调（不能判不存在）
    NO_LOGIN_PAGE = "no_login_page"  # 目标无登录页，爆破类未执行（避免无意义字典请求）
    BRUTE_BLOCKED = "brute_blocked"  # 爆破触发锁定/限流/验证码，已主动停止（不是"口令不存在"）
    NO_EVIDENCE = "no_evidence"  # SAFE 缺判定证据被降级
    BLOCKED = "blocked"  # 全站 WAF 拦截
    BUDGET_EXCEEDED = "budget_exceeded"  # 超出 --time-budget，本项未执行
    ENDPOINT_ABSENT = "endpoint_absent"  # 端点不存在（版本/架构差异，属正确行为）
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"  # 插件自判证据不足
    UNCLASSIFIED = "unclassified"  # 兜底：必须可计数，目标 <5%


ALL_UNKNOWN_REASONS: Tuple[str, ...] = tuple(r.value for r in UnknownReason)

# 报告展示用中文标签。未登记的新码回退原值，避免报告因枚举缺失而崩溃。
UNKNOWN_REASON_LABELS: Dict[str, str] = {
    UnknownReason.AUTH_WALL.value: "登录墙拦截",
    UnknownReason.NO_SESSION.value: "缺少高权会话",
    UnknownReason.NO_LOWPRIV.value: "缺少低权账号",
    UnknownReason.DENIED.value: "端点拒绝访问",
    UnknownReason.UNREACHABLE.value: "目标不可达",
    UnknownReason.OAST_NO_CALLBACK.value: "带外未回调",
    UnknownReason.NO_LOGIN_PAGE.value: "无登录页跳过爆破",
    UnknownReason.BRUTE_BLOCKED.value: "爆破被锁定/风控中止",
    UnknownReason.NO_EVIDENCE.value: "缺少判定证据",
    UnknownReason.BLOCKED.value: "全站 WAF 拦截",
    UnknownReason.BUDGET_EXCEEDED.value: "超出时间预算",
    UnknownReason.ENDPOINT_ABSENT.value: "端点不存在",
    UnknownReason.INSUFFICIENT_EVIDENCE.value: "证据不足",
    UnknownReason.UNCLASSIFIED.value: "未归类",
}

# 给用户的解锁提示（CLI/报告用）。空串表示该原因不需要用户额外操作。
UNKNOWN_REASON_HINTS: Dict[str, str] = {
    UnknownReason.AUTH_WALL.value: "加 --auth-login 提供高权会话；未授权类插件须用匿名视角复核",
    UnknownReason.NO_SESSION.value: "加 --auth-login 提供高权账号后重扫",
    UnknownReason.NO_LOWPRIV.value: "加 --surface-account user:pass（可多次）提供低权账号",
    UnknownReason.DENIED.value: "端点存在但拒绝访问，不能据此判「不存在」",
    UnknownReason.UNREACHABLE.value: "检查目标连通性/代理后重试",
    UnknownReason.OAST_NO_CALLBACK.value: "确认 --oast-host 目标是可达的；无回调不能判不存在",
    UnknownReason.NO_LOGIN_PAGE.value: "目标无登录页，无需跑口令字典",
    UnknownReason.BRUTE_BLOCKED.value: "目标出现锁定/限流/验证码，已主动停止；请人工复核，勿继续爆破",
    UnknownReason.NO_EVIDENCE.value: "插件判定缺少可复核证据，需人工复核",
    UnknownReason.BLOCKED.value: "尝试 --bypass-waf 或降低速率后重扫",
    UnknownReason.BUDGET_EXCEEDED.value: "调大 --time-budget",
    UnknownReason.ENDPOINT_ABSENT.value: "版本/架构差异导致端点不存在，属正确行为",
    UnknownReason.INSUFFICIENT_EVIDENCE.value: "需人工复核证据",
    UnknownReason.UNCLASSIFIED.value: "未归类，需补充产生点",
}


def unknown_reason_label(code: str) -> str:
    """把原因码转成报告展示用中文；未知码原样返回。"""
    return UNKNOWN_REASON_LABELS.get(code, code)


# v2.1 A4：原因码 → 结构化「下一步动作」，供报告字段与桌面端一键重扫使用。
# 与 UNKNOWN_REASON_HINTS 的区别：hints 是给人看的整句，这里是可执行的参数建议。
# 五类主因（登录墙 / 缺低权账号 / 缺高权会话 / 提高预算 / 端点确实不存在）覆盖
# v1.7 实测 567 条 UNKNOWN 的 100%（见 docs/unknown_audit_v1.7.md）。
UNKNOWN_REASON_ACTIONS: Dict[str, Dict[str, str]] = {
    UnknownReason.AUTH_WALL.value: {
        "action": "提供高权会话后重扫（登录墙拦住了判定）",
        "flag": "--auth-login user:pass",
    },
    UnknownReason.NO_SESSION.value: {
        "action": "提供高权账号后重扫",
        "flag": "--auth-login user:pass",
    },
    UnknownReason.NO_LOWPRIV.value: {
        "action": "提供低权账号做垂直越权对比",
        "flag": "--surface-account user:pass",
    },
    UnknownReason.DENIED.value: {
        "action": "端点存在但拒绝访问（401/403/429），提高预算或换会话后重扫",
        "flag": "--auth-login user:pass 或 --time-budget 600",
    },
    UnknownReason.UNREACHABLE.value: {
        "action": "目标不可达，检查连通性/代理后重扫",
        "flag": "--proxy 或 --timeout 30",
    },
    UnknownReason.OAST_NO_CALLBACK.value: {
        "action": "带外 payload 已发出但无回调，确认回调地址可达后重扫",
        "flag": "--oast --oast-host <可达地址>",
    },
    UnknownReason.BLOCKED.value: {
        "action": "全站拦截，启用 WAF 绕过或降速后重扫",
        "flag": "--bypass-waf",
    },
    UnknownReason.BUDGET_EXCEEDED.value: {
        "action": "时间预算耗尽，调大预算后重扫",
        "flag": "--time-budget 900",
    },
    UnknownReason.BRUTE_BLOCKED.value: {
        "action": "目标出现锁定/限流，已主动停止；不要继续爆破，改用合规口令清单人工复核",
        "flag": "",
    },
    UnknownReason.ENDPOINT_ABSENT.value: {
        "action": "端点确实不存在，属正确行为，无需补条件",
        "flag": "",
    },
    UnknownReason.NO_LOGIN_PAGE.value: {
        "action": "目标没有登录页，口令类插件不适用",
        "flag": "",
    },
    UnknownReason.NO_EVIDENCE.value: {
        "action": "证据不足，需人工复核该端点",
        "flag": "",
    },
    UnknownReason.INSUFFICIENT_EVIDENCE.value: {
        "action": "证据不足，需人工复核该端点",
        "flag": "",
    },
    UnknownReason.UNCLASSIFIED.value: {
        "action": "未归类，需补充产生点的原因码",
        "flag": "",
    },
}


def unknown_reason_action(code: str) -> Dict[str, str]:
    """原因码 → {action, flag}；未知码返回「需人工复核」。"""
    return UNKNOWN_REASON_ACTIONS.get(code, {"action": "需人工复核", "flag": ""})


# 危害等级
SEVERITY_HIGH = "high"
SEVERITY_MEDIUM = "medium"
SEVERITY_LOW = "low"

# 中文等级映射（报告展示用）
SEVERITY_CN = {
    SEVERITY_HIGH: "高",
    SEVERITY_MEDIUM: "中",
    SEVERITY_LOW: "低",
}


@dataclass
class Evidence:
    """结构化判定证据（v2.5 WP-2，additive）。

    由 `core/evidence.py` 在引擎统一封装，插件不得自行拼装。所有字段从
    结果既有字段与 `extra` 的结构化标记取材，**不新增 HTTP 请求**。
    脱敏红线：摘要字段只保存哈希/规范化文本，不含 Cookie、Authorization、
    口令或 Token 原文；`matched_features` / `negative_exclusions` 只收集
    白名单字段，不搬运 `extra` 中的凭据键。
    """

    schema_version: str = "1.0"
    request_digest: str = ""  # 方法/规范化路径摘要（sha256，不含凭据）
    response_digest: str = ""  # 状态码/长度/关键体摘要（sha256）
    matched_features: List[str] = field(default_factory=list)  # 正向命中特征
    negative_exclusions: List[str] = field(default_factory=list)  # 负向排除项
    soft404_baseline: str = ""  # catch-all 基线摘要
    session_id: str = ""  # 会话标识（随机值，不含 Cookie/口令）
    retry_count: int = 0
    attribution: str = ""  # 归属（site/host），复用 lib/attribution
    plugin_version: str = ""
    target_base: str = ""  # 实际探测基准（api/root/both）
    timestamp: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        """固定键序的 JSON 形状。"""
        return {
            "schema_version": self.schema_version,
            "request_digest": self.request_digest,
            "response_digest": self.response_digest,
            "matched_features": list(self.matched_features),
            "negative_exclusions": list(self.negative_exclusions),
            "soft404_baseline": self.soft404_baseline,
            "session_id": self.session_id,
            "retry_count": self.retry_count,
            "attribution": self.attribution,
            "plugin_version": self.plugin_version,
            "target_base": self.target_base,
            "timestamp": self.timestamp,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Evidence":
        """从字典恢复（旧报告/落盘快照读取用，缺字段按默认值）。"""
        return cls(
            schema_version=str(data.get("schema_version", "1.0")),
            request_digest=str(data.get("request_digest", "") or ""),
            response_digest=str(data.get("response_digest", "") or ""),
            matched_features=[str(x) for x in (data.get("matched_features") or [])],
            negative_exclusions=[str(x) for x in (data.get("negative_exclusions") or [])],
            soft404_baseline=str(data.get("soft404_baseline", "") or ""),
            session_id=str(data.get("session_id", "") or ""),
            retry_count=int(data.get("retry_count", 0) or 0),
            attribution=str(data.get("attribution", "") or ""),
            plugin_version=str(data.get("plugin_version", "") or ""),
            target_base=str(data.get("target_base", "") or ""),
            timestamp=float(data.get("timestamp", 0.0) or 0.0),
        )


def _evidence_to_dict(value: Any) -> Optional[Dict[str, Any]]:
    """Evidence / dict / None → 固定序列化形状（兼容历史字典输入）。"""
    if value is None:
        return None
    if isinstance(value, Evidence):
        return value.to_dict()
    if isinstance(value, dict):
        return dict(value)
    return None


@dataclass
class ScanResult:
    """单次插件扫描结果"""

    kind: str  # 结果类别：vuln / brute / dir / info
    name: str  # 漏洞/项名称（中文）
    severity: str = SEVERITY_LOW  # high/medium/low
    status: str = STATUS_UNKNOWN  # CONFIRMED/SAFE/UNKNOWN
    url: str = ""  # 触发 URL
    evidence: str = ""  # 证据（关键字/响应片段）
    extra: Dict[str, Any] = field(default_factory=dict)  # 附加字段
    fix: str = ""  # 修复建议（一句话概要）
    # D18：修复详情（具体代码/配置 diff、升级版本号、操作步骤，多行字符串）
    fix_detail: str = ""
    # D24：复现命令（curl/Python PoC 脚本，多行字符串，可直接复制执行）
    reproduce: str = ""
    # D12：CVE / CVSS / 合规映射（向后兼容，默认空）
    cve: str = ""  # CVE 编号
    cvss_score: float = 0.0  # CVSS v3.1 Base Score
    cvss_vector: str = ""  # CVSS v3.1 向量
    compliance: Dict[str, str] = field(default_factory=dict)  # 合规映射 {'等保2.0': '8.1.3', 'OWASP': 'A03:2021'}
    # v1.7 WP-1：UNKNOWN 的结构化原因码（见 UnknownReason）。非 UNKNOWN 时为空。
    unknown_reason: str = ""
    # v2.5 WP-2：结构化判定证据（additive，默认 None；引擎统一封装）
    evidence_v2: Optional[Evidence] = None

    @property
    def is_vuln(self) -> bool:
        """是否确认存在漏洞"""
        return self.status == STATUS_CONFIRMED

    def to_dict(self) -> Dict[str, Any]:
        """转为字典（报告渲染用）"""
        # 手写键序而非 dataclasses.asdict：注入 severity_cn 展示字段并显式控制序列化形状
        return {
            "kind": self.kind,
            "name": self.name,
            "severity": self.severity,
            "severity_cn": SEVERITY_CN.get(self.severity, self.severity),
            "status": self.status,
            "url": self.url,
            "evidence": self.evidence,
            "extra": self.extra,
            "fix": self.fix,
            "fix_detail": self.fix_detail,
            "reproduce": self.reproduce,
            "cve": self.cve,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "compliance": self.compliance,
            "unknown_reason": self.unknown_reason,
            # v2.5 WP-2：结构化证据（None 或固定键序 dict，形状固定）。
            # 只追加键，不改变既有键的值；`--report-schema=v1` 由报告层省略。
            "evidence_v2": _evidence_to_dict(self.evidence_v2),
            # v2.1 A4：UNKNOWN 逐条给出「补什么条件可判定」。非 UNKNOWN 时为空，
            # 序列化形状固定（消费方不必判空键是否存在）。
            "next_action": unknown_reason_action(self.unknown_reason).get("action", "")
            if self.status == STATUS_UNKNOWN
            else "",
            "next_action_flag": unknown_reason_action(self.unknown_reason).get("flag", "")
            if self.status == STATUS_UNKNOWN
            else "",
        }


@dataclass
class FingerprintResult:
    """指纹识别结果"""

    cms: str = ""  # CMS 标识（如 ruoyi）
    version: str = ""
    confidence: float = 0.0  # 0~1
    matched: List[str] = field(default_factory=list)  # 命中的特征列表
    # E1：变体标识（如 ruoyi-vue3 / ruoyi-plus；空串=通用版或未细分，向后兼容）
    variant: str = ""


@dataclass
class ComponentVersionResult:
    """E2：组件版本检测结果（fastjson/SpringBoot/Shiro/Nacos/Log4j）

    由 lib/component_detect.py 产出，经 orchestrator 转换为 ScanResult
    （category='component'）进入统一报告管线。
    """

    component: str = ""  # 组件名（fastjson/spring-boot/shiro/nacos/log4j）
    detected_version: str = ""  # 已识别版本（'' = 无法识别）
    status: str = STATUS_UNKNOWN  # 三态判定
    cve: str = ""  # 命中的 CVE（有则 CONFIRMED 依据）
    fix_version: str = ""  # 建议升级版本
    evidence: str = ""  # 探测证据
    url: str = ""  # 探测 URL
    severity: str = SEVERITY_MEDIUM
    cvss_score: float = 0.0
    compliance: Dict[str, str] = field(default_factory=dict)  # 合规映射
    # v1.7 WP-1：组件检测同样可能产 UNKNOWN，原因码与 ScanResult 对齐。
    unknown_reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        """转为字典（报告渲染用）"""
        return {
            "component": self.component,
            "detected_version": self.detected_version,
            "status": self.status,
            "cve": self.cve,
            "fix_version": self.fix_version,
            "evidence": self.evidence,
            "url": self.url,
            "severity": self.severity,
            # 与 ScanResult.to_dict() 保持同形状：注入中文等级展示字段
            "severity_cn": SEVERITY_CN.get(self.severity, self.severity),
            "cvss_score": self.cvss_score,
            "compliance": self.compliance,
            "unknown_reason": self.unknown_reason,
        }
