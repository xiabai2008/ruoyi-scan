"""插件契约：每漏洞一插件，verify() 返回三态结果。

层：插件层｜上游：engine｜下游：common/models、core/session
先读：docs/CONCEPTS.md#3-插件契约pluginbase
"""

# 插件抽象基类（agents.md §5：每漏洞一插件，继承 PluginBase）
import math
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any, Dict, Optional, Tuple

from common.models import STATUS_CONFIRMED, STATUS_UNKNOWN, ScanResult, UnknownReason

if TYPE_CHECKING:
    from core.session import SessionManager

# === D12：CVSS v3.1 评分计算 + 合规标签解析 ===

# CVSS v3.1 指标权重表（Base Metric）
_CVSS_WEIGHTS = {
    # Attack Vector (AV)
    "AV:N": 0.85,
    "AV:A": 0.62,
    "AV:L": 0.55,
    "AV:P": 0.2,
    # Attack Complexity (AC)
    "AC:L": 0.77,
    "AC:H": 0.44,
    # Privileges Required (PR) — Scope Unchanged
    "PR:N": 0.85,
    "PR:L": 0.62,
    "PR:H": 0.27,
    # User Interaction (UI)
    "UI:N": 0.85,
    "UI:P": 0.62,
    # Confidentiality / Integrity / Availability Impact
    "C:H": 0.56,
    "C:L": 0.22,
    "C:N": 0.0,
    "I:H": 0.56,
    "I:L": 0.22,
    "I:N": 0.0,
    "A:H": 0.56,
    "A:L": 0.22,
    "A:N": 0.0,
}

# Scope Changed 时 PR 权重
_CVSS_PR_SC = {"PR:N": 0.85, "PR:L": 0.68, "PR:H": 0.5}


def cvss_score(vector: str) -> float:
    """从 CVSS v3.1 向量字符串计算 Base Score

    Args:
        vector: CVSS v3.1 向量，如 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'

    Returns:
        Base Score（0.0~10.0），空向量返回 0.0
    """
    if not vector:
        return 0.0
    # 标准化：去掉 CVSS:3.1/ 或 CVSS:3.0/ 的**字面前缀**
    # （不能用 lstrip：它把参数当作字符集合，会剥掉以 C/V/S/:/3/./1 等开头的任意字符段）
    v = vector.strip()
    for prefix in ("CVSS:3.1/", "CVSS:3.0/"):
        if v.startswith(prefix):
            v = v[len(prefix) :]
            break
    parts = [p.strip() for p in v.split("/") if p.strip()]
    metrics = {}
    for p in parts:
        if ":" in p:
            k, val = p.split(":", 1)
            metrics[k.strip()] = val.strip()

    # 必须有所有 8 个基础指标
    required = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
    if not all(k in metrics for k in required):
        return 0.0

    scope_changed = metrics["S"] == "C"

    # ISS (Impact Sub-Score)
    c = _CVSS_WEIGHTS.get(f"C:{metrics['C']}", 0.0)
    i = _CVSS_WEIGHTS.get(f"I:{metrics['I']}", 0.0)
    a = _CVSS_WEIGHTS.get(f"A:{metrics['A']}", 0.0)
    # ISS：三性影响按"至少一项受损"的概率合成（1 - 各项未受损概率之积）
    iss = 1 - ((1 - c) * (1 - i) * (1 - a))

    # Impact
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss

    # Exploitability
    av = _CVSS_WEIGHTS.get(f"AV:{metrics['AV']}", 0.0)
    ac = _CVSS_WEIGHTS.get(f"AC:{metrics['AC']}", 0.0)
    pr_key = f"PR:{metrics['PR']}"
    # Scope Changed 时优先取专用 PR 权重表：影响跨安全边界，所需权限门槛更高
    pr = _CVSS_PR_SC.get(pr_key, _CVSS_WEIGHTS.get(pr_key, 0.0)) if scope_changed else _CVSS_WEIGHTS.get(pr_key, 0.0)
    ui = _CVSS_WEIGHTS.get(f"UI:{metrics['UI']}", 0.0)
    exploitability = 8.22 * av * ac * pr * ui

    # Base Score
    # 规范边界：无任何影响子分时直接记 0，避免负分进入后续合成
    if impact <= 0:
        return 0.0
    if scope_changed:
        # Scope Changed 时官方公式额外乘 1.08 修正因子，并封顶在 10.0
        base = min(1.08 * (impact + exploitability), 10.0)
    else:
        base = min(impact + exploitability, 10.0)

    # CVSS v3.1 规范要求向上取整到 0.1（Roundup）。规范在 v3.1 专门改为整数运算：
    # 直接 math.ceil(base*10)/10 会因浮点表示误差把本应恰为 X.Y 的分值抬到 X.(Y+1)
    return _cvss_roundup(base)


def _cvss_roundup(value: float) -> float:
    """CVSS v3.1 规范 Roundup 算法（整数运算，避免浮点误差多进一位）

    规范伪码：int_input = round_to_nearest_integer(input * 100000)；
    int_input % 10000 == 0 时返回 int_input / 100000，否则 (floor(int_input / 10000) + 1) / 10。
    """
    # round_to_nearest_integer 为「四舍五入、半数进位」（Python round 是银行家舍入，不能直接用）
    int_input = int(math.floor(value * 100000 + 0.5))
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (int_input // 10000 + 1) / 10.0


def parse_compliance(tag: str) -> Dict[str, str]:
    """解析合规映射标签字符串为结构化字典

    格式：'等保2.0:8.1.3;OWASP:A03:2021'
    返回：{'等保2.0': '8.1.3', 'OWASP': 'A03:2021'}

    Args:
        tag: 合规标签字符串

    Returns:
        结构化字典，空标签返回空字典
    """
    if not tag:
        return {}
    result = {}
    for part in tag.split(";"):
        part = part.strip()
        if not part or ":" not in part:
            continue
        k, v = part.split(":", 1)
        result[k.strip()] = v.strip()
    return result


class PluginBase(ABC):
    """插件基类：所有漏洞检测插件继承此类"""

    # 插件元信息（子类覆盖）
    name = ""  # 中文漏洞名
    cve = ""  # CVE 编号（无 CVE 时填 CNVD 编号或 N/A）
    severity = "low"  # high/medium/low
    category = ""  # 分类
    # 该插件是否必须依赖「高权会话」才能给出 CONFIRMED/SAFE。
    # 为 True 时，引擎在 auth_status != ok 的扫描里会把它的 CONFIRMED/SAFE 统一降级为
    # UNKNOWN（测不了 ≠ 不存在）。只应在「使用共享高权会话、没有会话就无法验证」的插件上置 True；
    # 自己负责登录/使用匿名会话/使用显式 --surface-account 的插件保持 False。
    requires_auth = False
    # 该插件判定的是「**未登录**能否访问」——必须用匿名会话探测。
    #
    # ⚠ 这是**声明**，不是引擎会自动处理的开关。真正的隔离动作在插件自己的
    #   verify() 里：`anon = getattr(session, "anonymous", None); probe = anon() ...`
    #   （`core/session.py::SessionManager.anonymous()`）。
    #
    # 曾经踩过的坑（2026-11-02，已修）：v1.6 重构时把 plus_job_unauth 的手写隔离
    #   删掉、改成只声明本标志并注明「引擎统一处理」，但引擎当时并无该能力 →
    #   裸用共享会话 → 带 admin cookie 时假 CONFIRMED（「未携带 token 返回任务列表」）。
    #   教训：**声明必须与实现同批落地**，只写声明而留 TODO 会造成更隐蔽的回归。
    #
    # 与 requires_auth 的关系：两者**正交且互斥**。
    #   requires_auth=True    → 我需要登录才能测（登录后 CONFIRMED 是有效的）
    #   anonymous_probe=True → 我必须**不登录**才能测（登录后 CONFIRMED 是无效的）
    #   同时为 True 语义矛盾，加载期会拒绝（core/loader.py::_validate_capability_flags）。
    #
    # 为什么需要（v1.6）：
    #   「未授权访问」类插件的被测命题是「不需要登录就能访问」。共享会话可能已被
    #   默认口令插件登录过，此时拿到的 200 只证明「登录后能访问」，不构成未授权漏洞。
    #   真实事故形态：客户把 Swagger 开了但配了认证 → 扫描器报「Swagger 未授权访问」
    #   → 客户复核「我们明明加了认证」，报告可信度归零。
    #
    # 背景细节见 docs/_design_A2_unauth_session_isolation.md。
    anonymous_probe = False
    # 路径作用域（F9）：决定引擎在探到 API 前缀（/prod-api、/jeecg-boot）时，
    # 是否要把本插件的探测基准一起推过去。
    #
    # 背景：前后端分离部署下，Nginx 只把 /prod-api/ 反代到后端，根路径交给 SPA。
    # 于是「API 端点」必须加前缀才探得到，而「部署在 web 根的静态文件」恰恰相反——
    # .git/.env/备份/IDE 残留是运维丢在站点根目录的，加了前缀反而探不到。
    # 曾经一刀切全部加前缀，导致分离版站点的静态泄露整类漏报：
    # 实测 R7 根路径 /​.git/HEAD 返回 200（真实存在），扫描器探 /prod-api/.git/HEAD
    # 得 502，最终判「不存在」——错误 SAFE。
    #
    # 取值：
    #   "api"   —— 后端接口（actuator/swagger/业务 API），**跟随** API 前缀
    #   "root"  —— 部署在 web 根的静态资源（.git/.env/备份/IDE 残留），**不跟随**
    #   "both"  —— 两种可能都要探（命中任一即算），代价是多一倍请求
    # 默认 "api"：与历史行为一致，不会让已有插件静默改变探测位置。
    path_scope = "api"
    # 插件路径里**自带**的 API 前缀（如 Plus 的 /prod-api）。
    # 引擎探测到站点 context-path 与其中之一相同时，不再追加到探测基准上——
    # 否则会拼成 /prod-api/prod-api/... 的双前缀，请求落到登录墙 → 假阴性。
    # 空元组 = 路径里不含前缀（绝大多数插件）。
    self_prefixes: Tuple[str, ...] = ()
    # 是否需要扫描级 OAST 带外客户端（session.oast_client）。为 True 时，未启用
    # --oast 的扫描会在加载期过滤掉本插件（避免每个目标都产一条"未启用"的 UNKNOWN）。
    # 插件内部仍必须判空：API/外部调用可能直接构造 session。
    requires_oast = False
    # 是否依赖攻击面清单（session.surface）。为 True 时，引擎在清单缺失的情况下
    # 会把 CONFIRMED/SAFE 强制降级为 UNKNOWN(insufficient_evidence)——「没拿到清单」
    # 不等于「确认不存在」。声明必须与引擎实现同批落地，不得只写声明留 TODO
    # （anonymous_probe 曾因「只声明不实现」造成假 CONFIRMED，见上方注释）。
    consumes_surface = False
    # 是否需要 Web 登录页才能执行（爆破/默认口令类）。
    # 引擎在登录页探测明确为 False 时跳过验证，返回插件自声明的"未执行"结果；
    # 这样无登录页的 API 服务不会白跑 6×1000 口令字典（R11 性能基线）。
    requires_login_page = False
    description = ""  # 漏洞描述
    fix = ""  # 修复建议（一句话概要）
    # D18：修复详情（具体代码/配置 diff、升级版本号、操作步骤）
    # 格式建议：多行字符串，每行一条具体操作（代码片段/配置项/升级命令）
    fix_detail = ""
    # D24：复现命令（curl/Python PoC 脚本，报告"复现步骤"列用）
    # 格式建议：多行字符串，可直接复制执行的 curl 命令或 Python 代码片段
    reproduce = ""
    # D2：影响版本范围（空串表示全版本适用，如 '>=4.2,<4.6'）
    affected_versions = ""
    # E1：适用变体标识（空串=全变体适用；如 'ruoyi-app' / 'ruoyi-plus'）
    variant = ""
    # P0 维护元数据（2026-12 起）：CVE 公布日期与数据来源，供离线 CVE 库校验和
    # 「插件新鲜度」门禁使用。留空表示未登记，不伪造；source 取 NVD / GHSA / CNVD / 厂商公告。
    cve_published = ""
    source = ""
    # 最近一次人工复核日期（YYYY-MM-DD）。留空时 scripts/check_plugin_freshness.py
    # 以插件文件的最后一次 git 提交日期兜底，避免为了过门禁编造日期。
    last_verified = ""
    # D12：CVSS 评分与合规映射
    cvss_vector = ""  # CVSS v3.1 向量字符串（如 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'）
    compliance = ""  # 合规映射标签（如 '等保2.0:8.1.3;OWASP:A03:2021'）

    # D7：WAF 绕过支持（子类按需覆盖）
    vuln_type = ""  # 漏洞类型标识（sqli/xss/rce/file_read/auth），供绕过策略匹配
    supports_waf_bypass = False  # 是否支持 WAF 绕过（True 则引擎在 WAF 命中后调用 verify_with_bypass）
    bypass_max_attempts = 3  # 最大绕过尝试次数（每种策略算一次）

    @classmethod
    def no_login_page_result(cls) -> ScanResult:
        """无登录页时的占位结果（不执行 verify，不发请求）。

        默认 UNKNOWN：没测过不能判 SAFE。爆破插件按自身历史语义覆盖
        （如 Druid 在无 Druid 登录页时本应判 SAFE，继续返回 SAFE）。
        """
        return ScanResult(
            kind=getattr(cls, "category", "info"),
            name=getattr(cls, "name", cls.__name__),
            severity=getattr(cls, "severity", "low"),
            status=STATUS_UNKNOWN,
            unknown_reason=UnknownReason.NO_LOGIN_PAGE.value,
            evidence="目标未发现登录页，口令爆破/默认口令未执行（无字典请求）",
        )

    @abstractmethod
    def verify(self, target: str, session: "SessionManager") -> ScanResult:
        """执行检测，返回 ScanResult（三态判定）

        网络异常等不可判定情形必须返回 status=UNKNOWN，不得判为 SAFE。
        """
        raise NotImplementedError

    def verify_with_bypass(self, target: str, bypass_session: "SessionManager", bypass_ctx: Any) -> ScanResult:
        """WAF 绕过验证（D7）：子类覆盖以实现绕过逻辑

        默认实现：复用 verify()，但使用 BypassSession（已应用传输层变换）。
        子类可覆盖此方法，利用 bypass_ctx.original_payload 和策略变形函数
        构造绕过 payload。

        Args:
            target: 扫描目标 URL
            bypass_session: BypassSession 实例（已应用传输层变换）
            bypass_ctx: BypassContext（含 waf_type/vuln_type/strategy 等）

        Returns:
            ScanResult（三态判定，与 verify() 一致）
        """
        # 默认实现：直接用 BypassSession 调用 verify
        # 子类应覆盖此方法以应用 payload 变形
        return self.verify(target, bypass_session)

    def _build_result(
        self, status: str, url: str = "", evidence: str = "", extra: Optional[Dict[str, Any]] = None
    ) -> ScanResult:
        """辅助方法：构造 ScanResult 并自动填充 kind/name/severity/fix

        插件在 verify() 中可直接用此方法构建结果，自动继承插件类属性，
        减少样板代码。extra 可包含 vuln_type/payload_class 供 D8 去重聚合。
        D12：自动填充 cve/cvss_score/cvss_vector/compliance。
        D18/D24：自动填充 fix_detail/reproduce。
        """
        return ScanResult(
            # 三态映射：仅 CONFIRMED 记为漏洞，UNKNOWN/SAFE 归入 info 交由引擎过滤
            kind="vuln" if status == STATUS_CONFIRMED else "info",
            name=self.name,
            severity=self.severity,
            status=status,
            url=url,
            evidence=evidence,
            extra=extra or {},
            fix=self.fix or "",
            fix_detail=self.fix_detail or "",
            reproduce=self.reproduce or "",
            cve=self.cve or "",
            cvss_score=cvss_score(self.cvss_vector) if self.cvss_vector else 0.0,
            cvss_vector=self.cvss_vector or "",
            compliance=parse_compliance(self.compliance) if self.compliance else {},
        )

    def enrich(self, result: ScanResult) -> ScanResult:
        """用插件类上声明的元信息回填 ScanResult 中缺失的字段。

        背景：绝大多数插件直接构造 ScanResult 而非调用 _build_result()，
        导致类上声明的 cve / cvss_vector / compliance / fix_detail / reproduce
        等元信息从未进入结果对象，报告里这些字段恒为空。

        该方法在引擎收集结果时统一调用，只填空值、不覆盖插件已显式写入的值，
        因此对所有插件都安全（幂等）。

        Args:
            result: 插件 verify() 返回的结果对象（原地修改）

        Returns:
            同一个 result 对象
        """
        if not result.name:
            result.name = self.name or ""
        if not result.cve:
            result.cve = self.cve or ""
        if not result.cvss_vector:
            result.cvss_vector = self.cvss_vector or ""
        if not result.cvss_score and result.cvss_vector:
            result.cvss_score = cvss_score(result.cvss_vector)
        if not result.compliance:
            result.compliance = parse_compliance(self.compliance) if self.compliance else {}
        if not result.fix:
            result.fix = self.fix or ""
        if not result.fix_detail:
            result.fix_detail = self.fix_detail or ""
        if not result.reproduce:
            result.reproduce = self.reproduce or ""
        # kind 归一化：kind 必须与 status 一致，避免 SAFE/UNKNOWN 结果被标成 vuln
        # 下游报告统一按 status 筛选，此处仅修正语义一致性
        if result.status != STATUS_CONFIRMED and result.kind == "vuln":
            result.kind = "info"
        # v1.6：把插件的能力声明带进结果，供下游降级链判断「该怎么解锁」。
        # 降级函数（lib/reachability）只拿到 ScanResult 列表，拿不到插件类；
        # 没有这份元信息它就只会写一句「需登录后才能判定」，读者不知道该怎么办。
        # 只写一次（幂等）：enrich 在 WAF 绕过路径上会被调用两次。
        result.extra = dict(result.extra or {})
        if "plugin_capability" not in result.extra:
            result.extra["plugin_capability"] = {
                "path_scope": self.path_scope,
                "vuln_type": self.vuln_type or "",
                "requires_auth": bool(self.requires_auth),
                "anonymous_probe": bool(self.anonymous_probe),
            }
        return result

    def meta(self) -> Dict[str, Any]:
        """返回插件元信息字典"""
        return {
            "name": self.name,
            "cve": self.cve,
            "severity": self.severity,
            "category": self.category,
            "description": self.description,
            "fix": self.fix,
            "fix_detail": self.fix_detail,
            "reproduce": self.reproduce,
            "cvss_vector": self.cvss_vector,
            "cvss_score": cvss_score(self.cvss_vector),
            "compliance": parse_compliance(self.compliance),
            "affected_versions": self.affected_versions,
            "variant": self.variant,
            "cve_published": self.cve_published,
            "source": self.source,
            "last_verified": self.last_verified,
        }
