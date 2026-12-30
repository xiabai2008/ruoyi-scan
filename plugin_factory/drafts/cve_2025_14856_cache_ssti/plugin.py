# -*- coding: utf-8 -*-
"""缓存监控片段模板表达式注入（SSTI 风险面）（CVE-2025-14856）—— 已审核入库插件（plugins/ruoyi/）。

判定权在引擎：本插件只返回三态 ScanResult，模板不直接决定最终报告。
只读探测：登录后 POST 模板片段接口，用无害表达式载荷验证 fragment 是否被拼入视图名解析。
"""

from __future__ import annotations

from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN, ScanResult, UnknownReason
from config import settings
from core.http import join_url
from core.login_chain import isolated_auth_session
from core.lowpriv import resolve_surface_account
from lib.colors import no, ok
from lib.output import emit
from plugins.base import PluginBase

ERROR_MARKERS = (
    "TemplateProcessingException",
    "View name contains an expression",
    "Exception evaluating SpringEL expression",
)


class Cve202514856CacheSstiPlugin(PluginBase):
    """缓存监控片段模板表达式注入（SSTI 风险面） 检测插件（已审核入库）"""

    name = "缓存监控片段模板表达式注入（SSTI 风险面）"
    cve = "CVE-2025-14856"
    cve_published = "2025-12-18"
    source = "NVD"
    severity = "low"
    category = "vuln"
    description = "RuoYi <= v4.8.2 的 POST /monitor/cache/getNames 将用户可控 slice fragment 直接拼入 Thymeleaf 视图名（monitor/cache::fragment），官方修复提交 31928998d2（随 v4.8.3 发布）改为硬编码 fragment 常量（CVE-2025-14856）。NVD 描述为 code injection 且原文写 up to 4.8.1；本机真实复核在 v4.8.2 仍复现（表达式 fragment 触发 HTTP 500 差分），但当前证据只验证到用户输入进入视图名解析，未验证到远程命令执行（RCE）"
    fix = "升级到包含官方修复提交 31928998d2 的 RuoYi v4.8.3+（CacheController 等端点不再把 fragment 参数拼入视图名）"
    fix_detail = "【升级方案】升级 RuoYi 至 v4.8.3 及以上\n【代码修复】CacheController.getCacheNames/getCacheKeys/getCacheValue 与 DemoFormController.localRefreshTask 移除 fragment 参数，返回固定视图片段常量\n【配置加固】限制 monitor:cache:view 权限只授予必要账号\n【WAF 规则】拦截 /monitor/cache/* 中 fragment 参数包含 ${...} 或 __ 表达式标记的请求\n【合规】OWASP A03:2021 注入；等保2.0 8.1.3 输入校验"
    reproduce = "# 1. 用具备 monitor:cache:view 权限的账号登录（本机验证用 admin:admin123）\n# 2. 发送无害表达式 fragment（不执行命令，仅算术表达式）\ncurl -b c.txt -X POST 'http://target/monitor/cache/getNames' -d 'fragment=__${7*7}__'\n# 预期（漏洞版）：用户表达式进入视图名解析，返回 500（Thymeleaf TemplateProcessingException）\n# 预期（修复版）：fragment 参数被忽略，返回与基线 fragment 相同的正常 HTML 片段"
    affected_versions = "<=4.8.2"
    cvss_vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N"
    compliance = "等保2.0:8.1.3;OWASP:A03:2021"
    vuln_type = "ssti"
    requires_auth = False
    anonymous_probe = False
    path_scope = "api"
    supports_waf_bypass = False

    _ENDPOINT = "/monitor/cache/getNames"
    _PARAM_NAME = "fragment"
    _BASELINE_VALUE = "fragment-cache-names"
    _INVALID_VALUE = "factory-invalid-fragment"
    _PAYLOAD = "__${7*7}__"

    def verify(self, target, session):
        creds = resolve_surface_account(session)
        if not creds:
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                evidence="缺少探测账号，需 --surface-account user:pass 提供，无法验证模板表达式注入",
                unknown_reason=UnknownReason.NO_LOWPRIV.value,
            )
        low_user, low_pass = creds
        with isolated_auth_session(
            target,
            low_user,
            low_pass,
            timeout=settings.RuoYiAuth.TIMEOUT,
            parent=session,
        ) as (isolated, ok_login, reason):
            if not ok_login:
                return ScanResult(
                    kind="info",
                    name=self.name,
                    status=STATUS_UNKNOWN,
                    evidence=f"探测账号 {low_user} 登录失败：{reason}",
                    unknown_reason=UnknownReason.AUTH_WALL.value,
                )
            url = join_url(target, self._ENDPOINT)
            headers = {
                "X-Requested-With": "XMLHttpRequest",
                "Content-Type": "application/x-www-form-urlencoded",
            }
            try:
                control_resp = isolated.post(url, headers=headers, data={self._PARAM_NAME: self._BASELINE_VALUE})
                inject_resp = isolated.post(url, headers=headers, data={self._PARAM_NAME: self._PAYLOAD})
                invalid_resp = isolated.post(url, headers=headers, data={self._PARAM_NAME: self._INVALID_VALUE})
                control_text = control_resp.text or ""
                inject_text = inject_resp.text or ""
            except Exception as exc:
                emit(no(f"{self.name}（网络异常）"))
                return ScanResult(
                    kind="info",
                    name=self.name,
                    status=STATUS_UNKNOWN,
                    url=url,
                    evidence=f"请求异常: {exc}",
                    unknown_reason=UnknownReason.UNREACHABLE.value,
                )
            if "formLogin" in control_text or "请先登录" in control_text:
                return ScanResult(
                    kind="info",
                    name=self.name,
                    status=STATUS_UNKNOWN,
                    url=url,
                    evidence="模板片段接口返回登录页，会话未生效，无法判定",
                    unknown_reason=UnknownReason.AUTH_WALL.value,
                )
            control_hit = any(marker in control_text for marker in ERROR_MARKERS)
            inject_hit = any(marker in inject_text for marker in ERROR_MARKERS)
            if inject_hit and not control_hit:
                emit(ok(f"存在 {self.name}"))
                return ScanResult(
                    kind="vuln",
                    name=self.name,
                    severity=self.severity,
                    status=STATUS_CONFIRMED,
                    url=url,
                    evidence=f"探测账号 {low_user} 的表达式 fragment 触发模板解析异常特征",
                    fix=self.fix,
                    extra={
                        "method": "POST",
                        "path": self._ENDPOINT,
                        "vuln_type": self.vuln_type,
                        "plugin_name": "cve_2025_14856_cache_ssti",
                    },
                )
            if inject_resp.status_code >= 500 and control_resp.status_code < 400 and invalid_resp.status_code < 500:
                emit(ok(f"存在 {self.name}"))
                return ScanResult(
                    kind="vuln",
                    name=self.name,
                    severity=self.severity,
                    status=STATUS_CONFIRMED,
                    url=url,
                    evidence=(
                        f"探测账号 {low_user} 的表达式 fragment 触发 HTTP {inject_resp.status_code}，"
                        "基线 fragment 与普通无效 fragment 均未触发，用户输入已进入视图名解析"
                    ),
                    fix=self.fix,
                    extra={
                        "method": "POST",
                        "path": self._ENDPOINT,
                        "vuln_type": self.vuln_type,
                        "plugin_name": "cve_2025_14856_cache_ssti",
                    },
                )
            if (
                inject_resp.status_code == control_resp.status_code
                and inject_text == control_text
                and bool(control_text)
            ):
                emit(no(f"不存在 {self.name}"))
                return ScanResult(
                    kind="info",
                    name=self.name,
                    status=STATUS_SAFE,
                    url=url,
                    evidence=f"探测账号 {low_user} 的表达式 fragment 被忽略，响应与基线 fragment 完全一致",
                    extra={
                        "method": "POST",
                        "path": self._ENDPOINT,
                        "negatives": ["fragment_parameter_ignored"],
                    },
                )
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                url=url,
                evidence=f"表达式 fragment 响应形态不明确（HTTP {inject_resp.status_code}），不予判定",
                unknown_reason=UnknownReason.INSUFFICIENT_EVIDENCE.value,
            )
