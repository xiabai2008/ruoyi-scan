# 自定义请求头鉴权绕过：`--auth header="X-Internal-Service: <value>"` 参与判定
#
# 背景（N1–N8 靶场审计 2026-12-07，N2-03）：
#   邕州市不动产登记中心的网关只信任带 `X-Internal-Service: nyz-internal-7f3c9a`
#   的内部调用；system 侧的 InternalTrustFilter 见到该头就以管理员上下文执行。
#   实测：`GET /system/user/list` 匿名 → 403「无权访问该内部服务」；
#   带该头 → 200 + 502 条用户数据（GT 判 CONFIRMED）。
#
# 为什么需要独立插件：
#   这类「头即凭据」的绕过不是某个已知 CVE，也没有可猜的固定值（值来自运维交接
#   文档/前端 JS/网关配置）。渗透者通常是**先拿到头名与值**（客户提供、流量分析、
#   配置泄露），再验证它能否绕过鉴权。扫描器能做的是：一旦用户通过
#   `--auth header="Name: value"` 提供了头，就自动做「有无该头」的差分，把
#   「客服说这是内网接口」变成可复核的 CONFIRMED。
#
# 判定纪律：
#   CONFIRMED  匿名 + 该头 → 200/2xx 且解析出业务数据行，而匿名不带该头 → 401/403
#              （两侧都可达不算，说明本来就不需要鉴权，属另一个问题）
#   SAFE       带该头仍被拒（401/403），或带该头也没拿到业务数据
#   UNKNOWN    用户没提供自定义头（没有可验证的假设）/ 网络异常 / 无候选端点
#
# 只做 GET；证据只记录**头名**与状态码，绝不输出头的值（那本身就是凭据）。
from typing import Any, Dict, List

from common.logger import get_logger
from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN, ScanResult, UnknownReason
from lib.auth_surface import RUOYI_ADMIN_ENDPOINTS, _extract_data_rows, _looks_denied
from lib.colors import no, ok
from lib.output import emit
from plugins.base import PluginBase

logger = get_logger(__name__)

# 这些头是 requests/浏览器默认值或已由其他插件处理，不算「自定义鉴权头」
_STANDARD_HEADERS = {
    "user-agent",
    "accept",
    "accept-encoding",
    "accept-language",
    "connection",
    "content-type",
    "content-length",
    "host",
    "origin",
    "referer",
    "authorization",
    "cookie",
    "cache-control",
    "pragma",
}

# 候选管理端点（复用 auth_surface 的若依管理端点字典，去掉带参数的）
MAX_ENDPOINTS = 12


class HeaderAuthBypassPlugin(PluginBase):
    """检测「自定义请求头」是否绕过鉴权（I9，N1–N8 审计新增）"""

    name = "自定义头鉴权绕过"
    cve = "N/A"
    severity = "high"
    category = "vuln"
    path_scope = "root"
    vuln_type = "auth"
    supports_waf_bypass = False
    description = (
        "当用户通过 --auth header 提供内部/网关请求头时，自动对比「有无该头」的响应差异："
        "匿名被 403 拒绝、带该头却能读到业务数据，即为头鉴权绕过"
    )
    fix = "不要把「请求头存在」当作身份；网关信任的内部头必须校验来源并加签，且禁止从外部直达后端"
    fix_detail = (
        "【配置加固·网关】内部头仅允许来自可信网段，且随请求加签（防伪造）：\n"
        "  if (!signatureValid(request)) { return 403; }\n"
        "【代码修复·服务端】InternalTrustFilter 不得凭单一静态头直接以管理员上下文执行，"
        "需与来源 IP/服务身份双重校验\n"
        "【网络】后端服务不对外暴露，只接受网关流量\n"
        "【合规】OWASP A01:2021 访问控制失效；等保 2.0 8.1.4 访问控制"
    )
    reproduce = (
        "# 1. 匿名访问管理接口：应被拒绝\n"
        'curl -i "http://target/system/user/list"\n'
        "# 预期 403「无权访问该内部服务」\n"
        "\n"
        "# 2. 带上内部头重放：\n"
        'curl -i -H "X-Internal-Service: <value>" "http://target/system/user/list"\n'
        "# 预期 200 + 用户列表 ⇒ 仅凭静态头即可绕过鉴权"
    )
    affected_versions = ""
    cvss_vector = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    compliance = "等保2.0:8.1.4;OWASP:A01:2021"

    def verify(self, target: str, session: Any) -> ScanResult:
        """取用户注入的自定义头 → 与匿名基线做差分"""
        custom = self._custom_headers(session)
        if not custom:
            emit(no("自定义头鉴权绕过（未提供自定义头）"))
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                url=target,
                evidence=(
                    "未通过 --auth header 提供自定义请求头，缺少可验证的假设。"
                    '如已知内部头（如 X-Internal-Service），可加 --auth header="Name: value" 重扫'
                ),
                unknown_reason=UnknownReason.INSUFFICIENT_EVIDENCE.value,
            )

        anon = getattr(session, "anonymous", None)
        probe = anon() if callable(anon) else session
        try:
            return self._probe(target, probe, custom, session)
        finally:
            if probe is not session:
                probe.close()

    def _probe(self, target: str, probe: Any, custom: Dict[str, str], parent: Any) -> ScanResult:
        """逐端点做「匿名 vs 带自定义头」差分"""
        endpoints = self._endpoints(target, parent)
        if not endpoints:
            return self._unknown("未找到可对比的管理端点，无法验证头绕过", UnknownReason.ENDPOINT_ABSENT)

        network_errors = 0
        for url in endpoints[:MAX_ENDPOINTS]:
            try:
                verdict = self._compare(probe, url, custom)
            except Exception:  # noqa: BLE001 - 单端点异常不中断
                logger.debug("头绕过对比异常: %s", url, exc_info=True)
                network_errors += 1
                continue
            if verdict is not None:
                return verdict

        if network_errors and network_errors >= len(endpoints[:MAX_ENDPOINTS]):
            return self._unknown("端点请求均网络异常，无法判定", UnknownReason.UNREACHABLE)
        emit(no("不存在自定义头鉴权绕过"))
        header_list = "、".join(sorted(custom))
        return ScanResult(
            kind="info",
            name=self.name,
            status=STATUS_SAFE,
            url=target,
            evidence=(
                f"已对 {min(len(endpoints), MAX_ENDPOINTS)} 个管理端点对比匿名与携带 {header_list} 的响应，"
                "未出现「匿名被拒、带头却可读业务数据」的差异"
            ),
        )

    def _compare(self, probe: Any, url: str, custom: Dict[str, str]):
        """单端点差分

        Returns:
            ScanResult(CONFIRMED) —— 命中；None —— 未命中（调用方继续）
        """
        baseline = probe.get(url)
        base_code = int(getattr(baseline, "status_code", 0) or 0)
        base_body = getattr(baseline, "text", "") or ""
        if not _looks_denied(base_code, base_body):
            # 匿名本来就能访问：不属于「头绕过」场景（那是另一个未授权问题）
            return None

        resp = probe.get(url, headers=custom)
        code = int(getattr(resp, "status_code", 0) or 0)
        body = getattr(resp, "text", "") or ""
        if not (200 <= code < 300):
            return None
        if _looks_denied(code, body):
            return None
        rows = _extract_data_rows(body)
        if not rows:
            return None
        header_list = "、".join(sorted(custom))
        emit(ok("存在自定义头鉴权绕过"))
        return ScanResult(
            kind="vuln",
            name=self.name,
            severity=self.severity,
            status=STATUS_CONFIRMED,
            url=url,
            evidence=(
                f"匿名 GET 该端点返回 HTTP {base_code}（明确拒绝），"
                f"仅追加请求头 {header_list} 后返回 HTTP {code} 并解析到 {len(rows)} 条业务数据"
                "⇒ 鉴权仅依赖静态请求头（头值未输出）"
            ),
            extra={"vuln_type": self.vuln_type, "header_names": sorted(custom)},
            fix=self.fix,
        )

    @staticmethod
    def _custom_headers(session: Any) -> Dict[str, str]:
        """从会话里挑出「用户注入的自定义头」（排除标准头）"""
        raw = {}
        inner = getattr(session, "session", None)
        if inner is not None:
            raw.update(dict(getattr(inner, "headers", {}) or {}))
        raw.update(dict(getattr(session, "headers", {}) or {}))
        custom = {}
        for name, value in raw.items():
            if not isinstance(value, str) or not value.strip():
                continue
            if name.lower() in _STANDARD_HEADERS:
                continue
            custom[name] = value
        return custom

    @staticmethod
    def _endpoints(target: str, session: Any) -> List[str]:
        """候选端点：攻击面清单优先，其次管理端点字典（只取无参数的 GET 路径）"""
        from urllib.parse import urlsplit

        from core.http import join_url

        out: List[str] = []
        seen = set()
        host = urlsplit(target).netloc

        def push(url: str) -> None:
            if url in seen:
                return
            seen.add(url)
            out.append(url)

        surface = getattr(session, "surface", None)
        for ep in getattr(surface, "endpoints", None) or []:
            url = getattr(ep, "url", "")
            if url and "?" not in url and urlsplit(url).netloc == host:
                push(url)

        for path in RUOYI_ADMIN_ENDPOINTS:
            if "?" in path:
                continue
            push(join_url(target, path))
        return out

    def _unknown(self, evidence: str, reason) -> ScanResult:
        emit(no("自定义头鉴权绕过（无法判定）"))
        return ScanResult(
            kind="info",
            name=self.name,
            status=STATUS_UNKNOWN,
            evidence=evidence,
            unknown_reason=reason.value,
        )


__all__ = ["HeaderAuthBypassPlugin"]
