# 调试/测试端点暴露：遗留 /test、/debug、/actuator 之外的开发调试接口
#
# 背景（N1–N8 靶场审计 2026-12-07，N8-05）：
#   邕州市自来水公司营收系统保留了 `/test/debug`，匿名 GET 返回 9.3KB JSON：
#   app / endpoint / activeProfiles / serverPort / osName / osVersion / osArch /
#   javaVersion / javaVendor / javaHome / userDir —— 典型的「临时调试接口，生产
#   应关闭」。ruoyi-scan 此前没有任何插件探这类路径，于是这条信息泄露被漏报。
#
# 判定纪律（与全项目一致）：
#   CONFIRMED  2xx 且响应确实含调试/环境字段（键名匹配，非仅状态码）
#   SAFE       明确 404 / 403 等拒绝
#   UNKNOWN    网络异常，或 200 但内容不是调试环境信息（可能是站点兜底页）
#
# 只读取，不发任何写请求；证据里只列「出现了哪些字段名」，不输出字段值
# （javaHome/userDir 可能含内网路径，osName 含主机指纹）。
import re
from typing import Any, List

from common.logger import get_logger
from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN, ScanResult, UnknownReason
from core.http import join_url
from lib.colors import no, ok
from lib.output import emit
from lib.soft404 import Soft404Baseline
from plugins.base import PluginBase

logger = get_logger(__name__)

# 常见调试/测试端点（按命中概率排序；全部只读 GET）
DEBUG_PATHS = (
    "/test/debug",
    "/debug",
    "/test",
    "/api/debug",
    "/actuator/debug",
    "/dev/debug",
    "/test/env",
    "/debug/env",
    "/api/v1/debug",
    "/_debug",
)

# 判定为「调试环境信息」的字段名特征（只匹配键名，不取值）
DEBUG_KEYS = (
    "activeProfiles",
    "osName",
    "osVersion",
    "osArch",
    "javaVersion",
    "javaVendor",
    "javaHome",
    "userDir",
    "serverPort",
    "endpoint",
    "note",
    "app",
)

# 弱特征：单独出现不足以定案（很多正常 JSON 都有 app/note）
_STRONG_KEYS = ("activeProfiles", "osName", "javaVersion", "javaHome", "userDir", "javaVendor")

# 反证：这些字段出现说明是正常业务响应或明确拒绝，不是调试页
_NEGATIVE_HINTS = ("没有权限", "请登录", "unauthorized", "forbidden", "不存在", "not found")

_DEBUG_KV_RE = re.compile(r'"([A-Za-z_][\w]*)"\s*:')


class DebugEndpointPlugin(PluginBase):
    """探测遗留调试/测试端点是否匿名可访问（I4，N1–N8 审计新增）"""

    name = "调试/测试端点暴露"
    cve = "N/A"
    severity = "medium"
    category = "vuln"
    # 调试端点通常不在 API 前缀下，探测基准留在站点根
    path_scope = "root"
    # 被测命题是「未登录能否读到调试信息」，必须匿名探测
    anonymous_probe = True
    vuln_type = "info_leak"
    supports_waf_bypass = False
    description = (
        "遗留的 /test/debug、/debug 等开发调试接口在生产环境仍可匿名访问，"
        "泄露运行环境、JVM 路径、激活配置等主机指纹信息"
    )
    fix = "生产环境删除或下线所有调试/测试接口；必要探活只保留最小健康检查"
    fix_detail = (
        '【代码清理】删除 @RequestMapping("/test/debug") 这类临时调试控制器，或加 @Profile("dev") 限定\n'
        '【权限加固】确需保留时纳入认证：.antMatchers("/test/**", "/debug/**").authenticated()\n'
        "【网关拦截】生产 nginx 直接拒绝调试路径：\n"
        "  location ~ ^/(test|debug|dev)/ { return 404; }\n"
        "【配置约束】生产 profile 关闭 devtools 与 actuator 之外的调试端点\n"
        "【上线检查】CI 增加端点清单对比，禁止调试路径进入生产包\n"
        "【合规】OWASP A05:2021 安全配置错误；等保 2.0 8.1.4 访问控制"
    )
    reproduce = (
        "# 匿名访问常见调试端点：\n"
        'curl -i "http://target/test/debug"\n'
        'curl -i "http://target/debug"\n'
        'curl -i "http://target/api/debug"\n'
        "\n"
        "# 预期响应（漏洞存在）：HTTP 200 + JSON 含运行环境字段，例如\n"
        '#   {"activeProfiles":"druid,prod","javaVersion":"1.8.0_44","userDir":"..."}\n'
        "\n"
        "# 判断依据：出现 activeProfiles / javaVersion / userDir 等调试字段即为信息泄露"
    )
    affected_versions = ""
    cvss_vector = "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
    compliance = "等保2.0:8.1.4;OWASP:A05:2021"

    def verify(self, target: str, session: Any) -> ScanResult:
        """逐个探测调试端点，命中即返回

        软 404 处理：先取站点兜底页基线；若站点对任意路径都返回 200（SPA），
        仅凭 200 会整站误报，因此要求响应含强特征字段且与兜底页不同。
        """
        baseline = Soft404Baseline.probe(target, session)
        last_unknown = ""
        saw_response = False

        for path in DEBUG_PATHS:
            url = join_url(target, path)
            try:
                resp = session.get(url)
            except Exception as e:  # noqa: BLE001 - 单路径异常不中断整体探测
                logger.debug("调试端点探测异常: %s", url, exc_info=True)
                last_unknown = str(e)
                continue
            saw_response = True

            verdict = self._judge(resp, baseline)
            if verdict == "confirmed":
                keys = self._debug_keys(getattr(resp, "text", "") or "")
                emit(ok("存在调试/测试端点暴露"))
                return ScanResult(
                    kind="vuln",
                    name=self.name,
                    severity=self.severity,
                    status=STATUS_CONFIRMED,
                    url=url,
                    evidence=(
                        f"匿名 GET {path} 返回 HTTP 200 + 调试环境字段（{len(keys)} 个："
                        f"{'、'.join(keys[:6])}）；字段值未输出"
                    ),
                    extra={"path": path, "debug_keys": keys},
                    fix=self.fix,
                )

        if not saw_response:
            emit(no("调试/测试端点暴露（网络异常）"))
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                url=target,
                evidence=f"所有调试端点均请求失败：{last_unknown}",
                unknown_reason=UnknownReason.UNREACHABLE.value,
            )

        emit(no("不存在调试/测试端点暴露"))
        return ScanResult(
            kind="info",
            name=self.name,
            status=STATUS_SAFE,
            url=target,
            evidence=f"已探测 {len(DEBUG_PATHS)} 个调试端点，均未返回调试环境信息",
        )

    @staticmethod
    def _debug_keys(text: str) -> List[str]:
        """提取响应里出现的调试字段名（只返回键名列表，不含值）"""
        if not text:
            return []
        keys: List[str] = []
        for match in _DEBUG_KV_RE.finditer(text):
            key = match.group(1)
            if key in DEBUG_KEYS and key not in keys:
                keys.append(key)
        return keys

    def _judge(self, resp: Any, baseline: Any) -> str:
        """判定单次响应

        Returns:
            "confirmed" — 2xx 且含强调试特征字段
            "safe"      — 明确拒绝/不存在
            "unknown"   — 其它（兜底页、非调试 JSON）
        """
        code = int(getattr(resp, "status_code", 0) or 0)
        text = getattr(resp, "text", "") or ""
        if code in (401, 403):
            return "safe"
        if code == 404:
            return "safe"
        if not (200 <= code < 300):
            return "unknown"
        # 站点兜底路由（SPA）对任意路径都 200：要求与兜底页不同才算
        try:
            if baseline is not None and not baseline.looks_like_real_file(resp):
                return "unknown"
        except Exception:  # noqa: BLE001 - 基线判定异常不应改变结论，按 unknown 处理
            return "unknown"
        lowered = text.lower()
        if any(hint in lowered for hint in _NEGATIVE_HINTS):
            return "unknown"
        keys = self._debug_keys(text)
        strong = [k for k in keys if k in _STRONG_KEYS]
        # 至少一个强特征 + 总计两个字段，才认定是调试环境页，避免 app/note 这类弱字段误报
        if strong and len(keys) >= 2:
            return "confirmed"
        return "unknown"


__all__ = ["DebugEndpointPlugin", "DEBUG_PATHS", "DEBUG_KEYS"]
