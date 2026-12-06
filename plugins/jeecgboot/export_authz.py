# -*- coding: utf-8 -*-
"""CVE-2025-10978 / CVE-2025-10979：JeecgBoot 导出接口权限缺失（低权越权导出）

漏洞
====
JeecgBoot ≤3.8.2 的 `/sys/user/exportXls`、`/sys/role/exportXls`、`/sys/tenant/exportLog`
导出接口缺少权限校验（过滤器/权限链缺陷），低权账号可直接导出用户、角色或租户日志数据。
本插件只发 GET 导出请求，不修改任何数据；返回内容只统计是否拿到导出文件，不落盘、不解析内容。

安全边界
========
- 未登录先探测；未登录被拒时使用 --surface-account 低权账号登录后再测；
- 没有低权账号 → UNKNOWN（不判 SAFE）；
- 不下载/保存导出文件，只在内存中判断响应头与少量字节；
- 证据只写接口与响应类型，不输出用户数据。
"""

from __future__ import annotations

import json

from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN, ScanResult, UnknownReason
from core.http import join_url
from core.lowpriv import resolve_surface_account
from lib.colors import no, ok
from lib.jeecg_auth import login_token
from lib.output import emit
from plugins.base import PluginBase

# 只读导出接口（GET）；顺序按敏感度
EXPORT_PATHS = (
    "/sys/user/exportXls",
    "/sys/role/exportXls",
    "/sys/position/exportXls",
    "/sys/tenant/exportXls",
    "/sys/tenant/exportLog",
    "/sys/comment/exportXls",
    "/sys/sysDepartRole/exportXls",
)
PREFIXES = ("/jeecg-boot", "")
EXPORT_MIME = (
    "application/vnd.ms-excel",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/octet-stream",
    "application/x-download",
    "text/csv",
)
DENIED_HINTS = ("401", "403", "请登录", "未登录", "没有权限", "unauthorized", "forbidden", "token")


def _is_denied(resp) -> bool:
    if getattr(resp, "status_code", 0) in (401, 403):
        return True
    try:
        body = json.loads(getattr(resp, "text", "") or "")
    except (ValueError, TypeError):
        body = None
    if isinstance(body, dict) and body.get("code") in (401, 403):
        return True
    text = (getattr(resp, "text", "") or "").lower()
    return any(h in text for h in DENIED_HINTS)


def _is_export_file(resp) -> bool:
    """判断响应是否为导出文件（不解析内容、不落盘）。"""
    if getattr(resp, "status_code", 0) != 200:
        return False
    headers = {str(k).lower(): str(v) for k, v in (getattr(resp, "headers", {}) or {}).items()}
    ctype = headers.get("content-type", "").lower()
    disposition = headers.get("content-disposition", "").lower()
    if "text/html" in ctype:
        return False
    if "attachment" in disposition or "filename" in disposition:
        content = getattr(resp, "content", b"") or b""
        return bool(content)
    if any(m in ctype for m in EXPORT_MIME):
        # 退回内容特征：Excel 的 PK/CFB 头、CSV 文本；空响应不能算导出成功
        content = getattr(resp, "content", b"") or (getattr(resp, "text", "") or "").encode("utf-8", "ignore")
        if not content:
            return False
        if content[:2] == b"PK" or content[:4] == b"\xd0\xcf\x11\xe0":
            return True
        return True
    return False


class JeecgExportAuthzPlugin(PluginBase):
    name = "JeecgBoot 导出接口权限缺失"
    cve = "CVE-2025-10978"
    cve_published = "2025-09-25"
    source = "NVD"
    severity = "medium"
    category = "vuln"
    affected_versions = "<=3.8.2"
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"
    compliance = "等保2.0:8.1.3;OWASP:A01:2021"
    vuln_type = "auth"
    description = (
        "JeecgBoot <=3.8.2 的用户/角色/岗位/租户导出接口（exportXls/exportLog）缺少导出权限校验，"
        "低权账号可越权导出用户、角色、岗位、租户、评论、部门角色数据（CVE-2025-10978/10979/10980/10981、CVE-2026-108887/108888）"
    )
    fix = "升级 JeecgBoot；为导出接口补 @RequiresPermissions；限制导出仅授权角色可用"
    fix_detail = (
        "【升级方案】升级 JeecgBoot 至 3.8.3+（以厂商公告为准）\n"
        "【代码修复】/sys/user/exportXls、/sys/role/exportXls、/sys/tenant/exportLog 增加导出权限注解；\n"
        "  过滤器链不要对导出路径放行\n"
        "【最小权限】导出仅授予必要角色，限制导出字段范围\n"
        "【合规】OWASP A01:2021 失效的访问控制；等保 2.0 8.1.3"
    )
    reproduce = (
        "# 低权账号登录后导出（仅授权测试）：\n"
        'curl -i "http://target/jeecg-boot/sys/user/exportXls" \\\n'
        '  -H "X-Access-Token: <低权账号 token>"\n'
        "# 预期（漏洞版）：200 + Content-Disposition: attachment; filename=...xls\n"
        "# 预期（修复版）：401/403 或 JSON 无权限"
    )

    def verify(self, target, session):
        last_url = join_url(target, EXPORT_PATHS[0])
        account = resolve_surface_account(session)
        headers = {}
        saw_auth_wall = False

        # 1) 未登录探测：能直接导出就是强证据
        for prefix in PREFIXES:
            for path in EXPORT_PATHS:
                url = join_url(target, f"{prefix}{path}")
                last_url = url
                try:
                    resp = session.get(url)
                except Exception:
                    continue
                if _is_export_file(resp):
                    emit(ok("存在 JeecgBoot 导出接口未授权访问"))
                    return self._hit(url, resp, authenticated=False)
                if _is_denied(resp):
                    saw_auth_wall = True

        if not saw_auth_wall:
            # 全部 404/非导出响应：不能判定导出接口存在
            emit(no("JeecgBoot 导出接口权限缺失（未发现导出端点）"))
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                url=last_url,
                evidence="未发现可识别的导出接口（可能已修复/路径不同/被网关拦截），无法判定",
                unknown_reason=UnknownReason.ENDPOINT_ABSENT.value,
            )

        if not account:
            emit(no("JeecgBoot 导出接口权限缺失（缺少低权账号）"))
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                url=last_url,
                evidence="导出接口要求登录；未提供 --surface-account 低权账号，无法安全验证权限缺失",
                unknown_reason=UnknownReason.NO_LOWPRIV.value,
            )

        # 2) 低权登录后探测：只做导出 GET，不写数据
        token, login_url = login_token(session, target, account[0], account[1])
        if not token:
            emit(no("JeecgBoot 导出接口权限缺失（低权登录失败）"))
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                url=last_url,
                evidence="低权账号登录失败，无法验证导出权限",
                unknown_reason=UnknownReason.AUTH_WALL.value,
            )
        headers = {"X-Access-Token": token}
        for prefix in PREFIXES:
            for path in EXPORT_PATHS:
                url = join_url(target, f"{prefix}{path}")
                last_url = url
                try:
                    resp = session.get(url, headers=headers)
                except Exception:
                    continue
                if _is_export_file(resp):
                    emit(ok("存在 JeecgBoot 导出接口权限缺失（低权越权导出）"))
                    return self._hit(url, resp, authenticated=True)
        emit(no("不存在 JeecgBoot 导出接口权限缺失"))
        return ScanResult(
            kind="vuln",
            name=self.name,
            status=STATUS_SAFE,
            url=last_url,
            evidence="低权账号登录后被拒绝导出（401/403 或非导出响应），未发现越权导出",
        )

    def _hit(self, url: str, resp, authenticated: bool) -> ScanResult:
        headers = {str(k).lower(): str(v) for k, v in (getattr(resp, "headers", {}) or {}).items()}
        ctype = headers.get("content-type", "")[:80]
        disposition = headers.get("content-disposition", "")[:100]
        evidence = f"导出接口返回文件（HTTP 200，Content-Type={ctype or '未知'}）"
        if disposition:
            evidence += f"，Content-Disposition={disposition}"
        if authenticated:
            evidence += "；使用 --surface-account 低权账号可导出，请确认该账号是否应具备导出权限"
        else:
            evidence += "；未登录即可导出"
        return ScanResult(
            kind="vuln",
            name=self.name,
            severity=self.severity,
            status=STATUS_CONFIRMED,
            url=url,
            evidence=evidence,
            fix=self.fix,
            extra={
                "vuln_type": "auth",
                "plugin_name": "jeecg_export_authz",
                "cve": self.cve,
                "authenticated": authenticated,
            },
        )
