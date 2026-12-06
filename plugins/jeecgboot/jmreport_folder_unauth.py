# -*- coding: utf-8 -*-
"""CVE-2026-75479：JimuReport 报表目录/模板未授权枚举（含分享令牌泄露）

漏洞
====
JimuReport（积木报表）≤ 2.3.4 的 `GET /jmreport/query/report/folder/template`
被标注 `@JimuNoLoginRequired`，跳过了 token 拦截器。匿名攻击者可枚举全部报表，
并从响应中拿到 share token；再用该 token 访问受保护报表接口，读取报表定义、
内嵌 SQL 与实时查询数据。

安全边界
========
只发一个只读 GET，不打开报表、不提交查询、不调用分享接口；不输出/落盘 share token
原文（证据里只统计数量与报表名，避免把敏感令牌写进报告）。
"""

from __future__ import annotations

import json

from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN, ScanResult, UnknownReason
from core.http import join_url
from lib.colors import no, ok
from lib.output import emit
from plugins.base import PluginBase

CANDIDATE_PATHS = (
    "/jmreport/query/report/folder/template?name=&pageNo=1&pageSize=100",
    "/jeecg-boot/jmreport/query/report/folder/template?name=&pageNo=1&pageSize=100",
)
# 报表/模板条目可能出现的字段（不同 JimuReport 版本命名不完全一致）
REPORT_KEYS = (
    "templateId",
    "templateName",
    "reportId",
    "reportName",
    "shareToken",
    "shareId",
    "name",
    "id",
    "code",
)
DENIED_HINTS = ("401", "403", "请登录", "未登录", "没有权限", "token", "unauthorized", "forbidden")


def _parse_json(text):
    try:
        return json.loads(text or "")
    except (ValueError, TypeError):
        return None


def _iter_lists(body):
    """递归找出 JSON 中的列表（兼容 result/list/records/data 等包装）"""
    if isinstance(body, list):
        yield body
    elif isinstance(body, dict):
        for key in ("result", "data", "records", "list", "rows"):
            value = body.get(key)
            if isinstance(value, list):
                yield value
            elif isinstance(value, dict):
                yield from _iter_lists(value)


def _report_items(resp):
    """从响应中提取「报表/模板条目」；不是业务列表返回 None"""
    if getattr(resp, "status_code", 0) != 200:
        return None
    body = _parse_json(getattr(resp, "text", ""))
    if body is None:
        return None
    best = []
    for items in _iter_lists(body):
        candidates = [x for x in items if isinstance(x, dict)]
        if candidates and any(any(k in x for k in REPORT_KEYS) for x in candidates):
            if len(candidates) > len(best):
                best = candidates
    return best or None


def _is_denied(resp) -> bool:
    if getattr(resp, "status_code", 0) in (401, 403):
        return True
    text = (getattr(resp, "text", "") or "").lower()
    return any(h in text for h in DENIED_HINTS)


class JimuReportFolderUnauthPlugin(PluginBase):
    name = "JimuReport 报表目录未授权枚举"
    cve = "CVE-2026-75479"
    cve_published = "2026-08-17"
    source = "NVD"
    severity = "high"
    category = "vuln"
    affected_versions = "<=2.3.4"
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    compliance = "等保2.0:8.1.4;OWASP:A01:2021"
    vuln_type = "unauth"
    description = (
        "JimuReport <=2.3.4 的 /jmreport/query/report/folder/template 标注 @JimuNoLoginRequired，"
        "匿名可枚举报表目录并获取 share token，进而读取报表定义、内嵌 SQL 与查询数据"
    )
    fix = "升级 JimuReport 至 2.3.5+；/jmreport/** 强制 token 校验；轮换已泄露的分享令牌"
    fix_detail = (
        "【升级方案】升级 JimuReport 至 2.3.5 或更高版本（移除该端点的免登录注解）\n"
        "【配置加固】Nginx/WAF 对 /jmreport/query/report/folder/template 强制鉴权或直接拒绝匿名访问\n"
        "【令牌轮换】排查并重置已创建的无密码分享链接（shareId/shareToken）\n"
        "【合规】OWASP A01:2021 失效的访问控制；等保 2.0 8.1.4"
    )
    reproduce = (
        "# 匿名枚举报表目录（只读）：\n"
        'curl -i "http://target:8085/jmreport/query/report/folder/template?name=&pageNo=1&pageSize=100"\n'
        "# 预期（漏洞版）：HTTP 200 + JSON 报表/模板列表（含 shareToken 等字段）\n"
        "# 预期（修复版）：HTTP 401/403 或登录拦截页"
    )

    def verify(self, target, session):
        last_url = join_url(target, CANDIDATE_PATHS[0])
        got_response = False
        denied_seen = False
        errors = []

        for path in CANDIDATE_PATHS:
            url = join_url(target, path)
            last_url = url
            try:
                resp = session.get(url)
            except Exception as e:
                errors.append(f"{path}: {e}")
                continue
            got_response = True
            items = _report_items(resp)
            if items:
                names = []
                token_count = 0
                for item in items:
                    value = item.get("templateName") or item.get("reportName") or item.get("name")
                    if value and str(value) not in names:
                        names.append(str(value))
                    if item.get("shareToken") or item.get("shareId"):
                        token_count += 1
                emit(ok("存在 JimuReport 报表目录未授权枚举"))
                return ScanResult(
                    kind="vuln",
                    name=self.name,
                    severity=self.severity,
                    status=STATUS_CONFIRMED,
                    url=url,
                    evidence=(
                        f"匿名 GET {path.split('?')[0]} 返回 HTTP 200 + 报表/模板列表（{len(items)} 条"
                        + (f"，样例：{'、'.join(names[:3])}" if names else "")
                        + (f"；{token_count} 条含分享令牌字段" if token_count else "")
                        + "）"
                    ),
                    fix=self.fix,
                    extra={
                        "vuln_type": "unauth",
                        "plugin_name": "jmreport_folder_unauth",
                        "cve": self.cve,
                        "count": len(items),
                        "share_token_count": token_count,
                    },
                )
            if _is_denied(resp):
                denied_seen = True

        if not got_response:
            emit(no("JimuReport 报表目录未授权（网络异常）"))
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                url=last_url,
                evidence="候选路径均请求失败：" + "；".join(errors[:2]),
                unknown_reason=UnknownReason.UNREACHABLE.value,
            )
        if denied_seen:
            emit(no("不存在 JimuReport 报表目录未授权"))
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_SAFE,
                url=last_url,
                evidence="报表目录接口返回 401/403 或登录拦截，未发现匿名可枚举的报表列表",
            )
        emit(no("JimuReport 报表目录未授权（端点未暴露或返回非预期形态）"))
        return ScanResult(
            kind="info",
            name=self.name,
            status=STATUS_UNKNOWN,
            url=last_url,
            evidence="候选路径均未返回可识别的报表/模板列表，也未出现明确鉴权拒绝，无法判定",
            unknown_reason=UnknownReason.ENDPOINT_ABSENT.value,
        )
