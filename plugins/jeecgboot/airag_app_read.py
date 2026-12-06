# -*- coding: utf-8 -*-
"""CVE-2026-108878：JeecgBoot AI 应用定义越权读取

漏洞
====
JeecgBoot ≤3.9.5 的 `/airag/app/listDict` 与 `/airag/app/queryById` 没有权限注解，
任意已登录低权账号可枚举 AI 应用并读取完整定义：system prompt、模型配置、
知识库/记忆绑定、插件绑定与匿名分享 shareToken。

安全边界
========
只发 GET；证据只记录返回了哪些字段与字段数量，不输出 prompt/shareToken/知识库 ID 值。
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

LIST_PATH = "/airag/app/listDict"
QUERY_PATH = "/airag/app/queryById"
PREFIXES = ("/jeecg-boot", "")
DECISIVE_FIELDS = ("prompt", "modelId", "knowledgeIds", "memoryId", "plugins", "shareToken")
DENIED_HINTS = ("没有权限", "未登录", "请登录", "unauthorized", "forbidden")


def _parse_json(text):
    try:
        return json.loads(text or "")
    except (ValueError, TypeError):
        return None


def _is_denied(resp) -> bool:
    if getattr(resp, "status_code", 0) in (401, 403):
        return True
    body = _parse_json(getattr(resp, "text", ""))
    if isinstance(body, dict) and body.get("code") in (401, 403, 510):
        return True
    text = (getattr(resp, "text", "") or "").lower()
    return any(h in text for h in DENIED_HINTS)


def _body(resp):
    if getattr(resp, "status_code", 0) != 200:
        return None
    body = _parse_json(getattr(resp, "text", ""))
    if not isinstance(body, dict):
        return None
    if body.get("code") not in (0, 200, None):
        return None
    return body


def _harvest_id(body) -> str:
    data = body.get("result") if "result" in body else body.get("data")
    if isinstance(data, dict):
        data = data.get("records") or data.get("list")
    if not isinstance(data, list):
        return ""
    for row in data:
        if isinstance(row, dict) and row.get("id") not in (None, ""):
            return str(row["id"])
    return ""


def _app_hit(url: str, body) -> ScanResult | None:
    data = body.get("result") if "result" in body else body.get("data")
    if not isinstance(data, dict):
        return None
    fields = sorted(f for f in DECISIVE_FIELDS if data.get(f) not in (None, "", [], {}))
    if not fields:
        return None
    # name 不是敏感字段，但用于确认返回了真实应用对象
    return ScanResult(
        kind="vuln",
        name=JeecgAiragAppReadPlugin.name,
        severity=JeecgAiragAppReadPlugin.severity,
        status=STATUS_CONFIRMED,
        url=url,
        evidence=f"低权账号读取 AI 应用定义，返回字段：{'、'.join(fields)}（值未输出）",
        fix=JeecgAiragAppReadPlugin.fix,
        extra={
            "vuln_type": "auth",
            "plugin_name": "jeecg_airag_app_read",
            "cve": "CVE-2026-108878",
            "fields": fields,
        },
    )


class JeecgAiragAppReadPlugin(PluginBase):
    name = "JeecgBoot AI 应用定义越权"
    cve = "CVE-2026-108878"
    cve_published = "2026-10-11"
    source = "NVD"
    severity = "medium"
    category = "vuln"
    affected_versions = "<=3.9.5"
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"
    compliance = "等保2.0:8.1.3;OWASP:A01:2021"
    vuln_type = "auth"
    description = (
        "JeecgBoot <=3.9.5 的 /airag/app/listDict 与 queryById 缺少权限校验，"
        "低权账号可读取 AI 应用 system prompt、模型/知识库绑定与 shareToken（CVE-2026-108878）"
    )
    fix = "升级 JeecgBoot 至 3.9.6+；为 /airag/app/** 只读接口补权限与租户校验；轮换 shareToken"
    fix_detail = (
        "【升级方案】升级 JeecgBoot 至 3.9.6+（补权限注解）\n"
        "【代码修复】AiragAppController 的 listDict/queryById 增加 @RequiresPermissions；\n"
        "  校验应用归属租户/用户\n"
        "【凭据处置】轮换已暴露的匿名分享 shareToken\n"
        "【合规】OWASP A01:2021 失效的访问控制；等保 2.0 8.1.3"
    )
    reproduce = (
        "# 低权账号枚举/读取 AI 应用（只读）：\n"
        'curl -i "http://target/jeecg-boot/airag/app/listDict" -H "X-Access-Token: <低权 token>"\n'
        'curl -i "http://target/jeecg-boot/airag/app/queryById?id=1" -H "X-Access-Token: <低权 token>"\n'
        "# 预期（漏洞版）：200 + result 含 prompt/modelId/knowledgeIds/shareToken\n"
        '# 预期（修复版）：200 + {"code":510,"message":"没有权限"} 或 401/403'
    )

    def verify(self, target, session):
        last_url = join_url(target, QUERY_PATH)
        account = resolve_surface_account(session)
        saw_wall = False

        # 1) 未登录探测
        for prefix in PREFIXES:
            resp = self._raw(session, target, f"{prefix}{QUERY_PATH}", {"id": "1"})
            if resp is None:
                continue
            body = _body(resp)
            if body is not None:
                hit = _app_hit(join_url(target, f"{prefix}{QUERY_PATH}"), body)
                if hit:
                    emit(ok("存在 JeecgBoot AI 应用定义越权（未登录）"))
                    return hit
            if _is_denied(resp):
                saw_wall = True
                break

        if not saw_wall:
            emit(no("JeecgBoot AI 应用定义越权（未发现接口）"))
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                url=last_url,
                evidence="未发现可识别的 AI 应用接口（可能已修复/路径不同），无法判定",
                unknown_reason=UnknownReason.ENDPOINT_ABSENT.value,
            )

        if not account:
            emit(no("JeecgBoot AI 应用定义越权（缺少低权账号）"))
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                url=last_url,
                evidence="接口要求登录；未提供 --surface-account 低权账号，无法安全验证",
                unknown_reason=UnknownReason.NO_LOWPRIV.value,
            )

        token, _ = login_token(session, target, account[0], account[1])
        if not token:
            emit(no("JeecgBoot AI 应用定义越权（低权登录失败）"))
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                url=last_url,
                evidence="低权账号登录失败，无法验证",
                unknown_reason=UnknownReason.AUTH_WALL.value,
            )
        headers = {"X-Access-Token": token}

        # 2) 低权：先枚举 id，再读应用
        app_id = ""
        for prefix in PREFIXES:
            resp = self._raw(session, target, f"{prefix}{LIST_PATH}", {}, headers)
            if resp is None or _is_denied(resp):
                continue
            body = _body(resp)
            if body is not None:
                app_id = _harvest_id(body)
                if app_id:
                    break
        if not app_id:
            app_id = "1"

        for prefix in PREFIXES:
            url = join_url(target, f"{prefix}{QUERY_PATH}")
            resp = self._raw(session, target, f"{prefix}{QUERY_PATH}", {"id": app_id}, headers)
            if resp is None:
                continue
            last_url = url
            if _is_denied(resp):
                emit(no("不存在 JeecgBoot AI 应用定义越权"))
                return ScanResult(
                    kind="vuln",
                    name=self.name,
                    status=STATUS_SAFE,
                    url=url,
                    evidence="低权账号访问 AI 应用接口被拒绝（401/403 或 code 510）",
                )
            body = _body(resp)
            if body is None:
                continue
            hit = _app_hit(url, body)
            if hit:
                emit(ok("存在 JeecgBoot AI 应用定义越权（低权账号）"))
                return hit

        return ScanResult(
            kind="vuln",
            name=self.name,
            status=STATUS_UNKNOWN,
            url=last_url,
            evidence="低权账号访问返回业务响应，但未出现可判定的 AI 应用字段（可能无应用或已修复）",
            unknown_reason=UnknownReason.INSUFFICIENT_EVIDENCE.value,
        )

    @staticmethod
    def _raw(session, target, path, params, headers=None):
        try:
            return session.get(join_url(target, path), params=params, headers=headers or None)
        except Exception:
            return None
