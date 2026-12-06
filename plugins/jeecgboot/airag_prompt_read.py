# -*- coding: utf-8 -*-
"""CVE-2026-108664：JeecgBoot AI 提示词模板越权读取

漏洞
====
JeecgBoot ≤3.9.5 的 `/airag/prompts/list` 与 `/airag/prompts/queryById` 没有权限
注解，也没有归属校验：任意已登录低权账号可枚举并读取任意提示词模板正文、
模型参数、创建者等。

安全边界
========
只发 GET；证据只记录返回字段名与数量，不输出模板正文/modelParam 值。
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

LIST_PATH = "/airag/prompts/list"
QUERY_PATH = "/airag/prompts/queryById"
PREFIXES = ("/jeecg-boot", "")
TEMPLATE_FIELDS = ("content", "modelId", "modelParam", "description", "createBy", "tenantId")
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


def _template_hit(url: str, body) -> ScanResult | None:
    data = body.get("result") if "result" in body else body.get("data")
    if not isinstance(data, dict):
        return None
    fields = sorted(f for f in TEMPLATE_FIELDS if data.get(f) not in (None, "", [], {}))
    if not fields:
        return None
    return ScanResult(
        kind="vuln",
        name=JeecgAiragPromptReadPlugin.name,
        severity=JeecgAiragPromptReadPlugin.severity,
        status=STATUS_CONFIRMED,
        url=url,
        evidence=f"低权账号读取 AI 提示词模板，返回字段：{'、'.join(fields)}（值未输出）",
        fix=JeecgAiragPromptReadPlugin.fix,
        extra={
            "vuln_type": "auth",
            "plugin_name": "jeecg_airag_prompt_read",
            "cve": "CVE-2026-108664",
            "fields": fields,
        },
    )


class JeecgAiragPromptReadPlugin(PluginBase):
    name = "JeecgBoot AI 提示词模板越权"
    cve = "CVE-2026-108664"
    cve_published = "2026-10-10"
    source = "NVD"
    severity = "medium"
    category = "vuln"
    affected_versions = "<=3.9.5"
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"
    compliance = "等保2.0:8.1.3;OWASP:A01:2021"
    vuln_type = "auth"
    description = (
        "JeecgBoot <=3.9.5 的 /airag/prompts/list 与 queryById 缺少权限校验，"
        "低权账号可读取任意 AI 提示词模板正文与模型参数（CVE-2026-108664）"
    )
    fix = "升级 JeecgBoot 至 3.9.6+；为 /airag/prompts/** 只读接口补权限与归属校验"
    fix_detail = (
        "【升级方案】升级 JeecgBoot 至 3.9.6+（补权限注解）\n"
        "【代码修复】AiragPromptsController 的 list/queryById 增加 @RequiresPermissions；\n"
        "  校验模板归属租户/用户\n"
        "【最小化】只返回必要元数据，不返回完整 prompt 正文/modelParam\n"
        "【合规】OWASP A01:2021 失效的访问控制；等保 2.0 8.1.3"
    )
    reproduce = (
        "# 低权账号枚举/读取提示词模板（只读）：\n"
        'curl -i "http://target/jeecg-boot/airag/prompts/list?pageNo=1&pageSize=50" -H "X-Access-Token: <低权 token>"\n'
        'curl -i "http://target/jeecg-boot/airag/prompts/queryById?id=1" -H "X-Access-Token: <低权 token>"\n'
        "# 预期（漏洞版）：200 + result 含 content/modelParam\n"
        '# 预期（修复版）：200 + {"code":510,"message":"没有权限"} 或 401/403'
    )

    def verify(self, target, session):
        last_url = join_url(target, QUERY_PATH)
        account = resolve_surface_account(session)
        saw_wall = False

        for prefix in PREFIXES:
            resp = self._raw(session, target, f"{prefix}{QUERY_PATH}", {"id": "1"})
            if resp is None:
                continue
            body = _body(resp)
            if body is not None:
                hit = _template_hit(join_url(target, f"{prefix}{QUERY_PATH}"), body)
                if hit:
                    emit(ok("存在 JeecgBoot AI 提示词模板越权（未登录）"))
                    return hit
            if _is_denied(resp):
                saw_wall = True
                break

        if not saw_wall:
            emit(no("JeecgBoot AI 提示词模板越权（未发现接口）"))
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                url=last_url,
                evidence="未发现可识别的提示词接口（可能已修复/路径不同），无法判定",
                unknown_reason=UnknownReason.ENDPOINT_ABSENT.value,
            )
        if not account:
            emit(no("JeecgBoot AI 提示词模板越权（缺少低权账号）"))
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
            emit(no("JeecgBoot AI 提示词模板越权（低权登录失败）"))
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                url=last_url,
                evidence="低权账号登录失败，无法验证",
                unknown_reason=UnknownReason.AUTH_WALL.value,
            )
        headers = {"X-Access-Token": token}

        prompt_id = ""
        for prefix in PREFIXES:
            resp = self._raw(session, target, f"{prefix}{LIST_PATH}", {"pageNo": "1", "pageSize": "50"}, headers)
            if resp is None or _is_denied(resp):
                continue
            body = _body(resp)
            if body is not None:
                prompt_id = _harvest_id(body)
                if prompt_id:
                    break
        if not prompt_id:
            prompt_id = "1"

        for prefix in PREFIXES:
            url = join_url(target, f"{prefix}{QUERY_PATH}")
            resp = self._raw(session, target, f"{prefix}{QUERY_PATH}", {"id": prompt_id}, headers)
            if resp is None:
                continue
            last_url = url
            if _is_denied(resp):
                emit(no("不存在 JeecgBoot AI 提示词模板越权"))
                return ScanResult(
                    kind="vuln",
                    name=self.name,
                    status=STATUS_SAFE,
                    url=url,
                    evidence="低权账号访问提示词接口被拒绝（401/403 或 code 510）",
                )
            body = _body(resp)
            if body is None:
                continue
            hit = _template_hit(url, body)
            if hit:
                emit(ok("存在 JeecgBoot AI 提示词模板越权（低权账号）"))
                return hit

        return ScanResult(
            kind="vuln",
            name=self.name,
            status=STATUS_UNKNOWN,
            url=last_url,
            evidence="低权账号访问返回业务响应，但未出现可判定的模板字段（可能无模板或已修复）",
            unknown_reason=UnknownReason.INSUFFICIENT_EVIDENCE.value,
        )

    @staticmethod
    def _raw(session, target, path, params, headers=None):
        try:
            return session.get(join_url(target, path), params=params, headers=headers or None)
        except Exception:
            return None
