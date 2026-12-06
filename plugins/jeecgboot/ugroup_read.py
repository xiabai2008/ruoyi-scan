# -*- coding: utf-8 -*-
"""JeecgBoot 用户组定义越权读取（/sys/ugroup/*）

漏洞
====
JeecgBoot ≤3.9.5 的 `/sys/ugroup/list` 与 `/sys/ugroup/queryById` 缺少权限注解，
低权账号可枚举用户组并读取组名、描述、创建者、租户等定义（公开 PoC c080/c081 的
组织架构只读链一部分）。

安全边界
========
只发 GET；证据只记录条数与字段名，不输出组名/描述/tenantId 值。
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

LIST_PATH = "/sys/ugroup/list"
QUERY_PATH = "/sys/ugroup/queryById"
PREFIXES = ("/jeecg-boot", "")
GROUP_FIELDS = ("groupName", "description", "createBy", "tenantId", "id")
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


def _first_id(body) -> str:
    data = body.get("result") if "result" in body else body.get("data")
    if isinstance(data, dict):
        data = data.get("records") or data.get("list")
    if isinstance(data, list):
        for row in data:
            if isinstance(row, dict) and row.get("id") not in (None, ""):
                return str(row["id"])
    return ""


def _group_fields(body) -> list:
    data = body.get("result") if "result" in body else body.get("data")
    rows = data if isinstance(data, list) else [data] if isinstance(data, dict) else []
    return sorted(
        {key for row in rows if isinstance(row, dict) for key in GROUP_FIELDS if row.get(key) not in (None, "", [], {})}
    )


class JeecgUgroupReadPlugin(PluginBase):
    name = "JeecgBoot 用户组定义越权"
    cve = "N/A"
    severity = "low"
    category = "vuln"
    affected_versions = "<=3.9.5"
    description = (
        "JeecgBoot <=3.9.5 的 /sys/ugroup/list 与 queryById 缺少权限校验，"
        "低权账号可枚举用户组并读取组名/描述/创建者/租户定义"
    )
    fix = "升级 JeecgBoot 至 3.9.6+；为 /sys/ugroup/** 只读接口补权限与租户校验"
    fix_detail = (
        "【升级方案】升级 JeecgBoot 至 3.9.6+（补权限注解）\n"
        "【代码修复】SysUgroupController 的 list/queryById 增加 @RequiresPermissions；\n"
        "  校验用户组归属租户\n"
        "【最小化】只返回必要字段\n"
        "【合规】OWASP A01:2021 失效的访问控制；等保 2.0 8.1.3"
    )
    reproduce = (
        "# 低权账号读取用户组（只读）：\n"
        'curl -i "http://target/jeecg-boot/sys/ugroup/list?pageNo=1&pageSize=5" -H "X-Access-Token: <低权 token>"\n'
        'curl -i "http://target/jeecg-boot/sys/ugroup/queryById?id=1" -H "X-Access-Token: <低权 token>"\n'
        "# 预期（漏洞版）：200 + result 含 groupName/description\n"
        '# 预期（修复版）：200 + {"code":510,"message":"没有权限"} 或 401/403'
    )
    vuln_type = "auth"
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"
    compliance = "等保2.0:8.1.3;OWASP:A01:2021"

    def verify(self, target, session):
        last_url = join_url(target, QUERY_PATH)
        account = resolve_surface_account(session)
        saw_wall = False

        for prefix in PREFIXES:
            resp = self._raw(session, target, f"{prefix}{QUERY_PATH}", {"id": "1"})
            if resp is None:
                continue
            body = _body(resp)
            if body is not None and _group_fields(body):
                emit(ok("存在 JeecgBoot 用户组定义越权（未登录）"))
                return self._hit(join_url(target, f"{prefix}{QUERY_PATH}"), body)
            if _is_denied(resp):
                saw_wall = True
                break

        if not saw_wall:
            emit(no("JeecgBoot 用户组定义越权（未发现接口）"))
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                url=last_url,
                evidence="未发现可识别的用户组接口（可能已修复/路径不同），无法判定",
                unknown_reason=UnknownReason.ENDPOINT_ABSENT.value,
            )
        if not account:
            emit(no("JeecgBoot 用户组定义越权（缺少低权账号）"))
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
            emit(no("JeecgBoot 用户组定义越权（低权登录失败）"))
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                url=last_url,
                evidence="低权账号登录失败，无法验证",
                unknown_reason=UnknownReason.AUTH_WALL.value,
            )
        headers = {"X-Access-Token": token}

        group_id = ""
        for prefix in PREFIXES:
            resp = self._raw(session, target, f"{prefix}{LIST_PATH}", {"pageNo": "1", "pageSize": "5"}, headers)
            if resp is None or _is_denied(resp):
                continue
            body = _body(resp)
            if body is not None:
                group_id = _first_id(body)
                if group_id:
                    break
        if not group_id:
            group_id = "1"

        for prefix in PREFIXES:
            url = join_url(target, f"{prefix}{QUERY_PATH}")
            resp = self._raw(session, target, f"{prefix}{QUERY_PATH}", {"id": group_id}, headers)
            if resp is None:
                continue
            last_url = url
            if _is_denied(resp):
                emit(no("不存在 JeecgBoot 用户组定义越权"))
                return ScanResult(
                    kind="vuln",
                    name=self.name,
                    status=STATUS_SAFE,
                    url=url,
                    evidence="低权账号访问用户组接口被拒绝（401/403 或 code 510）",
                )
            body = _body(resp)
            if body is not None and _group_fields(body):
                emit(ok("存在 JeecgBoot 用户组定义越权（低权账号）"))
                return self._hit(url, body)
        return ScanResult(
            kind="vuln",
            name=self.name,
            status=STATUS_UNKNOWN,
            url=last_url,
            evidence="低权账号访问返回业务响应，但未出现可判定的用户组字段（可能无数据或已修复）",
            unknown_reason=UnknownReason.INSUFFICIENT_EVIDENCE.value,
        )

    def _hit(self, url: str, body) -> ScanResult:
        fields = _group_fields(body)
        return ScanResult(
            kind="vuln",
            name=self.name,
            severity=self.severity,
            status=STATUS_CONFIRMED,
            url=url,
            evidence=f"低权账号读取用户组定义，返回字段：{'、'.join(fields)}（值未输出）",
            fix=self.fix,
            extra={"vuln_type": "auth", "plugin_name": "jeecg_ugroup_read", "fields": fields},
        )

    @staticmethod
    def _raw(session, target, path, params, headers=None):
        try:
            return session.get(join_url(target, path), params=params, headers=headers or None)
        except Exception:
            return None
