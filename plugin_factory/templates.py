# -*- coding: utf-8 -*-
"""插件草稿的确定性模板（模板优先，AI 只填槽位/做建议）。

本模块只负责把结构化 spec 渲染成：
  1. 符合仓库插件契约的 PluginBase 子类源码（authz_scope_check 类别）；
  2. 对应的本地靶场用例草稿（vuln/safe 双模式，JSON 声明式，不执行任意代码）；
  3. 描述不完整/AI 不可用时的兜底骨架（带 TODO 与 needs_human_completion 标记）。
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List

REQUIRED_SPEC_KEYS = (
    "id",
    "name",
    "cve",
    "framework",
    "severity",
    "category",
    "description",
    "fix",
    "probe",
    "lab_case",
    "validation",
)


def _q(value: Any) -> str:
    """把任意字符串渲染为 ruff-format 风格的 Python 字面量（保留中文可读性）。"""
    text = str(value if value is not None else "")
    if '"' in text and "'" not in text:
        return repr(text)
    return json.dumps(text, ensure_ascii=False)


def _clean_id(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]+", "_", str(raw or "")).strip("_").lower()
    return cleaned or "draft"


def derive_class_name(draft_id: str) -> str:
    from lib.plugin_sdk import _to_pascal_case

    return _to_pascal_case(_clean_id(draft_id))


def render_authz_plugin(spec: Dict[str, Any]) -> str:
    """渲染「数据权限越权（低权账号差分）」类别的确定性插件草稿。"""
    probe = spec["probe"]
    class_name = str(spec.get("class_name") or derive_class_name(spec["id"]))
    replacements = {
        "@@NAME@@": _q(spec["name"]),
        "@@NAME_BARE@@": str(spec["name"]).replace('"""', ""),
        "@@CVE@@": _q(spec["cve"]),
        "@@CVE_BARE@@": str(spec["cve"]).replace('"""', ""),
        "@@CVE_PUBLISHED@@": _q(spec.get("cve_published", "")),
        "@@SOURCE@@": _q(spec.get("source", "")),
        "@@SEVERITY@@": _q(spec["severity"]),
        "@@CATEGORY@@": _q(spec["category"]),
        "@@DESCRIPTION@@": _q(spec["description"]),
        "@@FIX@@": _q(spec["fix"]),
        "@@FIX_DETAIL@@": _q(spec.get("fix_detail", "")),
        "@@REPRODUCE@@": _q(spec.get("reproduce", "")),
        "@@AFFECTED_VERSIONS@@": _q(spec.get("affected_versions", "")),
        "@@CVSS_VECTOR@@": _q(spec.get("cvss_vector", "")),
        "@@COMPLIANCE@@": _q(spec.get("compliance", "")),
        "@@VULN_TYPE@@": _q(spec.get("vuln_type", "auth")),
        "@@CLASS_NAME@@": class_name,
        "@@TARGET_USER_ID@@": str(int(probe.get("target_user_id", 1))),
        "@@ENDPOINT_TEMPLATE@@": _q(probe.get("endpoint_template", "/system/user/authRole/{userId}")),
        "@@LIST_PATH@@": _q(probe.get("visible_list_path", "/system/user/list")),
        "@@FORM_MARKER@@": _q(probe.get("form_marker", 'id="form-user-add"')),
        "@@DENIED_MARKER@@": _q(probe.get("denied_marker", "没有权限访问用户数据")),
        "__PLUGIN_SLUG__": _clean_id(spec["id"]),
    }
    source = _AUTHZ_PLUGIN_TEMPLATE
    for token, value in replacements.items():
        source = source.replace(token, value)
    return source


def render_lab_case(spec: Dict[str, Any]) -> Dict[str, Any]:
    """返回草稿靶场用例（深拷贝语义：JSON round-trip）。"""
    lab_case = spec.get("lab_case")
    if not isinstance(lab_case, dict):
        raise ValueError("spec.lab_case 缺失或不是对象")
    return json.loads(json.dumps(lab_case, ensure_ascii=False))


def render_fallback_plugin(description: str, draft_id: str) -> str:
    """AI 不可用/描述不完整时的兜底模板草稿：结构合法但明确标注 TODO。"""
    class_name = derive_class_name(draft_id)
    cve_match = re.search(r"CVE-\d{4}-\d{4,}", description or "")
    cve = cve_match.group(0) if cve_match else "N/A"
    summary = " ".join((description or "").split())[:120] or "待补充漏洞描述"
    return _FALLBACK_TEMPLATE.format(
        class_name=class_name,
        name=summary,
        cve=cve,
        description=summary,
    )


def render_fallback_lab_case(draft_id: str) -> Dict[str, Any]:
    """兜底靶场用例草稿：只声明结构，真值留空，需人工补全后才能验证。"""
    return {
        "schema": 1,
        "id": "lab_" + _clean_id(draft_id),
        "incomplete": True,
        "description": "模板兜底草稿：缺少 vuln/safe 双模式响应与真值，需人工补全后再验证",
        "truth_provenance": "",
        "modes": {
            "vuln": {"expected_status": "", "routes": []},
            "safe": {"expected_status": "", "routes": []},
        },
        "needs_human_completion": [
            "补充 vuln 模式响应路由与 expected_status",
            "补充 safe 模式响应路由与 expected_status",
            "说明真值来源（NVD/GHSA/补丁/真实响应）",
        ],
    }


def fallback_completion_items(description: str) -> List[str]:
    items = [
        "实现 probe 端点、正负信号与三态判定（当前 verify 仅返回 UNKNOWN）",
        "补充 lab_case vuln/safe 响应与 expected_status",
        "说明真值来源并在真实目标/版本上复核",
    ]
    if not re.search(r"CVE-\d{4}-\d{4,}", description or ""):
        items.append("补充 CVE/CNVD 编号（模板未能从描述中识别）")
    return items


_AUTHZ_PLUGIN_TEMPLATE = '''# -*- coding: utf-8 -*-
"""@@NAME_BARE@@（@@CVE_BARE@@）—— plugin_factory 模板草稿（未审核，不进入 plugins/）。

判定权在引擎：本插件只返回三态 ScanResult，模型与模板不直接决定最终报告。
只读探测：登录低权账号后 GET 角色分配页，不与改角色/改密码等写接口交互。
"""

from __future__ import annotations

import re

from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN, ScanResult, UnknownReason
from config import settings
from core.http import join_url
from core.login_chain import isolated_auth_session
from core.lowpriv import resolve_surface_account
from lib.colors import no, ok
from lib.output import emit
from plugins.base import PluginBase

PERM_DENIED_MARKER = @@DENIED_MARKER@@
FORM_MARKER = @@FORM_MARKER@@
LOGIN_NAME_TAG_RE = re.compile(r'<input[^>]*name="loginName"[^>]*>', re.IGNORECASE)
LOGIN_NAME_VALUE_RE = re.compile(r'value="([^"]*)"')


class @@CLASS_NAME@@(PluginBase):
    """@@NAME_BARE@@ 检测插件（plugin_factory 草稿）"""

    name = @@NAME@@
    cve = @@CVE@@
    cve_published = @@CVE_PUBLISHED@@
    source = @@SOURCE@@
    severity = @@SEVERITY@@
    category = @@CATEGORY@@
    description = @@DESCRIPTION@@
    fix = @@FIX@@
    fix_detail = @@FIX_DETAIL@@
    reproduce = @@REPRODUCE@@
    affected_versions = @@AFFECTED_VERSIONS@@
    cvss_vector = @@CVSS_VECTOR@@
    compliance = @@COMPLIANCE@@
    vuln_type = @@VULN_TYPE@@
    requires_auth = False
    anonymous_probe = False
    path_scope = "api"
    supports_waf_bypass = False

    _TARGET_USER_ID = @@TARGET_USER_ID@@
    _ENDPOINT_TEMPLATE = @@ENDPOINT_TEMPLATE@@
    _LIST_PATH = @@LIST_PATH@@
    _LIST_PAGE_SIZE = 100

    def verify(self, target, session):
        creds = resolve_surface_account(session)
        if not creds:
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                evidence="缺少低权账号，需 --surface-account user:pass 提供，无法判定越权",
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
            return self._verify_authed(target, isolated, ok_login, reason, low_user)

    def _verify_authed(self, target, session, ok_login, reason, low_user):
        if not ok_login:
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                evidence=f"低权账号 {low_user} 登录失败：{reason}",
                unknown_reason=UnknownReason.AUTH_WALL.value,
            )
        visible = self._visible_user_ids(target, session)
        if visible is None:
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                url=join_url(target, self._LIST_PATH),
                evidence="登录成功但用户列表不可读，无法建立对照组基线，不予判定",
                unknown_reason=UnknownReason.INSUFFICIENT_EVIDENCE.value,
            )
        if not visible:
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                url=join_url(target, self._LIST_PATH),
                evidence="可见用户集合为空，无法建立对照组基线，不予判定",
                unknown_reason=UnknownReason.INSUFFICIENT_EVIDENCE.value,
            )
        target_id = self._TARGET_USER_ID
        if target_id in visible:
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                evidence=f"目标用户 userId={target_id} 对当前账号可见，无法构成越权场景",
                unknown_reason=UnknownReason.INSUFFICIENT_EVIDENCE.value,
            )
        control_id = sorted(visible)[0]
        control_url = join_url(target, self._ENDPOINT_TEMPLATE.format(userId=control_id))
        control_body = self._fetch_page(target, session, control_id)
        if control_body is None:
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                url=control_url,
                evidence="对照组请求失败，无法建立权限链路基线",
                unknown_reason=UnknownReason.UNREACHABLE.value,
            )
        if not self._rendered_login_name(control_body):
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                url=control_url,
                evidence=f"对照组（可见用户 userId={control_id}）未渲染角色分配页，链路不可信，不予判定",
                unknown_reason=UnknownReason.INSUFFICIENT_EVIDENCE.value,
            )
        test_url = join_url(target, self._ENDPOINT_TEMPLATE.format(userId=target_id))
        test_body = self._fetch_page(target, session, target_id)
        if test_body is None:
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                url=test_url,
                evidence="实验组请求失败，无法判定",
                unknown_reason=UnknownReason.UNREACHABLE.value,
            )
        if PERM_DENIED_MARKER in test_body:
            emit(no(f"不存在 {self.name}"))
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_SAFE,
                url=test_url,
                evidence=f"低权账号 {low_user} 访问不可见用户 userId={target_id} 的角色分配页被拒：{PERM_DENIED_MARKER}",
                extra={
                    "method": "GET",
                    "path": self._ENDPOINT_TEMPLATE,
                    "negatives": ["checkUserDataScope_permission_denied"],
                },
            )
        leaked = self._rendered_login_name(test_body)
        if leaked:
            emit(ok(f"存在 {self.name}"))
            return ScanResult(
                kind="vuln",
                name=self.name,
                severity=self.severity,
                status=STATUS_CONFIRMED,
                url=test_url,
                evidence=(
                    f"低权账号 {low_user}（可见用户 {sorted(visible)}）越权渲染不可见用户 "
                    f"userId={target_id} 的角色分配页，泄露登录名 {leaked}"
                ),
                fix=self.fix,
                extra={
                    "method": "GET",
                    "path": self._ENDPOINT_TEMPLATE,
                    "vuln_type": self.vuln_type,
                    "plugin_name": "__PLUGIN_SLUG__",
                },
            )
        return ScanResult(
            kind="info",
            name=self.name,
            status=STATUS_UNKNOWN,
            url=test_url,
            evidence="实验组响应既未拒绝也未渲染目标用户数据，形态不确定，不予判定",
            unknown_reason=UnknownReason.INSUFFICIENT_EVIDENCE.value,
        )

    def _visible_user_ids(self, target, session):
        try:
            resp = session.post(
                join_url(target, self._LIST_PATH),
                data={"pageNum": 1, "pageSize": self._LIST_PAGE_SIZE},
            )
            content_type = (resp.headers.get("Content-Type") or "").lower()
            if "application/json" not in content_type:
                return None
            body = resp.json()
            if not isinstance(body, dict):
                return None
            rows = body.get("rows") or []
            if not isinstance(rows, list):
                return None
            visible = set()
            for row in rows:
                if not isinstance(row, dict):
                    continue
                uid = str(row.get("userId", ""))
                if uid.isdigit():
                    visible.add(int(uid))
            return visible
        except Exception:
            return None

    def _fetch_page(self, target, session, user_id):
        try:
            resp = session.get(join_url(target, self._ENDPOINT_TEMPLATE.format(userId=user_id)))
            return resp.text or ""
        except Exception:
            return None

    @staticmethod
    def _rendered_login_name(body):
        text = body or ""
        if FORM_MARKER not in text:
            return ""
        tag = LOGIN_NAME_TAG_RE.search(text)
        if not tag:
            return ""
        match = LOGIN_NAME_VALUE_RE.search(tag.group(0))
        return (match.group(1) or "").strip() if match else ""
'''


_FALLBACK_TEMPLATE = '''# -*- coding: utf-8 -*-
"""模板兜底草稿：{name}

状态：需要人工补全（needs_human_completion）。
当前 verify() 只返回 UNKNOWN，禁止在未完成探测逻辑与靶场真值前入库。
"""

from common.models import STATUS_UNKNOWN, ScanResult, UnknownReason
from plugins.base import PluginBase


class {class_name}(PluginBase):
    name = {name!r}
    cve = {cve!r}
    severity = "medium"
    category = "vuln"
    description = {description!r}
    fix = "TODO: 补充修复建议"
    fix_detail = "TODO: 补充修复详情"
    reproduce = "TODO: 补充复现命令"
    cvss_vector = ""
    compliance = ""

    def verify(self, target, session):
        """TODO: 实现探测与三态判定（网络异常必须 UNKNOWN，绝不能判 SAFE）。"""
        return ScanResult(
            kind="info",
            name=self.name,
            status=STATUS_UNKNOWN,
            evidence="模板兜底草稿：探测逻辑与靶场真值尚未补全",
            unknown_reason=UnknownReason.INSUFFICIENT_EVIDENCE.value,
        )
'''
