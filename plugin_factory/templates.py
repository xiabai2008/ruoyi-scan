# -*- coding: utf-8 -*-
"""插件草稿的确定性模板（模板优先，AI 只填槽位/做建议）。

本模块只负责把结构化 spec 渲染成：
  1. 符合仓库插件契约的 PluginBase 子类源码（authz_scope_check / path_traversal_read /
     error_sqli / template_injection 模板类别，且按 spec.lifecycle 区分草稿与已入库文案）；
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


def _status_strings(spec: Dict[str, Any]) -> tuple[str, str]:
    """按 spec.lifecycle 生成模块/类文档状态文案：草稿 vs 已审核入库。"""
    framework = str(spec.get("framework", "ruoyi") or "ruoyi")
    lifecycle = str(spec.get("lifecycle", "draft") or "draft").strip().lower()
    if lifecycle in ("admitted", "published", "production"):
        return f"已审核入库插件（plugins/{framework}/）", "已审核入库"
    return "plugin_factory 模板草稿（未审核，不进入 plugins/）", "plugin_factory 草稿"


def _common_replacements(spec: Dict[str, Any]) -> Dict[str, str]:
    module_status, class_status = _status_strings(spec)
    class_name = str(spec.get("class_name") or derive_class_name(spec["id"]))
    return {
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
        "@@VULN_TYPE@@": _q(spec.get("vuln_type", "other")),
        "@@CLASS_NAME@@": class_name,
        "@@MODULE_STATUS@@": module_status,
        "@@CLASS_STATUS@@": class_status,
        "@@PLUGIN_SLUG@@": _clean_id(spec["id"]),
        "__PLUGIN_SLUG__": _clean_id(spec["id"]),
    }


def _render_template(template: str, spec: Dict[str, Any], extra: Dict[str, str]) -> str:
    replacements = _common_replacements(spec)
    replacements.update(extra)
    source = template
    for token, value in replacements.items():
        source = source.replace(token, value)
    return source


def _q_tuple(values: Any) -> str:
    items = [str(item) for item in (values or [])]
    if not items:
        items = [""]
    if len(items) == 1:
        return "(" + _q(items[0]) + ",)"
    return "(\n" + "".join(f"    {_q(item)},\n" for item in items) + ")"


def render_authz_plugin(spec: Dict[str, Any]) -> str:
    """渲染「数据权限越权（低权账号差分）」类别的确定性插件草稿。"""
    probe = spec["probe"]
    return _render_template(
        _AUTHZ_PLUGIN_TEMPLATE,
        spec,
        {
            "@@TARGET_USER_ID@@": str(int(probe.get("target_user_id", 1))),
            "@@ENDPOINT_TEMPLATE@@": _q(probe.get("endpoint_template", "/system/user/authRole/{userId}")),
            "@@LIST_PATH@@": _q(probe.get("visible_list_path", "/system/user/list")),
            "@@FORM_MARKER@@": _q(probe.get("form_marker", 'id="form-user-add"')),
            "@@DENIED_MARKER@@": _q(probe.get("denied_marker", "没有权限访问用户数据")),
        },
    )


def render_path_traversal_plugin(spec: Dict[str, Any]) -> str:
    """渲染「路径穿越/任意文件读取」类别的确定性插件草稿。"""
    probe = spec["probe"]
    return _render_template(
        _PATH_TRAVERSAL_PLUGIN_TEMPLATE,
        spec,
        {
            "@@ENDPOINT@@": _q(probe.get("endpoint", "/common/download/resource")),
            "@@PARAM_NAME@@": _q(probe.get("param_name", "resource")),
            "@@PAYLOAD@@": _q(probe["payload"]),
            "@@MARKER@@": _q(probe["marker"]),
        },
    )


def render_error_sqli_plugin(spec: Dict[str, Any]) -> str:
    """渲染「只读列表报错型 SQL 注入」类别的确定性插件草稿。"""
    probe = spec["probe"]
    return _render_template(
        _ERROR_SQLI_PLUGIN_TEMPLATE,
        spec,
        {
            "@@ENDPOINT@@": _q(probe.get("endpoint", "/system/role/list")),
            "@@PARAM_NAME@@": _q(probe.get("param_name", "params[dataScope]")),
            "@@PAYLOAD@@": _q(probe["payload"]),
            "@@ERROR_MARKERS@@": _q_tuple(probe.get("error_markers") or ["XPATH syntax error"]),
        },
    )


def render_template_injection_plugin(spec: Dict[str, Any]) -> str:
    """渲染「视图名/模板表达式注入（SSTI 风险面）」类别的确定性插件草稿。"""
    probe = spec["probe"]
    return _render_template(
        _TEMPLATE_INJECTION_PLUGIN_TEMPLATE,
        spec,
        {
            "@@ENDPOINT@@": _q(probe.get("endpoint", "/monitor/cache/getNames")),
            "@@PARAM_NAME@@": _q(probe.get("param_name", "fragment")),
            "@@BASELINE_VALUE@@": _q(probe.get("baseline_value", "fragment-cache-names")),
            "@@INVALID_VALUE@@": _q(probe.get("invalid_value", "factory-invalid-fragment")),
            "@@PAYLOAD@@": _q(probe["payload"]),
            "@@ERROR_MARKERS@@": _q_tuple(probe.get("error_markers") or ["TemplateProcessingException"]),
        },
    )


TEMPLATE_RENDERERS = {
    "authz_scope_check": render_authz_plugin,
    "path_traversal_read": render_path_traversal_plugin,
    "error_sqli": render_error_sqli_plugin,
    "template_injection": render_template_injection_plugin,
}


def render_plugin(spec: Dict[str, Any]) -> str:
    template = str(spec.get("template", "") or "")
    renderer = TEMPLATE_RENDERERS.get(template)
    if renderer is None:
        raise ValueError(f"不支持的模板类型: {template!r}（支持 {tuple(TEMPLATE_RENDERERS)}）")
    return renderer(spec)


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
"""@@NAME_BARE@@（@@CVE_BARE@@）—— @@MODULE_STATUS@@。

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
    """@@NAME_BARE@@ 检测插件（@@CLASS_STATUS@@）"""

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


_PATH_TRAVERSAL_PLUGIN_TEMPLATE = '''# -*- coding: utf-8 -*-
"""@@NAME_BARE@@（@@CVE_BARE@@）—— @@MODULE_STATUS@@。

判定权在引擎：本插件只返回三态 ScanResult，模板不直接决定最终报告。
只读探测：登录后 GET 下载接口携带路径穿越 payload，仅读取预先约定的本机标记文件。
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


class @@CLASS_NAME@@(PluginBase):
    """@@NAME_BARE@@ 检测插件（@@CLASS_STATUS@@）"""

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

    _ENDPOINT = @@ENDPOINT@@
    _PARAM_NAME = @@PARAM_NAME@@
    _PAYLOAD = @@PAYLOAD@@
    _MARKER = @@MARKER@@

    def verify(self, target, session):
        creds = resolve_surface_account(session)
        if not creds:
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                evidence="缺少探测账号，需 --surface-account user:pass 提供，无法验证路径穿越",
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
            base_url = join_url(target, self._ENDPOINT)
            url = f"{base_url}?{self._PARAM_NAME}={self._PAYLOAD}"
            try:
                resp = isolated.get(url)
                body = resp.text or ""
                status_code = resp.status_code
            except Exception as exc:
                emit(no(f"{self.name}（网络异常）"))
                return ScanResult(
                    kind="info",
                    name=self.name,
                    status=STATUS_UNKNOWN,
                    url=base_url,
                    evidence=f"请求异常: {exc}",
                    unknown_reason=UnknownReason.UNREACHABLE.value,
                )
            if self._MARKER in body:
                emit(ok(f"存在 {self.name}"))
                return ScanResult(
                    kind="vuln",
                    name=self.name,
                    severity=self.severity,
                    status=STATUS_CONFIRMED,
                    url=base_url,
                    evidence=f"探测账号 {low_user} 通过下载接口路径穿越读取到标记文件内容",
                    fix=self.fix,
                    extra={
                        "method": "GET",
                        "path": self._ENDPOINT,
                        "vuln_type": self.vuln_type,
                        "plugin_name": "@@PLUGIN_SLUG@@",
                    },
                )
            if "formLogin" in body or "请先登录" in body:
                return ScanResult(
                    kind="info",
                    name=self.name,
                    status=STATUS_UNKNOWN,
                    url=base_url,
                    evidence="下载接口返回登录页，会话未生效，无法判定",
                    unknown_reason=UnknownReason.AUTH_WALL.value,
                )
            emit(no(f"不存在 {self.name}"))
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_SAFE,
                url=base_url,
                evidence=f"探测账号 {low_user} 路径穿越请求未返回约定标记（HTTP {status_code}）",
                extra={
                    "method": "GET",
                    "path": self._ENDPOINT,
                    "negatives": ["path_traversal_blocked_or_not_reflected"],
                },
            )
'''


_ERROR_SQLI_PLUGIN_TEMPLATE = '''# -*- coding: utf-8 -*-
"""@@NAME_BARE@@（@@CVE_BARE@@）—— @@MODULE_STATUS@@。

判定权在引擎：本插件只返回三态 ScanResult，模板不直接决定最终报告。
只读探测：登录后 POST 只读列表接口，对比基线响应与报错注入响应的差分特征。
"""

from __future__ import annotations

import json

from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN, ScanResult, UnknownReason
from config import settings
from core.http import join_url
from core.login_chain import isolated_auth_session
from core.lowpriv import resolve_surface_account
from lib.colors import no, ok
from lib.output import emit
from plugins.base import PluginBase

ERROR_MARKERS = @@ERROR_MARKERS@@


class @@CLASS_NAME@@(PluginBase):
    """@@NAME_BARE@@ 检测插件（@@CLASS_STATUS@@）"""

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

    _ENDPOINT = @@ENDPOINT@@
    _PARAM_NAME = @@PARAM_NAME@@
    _PAYLOAD = @@PAYLOAD@@

    def verify(self, target, session):
        creds = resolve_surface_account(session)
        if not creds:
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                evidence="缺少探测账号，需 --surface-account user:pass 提供，无法验证注入",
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
                "Accept": "application/json, text/javascript, */*; q=0.01",
                "X-Requested-With": "XMLHttpRequest",
                "Content-Type": "application/x-www-form-urlencoded",
            }
            try:
                control_resp = isolated.post(url, headers=headers, data={self._PARAM_NAME: ""})
                inject_resp = isolated.post(url, headers=headers, data={self._PARAM_NAME: self._PAYLOAD})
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
                    evidence="列表接口返回登录页，会话未生效，无法判定",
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
                    evidence=f"探测账号 {low_user} 的 dataScope 报错注入响应出现 SQL 报错特征，基线响应未出现",
                    fix=self.fix,
                    extra={
                        "method": "POST",
                        "path": self._ENDPOINT,
                        "vuln_type": self.vuln_type,
                        "plugin_name": "@@PLUGIN_SLUG@@",
                    },
                )
            if self._is_normal_list(control_text) and self._is_normal_list(inject_text):
                emit(no(f"不存在 {self.name}"))
                return ScanResult(
                    kind="info",
                    name=self.name,
                    status=STATUS_SAFE,
                    url=url,
                    evidence=f"探测账号 {low_user} 注入请求返回正常列表 JSON，未出现 SQL 报错特征",
                    extra={
                        "method": "POST",
                        "path": self._ENDPOINT,
                        "negatives": ["no_sql_error_marker_in_inject_response"],
                    },
                )
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                url=url,
                evidence=f"注入响应缺少可判定特征（HTTP {inject_resp.status_code}），不予判定",
                unknown_reason=UnknownReason.INSUFFICIENT_EVIDENCE.value,
            )

    @staticmethod
    def _is_normal_list(text):
        try:
            payload = json.loads(text)
        except Exception:
            return False
        if not isinstance(payload, dict):
            return False
        return payload.get("code") in (0, 200) and ("rows" in payload or "total" in payload)
'''


_TEMPLATE_INJECTION_PLUGIN_TEMPLATE = '''# -*- coding: utf-8 -*-
"""@@NAME_BARE@@（@@CVE_BARE@@）—— @@MODULE_STATUS@@。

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

ERROR_MARKERS = @@ERROR_MARKERS@@


class @@CLASS_NAME@@(PluginBase):
    """@@NAME_BARE@@ 检测插件（@@CLASS_STATUS@@）"""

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

    _ENDPOINT = @@ENDPOINT@@
    _PARAM_NAME = @@PARAM_NAME@@
    _BASELINE_VALUE = @@BASELINE_VALUE@@
    _INVALID_VALUE = @@INVALID_VALUE@@
    _PAYLOAD = @@PAYLOAD@@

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
                        "plugin_name": "@@PLUGIN_SLUG@@",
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
                        "plugin_name": "@@PLUGIN_SLUG@@",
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
