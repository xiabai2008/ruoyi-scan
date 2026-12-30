"""真实目标复核：仅允许回环地址，抓取真实 HTTP 响应并执行草稿插件。

按 spec.template 分派四类探针的真实响应抓取：
  - authz_scope_check（低权账号差分越权页）
  - path_traversal_read（登录后下载接口路径穿越）
  - error_sqli（只读列表 dataScope 报错注入差分）
  - template_injection（模板 fragment 表达式进入视图名解析）

产出的 real_target_verification.json 作为「真实响应抓包」独立证据写入
plugin_factory/truth_evidence/<draft_id>/，区分：
  - 靶场自洽（lab_consistent）：本地签名靶场 vuln/safe 与草稿真值一致；
  - 真实目标已验证（real_target_verified）：真实版本上漏洞态 CONFIRMED、修复态 SAFE。

扫描目标仅允许 127.0.0.1 / localhost / ::1；拒绝任何外部地址。
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from plugin_factory import sandbox

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
DEFAULT_TARGET_USER_ID = 1
FORM_MARKER = 'id="form-user-add"'
DENIED_MARKER = "没有权限访问用户数据"
LOGIN_NAME_TAG_RE = re.compile(r'<input[^>]*name="loginName"[^>]*>', re.IGNORECASE)
LOGIN_NAME_VALUE_RE = re.compile(r'value="([^"]*)"')


def ensure_loopback(target: str) -> str:
    """只允许回环地址（本地靶场）；其它目标直接拒绝。"""
    parts = urlsplit(str(target or ""))
    host = (parts.hostname or "").lower()
    if parts.scheme not in ("http", "https") or host not in LOOPBACK_HOSTS:
        raise ValueError(f"真实复核仅允许本地回环目标，拒绝: {target!r}")
    return str(target).rstrip("/") + "/"


def _resolve_login_name(body: str) -> str:
    tag = LOGIN_NAME_TAG_RE.search(body or "")
    if not tag:
        return ""
    match = LOGIN_NAME_VALUE_RE.search(tag.group(0))
    return (match.group(1) or "").strip() if match else ""


def _snippet(text: str, needle: str = "", context: int = 220) -> str:
    raw = str(text or "")
    if needle and needle in raw:
        idx = raw.index(needle)
        start = max(0, idx - context)
        return raw[start : idx + len(needle) + context]
    return raw[: context * 2]


def _http_evidence(resp: Any, *, needle: str = "", excerpt_len: int = 400) -> Dict[str, Any]:
    body = str(getattr(resp, "text", "") or "")
    headers = getattr(resp, "headers", {}) or {}
    return {
        "http_status": int(getattr(resp, "status_code", 0) or 0),
        "content_type": str(headers.get("Content-Type", "") or ""),
        "body_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
        "body_excerpt": _snippet(body, needle) if needle else body[:excerpt_len],
    }


def _page_evidence(path: str, resp: Any) -> Dict[str, Any]:
    body = str(getattr(resp, "text", "") or "")
    form_found = FORM_MARKER in body
    login_name = _resolve_login_name(body) if form_found else ""
    denied_found = DENIED_MARKER in body
    content_type = str((getattr(resp, "headers", {}) or {}).get("Content-Type", "") or "")
    return {
        "path": path,
        "http_status": int(getattr(resp, "status_code", 0) or 0),
        "content_type": content_type,
        "form_marker_found": form_found,
        "denied_marker_found": denied_found,
        "rendered_login_name": login_name,
        "body_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
        "body_excerpt": _snippet(body, "loginName" if form_found else DENIED_MARKER),
    }


def _new_result(base: str, user: str) -> Dict[str, Any]:
    return {
        "target": base,
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "account": user,
        "direct_status": "UNKNOWN",
        "direct_evidence": "",
        "responses": {},
    }


def _split_account(account: str) -> tuple[str, str, str]:
    user, sep, password = str(account or "").partition(":")
    if not sep or not user or not password:
        raise ValueError("surface_account 必须是 user:pass")
    return user, sep, password


def _capture_authz_scope(
    base: str,
    user: str,
    password: str,
    *,
    timeout: float,
    account: str,
    target_user_id: int,
) -> Dict[str, Any]:
    from core.http import join_url
    from core.login_chain import isolated_auth_session

    result = _new_result(base, user)
    with isolated_auth_session(base, user, password, timeout=timeout, parent=None) as (session, ok_login, reason):
        result["login"] = {
            "ok": bool(ok_login),
            "reason": str(reason),
            "auth_base": str(getattr(session, "auth_base", "") or ""),
            "auth_login_url": str(getattr(session, "auth_login_url", "") or ""),
        }
        if not ok_login:
            result["direct_status"] = "UNKNOWN"
            result["direct_evidence"] = f"低权账号登录失败: {reason}"
            return result
        list_url = join_url(base, "/system/user/list")
        try:
            list_resp = session.post(list_url, data={"pageNum": 1, "pageSize": 100})
        except Exception as exc:  # noqa: BLE001
            result["direct_evidence"] = f"用户列表请求异常: {type(exc).__name__}: {exc}"
            return result
        content_type = str(list_resp.headers.get("Content-Type", "") or "")
        list_body = str(list_resp.text or "")
        visible: List[int] = []
        if "application/json" in content_type.lower():
            try:
                payload = list_resp.json()
                for row in payload.get("rows") or []:
                    uid = str(row.get("userId", ""))
                    if uid.isdigit():
                        visible.append(int(uid))
            except Exception:  # noqa: BLE001
                visible = []
        result["responses"]["user_list"] = {
            "path": "/system/user/list",
            "http_status": int(list_resp.status_code),
            "content_type": content_type,
            "visible_user_ids": visible,
            "body_excerpt": list_body[:400],
        }
        if not visible:
            result["direct_evidence"] = "用户列表不可读或为空，无法建立对照组基线"
            return result
        if target_user_id in visible:
            result["direct_evidence"] = f"目标 userId={target_user_id} 对当前账号可见，无法构成越权对照"
            return result
        control_id = sorted(visible)[0]
        control_path = f"/system/user/authRole/{control_id}"
        target_path = f"/system/user/authRole/{target_user_id}"
        try:
            control_resp = session.get(join_url(base, control_path))
            target_resp = session.get(join_url(base, target_path))
        except Exception as exc:  # noqa: BLE001
            result["direct_evidence"] = f"authRole 请求异常: {type(exc).__name__}: {exc}"
            return result
        control = _page_evidence(control_path, control_resp)
        target_ev = _page_evidence(target_path, target_resp)
        result["responses"]["authrole_control"] = control
        result["responses"]["authrole_target"] = target_ev
        if not control["form_marker_found"] or not control["rendered_login_name"]:
            result["direct_evidence"] = "对照组未渲染角色分配页或未提取到 loginName，链路不可信"
            return result
        if target_ev["denied_marker_found"]:
            result["direct_status"] = "SAFE"
            result["direct_evidence"] = f"低权账号 {user} 访问不可见用户 userId={target_user_id} 被拒：{DENIED_MARKER}"
        elif target_ev["form_marker_found"] and target_ev["rendered_login_name"]:
            result["direct_status"] = "CONFIRMED"
            result["direct_evidence"] = (
                f"低权账号 {user}（可见用户 {sorted(visible)}）越权渲染不可见用户 "
                f"userId={target_user_id} 的角色分配页，泄露登录名 {target_ev['rendered_login_name']}"
            )
        else:
            result["direct_evidence"] = "实验组响应既未拒绝也未渲染目标用户数据，形态不确定"
        return result


def _capture_path_traversal(
    base: str,
    user: str,
    password: str,
    *,
    timeout: float,
    probe: Dict[str, Any],
) -> Dict[str, Any]:
    from core.http import join_url
    from core.login_chain import isolated_auth_session

    result = _new_result(base, user)
    endpoint = str(probe.get("endpoint", "/common/download/resource"))
    param = str(probe.get("param_name", "resource"))
    payload = str(probe.get("payload", ""))
    marker = str(probe.get("marker", ""))
    with isolated_auth_session(base, user, password, timeout=timeout, parent=None) as (session, ok_login, reason):
        result["login"] = {
            "ok": bool(ok_login),
            "reason": str(reason),
            "auth_base": str(getattr(session, "auth_base", "") or ""),
            "auth_login_url": str(getattr(session, "auth_login_url", "") or ""),
        }
        if not ok_login:
            result["direct_evidence"] = f"探测账号登录失败: {reason}"
            return result
        url = join_url(base, endpoint)
        request_url = f"{url}?{param}={payload}"
        try:
            resp = session.get(request_url)
        except Exception as exc:  # noqa: BLE001
            result["direct_evidence"] = f"路径穿越请求异常: {type(exc).__name__}: {exc}"
            return result
        body = str(resp.text or "")
        marker_found = bool(marker) and marker in body
        result["responses"]["download"] = {
            "path": endpoint,
            "request": request_url,
            "marker": marker,
            "marker_found": marker_found,
            **_http_evidence(resp, needle=marker if marker_found else "", excerpt_len=300),
        }
        if marker_found:
            result["direct_status"] = "CONFIRMED"
            result["direct_evidence"] = f"探测账号 {user} 通过下载接口路径穿越读取到约定标记内容"
        elif "formLogin" in body or "请先登录" in body:
            result["direct_evidence"] = "下载接口返回登录页，会话未生效，无法判定"
        else:
            result["direct_status"] = "SAFE"
            result["direct_evidence"] = "路径穿越请求未返回约定标记（路径穿越被拦截或无回显）"
        return result


def _normal_list_json(text: str) -> bool:
    try:
        payload = json.loads(text)
    except Exception:
        return False
    if not isinstance(payload, dict):
        return False
    return payload.get("code") in (0, 200) and ("rows" in payload or "total" in payload)


def _capture_error_sqli(
    base: str,
    user: str,
    password: str,
    *,
    timeout: float,
    probe: Dict[str, Any],
) -> Dict[str, Any]:
    from core.http import join_url
    from core.login_chain import isolated_auth_session

    result = _new_result(base, user)
    endpoint = str(probe.get("endpoint", "/system/role/list"))
    param = str(probe.get("param_name", "params[dataScope]"))
    payload = str(probe.get("payload", ""))
    markers = [str(x) for x in (probe.get("error_markers") or ["XPATH syntax error"])]
    with isolated_auth_session(base, user, password, timeout=timeout, parent=None) as (session, ok_login, reason):
        result["login"] = {
            "ok": bool(ok_login),
            "reason": str(reason),
            "auth_base": str(getattr(session, "auth_base", "") or ""),
            "auth_login_url": str(getattr(session, "auth_login_url", "") or ""),
        }
        if not ok_login:
            result["direct_evidence"] = f"探测账号登录失败: {reason}"
            return result
        url = join_url(base, endpoint)
        headers = {
            "Accept": "application/json, text/javascript, */*; q=0.01",
            "X-Requested-With": "XMLHttpRequest",
            "Content-Type": "application/x-www-form-urlencoded",
        }
        try:
            control_resp = session.post(url, headers=headers, data={param: ""})
            inject_resp = session.post(url, headers=headers, data={param: payload})
        except Exception as exc:  # noqa: BLE001
            result["direct_evidence"] = f"SQL 注入探针请求异常: {type(exc).__name__}: {exc}"
            return result
        control_text = str(control_resp.text or "")
        inject_text = str(inject_resp.text or "")
        result["responses"]["control"] = {
            "path": endpoint,
            "payload": "",
            "markers_found": [m for m in markers if m in control_text],
            **_http_evidence(control_resp, excerpt_len=300),
        }
        result["responses"]["inject"] = {
            "path": endpoint,
            "payload": payload,
            "markers_found": [m for m in markers if m in inject_text],
            **_http_evidence(inject_resp, needle="XPATH syntax error", excerpt_len=400),
        }
        if "formLogin" in control_text or "请先登录" in control_text:
            result["direct_evidence"] = "列表接口返回登录页，会话未生效，无法判定"
            return result
        control_hit = any(m in control_text for m in markers)
        inject_hit = any(m in inject_text for m in markers)
        if inject_hit and not control_hit:
            result["direct_status"] = "CONFIRMED"
            result["direct_evidence"] = "注入请求响应出现 SQL 报错特征，基线响应未出现"
        elif _normal_list_json(control_text) and _normal_list_json(inject_text):
            result["direct_status"] = "SAFE"
            result["direct_evidence"] = "注入请求返回正常列表 JSON，未出现 SQL 报错特征"
        else:
            result["direct_evidence"] = "注入响应缺少可判定特征，形态不确定"
        return result


def _capture_template_injection(
    base: str,
    user: str,
    password: str,
    *,
    timeout: float,
    probe: Dict[str, Any],
) -> Dict[str, Any]:
    from core.http import join_url
    from core.login_chain import isolated_auth_session

    result = _new_result(base, user)
    endpoint = str(probe.get("endpoint", "/monitor/cache/getNames"))
    param = str(probe.get("param_name", "fragment"))
    baseline = str(probe.get("baseline_value", "fragment-cache-names"))
    invalid = str(probe.get("invalid_value", "factory-invalid-fragment"))
    payload = str(probe.get("payload", ""))
    markers = [str(x) for x in (probe.get("error_markers") or ["TemplateProcessingException"])]
    with isolated_auth_session(base, user, password, timeout=timeout, parent=None) as (session, ok_login, reason):
        result["login"] = {
            "ok": bool(ok_login),
            "reason": str(reason),
            "auth_base": str(getattr(session, "auth_base", "") or ""),
            "auth_login_url": str(getattr(session, "auth_login_url", "") or ""),
        }
        if not ok_login:
            result["direct_evidence"] = f"探测账号登录失败: {reason}"
            return result
        url = join_url(base, endpoint)
        headers = {
            "X-Requested-With": "XMLHttpRequest",
            "Content-Type": "application/x-www-form-urlencoded",
        }
        try:
            control_resp = session.post(url, headers=headers, data={param: baseline})
            inject_resp = session.post(url, headers=headers, data={param: payload})
            invalid_resp = session.post(url, headers=headers, data={param: invalid})
        except Exception as exc:  # noqa: BLE001
            result["direct_evidence"] = f"模板片段探针请求异常: {type(exc).__name__}: {exc}"
            return result
        control_text = str(control_resp.text or "")
        inject_text = str(inject_resp.text or "")
        result["responses"]["baseline"] = {
            "path": endpoint,
            "param": baseline,
            **_http_evidence(control_resp, excerpt_len=300),
        }
        result["responses"]["inject"] = {
            "path": endpoint,
            "param": payload,
            "markers_found": [m for m in markers if m in inject_text],
            **_http_evidence(inject_resp, excerpt_len=400),
        }
        result["responses"]["invalid_literal"] = {
            "path": endpoint,
            "param": invalid,
            **_http_evidence(invalid_resp, excerpt_len=200),
        }
        if "formLogin" in control_text or "请先登录" in control_text:
            result["direct_evidence"] = "模板片段接口返回登录页，会话未生效，无法判定"
            return result
        control_hit = any(m in control_text for m in markers)
        inject_hit = any(m in inject_text for m in markers)
        if inject_hit and not control_hit:
            result["direct_status"] = "CONFIRMED"
            result["direct_evidence"] = "表达式 fragment 响应出现模板解析异常特征"
        elif inject_resp.status_code >= 500 and control_resp.status_code < 400 and invalid_resp.status_code < 500:
            result["direct_status"] = "CONFIRMED"
            result["direct_evidence"] = (
                f"表达式 fragment 触发 HTTP {inject_resp.status_code}，"
                "基线 fragment 与普通无效 fragment 均未触发，用户输入进入视图名解析"
            )
        elif inject_resp.status_code == control_resp.status_code and inject_text == control_text and bool(control_text):
            result["direct_status"] = "SAFE"
            result["direct_evidence"] = "表达式 fragment 被忽略，响应与基线 fragment 完全一致"
        else:
            result["direct_evidence"] = "表达式 fragment 响应形态不明确，无法判定"
        return result


def capture_real_target(
    target: str,
    account: str,
    *,
    template: str = "authz_scope_check",
    probe: Optional[Dict[str, Any]] = None,
    timeout: float = 15.0,
    target_user_id: int = DEFAULT_TARGET_USER_ID,
) -> Dict[str, Any]:
    """按模板类型登录真实目标并抓取关键真实响应。"""
    base = ensure_loopback(target)
    user, _sep, password = _split_account(account)
    probe = probe or {}
    if template == "path_traversal_read":
        return _capture_path_traversal(base, user, password, timeout=timeout, probe=probe)
    if template == "error_sqli":
        return _capture_error_sqli(base, user, password, timeout=timeout, probe=probe)
    if template == "template_injection":
        return _capture_template_injection(base, user, password, timeout=timeout, probe=probe)
    return _capture_authz_scope(
        base,
        user,
        password,
        timeout=timeout,
        account=account,
        target_user_id=target_user_id,
    )


def run_draft_plugin(plugin_path: Path, target: str, account: str, *, timeout: float = 90.0) -> Dict[str, Any]:
    """在沙箱子进程中用草稿插件对真实目标执行一次判定。"""
    base = ensure_loopback(target)
    return sandbox.run_plugin(plugin_path, base, timeout=timeout, surface_account=account)


_TEMPLATE_VERIFY_METHODS = {
    "authz_scope_check": "真实 RuoYi 4.8.0（官方源码编译，JDK8 + MySQL8）漏洞版 vs 打入修复提交 f935b278 的修复版",
    "path_traversal_read": "真实 RuoYi v4.5.0（路径穿越漏洞版）vs v4.5.1（官方修复版，checkAllowDownload 拦截 ..）",
    "error_sqli": "真实 RuoYi v4.6.0（params[dataScope] 注入漏洞版）vs v4.8.0（含 clearDataScope 修复）",
    "template_injection": "真实 RuoYi v4.8.2（fragment 拼接视图名）vs 官方 v4.8.3（硬编码 fragment 常量，含修复提交 31928998d2）",
}


def build_real_verification(
    *,
    draft_id: str,
    cve: str,
    plugin_path: Path,
    surface_account: str,
    vulnerable_target: Optional[str] = None,
    vulnerable_version: str = "4.8.0",
    vulnerable_source: str = "RuoYi 官方标签 v4.8.0（GitHub archive）",
    fixed_target: Optional[str] = None,
    fixed_version: str = "4.8.0+fix(f935b278)",
    fixed_source: str = "RuoYi v4.8.0 源码 + 修复提交 f935b2782f4237cdbcc13bdce76703e82c42f4fe",
    template: str = "authz_scope_check",
    probe: Optional[Dict[str, Any]] = None,
    out_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """分别抓取漏洞版/修复版真实响应 + 草稿插件判定，生成独立证据 JSON。"""
    probe = probe or {}
    parts: Dict[str, Any] = {
        "schema": 1,
        "cve": cve,
        "draft_id": draft_id,
        "template": template,
        "plugin_sha256": hashlib.sha256(Path(plugin_path).read_bytes().replace(b"\r\n", b"\n")).hexdigest(),
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "target_scope": "loopback_only",
        "verify_method": _TEMPLATE_VERIFY_METHODS.get(template, _TEMPLATE_VERIFY_METHODS["authz_scope_check"]),
        "evidence_role": "real_response",
        "verified": False,
        "tier": "C_real_bidirectional",
        "limitations": [
            "仅本地回环地址验证（127.0.0.1），未访问任何外部目标",
            "使用本地独立 MySQL 测试库与探测账号；为使自动化登录可复现，登录链使用项目自带验证码 OCR",
            "真实响应抓包仅保存状态码/关键标记/脱敏摘要与 body 哈希，不保存完整会话 Cookie 与账号口令",
        ],
    }
    if template == "authz_scope_check":
        parts["limitations"].append(
            "修复版采用官方修复提交 f935b278 提交点的 SysUserController.java（相对 v4.8.0 还包含版本间加入的 @RequiresPermissions 标注），并给探测角色补授 system:user:edit 以建立对照组；只把补丁单行 checkUserDataScope 打到 4.8.0 时，官方实现会因 PermissionContextHolder 为空把非超管全部拒绝，插件会保守判 UNKNOWN 而非 SAFE"
        )
    if template == "template_injection":
        parts["limitations"].append(
            "探测使用无害算术表达式载荷；v4.8.x 的 Thymeleaf 对视图名表达式有内置防护并抛 TemplateProcessingException（HTTP 500），未修复特征以基线/普通无效 fragment 均不触发该异常为准，不等同于已证明命令执行"
        )
    target_user_id = int(probe.get("target_user_id", DEFAULT_TARGET_USER_ID))
    if vulnerable_target:
        vuln_capture = capture_real_target(
            vulnerable_target,
            surface_account,
            template=template,
            probe=probe,
            target_user_id=target_user_id,
        )
        vuln_plugin = run_draft_plugin(plugin_path, vulnerable_target, surface_account)
        parts["vulnerable"] = {
            "version": vulnerable_version,
            "source": vulnerable_source,
            "target": vuln_capture["target"],
            "expected": "CONFIRMED",
            "http_capture": vuln_capture,
            "plugin_status": str(vuln_plugin.get("status", "ERROR")),
            "plugin_evidence": str(vuln_plugin.get("evidence", "")),
            "plugin_unknown_reason": str(vuln_plugin.get("unknown_reason", "")),
            "plugin_error": str(vuln_plugin.get("error", "")),
            "plugin_blocked_events": vuln_plugin.get("blocked_events") or [],
        }
    if fixed_target:
        fixed_capture = capture_real_target(
            fixed_target,
            surface_account,
            template=template,
            probe=probe,
            target_user_id=target_user_id,
        )
        fixed_plugin = run_draft_plugin(plugin_path, fixed_target, surface_account)
        parts["fixed"] = {
            "version": fixed_version,
            "source": fixed_source,
            "target": fixed_capture["target"],
            "expected": "SAFE",
            "http_capture": fixed_capture,
            "plugin_status": str(fixed_plugin.get("status", "ERROR")),
            "plugin_evidence": str(fixed_plugin.get("evidence", "")),
            "plugin_unknown_reason": str(fixed_plugin.get("unknown_reason", "")),
            "plugin_error": str(fixed_plugin.get("error", "")),
            "plugin_blocked_events": fixed_plugin.get("blocked_events") or [],
        }
    vuln = parts.get("vulnerable") or {}
    fixed = parts.get("fixed") or {}
    verified = bool(
        vuln
        and fixed
        and vuln.get("plugin_status") == "CONFIRMED"
        and vuln.get("http_capture", {}).get("direct_status") == "CONFIRMED"
        and fixed.get("plugin_status") == "SAFE"
        and fixed.get("http_capture", {}).get("direct_status") == "SAFE"
        and not vuln.get("plugin_blocked_events")
        and not fixed.get("plugin_blocked_events")
    )
    parts["verified"] = verified
    parts["verification_level"] = "real_target_verified" if verified else "incomplete"
    if out_path is not None:
        out_path = Path(out_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(parts, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        parts["out_path"] = str(out_path)
    return parts
