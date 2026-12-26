"""真实目标复核：仅允许回环地址，抓取真实 HTTP 响应并执行草稿插件。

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
from typing import Any, Dict, Optional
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


def capture_real_target(
    target: str,
    account: str,
    *,
    timeout: float = 15.0,
    target_user_id: int = DEFAULT_TARGET_USER_ID,
) -> Dict[str, Any]:
    """以低权账号登录真实目标，抓取用户列表与 authRole 页面真实响应。"""
    from core.http import join_url
    from core.login_chain import isolated_auth_session

    base = ensure_loopback(target)
    user, sep, password = str(account or "").partition(":")
    if not sep or not user or not password:
        raise ValueError("surface_account 必须是 user:pass")
    result: Dict[str, Any] = {
        "target": base,
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "account": user,
        "direct_status": "UNKNOWN",
        "direct_evidence": "",
        "responses": {},
    }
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
        visible: list[int] = []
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


def run_draft_plugin(plugin_path: Path, target: str, account: str, *, timeout: float = 90.0) -> Dict[str, Any]:
    """在沙箱子进程中用草稿插件对真实目标执行一次判定。"""
    base = ensure_loopback(target)
    return sandbox.run_plugin(plugin_path, base, timeout=timeout, surface_account=account)


def build_real_verification(
    *,
    draft_id: str,
    cve: str,
    plugin_path: Path,
    surface_account: str,
    vulnerable_target: Optional[str] = None,
    vulnerable_version: str = "4.8.0",
    fixed_target: Optional[str] = None,
    fixed_version: str = "4.8.0+fix(f935b278)",
    out_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """分别抓取漏洞版/修复版真实响应 + 草稿插件判定，生成独立证据 JSON。"""
    parts: Dict[str, Any] = {
        "schema": 1,
        "cve": cve,
        "draft_id": draft_id,
        "plugin_sha256": hashlib.sha256(Path(plugin_path).read_bytes().replace(b"\r\n", b"\n")).hexdigest(),
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "target_scope": "loopback_only",
        "verify_method": "真实 RuoYi 4.8.0（官方源码编译，JDK8 + MySQL8）漏洞版 vs 打入修复提交 f935b278 的修复版",
        "evidence_role": "real_response",
        "verified": False,
        "tier": "C_real_bidirectional",
        "limitations": [
            "仅本地回环地址验证（127.0.0.1），未访问任何外部目标",
            "使用本地独立 MySQL 测试库与扫描探测专用低权账号；为使自动化登录可复现，登录链使用项目自带验证码 OCR",
            "真实响应抓包仅保存状态码/关键标记/脱敏摘要与 body 哈希，不保存完整会话 Cookie 与账号口令",
            "修复版采用官方修复提交 f935b278 提交点的 SysUserController.java（相对 v4.8.0 还包含版本间加入的 @RequiresPermissions 标注），并给探测角色补授 system:user:edit 以建立对照组；只把补丁单行 checkUserDataScope 打到 4.8.0 时，官方实现会因 PermissionContextHolder 为空把非超管全部拒绝，插件会保守判 UNKNOWN 而非 SAFE",
        ],
    }
    if vulnerable_target:
        vuln_capture = capture_real_target(vulnerable_target, surface_account)
        vuln_plugin = run_draft_plugin(plugin_path, vulnerable_target, surface_account)
        parts["vulnerable"] = {
            "version": vulnerable_version,
            "source": "RuoYi 官方标签 v4.8.0（GitHub archive）",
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
        fixed_capture = capture_real_target(fixed_target, surface_account)
        fixed_plugin = run_draft_plugin(plugin_path, fixed_target, surface_account)
        parts["fixed"] = {
            "version": fixed_version,
            "source": "RuoYi v4.8.0 源码 + 修复提交 f935b2782f4237cdbcc13bdce76703e82c42f4fe",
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
