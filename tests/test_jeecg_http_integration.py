"""Jeecg POC 的本地真实 HTTP 集成测试（回环 socket，非 requests_mock）。

覆盖：
  - /sys/api 凭据读取 POC：登录 → token → getUserByName(password) → CONFIRMED
  - 同 POC 修复版：code=510 → SAFE
  - 导出越权 POC：未登录直接返回 xls → CONFIRMED
  - 导出 POC：低权账号登录后返回 xls → CONFIRMED
  - 部门负责人 POC：部门树 → 员工列表 → CONFIRMED

服务器只监听 127.0.0.1，测试护栏允许回环连接。
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from common.models import STATUS_CONFIRMED, STATUS_SAFE
from core.session import SessionManager
from plugins.jeecgboot.airag_app_read import JeecgAiragAppReadPlugin
from plugins.jeecgboot.airag_history_read import JeecgAiragHistoryReadPlugin
from plugins.jeecgboot.airag_prompt_read import JeecgAiragPromptReadPlugin
from plugins.jeecgboot.depart_head_authz import JeecgDepartHeadAuthzPlugin
from plugins.jeecgboot.export_authz import JeecgExportAuthzPlugin
from plugins.jeecgboot.sys_api_authz import JeecgSysApiAuthzPlugin
from plugins.jeecgboot.ugroup_read import JeecgUgroupReadPlugin


class _Handler(BaseHTTPRequestHandler):
    server: "JeecgHTTPServer"

    def log_message(self, fmt, *args):  # 静默
        return

    def _send(self, status: int, body: bytes, ctype="application/json", extra=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, payload, status=200):
        self._send(status, json.dumps(payload, ensure_ascii=False).encode("utf-8"))

    def _path(self):
        parsed = urlparse(self.path)
        path = parsed.path
        for prefix in ("/jeecg-boot", ""):
            if prefix and path.startswith(prefix):
                path = path[len(prefix) :]
                break
        return path, parse_qs(parsed.query)

    def do_POST(self):
        path, _ = self._path()
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        if path == "/sys/login":
            self._json({"success": True, "code": 200, "result": {"token": "real-http-token"}})
            return
        self._json({"success": False, "code": 404, "message": "not found"}, 404)

    def do_GET(self):
        mode = self.server.mode
        path, query = self._path()
        token = self.headers.get("X-Access-Token")

        # 导出：未登录/低权账号
        if path in ("/sys/user/exportXls", "/sys/comment/exportXls"):
            if mode == "export_unauth":
                self._send(
                    200,
                    b"PK\x03\x04fake-xls",
                    "application/vnd.ms-excel",
                    {"Content-Disposition": 'attachment; filename="users.xls"'},
                )
                return
            if mode == "export_lowpriv":
                if token != "real-http-token":
                    self._json({"code": 401, "message": "请登录"}, 401)
                    return
                self._send(
                    200,
                    b"PK\x03\x04fake-xls",
                    "application/vnd.ms-excel",
                    {"Content-Disposition": 'attachment; filename="users.xls"'},
                )
                return
            self._json({"code": 403, "message": "没有权限"}, 403)
            return

        # 加密密钥：仅 sysapi_vuln 模式返回
        if path == "/sys/getEncryptedString":
            if mode == "sysapi_vuln":
                self._json(
                    {"success": True, "code": 200, "result": {"key": "0123456789abcdef", "iv": "abcdef0123456789"}}
                )
            else:
                self._json({"code": 401, "message": "请登录"}, 401)
            return

        # sys/api 家族
        if path.startswith("/sys/api/"):
            if mode == "fixed":
                self._json({"success": False, "code": 510, "message": "没有权限"})
                return
            if token != "real-http-token":
                self._json({"code": 401, "message": "请登录"}, 401)
                return
            if path == "/sys/api/getUserByName":
                self._json(
                    {
                        "success": True,
                        "code": 200,
                        "result": {"id": "1", "username": "admin", "password": "U2FsdGVk-real-http"},
                    }
                )
                return
            if path == "/sys/api/queryAllUser":
                self._json(
                    {
                        "success": True,
                        "code": 200,
                        "result": {"records": [{"id": "1", "username": "admin", "email": "a@example.com"}]},
                    }
                )
                return
            if path == "/sys/api/getRolesByUserId":
                self._json({"success": True, "code": 200, "result": ["admin", "dev"]})
                return
            self._json({"success": True, "code": 200, "result": {}})
            return

        # AI RAG 只读家族（app/prompt/history）
        if path.startswith("/airag/"):
            if mode == "fixed":
                self._json({"success": False, "code": 510, "message": "没有权限"})
                return
            if token != "real-http-token":
                self._json({"code": 401, "message": "请登录"}, 401)
                return
            if path == "/airag/app/listDict":
                self._json({"success": True, "code": 200, "result": [{"id": "55", "name": "客服助手"}]})
                return
            if path == "/airag/app/queryById":
                self._json(
                    {
                        "success": True,
                        "code": 200,
                        "result": {
                            "id": "55",
                            "name": "客服助手",
                            "prompt": "system prompt secret",
                            "modelId": "gpt-4o",
                            "shareToken": "share-token-secret",
                        },
                    }
                )
                return
            if path == "/airag/prompts/list":
                self._json({"success": True, "code": 200, "result": {"records": [{"id": "7"}]}})
                return
            if path == "/airag/prompts/queryById":
                self._json(
                    {
                        "success": True,
                        "code": 200,
                        "result": {"id": "7", "content": "prompt text secret", "modelParam": {"temperature": 0.2}},
                    }
                )
                return
            if path in ("/airag/video/listByUser", "/airag/voice/listByUser"):
                self._json(
                    {
                        "success": True,
                        "code": 200,
                        "result": [
                            {"id": "1", "prompt": "generation prompt secret", "audioUrl": "https://cdn/secret.mp3"}
                        ],
                    }
                )
                return
            self._json({"success": True, "code": 200, "result": {}})
            return

        # 用户组定义
        if path.startswith("/sys/ugroup/"):
            if token != "real-http-token":
                self._json({"code": 401, "message": "请登录"}, 401)
                return
            if path == "/sys/ugroup/list":
                self._json({"success": True, "code": 200, "result": {"records": [{"id": "5"}]}})
                return
            self._json(
                {
                    "success": True,
                    "code": 200,
                    "result": {"id": "5", "groupName": "用户组秘密", "description": "group secret"},
                }
            )
            return

        # 部门树 / 用户列表 / 部门负责人
        if path == "/sys/sysDepart/queryTreeList":
            self._json({"success": True, "code": 200, "result": [{"id": "100", "children": []}]})
            return
        if path == "/sys/user/list":
            self._json({"success": True, "code": 200, "result": {"records": [{"id": "9"}]}})
            return
        if path == "/sys/sysDepart/getDepartmentHead":
            if token != "real-http-token":
                self._json({"code": 401, "message": "请登录"}, 401)
                return
            self._json(
                {
                    "success": True,
                    "code": 200,
                    "result": {
                        "records": [
                            {"id": "1", "realname": "张三", "telephone": "13800000000"},
                            {"id": "2", "realname": "李四", "phone": "13900000000"},
                        ]
                    },
                }
            )
            return

        self._json({"success": False, "code": 404, "message": "not found"}, 404)


class JeecgHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, mode: str):
        super().__init__(("127.0.0.1", 0), _Handler)
        self.mode = mode
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}/"

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self.shutdown()
        self.server_close()
        self._thread.join(timeout=5)


def _run(plugin, base_url, account=None):
    session = SessionManager(timeout=3)
    if account:
        session.surface_account = account
    try:
        return plugin.verify(base_url, session)
    finally:
        session.close()


class TestJeecgHTTPIntegration:
    def test_sys_api_password_confirmed(self):
        server = JeecgHTTPServer("sysapi_vuln").start()
        try:
            result = _run(JeecgSysApiAuthzPlugin(), server.base_url, ("low", "lowpass"))
        finally:
            server.stop()
        assert result.status == STATUS_CONFIRMED
        assert "U2FsdGVk-real-http" not in result.evidence
        assert "0123456789abcdef" not in result.evidence

    def test_sys_api_password_without_key_confirmed(self):
        """密钥接口未暴露、但低权账号仍能读 password 字段（真实 HTTP 登录链路）。"""
        server = JeecgHTTPServer("sysapi_password").start()
        try:
            result = _run(JeecgSysApiAuthzPlugin(), server.base_url, ("low", "lowpass"))
        finally:
            server.stop()
        assert result.status == STATUS_CONFIRMED
        assert "U2FsdGVk-real-http" not in result.evidence

    def test_sys_api_fixed_returns_safe(self):
        server = JeecgHTTPServer("fixed").start()
        try:
            result = _run(JeecgSysApiAuthzPlugin(), server.base_url, ("low", "lowpass"))
        finally:
            server.stop()
        assert result.status == STATUS_SAFE

    def test_export_unauth_confirmed(self):
        server = JeecgHTTPServer("export_unauth").start()
        try:
            result = _run(JeecgExportAuthzPlugin(), server.base_url)
        finally:
            server.stop()
        assert result.status == STATUS_CONFIRMED

    def test_export_lowpriv_confirmed(self):
        server = JeecgHTTPServer("export_lowpriv").start()
        try:
            result = _run(JeecgExportAuthzPlugin(), server.base_url, ("low", "lowpass"))
        finally:
            server.stop()
        assert result.status == STATUS_CONFIRMED
        assert result.extra["authenticated"] is True

    def test_depart_head_confirmed(self):
        server = JeecgHTTPServer("org_vuln").start()
        try:
            result = _run(JeecgDepartHeadAuthzPlugin(), server.base_url, ("low", "lowpass"))
        finally:
            server.stop()
        assert result.status == STATUS_CONFIRMED
        assert "13800000000" not in result.evidence
        assert "张*" in result.evidence


class TestJeecgAiragHTTP:
    def test_airag_app_confirmed(self):
        server = JeecgHTTPServer("airag_vuln").start()
        try:
            result = _run(JeecgAiragAppReadPlugin(), server.base_url, ("low", "lowpass"))
        finally:
            server.stop()
        assert result.status == STATUS_CONFIRMED
        assert "system prompt secret" not in result.evidence
        assert "share-token-secret" not in result.evidence

    def test_airag_prompt_confirmed(self):
        server = JeecgHTTPServer("airag_vuln").start()
        try:
            result = _run(JeecgAiragPromptReadPlugin(), server.base_url, ("low", "lowpass"))
        finally:
            server.stop()
        assert result.status == STATUS_CONFIRMED
        assert "prompt text secret" not in result.evidence

    def test_airag_history_confirmed(self):
        server = JeecgHTTPServer("airag_vuln").start()
        try:
            result = _run(JeecgAiragHistoryReadPlugin(), server.base_url, ("low", "lowpass"))
        finally:
            server.stop()
        assert result.status == STATUS_CONFIRMED
        assert "generation prompt secret" not in result.evidence
        assert "secret.mp3" not in result.evidence


class TestJeecgUgroupHTTP:
    def test_ugroup_confirmed(self):
        server = JeecgHTTPServer("airag_vuln").start()
        try:
            result = _run(JeecgUgroupReadPlugin(), server.base_url, ("low", "lowpass"))
        finally:
            server.stop()
        assert result.status == STATUS_CONFIRMED
        assert "用户组秘密" not in result.evidence
        assert "group secret" not in result.evidence


@pytest.fixture
def jeecg_http_server():
    server = JeecgHTTPServer("sysapi_vuln").start()
    try:
        yield server
    finally:
        server.stop()
