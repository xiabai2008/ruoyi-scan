#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v2.7 workflow E2E：真实本地靶场 + 本地回环接收器，为 3 项能力取证。

覆盖能力（均只访问 127.0.0.1，不打外部地址）：
  1. 差异对比 / 基线保存（--save-baseline / --diff / --diff-only）
  2. 整改复测（--remediation：baseline(vuln) -> retest(safe)）
  3. 扫描完成通知集成（--notify：webhook/钉钉/企业微信/飞书 HTTP + 本地 SMTP STARTTLS）

流程：
  - 启动 lab/server.py（LAB_MODE=vuln）与本地通知接收器
  - 扫描 #1：--save-baseline + --notify（5 渠道）→ 断言投递内容
  - 同一端口重启靶场为 LAB_MODE=safe
  - 扫描 #2：--diff baseline.json --remediation baseline.json
  - 独立 --diff-only 复核；断言 diff/remediation 产物与计数

用法：
  python scripts/check_workflow_e2e.py --out-dir reports/v27_workflow_e2e
"""

from __future__ import annotations

import argparse
import base64
import email
import email.policy
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Tuple

REPO = Path(__file__).resolve().parent.parent
SMTP_USER = "ci-notify@example.test"
SMTP_PASS = "ci-test-only"
SMTP_FROM = "ci-scan@example.test"
SMTP_TO = "security@example.test"


def _log(msg: str) -> None:
    print(msg, flush=True)


def _pick_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    sock.close()
    return port


def _wait_port(host: str, port: int, timeout: float = 30.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1.0):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def _wait_port_closed(host: str, port: int, timeout: float = 15.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.3):
                time.sleep(0.2)
        except OSError:
            return True
    return False


class NotificationReceiver:
    """本地回环 HTTP 接收器：记录 webhook / 钉钉 / 企业微信 / 飞书投递。"""

    def __init__(self) -> None:
        self.records: Dict[str, List[Dict[str, Any]]] = {}
        self._lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send(self, code: int, body: Dict[str, Any]) -> None:
                raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    payload = json.loads(raw.decode("utf-8")) if raw else {}
                except ValueError:
                    payload = {"raw": raw.decode("utf-8", errors="replace")}
                path = self.path.split("?", 1)[0]
                with outer._lock:
                    outer.records.setdefault(path, []).append(payload)
                if path == "/webhook":
                    self._send(200, {"ok": True})
                elif path in ("/dingtalk", "/wechat"):
                    self._send(200, {"errcode": 0, "errmsg": "ok"})
                elif path == "/feishu":
                    self._send(200, {"StatusCode": 0, "code": 0, "msg": "ok"})
                else:
                    self._send(404, {"error": "unknown channel"})

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._httpd.daemon_threads = True
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def port(self) -> int:
        return int(self._httpd.server_address[1])

    def start(self) -> "NotificationReceiver":
        self._thread.start()
        return self

    def stop(self) -> None:
        try:
            self._httpd.shutdown()
            self._httpd.server_close()
        except Exception:  # noqa: BLE001
            pass
        self._thread.join(timeout=2)


def _find_openssl() -> str:
    found = shutil.which("openssl")
    if found:
        return found
    for candidate in (
        r"C:\Program Files\Git\usr\bin\openssl.exe",
        r"C:\Program Files\Git\mingw64\bin\openssl.exe",
    ):
        if os.path.isfile(candidate):
            return candidate
    return ""


class LocalSMTPServer:
    """本地回环 SMTP（STARTTLS + AUTH PLAIN/LOGIN），验证真实邮件投递。"""

    def __init__(self, work_dir: Path) -> None:
        self.messages: List[bytes] = []
        self.auth_users: List[str] = []
        self._lock = threading.Lock()
        openssl = _find_openssl()
        if not openssl:
            raise RuntimeError("本地 SMTP E2E 需要 openssl 生成临时自签名证书（CI ubuntu 自带）")
        cert_path = work_dir / "smtp_cert.pem"
        key_path = work_dir / "smtp_key.pem"
        proc = subprocess.run(
            [
                openssl,
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                str(key_path),
                "-out",
                str(cert_path),
                "-days",
                "1",
                "-nodes",
                "-subj",
                "/CN=127.0.0.1",
            ],
            capture_output=True,
            timeout=60,
        )
        if proc.returncode != 0 or not cert_path.is_file() or not key_path.is_file():
            stderr = proc.stderr.decode("utf-8", errors="replace")[-400:]
            raise RuntimeError("openssl 生成临时证书失败：%s" % stderr)
        self._ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ssl_ctx.load_cert_chain(str(cert_path), str(key_path))
        import socketserver

        outer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:  # noqa: C901 - 轻量 SMTP 会话状态机
                conn = self.request
                buf = b""

                def read_raw_line() -> bytes:
                    nonlocal buf
                    while b"\r\n" not in buf:
                        chunk = conn.recv(4096)
                        if not chunk:
                            return b""
                        buf += chunk
                    line, buf = buf.split(b"\r\n", 1)
                    return line

                def send(line: str) -> None:
                    conn.sendall((line + "\r\n").encode("utf-8"))

                def read_line() -> str:
                    return read_raw_line().decode("utf-8", errors="replace")

                send("220 localhost ESMTP ready")
                tls_active = False
                auth_login_step = ""
                auth_user = ""
                rcpt_to: List[str] = []
                try:
                    while True:
                        line = read_line()
                        if not line:
                            break
                        upper = line.upper()
                        if auth_login_step == "user":
                            auth_user = base64.b64decode(line.strip() or "=").decode("utf-8", errors="replace")
                            send("334 UGFzc3dvcmQ6")
                            auth_login_step = "pass"
                            continue
                        if auth_login_step == "pass":
                            auth_login_step = ""
                            with outer._lock:
                                outer.auth_users.append(auth_user)
                            send("235 2.7.0 Authentication successful")
                            continue
                        if upper.startswith("EHLO"):
                            if tls_active:
                                send("250-localhost")
                                send("250-AUTH PLAIN LOGIN")
                                send("250 OK")
                            else:
                                send("250-localhost")
                                send("250-STARTTLS")
                                send("250-AUTH PLAIN LOGIN")
                                send("250 OK")
                        elif upper.startswith("HELO") or upper.startswith("NOOP") or upper.startswith("RSET"):
                            send("250 OK")
                        elif upper.startswith("STARTTLS"):
                            send("220 2.0.0 Ready to start TLS")
                            conn = outer._ssl_ctx.wrap_socket(conn, server_side=True)
                            tls_active = True
                            buf = b""
                        elif upper.startswith("AUTH LOGIN"):
                            send("334 VXNlcm5hbWU6")
                            auth_login_step = "user"
                        elif upper.startswith("AUTH PLAIN"):
                            parts = line.split(None, 2)
                            token = parts[2] if len(parts) > 2 else ""
                            if not token:
                                send("334 ")
                                token = read_line().strip()
                            try:
                                decoded = base64.b64decode(token).decode("utf-8", errors="replace")
                                fields = decoded.split("\x00")
                                auth_user = fields[-2] if len(fields) >= 2 else decoded
                            except Exception:  # noqa: BLE001
                                auth_user = ""
                            with outer._lock:
                                outer.auth_users.append(auth_user)
                            send("235 2.7.0 Authentication successful")
                        elif upper.startswith("MAIL FROM"):
                            rcpt_to = []
                            send("250 OK")
                        elif upper.startswith("RCPT TO"):
                            rcpt_to.append(line.split(":", 1)[1].strip() if ":" in line else line)
                            send("250 OK")
                        elif upper.startswith("DATA"):
                            send("354 End data with <CR><LF>.<CR><LF>")
                            raw_lines: List[bytes] = []
                            while True:
                                raw_line = read_raw_line()
                                if raw_line == b".":
                                    break
                                raw_lines.append(raw_line)
                            raw_bytes = b"\r\n".join(raw_lines)
                            with outer._lock:
                                outer.messages.append(raw_bytes)
                            send("250 OK queued")
                        elif upper.startswith("QUIT"):
                            send("221 Bye")
                            break
                        else:
                            send("250 OK")
                except Exception:  # noqa: BLE001 - 客户端断开/证书握手失败不应拖垮线程
                    pass
                finally:
                    try:
                        conn.close()
                    except OSError:
                        pass

        self._server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def port(self) -> int:
        return int(self._server.server_address[1])

    def start(self) -> "LocalSMTPServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        try:
            self._server.shutdown()
            self._server.server_close()
        except Exception:  # noqa: BLE001
            pass
        self._thread.join(timeout=2)


def _start_lab(port: int, mode: str, log_path: Path) -> subprocess.Popen:
    env = os.environ.copy()
    env.update(
        {
            "LAB_PORT": str(port),
            "LAB_MODE": mode,
            "LAB_HOST": "127.0.0.1",
            "PYTHONUTF8": "1",
            "PYTHONIOENCODING": "utf-8",
        }
    )
    logf = open(log_path, "wb")
    proc = subprocess.Popen(
        [sys.executable, str(REPO / "lab" / "server.py")],
        cwd=str(REPO),
        env=env,
        stdout=logf,
        stderr=subprocess.STDOUT,
    )
    proc._workflow_log_handle = logf  # type: ignore[attr-defined]
    if not _wait_port("127.0.0.1", port, timeout=30.0):
        _stop_lab(proc)
        raise RuntimeError("靶场 %s 在端口 %d 未就绪（日志 %s）" % (mode, port, log_path))
    return proc


def _stop_lab(proc: subprocess.Popen) -> None:
    try:
        proc.terminate()
    except Exception:  # noqa: BLE001
        pass
    try:
        proc.wait(timeout=10)
    except Exception:  # noqa: BLE001
        try:
            proc.kill()
        except Exception:  # noqa: BLE001
            pass
    handle = getattr(proc, "_workflow_log_handle", None)
    if handle is not None:
        try:
            handle.close()
        except Exception:  # noqa: BLE001
            pass


def _run_scan(args: List[str], env_extra: Dict[str, str], log_path: Path, timeout: int = 240) -> Tuple[int, str]:
    env = os.environ.copy()
    env.update(env_extra)
    env.update(
        {
            "PYTHONUTF8": "1",
            "PYTHONIOENCODING": "utf-8",
            "NO_PROXY": "127.0.0.1,localhost",
            "no_proxy": "127.0.0.1,localhost",
            "RUOYI_SCAN_NO_PAUSE": "1",
        }
    )
    cmd = [sys.executable, str(REPO / "main.py"), *args]
    _log("[*] 运行：" + " ".join(cmd[1:]))
    with open(log_path, "wb") as logf:
        proc = subprocess.run(
            cmd,
            cwd=str(REPO),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=logf,
            stderr=subprocess.STDOUT,
            timeout=timeout,
        )
    text = log_path.read_text(encoding="utf-8", errors="replace")
    return proc.returncode, text


def _confirmed_names(report_path: Path) -> List[str]:
    data = json.loads(report_path.read_text(encoding="utf-8"))
    return sorted(
        str(item.get("name", ""))
        for item in data.get("results", [])
        if isinstance(item, dict) and item.get("status") == "CONFIRMED"
    )


def _decode_email_text(raw: bytes) -> str:
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    parts: List[str] = []
    for part in msg.walk():
        if part.get_content_maintype() != "text":
            continue
        try:
            payload = part.get_payload(decode=True)
        except Exception:  # noqa: BLE001
            payload = None
        if payload:
            charset = part.get_content_charset() or "utf-8"
            parts.append(payload.decode(charset, errors="replace"))
    return "\n".join(parts)


def _assert_notifications(
    receiver: NotificationReceiver, smtp: LocalSMTPServer, confirm_names: List[str], target: str
) -> Dict[str, Any]:
    expected = {
        "/webhook": ("webhook", "text"),
        "/dingtalk": ("dingtalk", "markdown"),
        "/wechat": ("wechat", "markdown"),
        "/feishu": ("feishu", "text"),
    }
    summary: Dict[str, Any] = {}
    for path, (label, key) in expected.items():
        posts = receiver.records.get(path) or []
        if len(posts) != 1:
            raise AssertionError("%s 通知应收到 1 次投递，实际 %d" % (label, len(posts)))
        payload = posts[0]
        text = json.dumps(payload, ensure_ascii=False)
        if target not in text:
            raise AssertionError("%s 通知正文缺少目标 %s" % (label, target))
        if path == "/webhook":
            data = payload.get("data") or {}
            if int(data.get("vuln_count", -1)) != len(confirm_names):
                raise AssertionError(
                    "webhook vuln_count=%s 与报告 CONFIRMED=%d 不一致" % (data.get("vuln_count"), len(confirm_names))
                )
            if not str(payload.get("text", "")).strip():
                raise AssertionError("webhook 缺少 text 字段")
            if not str(payload.get("markdown", "")).strip():
                raise AssertionError("webhook 缺少 markdown 字段")
        elif path == "/dingtalk":
            if payload.get("msgtype") != "markdown" or not str((payload.get("markdown") or {}).get("text", "")).strip():
                raise AssertionError("钉钉通知 payload 结构不符")
        elif path == "/wechat":
            if (
                payload.get("msgtype") != "markdown"
                or not str((payload.get("markdown") or {}).get("content", "")).strip()
            ):
                raise AssertionError("企业微信通知 payload 结构不符")
        elif path == "/feishu":
            if payload.get("msg_type") != "text" or not str((payload.get("content") or {}).get("text", "")).strip():
                raise AssertionError("飞书通知 payload 结构不符")
        summary[label] = {"delivered": True, "keys": sorted(payload.keys())}
    if not smtp.messages:
        raise AssertionError("本地 SMTP 未收到邮件通知")
    raw = smtp.messages[-1]
    decoded = _decode_email_text(raw)
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    subject = str(msg.get("Subject") or "")
    to_addr = str(msg.get("To") or "")
    if SMTP_TO not in to_addr:
        raise AssertionError("邮件 To=%r 缺少收件人 %s" % (to_addr, SMTP_TO))
    if target not in decoded or "RuoYi" not in decoded:
        raise AssertionError("邮件正文缺少目标/标题信息")
    if not smtp.auth_users or smtp.auth_users[-1] != SMTP_USER:
        raise AssertionError("SMTP AUTH 用户名不符：%r" % (smtp.auth_users,))
    summary["email"] = {
        "delivered": True,
        "auth_user": smtp.auth_users[-1],
        "subject_has_target": target in subject,
        "to": SMTP_TO,
    }
    return summary


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="v2.7 workflow E2E（diff / remediation / notify）")
    parser.add_argument("--out-dir", default=str(REPO / "reports" / "v27_workflow_e2e"), help="证据输出目录")
    args = parser.parse_args(argv)
    out_dir = Path(args.out_dir)
    if not out_dir.is_absolute():
        out_dir = REPO / out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    lab_port = _pick_port()
    target = "http://127.0.0.1:%d/" % lab_port
    baseline_dir = out_dir / "baseline"
    retest_dir = out_dir / "retest"
    diff_only_dir = out_dir / "diff_only"
    diff_only_dir.mkdir(parents=True, exist_ok=True)
    _log("[*] 输出目录：%s；靶场 %s" % (out_dir, target))

    receiver = NotificationReceiver().start()
    tls_dir = Path(tempfile.mkdtemp(prefix="workflow_smtp_"))
    smtp = LocalSMTPServer(tls_dir).start()
    lab_proc: subprocess.Popen | None = None
    try:
        # ── 阶段 1：vuln 靶场 → 基线 + 5 渠道通知 ──
        lab_proc = _start_lab(lab_port, "vuln", out_dir / "lab_vuln.log")
        notify_url = "http://127.0.0.1:%d" % receiver.port
        scan1_env = {
            "RUOYI_SCAN_ALLOW_PRIVATE_WEBHOOKS": "1",
            "SMTP_HOST": "127.0.0.1",
            "SMTP_PORT": str(smtp.port),
            "SMTP_USER": SMTP_USER,
            "SMTP_PASS": SMTP_PASS,
            "SMTP_FROM": SMTP_FROM,
        }
        scan1_args = [
            "-p",
            target,
            "--report",
            str(baseline_dir),
            "--save-baseline",
            "--notify",
            "webhook=%s/webhook" % notify_url,
            "--notify",
            "dingtalk=%s/dingtalk" % notify_url,
            "--notify",
            "wechat=%s/wechat" % notify_url,
            "--notify",
            "feishu=%s/feishu" % notify_url,
            "--notify",
            "email=%s" % SMTP_TO,
        ]
        code, text = _run_scan(scan1_args, scan1_env, out_dir / "scan_baseline.log")
        if code != 0:
            raise AssertionError("基线扫描失败（exit=%s），日志尾部：\n%s" % (code, text[-1500:]))
        baseline_report = baseline_dir / "report.json"
        baseline_file = baseline_dir / "baseline.json"
        if not baseline_report.is_file() or not baseline_file.is_file():
            raise AssertionError("基线扫描未生成 report.json / baseline.json")
        confirm_names = _confirmed_names(baseline_report)
        if not confirm_names:
            raise AssertionError("vuln 靶场基线扫描 CONFIRMED 为 0，无法验证 diff/remediation")
        if _confirmed_names(baseline_file) != confirm_names:
            raise AssertionError("baseline.json 与 report.json 的 CONFIRMED 不一致")
        notif_summary = _assert_notifications(receiver, smtp, confirm_names, target)
        _log(
            "[OK] 通知：5 渠道真实投递（webhook/钉钉/企业微信/飞书 HTTP + 本地 SMTP STARTTLS %s）" % smtp.auth_users[-1]
        )
        _log("[OK] 基线：CONFIRMED=%d，baseline.json 已保存" % len(confirm_names))

        # ── 阶段 2：同端口切 safe 靶场 → --diff + --remediation ──
        _stop_lab(lab_proc)
        lab_proc = None
        if not _wait_port_closed("127.0.0.1", lab_port, timeout=15.0):
            raise RuntimeError("靶场端口 %d 关闭超时" % lab_port)
        lab_proc = _start_lab(lab_port, "safe", out_dir / "lab_safe.log")
        scan2_args = [
            "-p",
            target,
            "--report",
            str(retest_dir),
            "--diff",
            str(baseline_file),
            "--remediation",
            str(baseline_file),
        ]
        code2, text2 = _run_scan(scan2_args, {}, out_dir / "scan_retest.log")
        if code2 != 0:
            raise AssertionError("复测扫描失败（exit=%s），日志尾部：\n%s" % (code2, text2[-1500:]))
        retest_report = retest_dir / "report.json"
        if not retest_report.is_file():
            raise AssertionError("复测扫描未生成 report.json")
        retest_names = _confirmed_names(retest_report)

        diff_json = retest_dir / "diff" / "diff_report.json"
        diff_html = retest_dir / "diff" / "diff_report.html"
        if not diff_json.is_file() or not diff_html.is_file():
            raise AssertionError("--diff 未生成 diff_report.json / diff_report.html")
        diff_data = json.loads(diff_json.read_text(encoding="utf-8"))
        diff_summary = diff_data.get("summary") or {}
        if int(diff_summary.get("fixed", -1)) != len(confirm_names):
            raise AssertionError(
                "diff.fixed=%s，期望基线 CONFIRMED=%d" % (diff_summary.get("fixed"), len(confirm_names))
            )
        if int(diff_summary.get("new", -1)) != len(retest_names):
            raise AssertionError("diff.new=%s，期望复测 CONFIRMED=%d" % (diff_summary.get("new"), len(retest_names)))
        if int(diff_summary.get("persisted", -1)) != 0:
            raise AssertionError("safe 复测不应再有 persisted 漏洞：%s" % diff_summary.get("persisted"))
        diff_html_text = diff_html.read_text(encoding="utf-8", errors="replace")
        if "已修复" not in diff_html_text or "差异报告" not in diff_html_text:
            raise AssertionError("diff.html 内容不完整")
        fixed_names = sorted(
            str(item.get("name", "")) for item in diff_data.get("fixed_vulns", []) if isinstance(item, dict)
        )
        if fixed_names != confirm_names:
            raise AssertionError("diff.fixed_vulns 与基线 CONFIRMED 名称集合不一致")
        _log(
            "[OK] 差异对比：fixed=%d new=%d persisted=%d changed=%d（diff_report.json + diff_report.html）"
            % (
                diff_summary.get("fixed", 0),
                diff_summary.get("new", 0),
                diff_summary.get("persisted", 0),
                diff_summary.get("changed", 0),
            )
        )

        rem_json = retest_dir / "remediation.json"
        rem_docx = retest_dir / "remediation.docx"
        if not rem_json.is_file():
            raise AssertionError("--remediation 未生成 remediation.json")
        rem = json.loads(rem_json.read_text(encoding="utf-8"))
        rem_summary = rem.get("summary") or {}
        if int(rem_summary.get("closed", -1)) != len(confirm_names):
            raise AssertionError("remediation.closed=%s，期望 %d" % (rem_summary.get("closed"), len(confirm_names)))
        if int(rem_summary.get("open", -1)) != 0 or int(rem_summary.get("new", -1)) != len(retest_names):
            raise AssertionError("remediation open/new 不符合预期：%s" % rem_summary)
        if float(rem_summary.get("remediation_rate", -1)) != 100.0:
            raise AssertionError("remediation_rate=%s，期望 100.0" % rem_summary.get("remediation_rate"))
        if "整改完成" not in str(rem_summary.get("conclusion", "")):
            raise AssertionError("整改结论异常：%s" % rem_summary.get("conclusion"))
        if not rem_docx.is_file() or rem_docx.stat().st_size <= 0:
            raise AssertionError("--remediation 未生成 remediation.docx")
        _log(
            "[OK] 整改复测：closed=%d open=%d new=%d 整改率=%.1f%% 结论=%s（remediation.json + remediation.docx）"
            % (
                rem_summary.get("closed", 0),
                rem_summary.get("open", 0),
                rem_summary.get("new", 0),
                float(rem_summary.get("remediation_rate", 0.0)),
                rem_summary.get("conclusion", ""),
            )
        )

        # ── 阶段 3：--diff-only 独立复核 ──
        copied_report = diff_only_dir / "report.json"
        shutil.copyfile(retest_report, copied_report)
        code3, text3 = _run_scan(
            ["--diff-only", str(baseline_file), str(copied_report)], {}, out_dir / "diff_only.log", timeout=120
        )
        if code3 != 0:
            raise AssertionError("--diff-only 失败（exit=%s）" % code3)
        expected_line = "已修复: %d 个" % len(confirm_names)
        if expected_line not in text3:
            raise AssertionError("--diff-only 输出缺少「%s」：\n%s" % (expected_line, text3[-1000:]))
        diff_only_json = diff_only_dir / "diff" / "diff_report.json"
        if not diff_only_json.is_file():
            raise AssertionError("--diff-only 未生成 diff_report.json")
        if int((json.loads(diff_only_json.read_text(encoding="utf-8")).get("summary") or {}).get("fixed", -1)) != len(
            confirm_names
        ):
            raise AssertionError("--diff-only fixed 计数不一致")
        _log("[OK] --diff-only：%s，产出 diff_report.json + diff_report.html" % expected_line)

        summary = {
            "ok": True,
            "target": target,
            "baseline_confirmed": len(confirm_names),
            "retest_confirmed": len(retest_names),
            "diff": diff_summary,
            "remediation": rem_summary,
            "notifications": notif_summary,
            "artifacts": {
                "baseline_report": str(baseline_report),
                "baseline_json": str(baseline_file),
                "retest_report": str(retest_report),
                "diff_json": str(diff_json),
                "diff_html": str(diff_html),
                "remediation_json": str(rem_json),
                "remediation_docx": str(rem_docx),
                "diff_only_json": str(diff_only_json),
            },
        }
        (out_dir / "workflow_e2e_summary.json").write_text(
            json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        _log("[+] WORKFLOW_E2E_OK：%s" % (out_dir / "workflow_e2e_summary.json"))
        return 0
    finally:
        if lab_proc is not None:
            _stop_lab(lab_proc)
        smtp.stop()
        receiver.stop()
        shutil.rmtree(tls_dir, ignore_errors=True)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AssertionError as exc:
        print("[!] WORKFLOW_E2E_FAIL: %s" % exc, file=sys.stderr)
        raise SystemExit(1)
