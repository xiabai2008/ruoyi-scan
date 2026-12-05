# 通用泄露 / 带外漏洞真实响应复现靶场（v2.1 验证级别升级用）
#
# 设计目标：把 plugins/common 下 5 个高危插件从 L1 升到 L2：
#   - git_leak.py      GET /.git/HEAD 返回真实 git 引用（ref: refs/heads/master）
#   - env_leak.py      GET /.env 返回真实 dotenv 配置
#   - blind_ssrf.py    服务端真的对注入的 URL 发起请求（OAST 回调成立）
#   - blind_xxe.py     XML 解析器真的解析外部实体并访问回调地址
#   - redis_unauth.py  不在本靶场：用真实 Redis（docker run redis -- 无 requirepass）
#
# 关键点：SSRF / XXE 靶场**真的发起出站请求**，不是返回约定字符串——这正是
# 「盲」漏洞的判定依据（回调）。为避免靶场变成开放代理，只允许访问回环地址。
#
# 仅用于合法授权测试 / 教学验证。
import json
import os
import re

import requests
from flask import Flask, Response, request

PORT = int(os.environ.get("LAB_PORT", "8089"))
HOST = os.environ.get("LAB_HOST", "127.0.0.1")

app = Flask(__name__)

GIT_HEAD = "ref: refs/heads/master\n"
GIT_CONFIG = """[core]
\trepositoryformatversion = 0
\tfilemode = true
\tbare = false
\tlogallrefupdates = true
[remote "origin"]
\turl = https://gitee.com/y_project/RuoYi.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
[branch "master"]
\tremote = origin
\tmerge = refs/heads/master
"""

DOTENV = """APP_NAME=RuoYi
APP_ENV=production
APP_KEY=base64:Q2hhbmdlTWVQbGVhc2UxMjM0NTY3ODkwYWJjZGVm
APP_DEBUG=false

DB_CONNECTION=mysql
DB_HOST=127.0.0.1
DB_PORT=3306
DB_DATABASE=ruoyi
DB_USERNAME=ruoyi
DB_PASSWORD=RuoYi@2024

REDIS_HOST=127.0.0.1
REDIS_PASSWORD=Redis@2024
REDIS_PORT=6379

MAIL_MAILER=smtp
MAIL_PASSWORD=Mail@2024
"""

# SSRF 候选参数（与 plugins/common/blind_ssrf.py 的 _CANDIDATES 对应）
_SSRF_PARAMS = ("url", "uri", "target", "redirect", "resource", "avatar")


def json_body(d, code=200):
    return Response(json.dumps(d, ensure_ascii=False), status=code, mimetype="application/json; charset=utf-8")


def text_body(body, code=200, ctype="text/plain; charset=utf-8"):
    return Response(body, status=code, content_type=ctype)


def _loopback_only(url: str) -> bool:
    """只允许回环地址：靶场模拟服务端请求，不能变成开放代理"""
    try:
        from urllib.parse import urlparse

        host = (urlparse(url).hostname or "").lower()
        return host in ("127.0.0.1", "localhost", "::1")
    except Exception:
        return False


def _server_side_fetch(url: str) -> str:
    """模拟有 SSRF 缺陷的服务端：对用户可控 URL 发起真实出站请求"""
    if not _loopback_only(url):
        return "URL 不合法"
    try:
        resp = requests.get(url, timeout=3)
        return resp.text or ""
    except Exception as e:  # 目标不可达也属于真实服务端行为
        return "fetch failed: %s" % e


@app.route("/", defaults={"p": ""}, methods=["GET", "POST"])
@app.route("/<path:p>", methods=["GET", "POST"])
def _route(p):
    path = request.path
    method = request.method

    # ── 源码 / 配置泄露（真实文件内容） ─────────────────────────
    if path == "/.git/HEAD" and method == "GET":
        return text_body(GIT_HEAD)

    if path == "/.git/config" and method == "GET":
        return text_body(GIT_CONFIG)

    if path == "/.env" and method == "GET":
        return text_body(DOTENV)

    # ── SSRF：服务端真的访问注入的 URL ─────────────────────────
    if method == "GET":
        for param in _SSRF_PARAMS:
            value = str(request.args.get(param) or "")
            if value.startswith(("http://", "https://")):
                fetched = _server_side_fetch(value)
                return text_body("下载成功\n" + fetched)

    # ── XXE：XML 解析器真的解析外部实体 ────────────────────────
    if method == "POST" and path in (
        "/system/user/importData",
        "/system/role/importData",
        "/system/dept/importData",
        "/monitor/job/import",
        "/tool/gen/importTable",
    ):
        raw = request.get_data(as_text=True) or ""
        # 真实易受攻击的解析器会解析 SYSTEM 外部实体并访问该地址
        for match in re.finditer(r'SYSTEM\s+["\']([^"\']+)["\']', raw):
            _server_side_fetch(match.group(1))
        return json_body(
            {
                "code": 500,
                "msg": "导入失败：XML 解析异常（org.xml.sax.SAXParseException）",
                "data": None,
            }
        )

    if path == "/__lab/health":
        return json_body({"ok": True})

    return json_body(
        {"timestamp": "2026-12-05T00:00:00.000+08:00", "status": 404, "error": "Not Found", "path": path}, 404
    )


if __name__ == "__main__":
    print("[*] 通用泄露/带外真实响应靶场启动：PORT=%d HOST=%s" % (PORT, HOST))
    print("[*] SSRF/XXE 会真的发起回环出站请求（OAST 回调成立），不是返回约定字符串")
    print("[!] 安全提示：仅限本机/授权测试环境使用，严禁部署到公网或未授权网络")
    app.run(host=HOST, port=PORT, debug=False)
