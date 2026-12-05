# Nacos 真实响应复现靶场（v2.1 验证级别升级用）
#
# 设计目标：复现 Nacos 1.x 的**真实响应**（配置列表 JSON、config 正文 YAML、
# 登录接口 accessToken JSON、用户列表 JSON），用于验证：
#   - plugins/ruoyi/ruoyi_cloud_nacos.py（配置未授权读取）
#   - plugins/ruoyi/cloud_nacos_default_password.py（控制台默认口令 nacos/nacos）
#   - plugins/chain/nacos_to_dbcreds_steps.py（链 3 两个原子步骤）
#
# 端口默认 8848（Nacos 官方默认端口），因为 cloud_nacos_default_password 需要
# 从目标端口推断「这是 Nacos 控制台」。
#
# 仅用于合法授权测试 / 教学验证。
import json
import os

from flask import Flask, Response, request

PORT = int(os.environ.get("LAB_PORT", "8848"))
HOST = os.environ.get("LAB_HOST", "127.0.0.1")

app = Flask(__name__)

# 真实 Nacos 默认账号（1.x 控制台内置 nacos/nacos；2.2+ 首次启动强制改密）
DEFAULT_ADMIN = ("nacos", "nacos")

CONFIGS = {
    "ruoyi-gateway-dev.yml": """spring:
  redis:
    host: localhost
    port: 6379
    password: Redis@2024
  cloud:
    gateway:
      discovery:
        locator:
          lowerCaseServiceId: true
          enabled: true
      routes:
        - id: ruoyi-auth
          uri: lb://ruoyi-auth
          predicates:
            - Path=/auth/**
""",
    "ruoyi-system-dev.yml": """spring:
  datasource:
    driver-class-name: com.mysql.cj.jdbc.Driver
    url: jdbc:mysql://localhost:3306/ry-cloud?useUnicode=true&characterEncoding=utf8&zeroDateTimeBehavior=convertToNull
    username: root
    password: RuoYi@2024
""",
}


def json_body(d, code=200):
    return Response(json.dumps(d, ensure_ascii=False), status=code, mimetype="application/json; charset=utf-8")


def text_body(body, code=200, ctype="text/plain; charset=utf-8"):
    return Response(body, status=code, content_type=ctype)


def page_items():
    """真实 Nacos 配置列表结构（v1/cs/configs 空 dataId 时返回全量列表）"""
    items = []
    for idx, (data_id, content) in enumerate(CONFIGS.items(), start=1):
        items.append(
            {
                "id": str(idx),
                "dataId": data_id,
                "group": "DEFAULT_GROUP",
                "content": content,
                "md5": None,
                "tenant": "",
                "appName": "",
                "type": "yaml",
            }
        )
    return items


@app.route("/", defaults={"p": ""}, methods=["GET", "POST"])
@app.route("/<path:p>", methods=["GET", "POST"])
def _route(p):
    path = request.path
    method = request.method

    # Nacos 控制台首页（真实 Nacos 控制台是独立 SPA，HTML 里含 UI 资源引用）
    if path in ("/nacos", "/nacos/", "/nacos/index.html") and method == "GET":
        return text_body(
            "<!DOCTYPE html><html><head><title>Nacos</title>"
            '<script src="js/vendor.js"></script></head>'
            '<body><div id="root">Nacos Console</div></body></html>',
            ctype="text/html; charset=utf-8",
        )

    # 登录接口：Nacos 1.x 返回 accessToken（20+ 字符的 JWT）
    if path in ("/nacos/v1/auth/users/login", "/nacos/v1/auth/login") and method == "POST":
        user = str(request.form.get("username") or "")
        pwd = str(request.form.get("password") or "")
        if (user, pwd) == DEFAULT_ADMIN:
            return json_body(
                {
                    "accessToken": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJuYWNvcyIsImV4cCI6MTc2NTAwMDAwMH0.7mQ0nJ8yZ0a3",
                    "tokenTtl": 18000,
                    "globalAdmin": True,
                    "username": "nacos",
                }
            )
        return json_body({"status": 403, "message": "unknown user!"}, 403)

    # 用户列表（CVE-2021-29441 默认 token 绕过 / 链 3 步骤 1 判定字段）
    if path in ("/nacos/v1/auth/users", "/nacos/v2/auth/users") and method == "GET":
        return json_body(
            {
                "totalCount": 1,
                "pageNumber": 1,
                "pagesAvailable": 1,
                "pageItems": [
                    {"username": "nacos", "password": "$2a$10$EuWPZHzz32dJN7jexM34MOeYirDdFAZm2kuWj7VEfTePF2eYrah7W"}
                ],
            }
        )

    # 配置列表 / 配置正文：Nacos 1.x 用同一路径，dataId 为空 → 列表，有值 → 正文
    if path in ("/nacos/v1/cs/configs", "/nacos/v2/cs/config") and method == "GET":
        data_id = str(request.args.get("dataId") or "").strip()
        if not data_id:
            items = page_items()
            return json_body(
                {
                    "totalCount": len(items),
                    "pageNumber": 1,
                    "pagesAvailable": 1,
                    "pageItems": [
                        {
                            "id": it["id"],
                            "dataId": it["dataId"],
                            "group": it["group"],
                            "md5": it["md5"],
                            "type": it["type"],
                        }
                        for it in items
                    ],
                }
            )
        content = CONFIGS.get(data_id)
        if content is None:
            return text_body("config data not exist", 404)
        # 真实 Nacos 返回配置正文（text/plain），不带 JSON 包装
        return text_body(content)

    if path == "/__lab/health":
        return json_body({"ok": True})

    return json_body(
        {"timestamp": "2026-12-05T00:00:00.000+08:00", "status": 404, "error": "Not Found", "path": path}, 404
    )


if __name__ == "__main__":
    print("[*] Nacos 真实响应复现靶场启动：PORT=%d HOST=%s" % (PORT, HOST))
    print("[*] 返回真实 Nacos 1.x 响应结构（accessToken / pageItems / yaml 正文），不含扫描器 marker")
    print("[!] 安全提示：仅限本机/授权测试环境使用，严禁部署到公网或未授权网络")
    app.run(host=HOST, port=PORT, debug=False)
