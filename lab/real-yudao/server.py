# 芋道（yudao）Druid 监控真实响应复现靶场（v2.1 验证级别升级用）
#
# 设计目标：复现 Druid StatViewServlet 的真实 JSON 响应
# （{"ResultCode":1,"Content":[...]}），用于把 plugins/yudao/druid_monitor_unauth.py
# 从 L1 升到 L2。真实 Druid 1.2.x 的 datasource.json / sql.json / weburi.json
# 就是这个结构，未授权时可直接匿名读取。
#
# 仅用于合法授权测试 / 教学验证。
import json
import os

from flask import Flask, Response, request

PORT = int(os.environ.get("LAB_PORT", "8092"))
HOST = os.environ.get("LAB_HOST", "127.0.0.1")

app = Flask(__name__)


def json_body(d, code=200):
    return Response(json.dumps(d, ensure_ascii=False), status=code, mimetype="application/json; charset=utf-8")


# 真实 Druid 数据源监控字段（节选）
DATASOURCES = [
    {
        "Name": "master",
        "DbType": "mysql",
        "URL": "jdbc:mysql://127.0.0.1:3306/ruoyi-vue-pro?useSSL=false",
        "UserName": "root",
        "FilterClass": "stat,wall",
        "DriverClassName": "com.mysql.cj.jdbc.Driver",
        "ConnectCount": 128,
        "ExecuteCount": 8452,
    }
]

SQL_STATS = [
    {
        "SQL": "select * from system_users where id = ?",
        "ExecuteCount": 6210,
        "TotalTime": 1580,
        "MaxTimespan": 46,
        "ErrorCount": 0,
    }
]

WEB_URI_STATS = [
    {"URI": "/admin-api/system/user/list", "RequestCount": 1204, "JdbcExecuteCount": 1204},
    {"URI": "/admin-api/system/role/list", "RequestCount": 512, "JdbcExecuteCount": 512},
]


@app.route("/", defaults={"p": ""}, methods=["GET", "POST"])
@app.route("/<path:p>", methods=["GET", "POST"])
def _route(p):
    path = request.path

    if path == "/druid/index.html":
        return Response(
            "<!DOCTYPE html><html><head><title>Druid Stat Index</title></head>"
            '<body><div id="druid">Druid Stat Index</div></body></html>',
            status=200,
            content_type="text/html; charset=utf-8",
        )

    if path == "/druid/datasource.json":
        return json_body({"ResultCode": 1, "Content": DATASOURCES})
    if path == "/druid/sql.json":
        return json_body({"ResultCode": 1, "Content": SQL_STATS})
    if path == "/druid/weburi.json":
        return json_body({"ResultCode": 1, "Content": WEB_URI_STATS})

    if path == "/__lab/health":
        return json_body({"ok": True})

    return json_body(
        {"timestamp": "2026-12-05T00:00:00.000+08:00", "status": 404, "error": "Not Found", "path": path}, 404
    )


if __name__ == "__main__":
    print("[*] 芋道 Druid 监控真实响应靶场启动：PORT=%d HOST=%s" % (PORT, HOST))
    print("[*] 返回真实 Druid JSON（ResultCode/Content），不含扫描器 marker")
    print("[!] 安全提示：仅限本机/授权测试环境使用，严禁部署到公网或未授权网络")
    app.run(host=HOST, port=PORT, debug=False)
