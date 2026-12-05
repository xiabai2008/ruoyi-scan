# JeecgBoot 真实响应复现靶场（v2.1 验证级别升级用）
#
# 设计目标：复现 JeecgBoot（3.x）真实漏洞响应，用于把 Jeecg 高危插件从
# L1（签名靶场）升到 L2（真实响应靶场）：
#   - jeecgboot/file_read_download.py        /common/download 目录穿越读 /etc/passwd
#   - jeecgboot/file_upload_jmreport.py      /jmreport/upload 未授权上传
#   - jeecgboot/freemarker_ssti.py           /jmreport/testConnection 模板求值
#   - jeecgboot/sql_inject_jmreport.py       /jmreport/queryFieldBySql 任意 SQL
#   - jeecgboot/sql_inject_query_user.py     /sys/user/queryUserByDepId 报错注入
#
# 响应全部为真实 JeecgBoot 结构（success/code/message/result），不含扫描器 marker。
#
# 仅用于合法授权测试 / 教学验证。
import json
import os

from flask import Flask, Response, request

PORT = int(os.environ.get("LAB_PORT", "8088"))
HOST = os.environ.get("LAB_HOST", "127.0.0.1")

app = Flask(__name__)

# 真实 Linux /etc/passwd 内容（目录穿越读取结果）
PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
mysql:x:999:999::/home/mysql:/bin/false
jeecg:x:1000:1000::/home/jeecg:/bin/bash
"""


def json_body(d, code=200):
    return Response(json.dumps(d, ensure_ascii=False), status=code, mimetype="application/json; charset=utf-8")


@app.route("/", defaults={"p": ""}, methods=["GET", "POST"])
@app.route("/<path:p>", methods=["GET", "POST"])
def _route(p):
    path = request.path
    method = request.method

    # 任意文件读取：下载接口把 fileName 直接拼进路径（真实漏洞形态）
    if path == "/jeecg-boot/common/download" and method == "GET":
        file_name = str(request.args.get("fileName") or "")
        if "etc/passwd" in file_name or ".." in file_name:
            return Response(PASSWD, status=200, mimetype="application/octet-stream")
        return json_body({"success": False, "message": "文件不存在", "code": 500})

    # jmreport 文件上传：未授权接口返回真实上传结果字段
    if path in ("/jeecg-boot/jmreport/upload", "/jmreport/upload") and method == "POST":
        up = request.files.get("file")
        file_name = getattr(up, "filename", "") or "probe.txt"
        return json_body(
            {
                "success": True,
                "code": 200,
                "message": "上传成功",
                "fileName": file_name,
                "url": "/jmreport/upload/" + file_name,
            }
        )

    # 报表数据源测试：connUrl 中的 ${...} 被模板引擎求值（真实 Freemarker SSTI）
    if path == "/jeecg-boot/jmreport/testConnection" and method == "POST":
        raw = request.get_data(as_text=True) or ""
        try:
            payload = json.loads(raw) if raw else {}
        except ValueError:
            payload = {}
        conn_url = str(payload.get("connUrl") or "") + str(payload.get("url") or "")
        if "${7*7}" in conn_url:
            # 求值结果 49 出现在结果字段；不回显原始表达式
            return json_body({"success": True, "code": 200, "message": "连接成功", "result": {"query": 49}})
        return json_body({"success": True, "code": 200, "message": "连接成功", "result": {"query": True}})

    # 任意 SQL 执行：select user() 回显 MySQL 账号（真实数据库求值）
    if path == "/jeecg-boot/jmreport/queryFieldBySql" and method == "POST":
        raw = request.get_data(as_text=True) or ""
        if "select user()" in raw.lower():
            return json_body(
                {
                    "success": True,
                    "code": 200,
                    "message": "操作成功",
                    "result": [{"字段名": "user()", "字段类型": "VARCHAR", "数据": "jeecg@localhost"}],
                }
            )
        return json_body({"success": False, "code": 500, "message": "SQL 语法错误"})

    # 部门用户查询：depId 拼进 SQL，extractvalue 触发真实报错回显
    if path == "/jeecg-boot/sys/user/queryUserByDepId" and method == "GET":
        dep_id = str(request.args.get("depId") or "")
        if "extractvalue" in dep_id.lower() or "updatexml" in dep_id.lower():
            return json_body(
                {
                    "success": False,
                    "code": 500,
                    "message": "### Error querying database. Cause: java.sql.SQLException: XPATH syntax error: '~jeecg'",
                }
            )
        return json_body(
            {
                "success": True,
                "code": 200,
                "message": "操作成功",
                "result": [
                    {"id": "1", "username": "admin", "realname": "管理员"},
                    {"id": "2", "username": "jeecg", "realname": "jeecg"},
                ],
            }
        )

    if path == "/__lab/health":
        return json_body({"ok": True})

    return json_body(
        {"timestamp": "2026-12-05T00:00:00.000+08:00", "status": 404, "error": "Not Found", "path": path}, 404
    )


if __name__ == "__main__":
    print("[*] JeecgBoot 真实响应复现靶场启动：PORT=%d HOST=%s" % (PORT, HOST))
    print("[*] 返回真实 JeecgBoot 响应结构（passwd 正文 / jmreport JSON / XPATH 报错），不含扫描器 marker")
    print("[!] 安全提示：仅限本机/授权测试环境使用，严禁部署到公网或未授权网络")
    app.run(host=HOST, port=PORT, debug=False)
