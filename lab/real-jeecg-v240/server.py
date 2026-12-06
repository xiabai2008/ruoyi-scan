# -*- coding: utf-8 -*-
"""RuoYi-Scan v2.4.0 新只读 POC 验收靶场（JeecgBoot 3.9.5 响应形态）

用途：在本地靶场目录验证 v2.4.0 新增的 JeecgBoot 只读检测能力：
  - /sys/getEncryptedString（AES key/iv 未授权）
  - /sys/api/getUserByName、queryAllUser、getRolesByUserId、
    getDeptHeadByDepId、selectAllById、getDynamicDbSourceByCode
  - /airag/app、/airag/prompts、/airag/video|voice/listByUser
  - /sys/ugroup、/sys/sysDepartRole、/sys/sysDepart
  - 导出接口 /sys/*/exportXls（未登录文件下载）
  - 公告附件 /sys/annountCement/downLoadFiles（ZIP）

模式（环境变量 LAB_MODE）：
  vuln（默认）：返回真实业务形态，供扫描器 CONFIRMED
  safe：全部要求鉴权/返回 code 510，供误报门禁

仅监听 127.0.0.1，仅用于本机合法验证。
"""

import json
import os

from flask import Flask, Response, request

PORT = int(os.environ.get("LAB_PORT", "19400"))
HOST = os.environ.get("LAB_HOST", "127.0.0.1")
MODE = os.environ.get("LAB_MODE", "vuln").lower()
TOKEN = "lab-token"
LOW_USER = "low"
LOW_PASS = "lowpass"

app = Flask(__name__)

AES_KEY = "0123456789abcdef"
AES_IV = "abcdef0123456789"


def json_body(data, code=200):
    return Response(json.dumps(data, ensure_ascii=False), status=code, mimetype="application/json; charset=utf-8")


def html_body(body, code=200):
    return Response(body, status=code, mimetype="text/html; charset=utf-8")


def is_token_ok() -> bool:
    return request.headers.get("X-Access-Token") == TOKEN


def denied():
    return json_body({"success": False, "code": 510, "message": "没有权限"})


@app.route("/", defaults={"p": ""}, methods=["GET", "POST"])
@app.route("/<path:p>", methods=["GET", "POST"])
def route(p):
    path = request.path
    method = request.method
    prefix_free = path
    for pref in ("/jeecg-boot", ""):
        if pref and path.startswith(pref):
            prefix_free = path[len(pref) :]
            break

    if path in ("/", "/jeecg-boot", "/jeecg-boot/"):
        return html_body(
            "<html><head><title>JeecgBoot 企业应用</title></head>"
            '<body><h1>JeecgBoot</h1><form id="formLogin">登录</form></body></html>'
        )

    if prefix_free == "/sys/login" and method == "POST":
        if MODE == "safe":
            return json_body({"success": False, "code": 500, "message": "用户名或密码错误"})
        return json_body({"success": True, "code": 200, "result": {"token": TOKEN}})

    # JimuReport 报表目录未授权（CVE-2026-75479）
    if prefix_free == "/jmreport/query/report/folder/template":
        if MODE == "safe":
            return json_body({"success": False, "code": 401, "message": "请登录"}, 401)
        return json_body(
            {
                "success": True,
                "code": 200,
                "result": [{"templateId": "t1", "templateName": "LAB-REPORT", "shareToken": "LAB-JIMU-TOKEN"}],
            }
        )

    # Nacos 3.x 管理 API 鉴权绕过（QVD-2026-59388）：只读用户/角色列表
    if prefix_free in (
        "/v3/auth/user/list",
        "/nacos/v3/auth/user/list",
        "/v3/auth/role/list",
        "/nacos/v3/auth/role/list",
    ):
        if MODE == "safe":
            return json_body({"code": 403, "message": "no permission"}, 403)
        if "/user/" in prefix_free:
            return json_body({"code": 0, "data": {"pageItems": [{"username": "nacos"}], "totalCount": 1}})
        return json_body({"code": 0, "data": {"pageItems": [{"role": "ROLE_ADMIN"}], "totalCount": 1}})

    # Jeecg 字典关联查询 SQL 注入（CVE-2026-144887）：只读报错差分
    if prefix_free == "/sys/dict/queryTableDataForLinkRecord":
        key_values = str(request.args.get("keyValues") or "")
        if MODE == "safe":
            return json_body({"success": True, "code": 200, "result": {"records": []}})
        if "\\" in key_values and "'" in key_values:
            return json_body(
                {
                    "success": False,
                    "code": 500,
                    "message": "### Error querying database. Cause: java.sql.SQLSyntaxErrorException: You have an error in your SQL syntax; check the manual",
                },
                500,
            )
        return json_body({"success": True, "code": 200, "result": {"records": []}})

    # Jeecg 部门用户列表越权（CVE-2025-10976）
    if prefix_free == "/api/getDepartUserList":
        if MODE == "safe":
            return json_body({"success": False, "code": 510, "message": "没有权限"})
        return json_body(
            {
                "success": True,
                "code": 200,
                "result": [
                    {"id": "1", "username": "admin", "realname": "LAB-DEPART-USER"},
                    {"id": "2", "username": "lab", "realname": "LAB-USER2"},
                ],
            }
        )

    # RuoYi 注册功能前置条件（v2.4.0 验收：只返回校验错误，不创建账号）
    if prefix_free == "/register" and method == "POST":
        if MODE == "safe":
            return json_body({"code": 500, "msg": "当前系统没有开启注册功能！"})
        return json_body({"code": 500, "msg": "注册失败：验证码不能为空"})

    # AES 密钥未授权
    if prefix_free == "/sys/getEncryptedString":
        if MODE == "safe":
            return json_body({"success": False, "code": 401, "message": "请登录"}, 401)
        return json_body({"success": True, "code": 200, "result": {"key": AES_KEY, "iv": AES_IV}})

    # /sys/api 家族
    if prefix_free.startswith("/sys/api/"):
        if MODE == "safe":
            return json_body({"success": False, "code": 510, "message": "没有权限"})
        if not is_token_ok():
            return json_body({"success": False, "code": 401, "message": "请登录"}, 401)
        if prefix_free == "/sys/api/getUserByName":
            return json_body(
                {
                    "success": True,
                    "code": 200,
                    "result": {"id": "1", "username": "admin", "password": "AES-PASSWORD-CIPHER"},
                }
            )
        if prefix_free == "/sys/api/queryAllUser":
            return json_body(
                {
                    "success": True,
                    "code": 200,
                    "result": {"records": [{"id": "1", "username": "admin", "email": "admin@example.com"}]},
                }
            )
        if prefix_free == "/sys/api/getRolesByUserId":
            return json_body({"success": True, "code": 200, "result": ["admin", "dev"]})
        if prefix_free == "/sys/api/getDeptHeadByDepId":
            return json_body({"success": True, "code": 200, "result": [{"username": "admin"}]})
        if prefix_free == "/sys/api/selectAllById":
            return json_body(
                {
                    "success": True,
                    "code": 200,
                    "result": {"departName": "研发部", "leader": "admin", "phone": "13800000000"},
                }
            )
        if prefix_free == "/sys/api/getDynamicDbSourceByCode":
            return json_body(
                {
                    "success": True,
                    "code": 200,
                    "result": {
                        "dbUrl": "jdbc:mysql://127.0.0.1:3306/lab",
                        "dbUsername": "root",
                        "dbPassword": "DB-PASSWORD-LAB",
                    },
                }
            )
        return json_body({"success": True, "code": 200, "result": {}})

    # AI/RAG
    if prefix_free.startswith("/airag/"):
        if MODE == "safe":
            return json_body({"success": False, "code": 510, "message": "没有权限"})
        if not is_token_ok():
            return json_body({"success": False, "code": 401, "message": "请登录"}, 401)
        if prefix_free == "/airag/app/listDict":
            return json_body({"success": True, "code": 200, "result": [{"id": "55", "name": "客服助手"}]})
        if prefix_free == "/airag/app/queryById":
            return json_body(
                {
                    "success": True,
                    "code": 200,
                    "result": {
                        "id": "55",
                        "name": "客服助手",
                        "prompt": "LAB-PROMPT",
                        "modelId": "gpt-4o",
                        "shareToken": "LAB-SHARE-TOKEN",
                    },
                }
            )
        if prefix_free == "/airag/prompts/list":
            return json_body({"success": True, "code": 200, "result": {"records": [{"id": "7"}]}})
        if prefix_free == "/airag/prompts/queryById":
            return json_body(
                {
                    "success": True,
                    "code": 200,
                    "result": {"id": "7", "content": "LAB-PROMPT-CONTENT", "modelParam": {"temperature": 0.2}},
                }
            )
        if prefix_free in ("/airag/video/listByUser", "/airag/voice/listByUser"):
            return json_body(
                {
                    "success": True,
                    "code": 200,
                    "result": [{"id": "1", "prompt": "LAB-GEN-PROMPT", "audioUrl": "https://lab/secret.mp3"}],
                }
            )
        return json_body({"success": True, "code": 200, "result": {}})

    # 用户组 / 部门角色 / 部门
    if prefix_free.startswith("/sys/ugroup/"):
        if MODE == "safe":
            return json_body({"success": False, "code": 510, "message": "没有权限"})
        if not is_token_ok():
            return json_body({"success": False, "code": 401, "message": "请登录"}, 401)
        if prefix_free == "/sys/ugroup/list":
            return json_body({"success": True, "code": 200, "result": {"records": [{"id": "5"}]}})
        return json_body(
            {
                "success": True,
                "code": 200,
                "result": {"id": "5", "groupName": "LAB-GROUP", "description": "LAB-GROUP-DESC"},
            }
        )

    if prefix_free.startswith("/sys/sysDepartRole/"):
        if MODE == "safe":
            return json_body({"success": False, "code": 510, "message": "没有权限"})
        if not is_token_ok():
            return json_body({"success": False, "code": 401, "message": "请登录"}, 401)
        if prefix_free in ("/sys/sysDepartRole/list", "/sys/sysDepartRole/getDeptRoleList"):
            return json_body(
                {
                    "success": True,
                    "code": 200,
                    "result": [
                        {"id": "1", "roleName": "LAB-ROLE", "roleCode": "lab", "droleId": "1", "departId": "100"}
                    ],
                }
            )
        if prefix_free == "/sys/sysDepartRole/getDeptRoleByUserId":
            return json_body(
                {"success": True, "code": 200, "result": [{"userId": "9", "droleId": "1", "departId": "100"}]}
            )
        return json_body(
            {
                "success": True,
                "code": 200,
                "result": {"id": "1", "roleName": "LAB-ROLE", "roleCode": "lab", "departId": "100"},
            }
        )

    if prefix_free == "/sys/sysDepart/queryTreeList":
        return json_body({"success": True, "code": 200, "result": [{"id": "100", "children": []}]})
    if prefix_free == "/sys/user/list":
        return json_body({"success": True, "code": 200, "result": {"records": [{"id": "9"}]}})
    if prefix_free == "/sys/sysDepart/getDepartmentHead":
        if MODE == "safe":
            return json_body({"success": False, "code": 510, "message": "没有权限"})
        if not is_token_ok():
            return json_body({"success": False, "code": 401, "message": "请登录"}, 401)
        return json_body(
            {
                "success": True,
                "code": 200,
                "result": {"records": [{"id": "1", "realname": "LAB-STAFF", "telephone": "13800000000"}]},
            }
        )

    # 导出接口：未登录直接给文件（漏洞形态）
    if prefix_free.endswith("/exportXls") or prefix_free.endswith("/exportLog"):
        if MODE == "safe":
            return json_body({"success": False, "code": 401, "message": "请登录"}, 401)
        return Response(
            b"PK\x03\x04LAB-EXPORT",
            status=200,
            mimetype="application/vnd.ms-excel",
            headers={"Content-Disposition": 'attachment; filename="lab-export.xls"'},
        )

    # 公告附件 ZIP：未登录可下载
    if prefix_free == "/sys/annountCement/downLoadFiles":
        if MODE == "safe":
            return json_body({"success": False, "code": 510, "message": "没有权限"})
        return Response(
            b"PK\x03\x04LAB-ANNOUNCEMENT-ZIP",
            status=200,
            mimetype="application/force-download",
            headers={"Content-Disposition": 'attachment; filename="announcement.zip"'},
        )

    if prefix_free == "/__lab/health":
        return json_body({"ok": True, "mode": MODE})
    if prefix_free == "/jeecg-boot/sys/randomImage/probe":
        return json_body({"code": 200, "msg": "ok"})

    return json_body(
        {"timestamp": "2026-12-06T00:00:00.000+08:00", "status": 404, "error": "Not Found", "path": path}, 404
    )


if __name__ == "__main__":
    print("[*] RuoYi-Scan v2.4.0 Jeecg 验收靶场: http://%s:%d  mode=%s" % (HOST, PORT, MODE))
    app.run(host=HOST, port=PORT, debug=False)
