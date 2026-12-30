# RuoYi 真实响应复现靶场（v2.1 验证级别升级用）
#
# 设计目标：精确复现 RuoYi 4.x / RuoYi-Vue / RuoYi-Plus 的**真实响应特征**
# （真实登录页、AjaxResult、sys_user 列表 JSON、Druid submitLogin、代码生成预览页、
# dataScope 时间盲注的耗时语义），不含扫描器约定的 marker，用于把高危插件从
# L1（签名靶场）升到 L2（真实响应靶场）。
#
# 与 lab/server.py（签名靶场）的区别：
#   - 签名靶场返回 'ruoyi-default-password-confirmed' 之类的约定字符串；
#   - 本靶场返回与真实若依一致的结构（code/msg/token、rows/total、HTML 表单）。
#
# 覆盖插件（见 lab/REAL-RESPONSE-V21.md 的验证结果）：
#   default_password / druid_brute / ruoyi_gen_rce / sql_blind_time /
#   cve_2025_46174_resetpwd_scope，以及链步骤 defaultpw_to_webshell_steps /
#   sql_to_rce_steps（通过 --chain 端到端验证）
#
# 仅用于合法授权测试 / 教学验证，不实现任何真实漏洞利用。
import os
import re
import time

from flask import Flask, Response, request, session

PORT = int(os.environ.get("LAB_PORT", "8087"))
# 安全收口：默认仅绑定本机回环，避免带洞靶场暴露到局域网；Docker 内通过 LAB_HOST=0.0.0.0 覆盖
HOST = os.environ.get("LAB_HOST", "127.0.0.1")
# ruoyi：4.x 单体形态（无 API 前缀）；plus：RuoYi-Plus 形态（/prod-api 前缀 + 未授权 job 列表）
PROFILE = os.environ.get("LAB_PROFILE", "ruoyi").strip().lower()
# 版本/模式开关：
#   - 默认按官方 v4.6.0 漏洞形态（params[dataScope] 报错注入成立）
#   - LAB_VERSION=4.6.2+ / 4.7.8 / 4.8.0 / 4.8.3 或 LAB_PROFILE=safe/fixed 或 LAB_MODE=safe/fixed
#     → 修复形态（clearDataScope 生效，/system/role/list 的 POST 注入返回正常列表）
VERSION = os.environ.get("LAB_VERSION", "").strip()
MODE = os.environ.get("LAB_MODE", "").strip().lower()


def _version_tuple(raw: str):
    nums = re.findall(r"\d+", raw)
    if not nums:
        return None
    vals = [int(x) for x in nums[:3]]
    while len(vals) < 3:
        vals.append(0)
    return tuple(vals)


def _role_sqli_vulnerable() -> bool:
    """RuoYi < v4.6.2 存在 /system/role/list params[dataScope] 注入（实测边界）。"""
    if MODE in ("safe", "fixed", "patched") or PROFILE in ("safe", "fixed", "patched"):
        return False
    if MODE in ("vuln", "vulnerable"):
        return True
    vt = _version_tuple(VERSION)
    if vt is not None:
        return vt < (4, 6, 2)
    return True


app = Flask(__name__)
# 与真实若依一致：Shiro 会话 cookie 名为 JSESSIONID
app.config["SESSION_COOKIE_NAME"] = "JSESSIONID"
app.config["SECRET_KEY"] = "ruoyi-real-response-lab"

# 演示账号（仅存在于本靶场；真实站点不会内置任何账号）
ADMIN = ("admin", "admin123")
LOW_PRIV = ("lowpriv", "lowpriv123")
# 低权账号数据范围：仅本部门用户 2、3，看不到超管 userId=1（构成越权场景）
LOW_PRIV_USER_IDS = {2, 3}


def json_body(d, code=200):
    """构造 JSON 响应（模拟若依 AjaxResult）"""
    return Response(
        __import__("json").dumps(d, ensure_ascii=False), status=code, mimetype="application/json; charset=utf-8"
    )


def html_body(body, code=200):
    """构造 HTML 响应（用 content_type 避免 Werkzeug 追加第二个 charset）"""
    return Response(body, status=code, content_type="text/html; charset=utf-8")


def text_body(body, code=200, ctype="text/plain; charset=utf-8"):
    """构造纯文本响应（YAML / 配置文件下载）"""
    return Response(body, status=code, content_type=ctype)


def login_page():
    """若依 4.x 登录页（真实页面结构与版权信息）"""
    return """<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>若依后台管理框架</title>
    <link href="/css/login.css" rel="stylesheet">
</head>
<body class="signin">
<div class="signinpanel">
    <div class="row">
        <div class="col-sm-7">
            <div class="signin-info">
                <div class="logopanel m-b">
                    <h1>[ RuoYi ]</h1>
                </div>
                <div class="m-b"></div>
                <h4>欢迎使用 <strong>RuoYi 后台管理框架</strong></h4>
            </div>
        </div>
        <div class="col-sm-5">
            <form id="signupForm" method="post" action="/login">
                <h4 class="no-margins">登录：</h4>
                <p class="m-t m-b">输入您的用户名和密码</p>
                <input type="text" name="username" class="form-control uname" placeholder="用户名" autocomplete="username"/>
                <input type="password" name="password" class="form-control pword m-b" placeholder="密码" autocomplete="current-password"/>
                <input type="text" name="validateCode" class="form-control code" placeholder="验证码"/>
                <button class="btn btn-success btn-block" type="submit">登录</button>
            </form>
        </div>
    </div>
    <div class="signup-footer">
        <div class="pull-left">
            Copyright &copy; 2018-2024 ruoyi.vip All Rights Reserved.
        </div>
    </div>
</div>
</body>
</html>"""


def gen_edit_page():
    """代码生成编辑页（真实 RuoYi gen 编辑页结构，供 /tool/gen/edit 匹配）"""
    return """<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>修改生成配置 - 若依管理系统</title></head>
<body>
<form id="form-gen-edit" class="form-horizontal">
    <input type="hidden" name="tableId" value="1"/>
    <div class="form-group">
        <label class="col-sm-3 control-label">表名称：</label>
        <div class="col-sm-8"><input name="tableName" class="form-control" value="sys_user"/></div>
    </div>
    <div class="form-group">
        <label class="col-sm-3 control-label">表描述：</label>
        <div class="col-sm-8"><input name="tableComment" class="form-control" value="用户信息表"/></div>
    </div>
    <div class="form-group">
        <label class="col-sm-3 control-label">实体类名称：</label>
        <div class="col-sm-8"><input name="className" class="form-control" value="SysUser"/></div>
    </div>
</form>
</body>
</html>"""


def gen_preview_page(table_name: str):
    """代码生成预览页：模板内联 ${...} 时真实若依会求值后渲染"""
    # 真实漏洞形态：tableName 未过滤直接进模板，${7*7} 被求值为 49
    if "${7*7}" in table_name:
        cell = "49"
    else:
        # 基线页不得出现独立数字 49，否则 SSTI 差分（基线无、注入有）失效
        cell = table_name
    # 不把 tableName 原文回显进页面：真实代码生成预览只渲染模板结果，回显原文会
    # 让「载荷反射」与「模板求值」混在一起，插件据此拒绝判定（RAW_REFLECTION）。
    return """<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>预览 - 若依代码生成</title></head>
<body>
<h4>生成预览</h4>
<table class="table"><tbody><tr><td>%s</td></tr></tbody></table>
</body>
</html>""" % (cell,)


def reset_pwd_page(user_id: int, login_name: str):
    """重置密码页（真实 RuoYi resetPwd.html 结构：表单 id + loginName 回填）"""
    return """<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>重置密码 - 若依管理系统</title></head>
<body>
<form id="form-user-resetPwd" class="form-horizontal">
    <input type="hidden" name="userId" value="%d"/>
    <div class="form-group">
        <label class="col-sm-3 control-label">登录名称：</label>
        <div class="col-sm-8"><input name="loginName" value="%s" class="form-control" readonly/></div>
    </div>
    <div class="form-group">
        <label class="col-sm-3 control-label">新密码：</label>
        <div class="col-sm-8"><input type="password" name="password" class="form-control"/></div>
    </div>
</form>
</body>
</html>""" % (
        user_id,
        login_name,
    )


def user_rows(limit=None):
    """真实 sys_user 列表行（字段与若依一致）"""
    users = [
        {"userId": 1, "deptId": 103, "userName": "admin", "nickName": "若依", "email": "ry@163.com", "status": "0"},
        {"userId": 2, "deptId": 105, "userName": "ry", "nickName": "若依", "email": "ry@qq.com", "status": "0"},
        {"userId": 3, "deptId": 105, "userName": "test", "nickName": "测试", "email": "test@qq.com", "status": "0"},
        {"userId": 4, "deptId": 108, "userName": "test1", "nickName": "测试1", "email": "test1@qq.com", "status": "0"},
        {"userId": 5, "deptId": 108, "userName": "test2", "nickName": "测试2", "email": "test2@qq.com", "status": "0"},
    ]
    if limit is None:
        return users
    return [u for u in users if u["userId"] in limit]


def dept_rows():
    """真实 sys_dept 列表行"""
    return [
        {"deptId": 100, "parentId": 0, "deptName": "若依科技", "orderNum": 0, "leader": "若依", "status": "0"},
        {"deptId": 101, "parentId": 100, "deptName": "深圳总公司", "orderNum": 1, "leader": "若依", "status": "0"},
    ]


def job_rows():
    """真实 sys_job 列表行（含 invokeTarget，链 1 判定字段）"""
    return [
        {
            "jobId": 1,
            "jobName": "ryTask",
            "jobGroup": "SYSTEM",
            "invokeTarget": "ryTask.ryParams('ry')",
            "cronExpression": "0/10 * * * * ?",
            "status": "0",
        },
        {
            "jobId": 2,
            "jobName": "ryTask2",
            "jobGroup": "SYSTEM",
            "invokeTarget": "ryTask.ryNoParams",
            "cronExpression": "0/20 * * * * ?",
            "status": "1",
        },
    ]


def app_yml():
    """真实 RuoYi application.yml（脱敏前的配置形态，供链 1 配置读取验证）"""
    return """# 若依配置
server:
  port: 8080

spring:
  datasource:
    driver-class-name: com.mysql.cj.jdbc.Driver
    url: jdbc:mysql://localhost:3306/ry?useUnicode=true&characterEncoding=utf8&zeroDateTimeBehavior=convertToNull
    username: root
    password: RuoYi@2024
  redis:
    host: localhost
    port: 6379
    password: Redis@2024

mybatis:
  mapperLocations: classpath:mapper/**/*.xml
"""


def is_authed():
    """当前会话是否已完成登录（真实若依用服务端会话，本靶场用签名 cookie 模拟）"""
    return bool(session.get("user"))


def current_user():
    """当前会话登录用户名"""
    return str(session.get("user") or "")


def require_auth():
    """未登录时返回真实若依的认证失败响应（HTTP 200 + code=401）"""
    if is_authed():
        return None
    return json_body({"code": 401, "msg": "认证失败，无法访问系统资源", "data": None})


@app.route("/", defaults={"p": ""}, methods=["GET", "POST"])
@app.route("/<path:p>", methods=["GET", "POST"])
def _route(p):
    path = request.path
    method = request.method

    # ── 登录页 ──────────────────────────────────────────────
    if path == "/login" and method == "GET":
        return html_body(login_page())

    # 验证码接口：真实若依在 captchaEnabled=false 时的响应结构
    if path in ("/captchaImage", "/captcha/captchaImage") and method == "GET":
        return json_body({"code": 200, "msg": "操作成功", "captchaEnabled": False, "uuid": "", "img": ""})

    # 登录：表单 / JSON 两种提交形态（真实若依 4.x 返回 AjaxResult）
    if path == "/login" and method == "POST":
        data = request.form if request.form else (request.get_json(silent=True) or {})
        username = str(data.get("username") or "")
        password = str(data.get("password") or "")
        if (username, password) == ADMIN:
            session["user"] = username
            return json_body(
                {
                    "code": 200,
                    "msg": "操作成功",
                    "token": "eyJhbGciOiJIUzUxMiJ9.eyJsb2dpbl91c2VyX2tleSI6ImFiY2RlZjEyMzQ1NiJ9.ryV1bG4",
                }
            )
        if (username, password) == LOW_PRIV:
            session["user"] = username
            return json_body(
                {
                    "code": 200,
                    "msg": "操作成功",
                    "token": "eyJhbGciOiJIUzUxMiJ9.eyJsb2dpbl91c2VyX2tleSI6Imxvd3ByaXZhYmNkZWYifQ.lowpriv",
                }
            )
        return json_body({"code": 500, "msg": "用户不存在/密码错误"})

    # ── 登录后接口 ──────────────────────────────────────────
    if path in ("/getInfo", "/prod-api/getInfo"):
        denied = require_auth()
        if denied:
            return denied
        return json_body(
            {
                "code": 200,
                "msg": "操作成功",
                "permissions": ["*:*:*"] if current_user() == ADMIN[0] else ["system:user:resetPwd"],
                "roles": ["admin"] if current_user() == ADMIN[0] else ["common"],
                "user": {
                    "userId": 1 if current_user() == ADMIN[0] else 2,
                    "userName": current_user(),
                    "nickName": current_user(),
                },
            }
        )

    if path in ("/system/user/list", "/prod-api/system/user/list"):
        denied = require_auth()
        if denied:
            return denied
        limit = None if current_user() == ADMIN[0] else LOW_PRIV_USER_IDS
        rows = user_rows(limit)
        return json_body({"code": 200, "msg": "查询成功", "total": len(rows), "rows": rows})

    if path in ("/system/dept/list", "/prod-api/system/dept/list") and method == "POST":
        # dataScope 时间盲注：真实若依把 params[dataScope] 拼进 SQL。
        # 漏洞语义 = if(1=1,sleep(3),0) 被服务端求值 → 响应延迟；if(1=2,...) 不延迟。
        scope = str(request.form.get("params[dataScope]") or "")
        if re.search(r"if\s*\(\s*1\s*=\s*1\s*,\s*sleep\s*\(", scope, re.IGNORECASE):
            time.sleep(3)
        denied = require_auth()
        if denied:
            return denied
        return json_body({"code": 200, "msg": "查询成功", "total": 2, "rows": dept_rows()})

    if path in ("/system/role/list", "/prod-api/system/role/list"):
        # 2026-12-30 按真实 RuoYi 4.x 实测修正：
        #   - 与其它受保护路由一致，GET/POST 都先鉴权；未登录返回 {"code":401,"msg":"认证失败，无法访问系统资源"}
        #     （真实若依未登录为 302 -> /login；本靶场与 /system/user/list 等路由保持统一未授权响应）。
        #   - 登录后：控制器只有 @PostMapping("/list")；GET /system/role/list 返回
        #     {"msg":"不支持' GET'请求","code":500}（HTTP 200），不是 GET ?dataScope= 注入。
        #   - 报错注入点在 POST 表单 params[dataScope]；漏洞版本(<4.6.2)返回 XPATH 报错，
        #     修复版本(>=4.6.2 / LAB_MODE=safe / LAB_PROFILE=fixed)返回正常角色列表。
        denied = require_auth()
        if denied:
            return denied
        if method == "GET":
            return json_body({"msg": "不支持' GET'请求", "code": 500})
        scope = str(request.form.get("params[dataScope]") or "")
        is_inject = "extractvalue" in scope.lower() or "updatexml" in scope.lower()
        if is_inject:
            if _role_sqli_vulnerable():
                return json_body(
                    {
                        "code": 500,
                        "msg": "运行时异常:\r\n### Error querying database.  Cause: java.sql.SQLException: XPATH syntax error: '~ry~'",
                        "data": None,
                    }
                )
            return json_body(
                {
                    "code": 200,
                    "msg": "查询成功",
                    "total": 1,
                    "rows": [{"roleId": 1, "roleName": "超级管理员", "roleKey": "admin"}],
                }
            )
        return json_body(
            {
                "code": 200,
                "msg": "查询成功",
                "total": 1,
                "rows": [{"roleId": 1, "roleName": "超级管理员", "roleKey": "admin"}],
            }
        )

    if path in ("/monitor/job/list", "/prod-api/monitor/job/list") and method == "GET":
        # plus / unauth 形态：定时任务列表未授权可读（历史越权点；链 1 第 3 步判定字段）
        if PROFILE in ("plus", "unauth"):
            return json_body({"total": 2, "rows": job_rows(), "code": 200, "msg": "操作成功"})
        denied = require_auth()
        if denied:
            return denied
        return json_body({"code": 200, "msg": "查询成功", "total": 2, "rows": job_rows()})

    # ── 重置密码页（CVE-2025-46174：缺少 checkUserDataScope） ──
    m = re.fullmatch(r"/(?:prod-api/)?system/user/resetPwd/(\d+)", path)
    if m and method == "GET":
        denied = require_auth()
        if denied:
            return denied
        user_id = int(m.group(1))
        # 漏洞形态：不校验数据范围，任意 userId 都渲染出目标用户的登录名
        names = {1: "admin", 2: "ry", 3: "test", 4: "test1", 5: "test2"}
        return html_body(reset_pwd_page(user_id, names.get(user_id, "user%d" % user_id)))

    # ── 代码生成模块 ────────────────────────────────────────
    if path in ("/tool/gen", "/tool/gen/edit", "/prod-api/tool/gen/edit") and method == "GET":
        denied = require_auth()
        if denied:
            return denied
        return html_body(gen_edit_page())

    if re.fullmatch(r"/(?:prod-api/)?tool/gen/preview/\d+", path) and method == "GET":
        denied = require_auth()
        if denied:
            return denied
        return html_body(gen_preview_page(str(request.args.get("tableName") or "")))

    # ── Druid 控制台（真实 Druid 1.2.x 登录接口） ──────────────
    if path in ("/druid/submitLogin", "/prod-api/druid/submitLogin") and method == "POST":
        user = str(request.form.get("loginUsername") or "")
        pwd = str(request.form.get("loginPassword") or "")
        if (user, pwd) == ("ruoyi", "123456"):
            return json_body({"success": True})
        return json_body({"success": False, "message": "用户名或密码错误"})

    # ── 上传（链 2：JSP 未被拦截的漏洞形态） ───────────────────
    if path in ("/common/upload", "/prod-api/common/upload") and method == "POST":
        up = request.files.get("file")
        filename = getattr(up, "filename", "") or "probe.txt"
        return json_body(
            {"code": 0, "msg": "操作成功", "fileName": filename, "url": "/profile/upload/2026/12/05/" + filename}
        )

    # 文件读取（链 1：配置读取）：真实 RuoYi 返回 application.yml 正文
    if path in ("/common/download/resource", "/prod-api/common/download/resource") and method == "GET":
        resource = str(request.args.get("resource") or "")
        if "application.yml" in resource:
            return text_body(app_yml(), ctype="application/octet-stream")
        return json_body({"code": 500, "msg": "文件路径不正确"})

    # ── 健康检查（靶场自测用，不参与插件判定） ─────────────────
    if path == "/__lab/health":
        return json_body({"ok": True, "profile": PROFILE})

    # 其他路径 → 真实 Spring Boot 风格 404
    return json_body(
        {"timestamp": "2026-12-05T00:00:00.000+08:00", "status": 404, "error": "Not Found", "path": path}, 404
    )


if __name__ == "__main__":
    print("[*] RuoYi 真实响应复现靶场启动：PROFILE=%s PORT=%d HOST=%s" % (PROFILE, PORT, HOST))
    print("[*] 返回真实若依响应结构（AjaxResult / sys_user 列表 / 登录页 / Druid 登录），不含扫描器 marker")
    print("[!] 安全提示：本靶场模拟漏洞响应，仅限本机/授权测试环境使用，严禁部署到公网或未授权网络")
    app.run(host=HOST, port=PORT, debug=False)
