"""为「检出能力矩阵」里三个 none 级插件补自动化验证证据（2026-12-05）

背景：scripts/verification_matrix.py 按「插件模块名 / 类名是否出现在测试源码中」
粗筛 L1（有对拍证据）这一级别。以下三个插件此前一次都没被任何测试引用过，
在矩阵里是 none——也就是说，它们的判定逻辑**没有任何自动化证据**：

  plugins/jeecgboot/jmreport_list_unauth.py   （JeecgBoot 报表列表未授权）
  plugins/chain/defaultpw_to_webshell_steps.py（链 2 步骤：默认口令登录 / 文件上传验证）
  plugins/chain/sql_to_rce_steps.py            （链 1 步骤：SQL 注入取库名 / 读配置 / 定时任务 RCE）

两个链步骤类不进主扫描路由表（由链引擎调用），但它们同样是「判定即结论」的代码；
jmreport 插件更是踩过 result 包装形态的漏报（2026-11-02 R10 实测）。

本文件给出它们的正/负样本断言，让 none 归零，门禁得以收紧到 --max-none 0。

三态契约（来自 plugins/base.py）：
  CONFIRMED = 拿到肯定证据；SAFE = 能证明不存在；UNKNOWN = 测不到（绝不冒充 SAFE）。
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import requests  # noqa: E402

from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN  # noqa: E402


class FakeResp:
    """最小响应桩：只提供插件用到的 text / status_code / json()"""

    def __init__(self, text="", status_code=200, headers=None):
        self.text = text
        self.status_code = status_code
        self.headers = headers if headers is not None else {"Content-Type": "application/json"}
        self.url = ""

    def json(self):
        return json.loads(self.text)


class FakeSession:
    """按 URL 返回响应；值为异常实例则抛出；值为 list 则按调用顺序依次返回"""

    def __init__(self, responses=None, default=None):
        self.responses = responses or {}
        self.default = default
        self.calls = []

    def _lookup(self, url):
        self.calls.append(url)
        if url in self.responses:
            value = self.responses[url]
            if isinstance(value, list):
                # 序列：弹出第一个，序列用尽后回退到最后一个（模拟同一接口的多次响应）
                return value.pop(0) if len(value) > 1 else value[0]
            return value
        if self.default is not None:
            return self.default
        return FakeResp("", 404)

    def get(self, url, **kwargs):
        value = self._lookup(url)
        if isinstance(value, Exception):
            raise value
        return value

    def post(self, url, **kwargs):
        value = self._lookup(url)
        if isinstance(value, Exception):
            raise value
        return value


def _json_resp(payload, status_code=200):
    return FakeResp(json.dumps(payload, ensure_ascii=False), status_code)


# ── JeecgBoot 报表列表未授权（plugins/jeecgboot/jmreport_list_unauth.py）────


def test_jmreport_list_unauth_confirmed_on_records():
    """未授权返回报表列表 JSON → CONFIRMED（result 包装形态，R10 实测的真实形态）"""
    from plugins.jeecgboot.jmreport_list_unauth import JeecgJmreportListUnauthPlugin

    payload = {"code": 200, "success": True, "result": {"records": [{"id": "1", "name": "月度报表"}], "total": 1}}
    sess = FakeSession({"http://target/jmreport/list?current=1&size=10": _json_resp(payload)})

    res = JeecgJmreportListUnauthPlugin().verify("http://target/", sess)
    assert res.status == STATUS_CONFIRMED, res.status
    assert res.url == "http://target/jmreport/list?current=1&size=10"
    assert "records" in res.evidence


def test_jmreport_list_unauth_safe_when_auth_required():
    """接口存在但要求认证（401）→ SAFE（能证明拿不到数据，不判 CONFIRMED）"""
    from plugins.jeecgboot.jmreport_list_unauth import JeecgJmreportListUnauthPlugin

    sess = FakeSession({"http://target/jmreport/list?current=1&size=10": FakeResp("unauthorized", 401)})

    res = JeecgJmreportListUnauthPlugin().verify("http://target/", sess)
    assert res.status == STATUS_SAFE, res.status


def test_jmreport_list_unauth_safe_on_login_page():
    """命中登录页（HTML 200）→ SAFE：裸子串匹配会把登录页误判成未授权，这里必须不误报"""
    from plugins.jeecgboot.jmreport_list_unauth import JeecgJmreportListUnauthPlugin

    html = "<html><body><form id='formLogin'>登录</form><script>var records=1;</script></body></html>"
    sess = FakeSession({"http://target/jmreport/list?current=1&size=10": FakeResp(html, 200)})

    res = JeecgJmreportListUnauthPlugin().verify("http://target/", sess)
    assert res.status == STATUS_SAFE, res.status


def test_jmreport_list_unauth_unknown_on_network_error():
    """网络异常 → UNKNOWN（测不到不等于不存在）"""
    from plugins.jeecgboot.jmreport_list_unauth import JeecgJmreportListUnauthPlugin

    sess = FakeSession(default=requests.exceptions.ConnectionError("boom"))

    res = JeecgJmreportListUnauthPlugin().verify("http://target/", sess)
    assert res.status == STATUS_UNKNOWN, res.status


# ── 链 2 步骤 1：默认口令登录（plugins/chain/defaultpw_to_webshell_steps.py）──


def test_chain_default_password_login_confirmed():
    """验证码关闭 + 登录返回 token → CONFIRMED，且 extra.login_token 带出凭证"""
    from plugins.chain.defaultpw_to_webshell_steps import DefaultPasswordLoginPlugin

    sess = FakeSession(
        {
            "http://target/captchaImage": _json_resp({"captchaEnabled": False}),
            "http://target/login": _json_resp({"code": 200, "token": "tok-abc"}),
        }
    )

    res = DefaultPasswordLoginPlugin().verify("http://target/", sess)
    assert res.status == STATUS_CONFIRMED, res.status
    assert res.extra.get("login_token") == "tok-abc"
    assert res.extra.get("username") == "admin"


def test_chain_default_password_login_safe_when_captcha_enabled():
    """验证码开启 → 链路不可行 → SAFE（不继续爆破）"""
    from plugins.chain.defaultpw_to_webshell_steps import DefaultPasswordLoginPlugin

    sess = FakeSession({"http://target/captchaImage": _json_resp({"captchaEnabled": True})})

    res = DefaultPasswordLoginPlugin().verify("http://target/", sess)
    assert res.status == STATUS_SAFE, res.status
    assert "验证码" in res.evidence
    assert "http://target/login" not in sess.calls, "验证码开启时不应再打登录接口"


def test_chain_default_password_login_unknown_on_captcha_error():
    """验证码接口异常 → UNKNOWN（无法确认验证码状态时不得继续爆破）"""
    from plugins.chain.defaultpw_to_webshell_steps import DefaultPasswordLoginPlugin

    sess = FakeSession(default=requests.exceptions.ConnectionError("boom"))

    res = DefaultPasswordLoginPlugin().verify("http://target/", sess)
    assert res.status == STATUS_UNKNOWN, res.status


# ── 链 2 步骤 2：文件上传验证（同文件）──────────────────────────────────────


def test_chain_file_upload_confirmed_when_jsp_allowed():
    """上传接口可达且 JSP 未被拦截 → CONFIRMED（jsp_allowed=True）"""
    from plugins.chain.defaultpw_to_webshell_steps import FileUploadVerifyPlugin

    ok_payload = {"code": 200, "data": {"url": "/profile/upload/probe.jsp", "fileName": "probe.jsp"}}
    sess = FakeSession({"http://target/common/upload": _json_resp(ok_payload)})

    res = FileUploadVerifyPlugin().verify("http://target/", sess)
    assert res.status == STATUS_CONFIRMED, res.status
    assert res.extra.get("jsp_allowed") is True


def test_chain_file_upload_confirmed_when_jsp_blocked():
    """上传接口可达但 JSP 被拦截 → CONFIRMED（jsp_allowed=False，风险降级）"""
    from plugins.chain.defaultpw_to_webshell_steps import FileUploadVerifyPlugin

    txt_payload = {"code": 200, "data": {"url": "/profile/upload/probe.txt", "fileName": "probe.txt"}}
    blocked = FakeResp(json.dumps({"code": 403, "msg": "文件类型不允许"}), 403)
    sess = FakeSession({"http://target/common/upload": [_json_resp(txt_payload), blocked]})

    res = FileUploadVerifyPlugin().verify("http://target/", sess)
    assert res.status == STATUS_CONFIRMED, res.status
    assert res.extra.get("jsp_allowed") is False
    assert res.severity == "medium"


def test_chain_file_upload_safe_when_auth_required():
    """上传接口需鉴权 → SAFE"""
    from plugins.chain.defaultpw_to_webshell_steps import FileUploadVerifyPlugin

    sess = FakeSession({"http://target/common/upload": _json_resp({"code": 401, "msg": "unauthorized"}, 401)})

    res = FileUploadVerifyPlugin().verify("http://target/", sess)
    assert res.status == STATUS_SAFE, res.status


# ── 链 1 步骤 1：SQL 注入提取库名（plugins/chain/sql_to_rce_steps.py）────────


def test_chain_sql_inject_extract_confirmed():
    """XPATH 报错回显库名 → CONFIRMED，extra.db_name 带出库名"""
    from plugins.chain.sql_to_rce_steps import SQLInjectExtractPlugin

    sess = FakeSession({"http://target/system/role/list": FakeResp("XPATH syntax error: '~ry_vue'", 500)})

    res = SQLInjectExtractPlugin().verify("http://target/", sess)
    assert res.status == STATUS_CONFIRMED, res.status
    assert res.extra.get("db_name") == "ry_vue"


def test_chain_sql_inject_extract_safe_on_clean_response():
    """无注入特征 → SAFE"""
    from plugins.chain.sql_to_rce_steps import SQLInjectExtractPlugin

    sess = FakeSession({"http://target/system/role/list": FakeResp('{"code":200,"rows":[]}', 200)})

    res = SQLInjectExtractPlugin().verify("http://target/", sess)
    assert res.status == STATUS_SAFE, res.status


def test_chain_sql_inject_extract_uses_post_params_datascope_and_strips_tilde():
    """回归：链步骤必须用 POST params[dataScope]（GET dataScope 在真实 4.6.0/4.6.1 不支持）"""
    from plugins.chain.sql_to_rce_steps import SQLInjectExtractPlugin

    class RecordingSession:
        def __init__(self):
            self.calls = []

        def post(self, url, **kwargs):
            self.calls.append(("post", url, kwargs))
            return FakeResp("XPATH syntax error: '~ry_factory_460~'", 200)

        def get(self, url, **kwargs):
            self.calls.append(("get", url, kwargs))
            return FakeResp('{"msg":"不支持\' GET\'请求","code":500}', 200)

    sess = RecordingSession()
    res = SQLInjectExtractPlugin().verify("http://target/", sess)
    assert res.status == STATUS_CONFIRMED, res.status
    assert res.extra.get("db_name") == "ry_factory_460"
    assert len(sess.calls) == 1 and sess.calls[0][0] == "post", sess.calls
    assert "params[dataScope]" in (sess.calls[0][2].get("data") or {}), sess.calls


# ── 链 1 步骤 2：配置文件读取（同文件）──────────────────────────────────────


_CONFIG_YAML = """server:
  port: 8080
spring:
  datasource:
    url: jdbc:mysql://127.0.0.1:3306/ry
    username: root
    password: db_secret_123
redis:
  host: 127.0.0.1
  password: redis_secret_456
"""


def test_chain_config_read_confirmed_and_masks_secrets():
    """读到配置文件 → CONFIRMED；明文口令只进 extra，证据里必须掩码"""
    from plugins.chain.sql_to_rce_steps import ConfigReadPlugin

    url = (
        "http://target/common/download/resource?resource="
        "/profile/../../../../../../../ruoyi-admin/src/main/resources/application.yml"
    )
    sess = FakeSession({url: FakeResp(_CONFIG_YAML, 200)})

    res = ConfigReadPlugin().verify("http://target/", sess)
    assert res.status == STATUS_CONFIRMED, res.status
    assert res.extra.get("db_password") == "db_secret_123"
    assert res.extra.get("redis_password") == "redis_secret_456"
    assert "db_secret_123" not in res.evidence, "证据里不得出现明文口令"
    assert "***" in res.evidence


def test_chain_config_read_safe_when_no_config():
    """全部路径未读到配置 → SAFE"""
    from plugins.chain.sql_to_rce_steps import ConfigReadPlugin

    sess = FakeSession(default=FakeResp("not found", 404))

    res = ConfigReadPlugin().verify("http://target/", sess)
    assert res.status == STATUS_SAFE, res.status


def test_chain_config_read_unknown_on_network_error():
    """全部路径网络异常 → UNKNOWN（不是 SAFE）"""
    from plugins.chain.sql_to_rce_steps import ConfigReadPlugin

    sess = FakeSession(default=requests.exceptions.ConnectionError("boom"))

    res = ConfigReadPlugin().verify("http://target/", sess)
    assert res.status == STATUS_UNKNOWN, res.status


# ── 链 1 步骤 3：定时任务 RCE 验证（同文件）────────────────────────────────


def test_chain_job_rce_confirmed_on_unauthorized_rows():
    """未授权返回含 invokeTarget 的任务列表 → CONFIRMED"""
    from plugins.chain.sql_to_rce_steps import JobRCEVerifyPlugin

    payload = '{"rows":[{"jobId":1,"invokeTarget":"com.example.Run"}]}'
    sess = FakeSession({"http://target/monitor/job/list": FakeResp(payload, 200)})

    res = JobRCEVerifyPlugin().verify("http://target/", sess)
    assert res.status == STATUS_CONFIRMED, res.status
    assert res.extra.get("vuln_type") == "job_rce"


def test_chain_job_rce_safe_when_auth_required():
    """跳登录页 → SAFE"""
    from plugins.chain.sql_to_rce_steps import JobRCEVerifyPlugin

    sess = FakeSession({"http://target/monitor/job/list": FakeResp("<html>login</html>", 200)})

    res = JobRCEVerifyPlugin().verify("http://target/", sess)
    assert res.status == STATUS_SAFE, res.status
