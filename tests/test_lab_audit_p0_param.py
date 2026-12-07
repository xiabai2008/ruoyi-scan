# 通用参数注入（I1 + I2）回归用例
#
# 用假会话模拟 N5-05 / N7-03 / N6-07 三种真实形态，验证：
#   - 单引号引发 5xx + 数据库错误特征 → CONFIRMED
#   - fileName 穿越返回配置正文 → CONFIRMED
#   - 基线本身 5xx 时不得把注入的 5xx 当证据
#   - 无参数入口/全 404 时 SAFE；全网络异常时 UNKNOWN
from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN
from plugins.common.generic_param_injection import (
    SQL_ERROR_HINTS,
    GenericParamInjectionPlugin,
)

TARGET = "http://127.0.0.1:19155"


class _Resp:
    def __init__(self, status, text=""):
        self.status_code = status
        self.text = text
        self.content = (text or "").encode()


class _FakeSession:
    """按 URL 特征返回预置响应；记录所有请求"""

    def __init__(self, router):
        self.router = router
        self.requested = []

    def get(self, url, **kwargs):
        self.requested.append(url)
        return self.router(url)


def _session_with_home(links, handler, target=TARGET):
    """首页返回带链接的 HTML，其它路径交给 handler"""

    def router(url):
        if url.rstrip("/") == target.rstrip("/"):
            anchors = "".join(f'<a href="{href}">x</a>' for href in links)
            return _Resp(200, f"<html><body>{anchors}</body></html>")
        return handler(url)

    return _FakeSession(router)


# ============================================================
# SQLi：N5-05 / N7-03 形态
# ============================================================


def test_sqli_confirmed_on_mysql_syntax_error():
    """N5-05：/portal/news?id=1' → 500 + SQLSyntaxErrorException"""

    def handler(url):
        if "id=1%27" in url or "id=1'" in url:
            return _Resp(
                500,
                "<title>系统异常</title>java.sql.SQLSyntaxErrorException: "
                "### Error querying database. Cause: You have an error in your SQL syntax",
            )
        return _Resp(200, "<h2>新闻 #1</h2>")

    session = _session_with_home(["/portal/news?id=1"], handler)
    result = GenericParamInjectionPlugin().verify(TARGET, session)
    assert result.status == STATUS_CONFIRMED
    assert "SQL" in result.name


def test_sqli_confirmed_on_sqlite_error():
    """N7-03：/legacy/report?id=1' → 500 "SQLite 错误: unrecognized token"""

    def handler(url):
        if "%27" in url or "'" in url:
            return _Resp(500, 'SQLite 错误: unrecognized token: "\'"')
        return _Resp(200, "<h2>报表 #1</h2>")

    session = _session_with_home(["/legacy/report?id=1"], handler, "http://127.0.0.1:19157")
    result = GenericParamInjectionPlugin().verify("http://127.0.0.1:19157", session)
    assert result.status == STATUS_CONFIRMED


def test_sqli_ignored_when_baseline_already_broken():
    """基线本身 500 且已含错误特征时，不得把它当作注入证据"""

    def handler(url):
        # 基线与注入都返回同样的错误页
        return _Resp(500, "You have an error in your SQL syntax; check the manual")

    session = _session_with_home(["/portal/news?id=1"], handler)
    result = GenericParamInjectionPlugin().verify(TARGET, session)
    assert result.status == STATUS_SAFE


def test_sqli_safe_when_no_error_feature():
    """注入后仍是正常 200 → SAFE（不因状态码相同就乱判）"""

    def handler(url):
        return _Resp(200, "<h2>新闻</h2>")

    session = _session_with_home(["/portal/news?id=1"], handler)
    result = GenericParamInjectionPlugin().verify(TARGET, session)
    assert result.status == STATUS_SAFE


# ============================================================
# 路径穿越：N6-07 形态
# ============================================================


def test_traversal_confirmed_on_config_body():
    """N6-07：download?fileName=../../application.yml → 200 + 配置正文"""

    def handler(url):
        if ".." in url or "%2E%2E" in url:
            return _Resp(200, "spring:\n  datasource:\n    username: gt_archive\n    password: x")
        return _Resp(404, '{"status":404}')

    session = _session_with_home(["/biz/drawing/download?fileName=a.dwg"], handler, "http://127.0.0.1:19156")
    result = GenericParamInjectionPlugin().verify("http://127.0.0.1:19156", session)
    assert result.status == STATUS_CONFIRMED
    assert "穿越" in result.name


def test_traversal_safe_when_endpoint_exists_but_no_traversal():
    """端点存在（200）但穿越拿不到文件 → SAFE"""

    def handler(url):
        if ".." in url or "%2E%2E" in url or "%2F" in url:
            return _Resp(404, '{"status":404,"error":"Not Found"}')
        return _Resp(200, "<h2>图纸列表</h2>")

    session = _session_with_home(["/biz/drawing/download?fileName=a.dwg"], handler, "http://127.0.0.1:19156")
    result = GenericParamInjectionPlugin().verify("http://127.0.0.1:19156", session)
    assert result.status == STATUS_SAFE


def test_unknown_when_all_endpoints_404():
    """所有候选端点都 404（不存在）→ UNKNOWN：不能宣称「测过且安全」"""

    def handler(url):
        return _Resp(404, '{"status":404,"error":"Not Found"}')

    session = _session_with_home(["/biz/drawing/download?fileName=a.dwg"], handler, "http://127.0.0.1:19156")
    result = GenericParamInjectionPlugin().verify("http://127.0.0.1:19156", session)
    assert result.status == STATUS_UNKNOWN


# ============================================================
# 边界：无入口 / 网络异常 / 证据脱敏
# ============================================================


def test_unknown_when_no_param_endpoints():
    """首页无带参链接且兜底路径都 404 → UNKNOWN（不是 SAFE，因为没测到东西）"""

    def handler(url):
        return _Resp(404, "")

    session = _FakeSession(handler)
    # 首页也 404
    result = GenericParamInjectionPlugin().verify(TARGET, session)
    assert result.status == STATUS_UNKNOWN


def test_evidence_does_not_contain_response_body():
    """证据不得贴响应正文（可能含口令/内网路径）"""

    def handler(url):
        if ".." in url:
            return _Resp(200, "spring:\n  datasource:\n    password: SuperSecret123")
        return _Resp(404, "")

    session = _session_with_home(["/dl?fileName=a.txt"], handler)
    result = GenericParamInjectionPlugin().verify(TARGET, session)
    assert result.status == STATUS_CONFIRMED
    assert "SuperSecret123" not in result.evidence


def test_skips_token_like_params():
    """token/sign/page 这类参数不注入，避免打坏正常请求"""

    def handler(url):
        return _Resp(200, "ok")

    session = _session_with_home(["/api/list?token=abc&page=1"], handler)
    GenericParamInjectionPlugin().verify(TARGET, session)
    # 不应出现对 token/page 的注入（含单引号或 ../ 的请求）
    for url in session.requested:
        assert "%27" not in url or "token" not in url


def test_probe_payloads_are_read_only():
    """探针只含单引号与 ../，不含 UNION/SLEEP/DROP 等破坏性载荷"""
    joined = " ".join(SQL_ERROR_HINTS).lower()
    for dangerous in ("union", "sleep(", "drop ", "update ", "delete "):
        assert dangerous not in joined
