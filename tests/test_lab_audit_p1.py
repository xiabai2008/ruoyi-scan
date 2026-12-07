# P1 改良回归用例：I8 SSO 登录 / I9 头绕过 / I10 签名绕过 / I11 业务数据越权
#
# 每个插件都覆盖「命中 / 不命中 / 不可判定」三种走向，并断言证据不泄露凭据值。
import json

from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN
from core.login_chain import _extract_sso_code, _looks_sso_only
from plugins.common.business_data_scope import (
    ID_LADDER,
    BusinessDataScopePlugin,
    _looks_like_object_base,
    _person_of,
    _records_and_persons,
)
from plugins.common.header_auth_bypass import HeaderAuthBypassPlugin
from plugins.common.signed_api_bypass import (
    CANONICAL_TEMPLATES,
    SignedApiBypassPlugin,
    _api_prefixes,
    _extract_secret,
    _sorted_query,
)

# ============================================================
# I8：SSO 授权码流程
# ============================================================


def test_extract_sso_code_from_html():
    assert _extract_sso_code('<a href="/sso/callback?code=AbC123xyz">') == "AbC123xyz"


def test_extract_sso_code_from_json_fragment():
    assert _extract_sso_code('{"code":"d3f4ultT0ken"}') == "d3f4ultT0ken"


def test_extract_sso_code_rejects_business_status_code():
    """`code=200` 是业务状态码，不能当授权码"""
    assert _extract_sso_code('<div data-code="200">') == ""


def test_looks_sso_only_detects_unsupported_content_type():
    """N1 实测的错误语义：本地登录只留外壳"""
    assert _looks_sso_only("fail: code=500 msg=Content-Type 'application/x-www-form-urlencoded' is not supported")


def test_looks_sso_only_ignores_plain_bad_password():
    """普通密码错误不应触发 SSO 降级（避免多余请求）"""
    assert not _looks_sso_only("fail: 用户名或密码错误")


# ============================================================
# I9：自定义头鉴权绕过
# ============================================================


class _Resp:
    def __init__(self, status=200, text="", ctype="application/json"):
        self.status_code = status
        self.text = text
        self.content = text.encode()
        self.headers = {"Content-Type": ctype}


USERS_JSON = json.dumps({"code": 200, "rows": [{"userId": 1, "userName": "admin"}], "total": 1})


class _HeaderSession:
    """带自定义头的会话；anonymous() 返回自身副本但不带头"""

    def __init__(self, headers, router):
        self.headers = dict(headers)
        self.router = router
        self.requested = []
        self.closed = False

    def get(self, url, headers=None, **kwargs):
        self.requested.append((url, headers))
        return self.router(url, headers)

    def anonymous(self):
        return _HeaderSession({}, self.router)

    def close(self):
        self.closed = True


def test_header_bypass_confirmed_on_differential():
    """N2-03 形态：匿名 403，带头 200 + 业务数据"""

    def router(url, headers):
        if headers and "X-Internal-Service" in headers:
            return _Resp(200, USERS_JSON)
        return _Resp(403, '{"code":403,"msg":"无权访问该内部服务"}')

    session = _HeaderSession({"X-Internal-Service": "secret-value"}, router)
    result = HeaderAuthBypassPlugin().verify("http://127.0.0.1:19152", session)
    assert result.status == STATUS_CONFIRMED
    assert "X-Internal-Service" in result.evidence


def test_header_bypass_evidence_hides_header_value():
    """头值本身是凭据，绝不能出现在证据里"""

    def router(url, headers):
        if headers and "X-Internal-Service" in headers:
            return _Resp(200, USERS_JSON)
        return _Resp(403, "forbidden")

    session = _HeaderSession({"X-Internal-Service": "top-secret-value"}, router)
    result = HeaderAuthBypassPlugin().verify("http://127.0.0.1:19152", session)
    assert "top-secret-value" not in result.evidence


def test_header_bypass_unknown_without_custom_header():
    """没提供自定义头 → UNKNOWN（没有可验证的假设），并给出操作提示"""
    session = _HeaderSession({}, lambda url, headers: _Resp(403, "forbidden"))
    result = HeaderAuthBypassPlugin().verify("http://127.0.0.1:19152", session)
    assert result.status == STATUS_UNKNOWN
    assert "--auth header" in result.evidence


def test_header_bypass_safe_when_anonymous_already_open():
    """匿名本来就能访问：不是头绕过（属另一个问题），不得 CONFIRMED"""

    def router(url, headers):
        return _Resp(200, USERS_JSON)

    session = _HeaderSession({"X-Tenant": "t1"}, router)
    result = HeaderAuthBypassPlugin().verify("http://127.0.0.1:19152", session)
    assert result.status == STATUS_SAFE


def test_header_bypass_safe_when_header_still_denied():
    """带头仍被拒 → SAFE"""

    def router(url, headers):
        return _Resp(403, "forbidden")

    session = _HeaderSession({"X-Tenant": "t1"}, router)
    result = HeaderAuthBypassPlugin().verify("http://127.0.0.1:19152", session)
    assert result.status == STATUS_SAFE


# ============================================================
# I10：签名接口绕过
# ============================================================

N3_CONFIG = """# 配置备份
spring:
  datasource:
    password: DbPass#2021
sign:
  # HMAC-SHA256 密钥
  secret: GnDl@2022#SignKey
  exclude-urls: /api/open/version
"""


def test_extract_secret_keeps_hash_inside_value():
    """N3 的密钥含 `#`：不能被行尾注释规则截断"""
    assert _extract_secret(N3_CONFIG) == "GnDl@2022#SignKey"


def test_extract_secret_handles_properties_style():
    assert _extract_secret("sign.secret=Abc@123#Xyz\n") == "Abc@123#Xyz"


def test_extract_secret_rejects_short_value():
    assert _extract_secret("secret: abc\n") == ""


def test_api_prefixes_derived_from_config():
    prefixes = _api_prefixes(N3_CONFIG)
    assert "/api/open" in prefixes


def test_sorted_query_normalizes_order():
    assert _sorted_query("b=2&a=1") == "a=1&b=2"
    assert _sorted_query("") == ""


def test_canonical_templates_cover_documented_form():
    """第一条模板必须就是文档/靶场记录的 METHOD\\nURI\\nQuery\\nTs\\nNonce"""
    assert CANONICAL_TEMPLATES[0] == "{method}\n{uri}\n{query}\n{ts}\n{nonce}"


class _SignSession:
    """模拟「要求签名」的开放接口：校验 HMAC"""

    def __init__(self, secret, payload):
        self.secret = secret
        self.payload = payload
        self.signed_ok = False

    def get(self, url, headers=None, **kwargs):
        import hashlib
        import hmac as _hmac
        from urllib.parse import urlsplit

        if not headers:
            return _Resp(403, '{"code":"MISSING_SIGN","message":"缺少签名参数"}')
        ts = headers.get("X-Timestamp", "")
        nonce = headers.get("X-Nonce", "")
        sig = headers.get("X-Sign", "")
        parts = urlsplit(url)
        for template in CANONICAL_TEMPLATES:
            canonical = template.format(
                method="GET",
                uri=parts.path or "/",
                query=_sorted_query(parts.query),
                ts=ts,
                nonce=nonce,
                with_query=(parts.path or "/") + (("?" + parts.query) if parts.query else ""),
            )
            expect = _hmac.new(self.secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
            if _hmac.compare_digest(expect, sig):
                self.signed_ok = True
                return _Resp(200, self.payload)
        return _Resp(403, '{"code":"INVALID_SIGN","message":"签名校验失败"}')


def test_signed_api_bypass_confirmed_with_leaked_secret():
    """N3-05 形态：密钥来自泄露配置，签名后读到业务数据"""
    payload = json.dumps({"code": "OK", "rows": [{"customerNo": "04070001"}]})

    class _CfgSession(_SignSession):
        def get(self, url, headers=None, **kwargs):
            if url.endswith(".bak") or url.endswith(".yml"):
                return _Resp(200, N3_CONFIG)
            return super().get(url, headers=headers, **kwargs)

    session = _CfgSession("GnDl@2022#SignKey", payload)
    result = SignedApiBypassPlugin().verify("http://127.0.0.1:19153", session)
    assert result.status == STATUS_CONFIRMED
    assert "签名" in result.evidence


def test_signed_api_evidence_hides_secret():
    payload = json.dumps({"code": "OK", "rows": [{"a": 1}]})

    class _CfgSession(_SignSession):
        def get(self, url, headers=None, **kwargs):
            if url.endswith(".bak"):
                return _Resp(200, N3_CONFIG)
            return super().get(url, headers=headers, **kwargs)

    session = _CfgSession("GnDl@2022#SignKey", payload)
    result = SignedApiBypassPlugin().verify("http://127.0.0.1:19153", session)
    assert "GnDl@2022#SignKey" not in result.evidence


def test_signed_api_unknown_when_secret_masked():
    """N3 safe 姿态：配置可访问但密钥打码 → UNKNOWN（不冒充 SAFE）"""
    masked = N3_CONFIG.replace("GnDl@2022#SignKey", "******")

    class _CfgSession(_SignSession):
        def get(self, url, headers=None, **kwargs):
            if url.endswith(".bak"):
                return _Resp(200, masked)
            return _Resp(403, '{"code":"MISSING_SIGN"}')

    session = _CfgSession("unused", "{}")
    result = SignedApiBypassPlugin().verify("http://127.0.0.1:19153", session)
    assert result.status == STATUS_UNKNOWN


def test_signed_api_unknown_without_config():
    class _NoCfg:
        def get(self, url, headers=None, **kwargs):
            return _Resp(404, "")

    result = SignedApiBypassPlugin().verify("http://127.0.0.1:19153", _NoCfg())
    assert result.status == STATUS_UNKNOWN


# ============================================================
# I11：业务数据越权
# ============================================================


def test_records_and_persons_extracts_name():
    body = json.dumps({"code": 0, "data": {"applicantName": "赵敏", "amount": 1280}})
    records, persons = _records_and_persons(body)
    assert len(records) == 1
    assert persons == ["赵敏"]


def test_person_of_returns_empty_when_missing():
    assert _person_of({"amount": 1}) == ""


def test_object_base_heuristic():
    assert _looks_like_object_base("http://h/biz/reimburse")
    assert not _looks_like_object_base("http://h/hr/salary/list")
    assert not _looks_like_object_base("http://h/api?x=1")


def test_id_ladder_covers_block_boundaries():
    """N4 的他人单据 2001 必须落在梯子里"""
    assert 2001 in ID_LADDER
    assert 1001 in ID_LADDER


def test_business_scope_unknown_without_lowpriv():
    class _S:
        pass

    result = BusinessDataScopePlugin().verify("http://127.0.0.1:19154", _S())
    assert result.status == STATUS_UNKNOWN
    assert "--surface-account" in result.evidence
