# I11 业务数据越权的行为级测试（补覆盖率 + 锁死判定纪律）
#
# 覆盖两条真实形态：
#   N1：低权账号读「全员列表」→ 数据范围缺失（列表越权）
#   N4：低权账号按 id 读「他人单据」→ 对象级 IDOR
# 以及关键守卫：自己那条记录不得被当成他人记录、注销链接不得被爬、空数据判 UNKNOWN。
import json

from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN
from plugins.common.business_data_scope import (
    BusinessDataScopePlugin,
    _is_safe_to_crawl,
    _looks_like_object_base,
    _owned_by,
    _person_of,
    _records_and_persons,
)

TARGET = "http://127.0.0.1:19154"


class _Resp:
    def __init__(self, status=200, text="", ctype="application/json"):
        self.status_code = status
        self.text = text
        self.content = text.encode()
        self.headers = {"Content-Type": ctype}


def _json(obj) -> str:
    return json.dumps(obj, ensure_ascii=False)


class _LowSession:
    """可编程的低权会话：按路径返回预置响应，并记录请求"""

    def __init__(self, routes, root=TARGET):
        self.routes = routes
        self.root = root
        self.requested = []
        self.closed = False
        self.surface_account = ("zhaomin", "Emp@2026")

    def get(self, url, **kwargs):
        self.requested.append(url)
        # 根路径精确匹配（避免 "19154/" 这类宽 key 吞掉所有子路径）
        if url.rstrip("/") == self.root and "ROOT" in self.routes:
            resp = self.routes["ROOT"]
            return resp(url) if callable(resp) else resp
        for suffix, resp in self.routes.items():
            if suffix == "ROOT":
                continue
            if suffix in url:
                return resp(url) if callable(resp) else resp
        return _Resp(404, "{}")

    def close(self):
        self.closed = True


def _patch_login(monkeypatch, session):
    """把 isolated_auth_session 替换成直接产出会话（避免真登录）"""
    from contextlib import contextmanager

    @contextmanager
    def _fake(target, user, pwd, timeout=None, parent=None):
        yield session, True, "ok"

    monkeypatch.setattr("plugins.common.business_data_scope.isolated_auth_session", _fake)


# ============================================================
# 基础辅助
# ============================================================


def test_owned_by_matches_login_name():
    assert _owned_by({"createBy": "zhaomin"}, "zhaomin")
    assert not _owned_by({"createBy": "other"}, "zhaomin")
    assert not _owned_by({}, "zhaomin")


def test_person_of_prefers_known_keys():
    assert _person_of({"applicantName": "赵敏", "createBy": "x"}) == "赵敏"
    assert _person_of({"createBy": "x"}) == ""


def test_records_and_persons_reads_nested_data():
    body = _json({"code": 0, "data": {"applicantName": "李晓东", "amount": 1}})
    records, persons = _records_and_persons(body)
    assert len(records) == 1 and persons == ["李晓东"]


def test_records_and_persons_handles_rows_list():
    body = _json({"rows": [{"empName": "李婷"}, {"empName": "王强"}]})
    _records, persons = _records_and_persons(body)
    assert set(persons) == {"李婷", "王强"}


def test_records_and_persons_rejects_non_json():
    assert _records_and_persons("<html>login</html>") == ([], [])


def test_object_base_heuristics():
    assert _looks_like_object_base("http://h/biz/reimburse")
    assert not _looks_like_object_base("http://h/biz/reimburse/list")
    assert not _looks_like_object_base("http://h/biz?x=1")


def test_destructive_paths_are_not_crawled():
    """爬虫绝不能 GET 注销/写操作路径（N4 会话被 /logout 干掉过）"""
    assert not _is_safe_to_crawl("http://h/logout")
    assert not _is_safe_to_crawl("http://h/system/user/delete")
    assert not _is_safe_to_crawl("http://h/biz/reimburse/update")
    assert _is_safe_to_crawl("http://h/biz/reimburse/list")


# ============================================================
# N1 形态：列表数据范围缺失
# ============================================================


def test_list_scope_confirmed_when_others_visible(monkeypatch):
    """低权列表返回多人记录，且存在 owner≠本人 的行 → CONFIRMED"""
    rows = [
        {"empName": "李婷", "createBy": "finance"},
        {"empName": "王强", "createBy": "finance"},
        {"empName": "赵敏", "createBy": "finance"},
    ]
    session = _LowSession(
        {
            "/getInfo": _Resp(200, _json({"code": 200, "user": {"userId": 4, "nickName": "李婷"}})),
            "/hr/salary/list": _Resp(200, _json({"code": 200, "rows": rows, "total": 3120})),
            "/hr/attendance/list": _Resp(404, "{}"),
            "/hr/employee/list": _Resp(404, "{}"),
            "/biz/reimburse/list": _Resp(404, "{}"),
            "/biz/reimburse": _Resp(404, "{}"),
            "/business/approval": _Resp(404, "{}"),
            "/business/invoice": _Resp(404, "{}"),
        }
    )
    _patch_login(monkeypatch, session)
    result = BusinessDataScopePlugin().verify("http://127.0.0.1:19151", session)
    assert result.status == STATUS_CONFIRMED
    assert "数据范围" in result.name


def test_list_scope_safe_when_only_own_records(monkeypatch):
    """safe 姿态：低权只看到本部门/本人 → SAFE"""
    rows = [{"empName": "李婷", "createBy": "zhaomin"}]
    session = _LowSession(
        {
            "/getInfo": _Resp(200, _json({"code": 200, "user": {"userId": 4, "nickName": "李婷"}})),
            "/hr/salary/list": _Resp(200, _json({"code": 200, "rows": rows})),
            "/hr/attendance/list": _Resp(404, "{}"),
            "/hr/employee/list": _Resp(404, "{}"),
            "/biz/reimburse/list": _Resp(404, "{}"),
            "/biz/reimburse": _Resp(404, "{}"),
        }
    )
    _patch_login(monkeypatch, session)
    result = BusinessDataScopePlugin().verify("http://127.0.0.1:19151", session)
    assert result.status == STATUS_SAFE


# ============================================================
# N4 形态：对象级 IDOR
# ============================================================


def _n4_routes(own_id=1001, other_id=2001):
    def _detail(url):
        rid = int(url.rstrip("/").rsplit("/", 1)[-1])
        if rid == own_id:
            return _Resp(200, _json({"code": 0, "data": {"createBy": "zhaomin", "applicantName": "赵敏"}}))
        if rid == other_id:
            return _Resp(200, _json({"code": 0, "data": {"createBy": "lixiaodong", "applicantName": "李晓东"}}))
        return _Resp(404, _json({"code": 500, "msg": "报销单不存在"}))

    return {
        # 根页面（登录后菜单）里链接到报销列表页 —— BFS 的起点
        "ROOT": _Resp(
            200,
            '<html><a href="/biz/reimburse">费用报销</a><a href="/logout">退出</a></html>',
            "text/html",
        ),
        "/biz/reimburse/": _detail,
        "/biz/reimburse": _Resp(200, "<html>费用报销</html>", "text/html"),
        "/hr/salary/list": _Resp(404, "{}"),
        "/hr/attendance/list": _Resp(404, "{}"),
        "/hr/employee/list": _Resp(404, "{}"),
        "/biz/reimburse/list": _Resp(404, "{}"),
        "/business/approval": _Resp(404, "{}"),
        "/business/invoice": _Resp(404, "{}"),
    }


def test_object_idor_confirmed_on_other_record(monkeypatch):
    """N4-03：按 id 读到他人单据 → CONFIRMED（自己那条不能误判）"""
    session = _LowSession(_n4_routes())
    _patch_login(monkeypatch, session)
    result = BusinessDataScopePlugin().verify(TARGET, session)
    assert result.status == STATUS_CONFIRMED
    assert "IDOR" in result.name or "对象级" in result.name


def test_object_idor_evidence_has_no_names(monkeypatch):
    """证据不得输出姓名/工号/金额"""
    session = _LowSession(_n4_routes())
    _patch_login(monkeypatch, session)
    result = BusinessDataScopePlugin().verify(TARGET, session)
    for secret in ("赵敏", "李晓东", "zhaomin", "lixiaodong"):
        assert secret not in result.evidence


def test_object_idor_safe_when_all_records_own(monkeypatch):
    """只有本人记录 → SAFE（不能把自己的记录当他人）"""
    routes = _n4_routes()
    routes["/biz/reimburse/"] = lambda url: _Resp(
        200, _json({"code": 0, "data": {"createBy": "zhaomin", "applicantName": "赵敏"}})
    )
    session = _LowSession(routes)
    _patch_login(monkeypatch, session)
    result = BusinessDataScopePlugin().verify(TARGET, session)
    assert result.status == STATUS_SAFE


# ============================================================
# 边界：无低权账号 / 取不到身份 / 无端点
# ============================================================


def test_unknown_without_surface_account():
    class _NoAcct:
        surface_account = None

    result = BusinessDataScopePlugin().verify(TARGET, _NoAcct())
    assert result.status == STATUS_UNKNOWN
    assert "--surface-account" in result.evidence


def test_unknown_when_login_fails(monkeypatch):
    from contextlib import contextmanager

    @contextmanager
    def _fail(target, user, pwd, timeout=None, parent=None):
        yield None, False, "bad-credentials"

    monkeypatch.setattr("plugins.common.business_data_scope.isolated_auth_session", _fail)

    class _Acct:
        surface_account = ("zhaomin", "wrong")

    result = BusinessDataScopePlugin().verify(TARGET, _Acct())
    assert result.status == STATUS_UNKNOWN
    assert "登录失败" in result.evidence


def test_unknown_when_no_identity_and_no_endpoints(monkeypatch):
    """无身份端点且无业务端点 → UNKNOWN（不冒充 SAFE）"""
    session = _LowSession({})
    _patch_login(monkeypatch, session)
    result = BusinessDataScopePlugin().verify(TARGET, session)
    assert result.status == STATUS_UNKNOWN


def test_identity_falls_back_to_login_name(monkeypatch):
    """没有 /getInfo 时，身份基准至少含登录名（N4 路径）"""
    session = _LowSession(_n4_routes())
    plugin = BusinessDataScopePlugin()
    identity = plugin._fetch_identity(TARGET, session, "zhaomin")
    assert identity is not None
    assert "zhaomin" in identity["names"]


def test_object_ladder_bootstraps_own_display_name(monkeypatch):
    """对象梯子阶段 A：从 owner==登录名 的记录学到本人姓名，避免误判自己"""
    session = _LowSession(_n4_routes())
    plugin = BusinessDataScopePlugin()
    identity = {"names": {"zhaomin"}, "ids": set(), "user": "zhaomin"}
    plugin._check_object_idor(session, TARGET + "/biz/reimburse", identity, {"left": 20})
    assert "赵敏" in identity["names"]
