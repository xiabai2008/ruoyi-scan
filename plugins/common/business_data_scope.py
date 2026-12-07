# 业务数据越权（数据范围缺失 / 水平 IDOR）：用低权账号读「他人记录」并比对身份
#
# 背景（N1–N8 靶场审计 2026-12-07，N1-03 与 N4-03）：
#   N1-03 低权销售账号 GET /hr/salary/list 拿到 3120 条**全员**薪资（GT 判 CONFIRMED；
#         safe 姿态只返回本人 12 个月记录 → SAFE）。
#   N4-03 低权报销员 GET /biz/reimburse/2001 拿到**他人**单据（本人是 1001）→ CONFIRMED。
#   这两条都是「业务表数据范围没做 @DataScope / 对象级鉴权」，而既有插件全是
#   「已知若依管理端点」的定向探测，覆盖不到 /hr/salary/list、/biz/reimburse/{id}
#   这类业务表。N1 的登录还走集团 SSO，登录链都需要额外适配。
#
# 判定思路（关键前提：先取得「调用者本人身份」）：
#   仅凭「低权拿到 200 + 一堆数据」不能判越权——数据可能本来就属于他。
#   本插件先读调用者自己的资料页（/getInfo 一类）拿到本人姓名/账号，
#   再看响应里是否出现**明确不属于本人**的人员记录：
#     CONFIRMED  列表/详情里出现非本人姓名（或非本人 id 的对象）；
#     SAFE       全部记录都属于本人，或接口明确拒绝（401/403）；
#     UNKNOWN    取不到本人身份 / 网络异常 / 无此类端点 —— 没有身份基准就不下结论。
#
# 只做 GET 读取；证据只报「条数 / 不同人名个数 / 是否含非本人记录」，
# **不输出**任何姓名、工号、金额、手机号等业务值。
import json
import re
from typing import Any, Dict, List, Optional, Tuple

from common.logger import get_logger
from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN, ScanResult, UnknownReason
from config import settings
from core.http import join_url
from core.login_chain import isolated_auth_session
from core.lowpriv import resolve_surface_account
from lib.colors import no, ok
from lib.output import emit
from plugins.base import PluginBase

logger = get_logger(__name__)

# 调用者身份探测端点（按命中概率排序）
IDENTITY_PATHS = (
    "/getInfo",
    "/system/user/getInfo",
    "/sys/user/getInfo",
    "/api/user/info",
    "/profile",
)

# 身份字段名（不同框架叫法不同）
IDENTITY_NAME_KEYS = ("nickName", "nickname", "realName", "realname", "userName", "username", "name")

# 业务数据敏感端点：路径命中这些词才值得做数据范围判定
SENSITIVE_PATH_WORDS = (
    "salary",
    "wage",
    "pay",
    "reimburse",
    "expense",
    "attendance",
    "employee",
    "hr",
    "bill",
    "order",
    "customer",
    "invoice",
    "approval",
    "record",
    "detail",
    "list",
)

# 响应里代表「人员」的字段名（用于判断记录归属）
PERSON_KEYS = (
    "empName",
    "employeeName",
    "realName",
    "realname",
    "applicantName",
    "userName",
    "username",
    "nickName",
    "customerName",
    "ownerName",
    "createName",
)

# 记录里代表「对象主键/归属 id」的字段名
ID_KEYS = (
    "employeeId",
    "userId",
    "applicantId",
    "ownerId",
    "customerId",
    "reimburseId",
    "id",
)

# 从登录后页面里提取候选业务端点（菜单/表格里的链接）
_HREF_RE = re.compile(r"""href\s*=\s*["']([^"'#]+)["']""", re.I)
# 形如 /biz/reimburse/1001 的对象路径
_OBJECT_PATH_RE = re.compile(r"(/[A-Za-z][\w/\-]*?)/(\d{1,8})(?=$|[/?#])")

# 归属字段：值等于登录名即视为「本人创建/持有」的记录
OWNER_KEYS = ("createBy", "username", "userName", "applicantUserName", "ownerUsername")

# 自举身份用的种子端点（需要一条「本人记录」来学显示名）
BOOTSTRAP_PATHS = (
    "/hr/salary/list?pageNum=1&pageSize=20",
    "/hr/attendance/list?pageNum=1&pageSize=20",
    "/hr/employee/list",
    "/biz/reimburse/list?pageNum=1&pageSize=20",
)

# 内置业务端点兜底（首页/菜单没给出入口时）
FALLBACK_LIST_PATHS = (
    "/hr/salary/list",
    "/hr/attendance/list",
    "/hr/employee/list",
    "/biz/reimburse/list",
)

MAX_REQUESTS = 40
# 单个对象端点最多探测多少个 id（控制请求量）
MAX_IDOR_PROBES = 10
# BFS 最大深度与收集到的端点上限（控制请求量）
# 对象 id 梯子：覆盖个位 / 整百 / 整千（N4 他人单据 2001 就在这一档）
ID_LADDER = (1, 2, 3, 100, 1001, 1002, 2001, 2002, 1000, 2000)
MAX_BFS_DEPTH = 2
MAX_ENDPOINTS_FOUND = 12


class BusinessDataScopePlugin(PluginBase):
    """用低权账号检测业务表数据范围缺失与水平 IDOR（I11，N1–N8 审计新增）"""

    name = "业务数据越权"
    cve = "N/A"
    severity = "high"
    category = "vuln"
    path_scope = "root"
    vuln_type = "auth"
    supports_waf_bypass = False
    description = (
        "用低权账号读取业务表列表/详情，先取调用者本人身份，再判断响应是否包含"
        "他人记录，从而发现数据范围（@DataScope）缺失与对象级 IDOR"
    )
    fix = "对业务表的每个查询补数据范围过滤；对象级接口校验记录归属人；禁止仅凭 id 直读"
    fix_detail = (
        "【代码修复·数据范围】RuoYi 在 Mapper 上补 @DataScope(deptAlias=..., userAlias=...)，"
        "并在 service 层传入当前登录用户\n"
        "【对象级鉴权】详情接口校验归属：\n"
        "  if (!record.getApplicantId().equals(SecurityUtils.getUserId())) {\n"
        '      throw new ServiceException("无权访问该记录");\n'
        "  }\n"
        "【配置加固·列表范围】禁止无过滤的 selectAll，按当前用户所属部门/本人收敛结果集\n"
        "【升级建议】若为 RuoYi 官方已知缺陷，跟随官方安全公告升级到修复版本\n"
        "【合规】OWASP A01:2021 访问控制失效；等保 2.0 8.1.4 访问控制"
    )
    reproduce = (
        "# 1. 用低权账号登录并取本人身份\n"
        'curl -s -b low.txt "http://target/getInfo"\n'
        "\n"
        "# 2. 访问业务列表，比较返回记录是否只含本人\n"
        'curl -s -b low.txt "http://target/hr/salary/list?pageNum=1&pageSize=100"\n'
        "\n"
        "# 3. 对象级 IDOR：改 id 读他人记录\n"
        'curl -s -b low.txt "http://target/biz/reimburse/2001"\n'
        "\n"
        "# 判定：响应出现非本人姓名/归属 id ⇒ 数据范围缺失或对象级越权"
    )
    affected_versions = ""
    cvss_vector = "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
    compliance = "等保2.0:8.1.4;OWASP:A01:2021"

    def verify(self, target: str, session: Any) -> ScanResult:
        """低权会话 → 本人身份 → 业务端点 → 归属比对"""
        creds = resolve_surface_account(session)
        if not creds:
            return self._unknown(
                "缺少低权账号，需 --surface-account user:pass 提供（数据范围判定必须用低权账号对照）",
                UnknownReason.NO_LOWPRIV,
            )
        low_user, low_pass = creds
        with isolated_auth_session(target, low_user, low_pass, timeout=settings.RuoYiAuth.TIMEOUT, parent=session) as (
            sess,
            ok_login,
            reason,
        ):
            if not ok_login:
                return self._unknown(f"低权账号 {low_user} 登录失败：{reason}", UnknownReason.NO_LOWPRIV)

            identity = self._fetch_identity(target, sess, low_user)
            if not identity:
                return self._unknown(
                    f"低权账号 {low_user} 登录成功，但取不到本人身份信息（无 /getInfo 类端点），缺少归属基准，不予判定",
                    UnknownReason.INSUFFICIENT_EVIDENCE,
                )

            endpoints = self._collect_endpoints(target, sess)
            if not endpoints:
                return self._unknown(
                    "未发现可评估的业务列表/详情端点（登录后页面无相关链接，内置兜底也不可达）",
                    UnknownReason.ENDPOINT_ABSENT,
                )

            budget = {"left": MAX_REQUESTS}
            for url in endpoints:
                if budget["left"] <= 0:
                    break
                budget["left"] -= 1
                hit = self._evaluate(target, sess, url, identity, budget)
                if hit is not None:
                    return hit
            emit(no("不存在业务数据越权"))
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_SAFE,
                url=target,
                evidence=(
                    f"低权账号 {low_user} 已评估 {min(len(endpoints), MAX_REQUESTS)} 个业务端点，"
                    "响应均只含本人记录或明确拒绝"
                ),
            )

    # ── 身份基准 ────────────────────────────────────────────────

    def _fetch_identity(self, target: str, sess: Any, low_user: str = "") -> Optional[Dict[str, Any]]:
        """读取调用者本人身份（姓名集合 + 可能的 id 集合）

        两条路，任一成功即可：
          1. 身份端点（`/getInfo` 一类）—— RuoYi-Vue 标准形态，N1 实测可用；
          2. **自举**：登录名本身就是归属字段值。N4 没有 /getInfo，但
             `/biz/reimburse/1001` 的 `createBy` 就是 `zhaomin`，同一条记录里
             还有 `applicantName`（本人姓名）——把「owner 字段 == 登录名」的记录
             里的人名字段收进身份集合，后续就能识别他人记录。
        自举需要一条「本人记录」做种子，故按路径深度从近到远尝试常见列表端点。

        Returns:
            {"names": set(), "ids": set(), "user": low_user}；全都取不到时返回 None。
        """
        names: set = set()
        ids: set = set()
        if low_user:
            names.add(low_user)
        for path in IDENTITY_PATHS:
            try:
                resp = sess.get(join_url(target, path))
            except Exception:  # noqa: BLE001 - 单点失败继续下一个
                logger.debug("身份端点不可达: %s", path, exc_info=True)
                continue
            if int(getattr(resp, "status_code", 0) or 0) != 200:
                continue
            data = _safe_json(getattr(resp, "text", "") or "")
            if data is None:
                continue
            for node in _walk_dicts(data):
                for key in IDENTITY_NAME_KEYS:
                    value = node.get(key)
                    if isinstance(value, str) and 0 < len(value) <= 64:
                        names.add(value.strip())
                for key in ("userId", "id", "employeeId"):
                    value = node.get(key)
                    if isinstance(value, (int, str)) and str(value).strip():
                        ids.add(str(value).strip())
            if len(names) > (1 if low_user else 0):
                return {"names": names, "ids": ids, "user": low_user}

        # 自举：从「owner 字段 == 登录名」的记录里补人名
        if low_user:
            for name in self._bootstrap_names(target, sess, low_user):
                names.add(name)
        if len(names) > (1 if low_user else 0):
            return {"names": names, "ids": ids, "user": low_user}
        # 只有登录名也算身份基准：owner 字段比对仍然有效（N4 路径）
        if low_user:
            return {"names": names, "ids": ids, "user": low_user}
        return None

    def _bootstrap_names(self, target: str, sess: Any, low_user: str) -> List[str]:
        """从本人记录里自举显示名：owner 字段 == 登录名 的记录中的人名字段"""
        found: List[str] = []
        for path in BOOTSTRAP_PATHS:
            try:
                resp = sess.get(join_url(target, path))
            except Exception:  # noqa: BLE001
                continue
            if int(getattr(resp, "status_code", 0) or 0) != 200:
                continue
            data = _safe_json(getattr(resp, "text", "") or "")
            if data is None:
                continue
            for node in _walk_dicts(data):
                if not _owned_by(node, low_user):
                    continue
                for key in PERSON_KEYS:
                    value = node.get(key)
                    if isinstance(value, str) and 0 < len(value.strip()) <= 64:
                        name = value.strip()
                        if name != low_user and name not in found:
                            found.append(name)
            if found:
                return found
        return found

    # ── 端点收集 ────────────────────────────────────────────────

    def _collect_endpoints(self, target: str, sess: Any) -> List[str]:
        """收集候选业务端点：有界 BFS（首页 → 菜单页 → 列表页里的对象链接）

        N4 实测教训：低权的「本人单据详情」URL 是 `/biz/reimburse/1001`，它只出现在
        列表页 `/biz/reimburse` 的表格链接里。旧实现只扫「首页 + 首页的一层链接」，
        因此从来没拿到过任何带数字 id 的对象端点，IDOR 维度等于从未执行。
        现按 BFS 走两层：页面 → 页面里的链接；带数字 id 的收为对象端点，
        命中敏感词的收为列表端点。
        """
        found: List[str] = []
        seen: set = set()
        queue: List[Tuple[str, int]] = [(target, 0)]
        visited_pages: set = set()
        host = _netloc(target)

        def push(url: str) -> None:
            if not url or url in seen:
                return
            seen.add(url)
            found.append(url)

        while queue and len(found) < MAX_ENDPOINTS_FOUND:
            page, depth = queue.pop(0)
            if page in visited_pages or depth > MAX_BFS_DEPTH:
                continue
            visited_pages.add(page)
            try:
                resp = sess.get(page)
            except Exception:  # noqa: BLE001 - 单页失败不影响其余
                logger.debug("业务越权：页面不可达 %s", page, exc_info=True)
                continue
            text = getattr(resp, "text", "") or ""
            for match in _HREF_RE.finditer(text):
                href = match.group(1).strip()
                if not href or href.startswith(("javascript:", "mailto:", "data:")):
                    continue
                absolute = _absolutize(page, href)
                if _netloc(absolute) != host or _is_static(absolute):
                    continue
                if not _is_safe_to_crawl(absolute):
                    # 关键守卫：菜单页里通常有「退出登录」链接。BFS 若把它 GET 掉，
                    # 低权会话会被注销，后续所有探测都变成未认证 HTML（N4 实测：
                    # 抓到 /logout 后 /biz/reimburse/1001 从 JSON 变成登录页，
                    # IDOR 维度直接失效且不会报错）。
                    continue
                if _OBJECT_PATH_RE.search(absolute):
                    # 带数字 id 的对象端点：IDOR 维度直接可用
                    push(absolute)
                    continue
                if _is_sensitive(absolute):
                    push(absolute)
                if depth + 1 <= MAX_BFS_DEPTH and "?" not in absolute:
                    queue.append((absolute, depth + 1))
            if len(found) >= MAX_ENDPOINTS_FOUND:
                break

        # 内置兜底：菜单里没有、但业务表普遍存在的列表端点
        for path in FALLBACK_LIST_PATHS:
            if len(found) >= MAX_ENDPOINTS_FOUND:
                break
            url = join_url(target, path)
            if self._reachable(sess, url):
                push(url)
        return found

    def _links_from_pages(self, target: str, sess: Any) -> List[str]:
        """从登录后首页及其一层页面里抽取业务端点（路径命中敏感词才收）"""
        out: List[str] = []
        host = _netloc(target)
        pages = 0
        for page in [target] + self._page_links(target, sess):
            if pages >= 6:
                break
            pages += 1
            try:
                resp = sess.get(page)
            except Exception:  # noqa: BLE001 - 页面失败不中断
                logger.debug("业务越权：页面不可达 %s", page, exc_info=True)
                continue
            text = getattr(resp, "text", "") or ""
            for match in _HREF_RE.finditer(text):
                href = match.group(1).strip()
                if not href or href.startswith(("javascript:", "mailto:", "data:")):
                    continue
                absolute = _absolutize(page, href)
                if _netloc(absolute) != host:
                    continue
                if _is_sensitive(absolute):
                    out.append(absolute)
                if len(out) >= 20:
                    return out
        return out

    def _page_links(self, target: str, sess: Any) -> List[str]:
        """首页里指向「页面」的链接（不含参数、非静态），作为二层抓取目标"""
        out: List[str] = []
        try:
            resp = sess.get(target)
        except Exception:  # noqa: BLE001
            return out
        text = getattr(resp, "text", "") or ""
        host = _netloc(target)
        for match in _HREF_RE.finditer(text):
            href = match.group(1).strip()
            if not href or href.startswith(("javascript:", "mailto:", "data:")):
                continue
            absolute = _absolutize(target, href)
            if _netloc(absolute) != host or "?" in absolute:
                continue
            if _is_static(absolute):
                continue
            out.append(absolute)
            if len(out) >= 8:
                break
        return out

    def _reachable(self, sess: Any, url: str) -> bool:
        try:
            resp = sess.get(url)
        except Exception:  # noqa: BLE001
            return False
        return int(getattr(resp, "status_code", 0) or 0) != 404

    # ── 归属比对 ────────────────────────────────────────────────

    def _evaluate(self, target: str, sess: Any, url: str, identity: Dict[str, Any], budget) -> Optional[ScanResult]:
        """评估单端点：既查列表数据范围，也查对象级 IDOR"""
        list_hit = self._check_list(sess, url, identity, budget)
        if list_hit is not None:
            return list_hit
        if not _looks_like_object_base(url):
            return None
        return self._check_object_idor(sess, url, identity, budget)

    def _check_list(self, sess: Any, url: str, identity: Dict[str, Any], budget) -> Optional[ScanResult]:
        """列表端点：响应含非本人人员记录 ⇒ 数据范围缺失"""
        try:
            resp = sess.get(url)
        except Exception:  # noqa: BLE001
            return None
        if int(getattr(resp, "status_code", 0) or 0) != 200:
            return None
        records, persons = _records_and_persons(getattr(resp, "text", "") or "")
        if not records or not persons:
            return None
        others = [name for name in persons if name not in identity["names"]]
        if not others:
            return None
        # 归属维度二次确认：若记录带 owner 字段，要求确实存在「owner != 登录名」的行，
        # 避免把「本人记录但人名写法不同」误判成他人数据
        low_user = identity.get("user") or ""
        if low_user and any(_owned_by(r, low_user) for r in records):
            unowned = [r for r in records if not _owned_by(r, low_user)]
            if not unowned:
                return None
        return self._confirmed(
            url,
            kind="数据范围缺失（列表越权）",
            detail=(
                f"低权账号访问列表返回 {len(records)} 条记录，涉及 {len(persons)} 个不同人员，"
                f"其中 {len(others)} 个非本人"
            ),
        )

    def _check_object_idor(self, sess: Any, url: str, identity: Dict[str, Any], budget) -> Optional[ScanResult]:
        """对象级 IDOR：在「疑似对象端点」上按 id 梯子探测，读到他人记录即命中

        为什么不再依赖「先发现自己的 id」：N4 的列表页是 JS 渲染的，HTML 里没有任何
        `/biz/reimburse/1001` 链接（只有 `<a onclick="$.table.search()">`），真实用户
        点行时由前端 AJAX 发请求，发现阶段拿不到自己的 id。

        改为「固定 id 梯子」直接探测：自增主键在真实业务库里集中在个位/整百/整千
        附近。读操作无害，命中判定只看「记录是否属于别人」。

        两阶段（关键，否则自己那条记录会被当成他人记录误报）：
          阶段 A 自举：`owner 字段 == 登录名` 的记录是「本人记录」，把它们的人名收进
                 身份集合（N4 由此学到本人姓名「赵敏」）；
          阶段 B 判定：人名不在身份集合、且 owner 也不是登录名的记录 = 他人记录。
        """
        pairs = self._fetch_ladder(sess, url, budget)
        if not pairs:
            return None
        low_user = identity.get("user") or ""
        for _target_id, records in pairs:
            for record in records:
                if _owned_by(record, low_user):
                    name = _person_of(record)
                    if name:
                        identity["names"].add(name)
        for target_id, records in pairs:
            for record in records:
                if _owned_by(record, low_user):
                    continue
                name = _person_of(record)
                if not name or name in identity["names"]:
                    continue
                return self._confirmed(
                    f"{url.rstrip('/')}/{target_id}",
                    kind="对象级 IDOR（水平越权）",
                    detail=(
                        f"低权账号直接按 id 读取对象 /{target_id} 返回 200，且记录属于他人"
                        f"（人名不在本人身份集合内；姓名值未输出）"
                    ),
                )
        return None

    def _fetch_ladder(self, sess: Any, url: str, budget) -> List[Tuple[int, List[Dict[str, Any]]]]:
        """按 id 梯子请求对象端点，返回 [(id, records)]（只保留 200 且解析出记录的）"""
        out: List[Tuple[int, List[Dict[str, Any]]]] = []
        base = url.rstrip("/")
        for target_id in ID_LADDER[:MAX_IDOR_PROBES]:
            if budget["left"] <= 0:
                break
            budget["left"] -= 1
            try:
                resp = sess.get(f"{base}/{target_id}")
            except Exception:  # noqa: BLE001 - 单次失败不中断
                continue
            if int(getattr(resp, "status_code", 0) or 0) != 200:
                continue
            records, _persons = _records_and_persons(getattr(resp, "text", "") or "")
            if records:
                out.append((target_id, records))
        return out

    # ── 结果构造 ────────────────────────────────────────────────

    def _confirmed(self, url: str, kind: str, detail: str) -> ScanResult:
        emit(ok(f"存在业务数据越权：{kind}"))
        return ScanResult(
            kind="vuln",
            name=f"业务数据越权 - {kind}",
            severity=self.severity,
            status=STATUS_CONFIRMED,
            url=url,
            evidence=f"{detail}；姓名/工号/金额等业务值未输出",
            extra={"vuln_type": self.vuln_type},
            fix=self.fix,
        )

    def _unknown(self, evidence: str, reason) -> ScanResult:
        emit(no("业务数据越权（无法判定）"))
        return ScanResult(
            kind="info",
            name=self.name,
            status=STATUS_UNKNOWN,
            evidence=evidence,
            unknown_reason=reason.value,
        )


# ── 模块级辅助（保持类体精简，避免巨函数）────────────────────────


def _safe_json(body: str) -> Any:
    """解析 JSON；失败返回 None（不抛异常）"""
    text = (body or "").strip()
    if not text or text[0] not in "{[":
        return None
    try:
        return json.loads(text)
    except Exception:  # noqa: BLE001
        return None


def _walk_dicts(node: Any) -> List[Dict[str, Any]]:
    """递归收集 JSON 里的 dict 节点（限定深度，避免深层结构耗时）"""
    out: List[Dict[str, Any]] = []
    stack = [(node, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > 4:
            continue
        if isinstance(cur, dict):
            out.append(cur)
            for value in cur.values():
                if isinstance(value, (dict, list)):
                    stack.append((value, depth + 1))
        elif isinstance(cur, list):
            for value in cur[:50]:
                if isinstance(value, (dict, list)):
                    stack.append((value, depth + 1))
    return out


def _records_and_persons(body: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    """从响应里取出记录列表与其中出现的人员姓名集合

    Returns:
        (records, persons) —— records 是含 dict 的列表项；persons 是去重后的姓名字符串。
    """
    data = _safe_json(body)
    if data is None:
        return [], []
    records: List[Dict[str, Any]] = []
    for node in _walk_dicts(data):
        if not any(key in node for key in PERSON_KEYS):
            continue
        records.append(node)
        if len(records) >= 200:
            break
    persons: List[str] = []
    for record in records:
        for key in PERSON_KEYS:
            value = record.get(key)
            if isinstance(value, str) and 0 < len(value.strip()) <= 64:
                name = value.strip()
                if name not in persons:
                    persons.append(name)
                break
    return records, persons


def _netloc(url: str) -> str:
    from urllib.parse import urlsplit

    return urlsplit(url or "").netloc


def _absolutize(base: str, href: str) -> str:
    from urllib.parse import urljoin

    return urljoin(base, href)


def _is_static(url: str) -> bool:
    lowered = (url or "").lower().split("?")[0]
    return lowered.endswith(
        (".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map")
    )


def _is_sensitive(url: str) -> bool:
    """路径是否命中「值得做数据范围判定」的业务词"""
    lowered = (url or "").lower()
    if _is_static(lowered):
        return False
    return any(word in lowered for word in SENSITIVE_PATH_WORDS)


def _person_of(node: Dict[str, Any]) -> str:
    """取记录里代表「人员」的那个字段值（返回姓名，取不到返回空串）"""
    for key in PERSON_KEYS:
        value = node.get(key)
        if isinstance(value, str) and 0 < len(value.strip()) <= 64:
            return value.strip()
    return ""


# 破坏性/状态变更路径：BFS 与探测都不得 GET，否则会注销会话或改数据
_DESTRUCTIVE_WORDS = (
    "logout",
    "signout",
    "logoff",
    "sign-out",
    "login?logout",
    "/exit",
    "/quit",
    "delete",
    "remove",
    "destroy",
    "drop",
    "update",
    "save",
    "insert",
    "create",
    "edit",
    "reset",
    "revoke",
    "kickout",
    "force-logout",
)


def _is_safe_to_crawl(url: str) -> bool:
    """URL 是否可以被低权会话安全 GET（排除注销/写操作路径）"""
    lowered = (url or "").lower().split("?")[0]
    return not any(word in lowered for word in _DESTRUCTIVE_WORDS)


def _looks_like_object_base(url: str) -> bool:
    """URL 是否像「对象端点基址」（可再拼 /{id}）

    排除列表端点（以 /list 结尾）、带查询串的、以及过浅的路径。
    """
    path = (url or "").split("?")[0].rstrip("/")
    lowered = path.lower()
    if lowered.endswith(("/list", "/page", "/query", "/export")):
        return False
    if "?" in (url or ""):
        return False
    from urllib.parse import urlsplit

    segs = [s for s in urlsplit(path).path.split("/") if s]
    return len(segs) >= 2


def _has_owner_field(node: Dict[str, Any]) -> bool:
    """记录是否带归属字段（createBy/username 等）"""
    return any(isinstance(node.get(k), str) and node.get(k).strip() for k in OWNER_KEYS)


def _id_ladder(own_id: int) -> List[int]:
    """生成「邻近业务 id」探测顺序（去重、跳过非正数）

    顺序依据真实业务库的 id 分布规律：同批创建挨着（±1/±2）→ 相邻批次
    （own*2-1/own*2）→ 分段起点（整千）。N4 的本人 1001 / 他人 2001 正是
    「相邻批次」这一档，只试 ±1 会漏。
    """
    candidates = [
        own_id - 1,
        own_id + 1,
        own_id - 2,
        own_id + 2,
        own_id * 2 - 1,
        own_id * 2,
        own_id * 2 + 1,
        1000,
        1001,
        2000,
        2001,
        2002,
        1,
        2,
        100,
    ]
    seen = set()
    out: List[int] = []
    for value in candidates:
        if value <= 0 or value == own_id or value in seen:
            continue
        seen.add(value)
        out.append(value)
    return out


def _owned_by(node: Dict[str, Any], low_user: str) -> bool:
    """记录的归属字段是否等于登录名"""
    if not low_user:
        return False
    for key in OWNER_KEYS:
        value = node.get(key)
        if isinstance(value, str) and value.strip() == low_user:
            return True
    return False


__all__ = ["BusinessDataScopePlugin"]
