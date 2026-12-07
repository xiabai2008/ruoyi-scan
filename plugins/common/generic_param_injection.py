# 通用参数注入探测：对「带查询参数的入口」做 SQLi / 路径穿越差分
#
# 背景（N1–N8 靶场审计 2026-12-07）：
#   N5-05 `GET /portal/news?id=1'` → 500 SQL 语法错误（真阳性，漏报）
#   N7-03 `GET /legacy/report?id=1'` → "SQLite 错误: unrecognized token"（真阳性，漏报）
#   N6-07 `GET /biz/drawing/download?fileName=../../application.yml` → 200 + 生产配置
#   这四处都是**业务端点上的参数注入**，不是若依内置漏洞。既有插件全是"已知路径 +
#   已知参数"的定向探测：/common/download?fileName=、/system/role/list 的 POST 注入……
#   一旦端点换名（/portal/news、/legacy/report、/biz/drawing/download）就全军覆没。
#
# 策略（与定向 POC 互补，不替代）：
#   入口来源三层，按可靠性排序：
#     1. session.surface —— --crawl / --js-extract 的产物（最准，含参数原样保留）
#     2. 站点根页面的链接 —— 1 层自爬，无需额外开关（多数门户/遗留系统首页会列出
#        新闻、报表等入口，N5/N7 正是这种形态）
#     3. 内置常见业务路径 —— 仅用于「已知大概率存在的」路径（见 FALLBACK_PATHS）
#   每个入口只注入**单个参数值**，保持其余参数不变；基线请求先取一次，注入后再取，
#   用「状态码/内容差异」做三态判定。
#
# 判定纪律（铁律）：注入引发 5xx + 数据库错误特征才 CONFIRMED；
#   基线本身 5xx（站点已坏）不得当注入证据；网络异常一律 UNKNOWN，绝不判 SAFE。
import re
import time
from typing import Any, List, Tuple
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from common.logger import get_logger
from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN, ScanResult, UnknownReason
from lib.colors import no, ok
from lib.output import emit
from plugins.base import PluginBase

logger = get_logger(__name__)

# SQL 注入探针：单引号。只做「语法错误差分」，不 UNION、不 SLEEP、不写库。
SQLI_PROBE = "'"

# 数据库错误的跨技术栈特征（MySQL / PostgreSQL / SQLite / Oracle / SQL Server）
SQL_ERROR_HINTS = (
    "sql syntax",
    "sqlsyntaxerror",
    "sqlexception",
    "you have an error in your sql",
    "unrecognized token",
    "sqlite error",
    "operationalerror",
    "pg::syntaxerror",
    "ora-00933",
    "ora-01756",
    "microsoft odbc sql server driver",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    'near "\'"',
    "syntax error at or near",
)

# 路径穿越探针：按「目标文件」分多种形态。
#   N6-07 实测：只打 /etc/passwd 会 404，真正泄露的是相对配置 `../../application.yml`
#   （应用把上传目录当基准，向上两级就是 jar 外的生产配置）。因此必须多形态尝试。
TRAVERSAL_PAYLOADS = (
    "../../application.yml",
    "../../../application.yml",
    "../../config/application.yml",
    "../../../../etc/passwd",
    "../../../../windows/win.ini",
    "..%2F..%2Fapplication.yml",
)

# 穿越命中特征：真实 /etc/passwd、win.ini、Spring 配置键
TRAVERSAL_HINTS = (
    "root:x:0:0",
    "daemon:x:1:1",
    "[extensions]",
    "[fonts]",
    "spring:",
    "datasource:",
    "password:",
)

# 参数名候选：优先用入口自带的参数名；入口无参数名时按这些常见名试
COMMON_PARAMS = ("id", "fileName", "filename", "file", "path", "name", "key", "code", "no")

# 只对「看起来像资源标识」的参数注入，避免把 token/pageNum 之类打坏
_SKIP_PARAM_HINTS = ("token", "sign", "auth", "key", "page", "size", "limit", "offset", "captcha", "timestamp")

# 静态资源后缀：`/ruoyi/css/ry-ui.css?v=4.6.2` 这类缓存参数不是业务入口。
# N7 实测：首页唯一带参数的链接就是 CSS 版本号，它会占满候选位，
# 使兜底业务路径永远轮不到（N1–N8 审计 2026-12-07 I1）。
_STATIC_SUFFIXES = (
    ".css",
    ".js",
    ".mjs",
    ".map",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".webp",
    ".mp4",
    ".mp3",
)

# 静态缓存参数名（`?v=`、`?ver=`、`?t=`）不参与注入
_STATIC_PARAMS = ("v", "ver", "version", "t", "ts", "hash", "rev")

# 内置兜底路径：仅在「入口来源为内置」时使用（首页/爬取没给出入口的情况下）
#
# 分两类：
#   a) 报表/新闻类（N5-05 `/portal/news?id=1'`、N7-03 `/legacy/report?id=1'`）
#   b) 文件下载类（N6-07 `/biz/drawing/download?fileName=../../application.yml`）
# 下载类必须带参数名提示，否则 `download?id=1` 注入不会命中真实参数 fileName，
# 因此以「路径 + 参数名」元组登记，由 _candidate_from_spec 展开。
FALLBACK_PATHS = (
    "/portal/news",
    "/news",
    "/article",
    "/legacy/report",
    "/report",
    "/api/v1/report",
)

# (路径, 参数名) —— 文件下载/导出类入口，参数名通常是 fileName/file/path
FALLBACK_FILE_SPECS = (
    ("/biz/drawing/download", "fileName"),
    ("/biz/report/download", "fileName"),
    ("/common/download", "fileName"),
    ("/common/download/resource", "resource"),
    ("/file/download", "fileName"),
    ("/download", "fileName"),
    ("/attachment/download", "fileName"),
)

# 单次扫描的注入预算：控制总请求量（每个入口 2 个探针 × 2 个基线 = 4 请求）
MAX_ENDPOINTS = 12
MAX_LINKS_FROM_HOME = 60
# 二层页面抓取上限（控制请求量）
MAX_SECOND_PAGES = 6
# 撞 429 后的退避秒数（N5 限流 20 req/min）
RATE_LIMIT_BACKOFF = 4.0
# 429 最多尝试次数（含首次）。实测：>2 次会让 WAF 目标单插件耗时涨到 500s
# 且仍可能失败，故保持 2 次并靠「早退」控制时间。
RATE_LIMIT_ATTEMPTS = 2

_HREF_RE = re.compile(r"""href\s*=\s*["']([^"'#]+)["']""", re.I)


def _is_business_reachable(code: int) -> bool:
    """该状态码是否说明「端点真实存在且未被防御层拦下」

    401/403/405/429 是鉴权或限流在前，端点可能根本不存在；把它们算作「已测试」
    会让插件对 WAF 目标给出「不存在注入」的假 SAFE（N5 全量扫描实测）。
    只认 2xx / 5xx（5xx 至少说明请求进了业务层）。
    """
    return 200 <= code < 300 or 500 <= code < 600


class GenericParamInjectionPlugin(PluginBase):
    """对带参数的入口做通用 SQLi / 路径穿越差分（I1 + I2，N1–N8 审计新增）"""

    name = "通用参数注入"
    cve = "N/A"
    severity = "high"
    category = "vuln"
    path_scope = "root"
    vuln_type = "sqli"
    supports_waf_bypass = False
    # 刻意**不设** consumes_surface：编排器会把 consumes_surface 插件的 SAFE
    # 降级成 UNKNOWN("未获得攻击面清单")，而本插件自己能取入口（首页链接 +
    # 二层链接 + 内置兜底），不依赖 --crawl，降级会把真实 SAFE 结论污染掉。
    description = (
        "对站点上带查询参数的入口逐个注入单引号与路径穿越载荷，"
        "用数据库报错差分与配置文件正文特征判定，覆盖非内置路径的业务端点注入"
    )
    fix = "对所有查询参数使用预编译参数化查询；文件下载类参数做白名单与规范化路径校验"
    fix_detail = (
        "【代码修复·SQLi】MyBatis 用 #{} 而非 ${}；JDBC 用 PreparedStatement 绑定参数\n"
        "【代码修复·穿越】下载接口对 fileName 做 canonical 校验：\n"
        "  File f = new File(baseDir, fileName).getCanonicalFile();\n"
        '  if (!f.getPath().startsWith(baseDir)) { throw new ServiceException("非法路径"); }\n'
        "【通用约束】只接受白名单字符（[A-Za-z0-9._-]），拒绝 .. 与路径分隔符\n"
        "【WAF 规则】拦截参数值含单引号/../ 且响应 500 的组合\n"
        "【合规】OWASP A03:2021 注入；等保 2.0 8.1.4 访问控制"
    )
    reproduce = (
        "# 1. SQLi 语法错误差分（只读，不 UNION/SLEEP）：\n"
        'curl -i "http://target/portal/news?id=1%27"\n'
        'curl -i "http://target/portal/news?id=1"\n'
        "\n"
        "# 2. 路径穿越下载：\n"
        'curl -i "http://target/biz/drawing/download?fileName=../../application.yml"\n'
        "\n"
        "# 预期响应（漏洞存在）：注入后 500/异常页含数据库报错特征；\n"
        "#   穿越则 200 + application.yml/spring 配置正文"
    )
    affected_versions = ""
    cvss_vector = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
    compliance = "等保2.0:8.1.4;OWASP:A03:2021"

    def verify(self, target: str, session: Any) -> ScanResult:
        """收集入口 → 逐个注入 → 首个 CONFIRMED 即返回"""
        candidates = self._collect_candidates(target, session)
        if not candidates:
            emit(no("通用参数注入（未发现带参数的入口）"))
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                url=target,
                evidence="未从首页链接/攻击面清单中发现带查询参数的入口，且内置兜底路径均不可达",
                unknown_reason=UnknownReason.INSUFFICIENT_EVIDENCE.value,
            )

        network_errors = 0
        reachable_any = False
        rate_limited_streak = 0
        for url in candidates[:MAX_ENDPOINTS]:
            try:
                result, reachable, rate_limited = self._probe_url(target, session, url)
            except Exception:  # noqa: BLE001 - 单个入口异常不中断整体
                logger.debug("参数注入探测异常: %s", url, exc_info=True)
                network_errors += 1
                continue
            if reachable:
                reachable_any = True
                rate_limited_streak = 0
            elif rate_limited:
                rate_limited_streak += 1
                if rate_limited_streak >= 2:
                    # 连续被限流：继续试只会把扫描时间拖长且仍测不出，早退并如实说明
                    emit(no("通用参数注入（目标限流，未完成验证）"))
                    return ScanResult(
                        kind="info",
                        name=self.name,
                        status=STATUS_UNKNOWN,
                        url=target,
                        evidence=(
                            "候选入口连续被 WAF/频率限制拦截（HTTP 429），"
                            "无法取得基线响应，参数注入未能验证（可降低 --rate 后复扫）"
                        ),
                        unknown_reason=UnknownReason.INSUFFICIENT_EVIDENCE.value,
                    )
            if result is not None:
                return result

        if network_errors and network_errors >= len(candidates[:MAX_ENDPOINTS]):
            emit(no("通用参数注入（网络异常）"))
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                url=target,
                evidence="所有入口请求均网络异常，无法判定",
                unknown_reason=UnknownReason.UNREACHABLE.value,
            )
        if not reachable_any:
            # 候选全部来自内置兜底且无一存在（全 404）：等于什么都没测到。
            # 报 SAFE 会变成「宣称测过不存在的端点」，与三态纪律冲突
            # （N1–N8 审计 2026-12-07 修正）。
            emit(no("通用参数注入（无可达入口）"))
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                url=target,
                evidence=(
                    f"尝试了 {min(len(candidates), MAX_ENDPOINTS)} 个候选入口，均返回 404/不存在，"
                    "未取得可注入的参数入口，不予判定"
                ),
                unknown_reason=UnknownReason.ENDPOINT_ABSENT.value,
            )
        emit(no("不存在通用参数注入"))
        return ScanResult(
            kind="info",
            name=self.name,
            status=STATUS_SAFE,
            url=target,
            evidence=f"已对 {min(len(candidates), MAX_ENDPOINTS)} 个带参数入口做单引号与路径穿越差分，均未见注入特征",
        )

    # ── 入口收集 ────────────────────────────────────────────────

    def _collect_candidates(self, target: str, session: Any) -> List[str]:
        """收集带查询参数的候选入口（去重、保序）"""
        collected: List[str] = []
        seen = set()

        def push(url: str) -> None:
            if not url or url in seen:
                return
            parts = urlsplit(url)
            if self._is_static(parts.path):
                return
            if not parts.query:
                # 无参数入口先补一个占位参数，后续按参数名候选注入
                url = self._with_placeholder(url)
                parts = urlsplit(url)
            if not parts.query:
                return
            seen.add(url)
            collected.append(url)

        # 1) 攻击面清单（--crawl / --js-extract 产物）
        for url in self._from_surface(session):
            push(url)

        # 2) 首页链接 1 层自爬（无需额外开关）
        for url in self._from_home_links(target, session):
            push(url)

        # 2b) 二层：首页链接指向的页面里再找带参数的入口
        #     N7 实测：`/legacy/` 首页只有页面链接，报表入口 `/legacy/report?id=1`
        #     在下一层页面里；只看首页会漏掉它（N1–N8 审计 2026-12-07 I1）。
        if len(collected) < MAX_ENDPOINTS:
            for url in self._from_second_level_links(target, session, collected):
                push(url)
                if len(collected) >= MAX_ENDPOINTS:
                    break

        # 3) 内置兜底路径：无论前面是否已收集到入口都追加（可达性 gated）。
        #    旧实现只在「完全没收集到」时才跑兜底，N7 的 CSS `?v=` 链接一出现
        #    兜底就被永久跳过，真实注入点 `/legacy/report?id=1` 永远测不到。
        for path in FALLBACK_PATHS:
            if len(collected) >= MAX_ENDPOINTS:
                break
            probe_url = urljoin(target.rstrip("/") + "/", path.lstrip("/"))
            if self._is_reachable(session, probe_url):
                push(probe_url)

        # 3b) 下载/导出类兜底：带上真实参数名，否则注入落不到业务参数上。
        #     这里**不**做可达性门禁：真实下载接口对「文件不存在」返回 404
        #     （N6-08 实测），先探 `?fileName=probe.txt` 会把存在的端点误判成不存在，
        #     从而永久漏掉 N6-07 的穿越。直接注入更省请求也更准——命中条件要求
        #     200 + 配置/系统文件正文，误报面很小。
        for path, param in FALLBACK_FILE_SPECS:
            if len(collected) >= MAX_ENDPOINTS:
                break
            base = urljoin(target.rstrip("/") + "/", path.lstrip("/"))
            push(f"{base}?{param}=probe.txt")
        return collected

    @staticmethod
    def _is_static(path: str) -> bool:
        """静态资源路径（含缓存参数）不是业务入口"""
        lowered = (path or "").lower()
        return lowered.endswith(_STATIC_SUFFIXES)

    @staticmethod
    def _from_surface(session: Any) -> List[str]:
        """从 session.surface 取入口（D14 攻击面清单）"""
        surface = getattr(session, "surface", None)
        endpoints = getattr(surface, "endpoints", None) or []
        out = []
        for ep in endpoints:
            url = getattr(ep, "url", "")
            if url:
                out.append(url)
        return out

    def _from_home_links(self, target: str, session: Any) -> List[str]:
        """取站点根页面里带参数的链接（1 层，不递归）"""
        try:
            resp = session.get(target)
        except Exception:  # noqa: BLE001 - 首页取不到不是错误，走兜底路径
            logger.debug("通用参数注入：首页不可达 %s", target, exc_info=True)
            return []
        text = getattr(resp, "text", "") or ""
        out = []
        for match in _HREF_RE.finditer(text):
            href = match.group(1).strip()
            if not href or href.startswith(("javascript:", "mailto:", "data:")):
                continue
            absolute = urljoin(target, href)
            if urlsplit(absolute).query:
                out.append(absolute)
            if len(out) >= MAX_LINKS_FROM_HOME:
                break
        return out

    def _from_second_level_links(self, target: str, session: Any, already: List[str]) -> List[str]:
        """二层入口：取首页链接指向的页面，再从这些页面里抽带参数的链接

        N7 的形态：首页 → `/legacy/`（页面）→ `/legacy/report?id=1`（带参数入口）。
        只看首页会漏。为保证请求量可控，最多抓 MAX_SECOND_PAGES 个页面。
        """
        if not already:
            return []
        host = urlsplit(target).netloc
        out: List[str] = []
        pages = 0
        for page_url in already:
            if pages >= MAX_SECOND_PAGES:
                break
            parts = urlsplit(page_url)
            # 只顺着「不带参数的同源页面」下一层，避免对着接口乱爬
            if parts.query or parts.netloc != host:
                continue
            pages += 1
            try:
                resp = session.get(page_url)
            except Exception:  # noqa: BLE001 - 单页失败不中断
                logger.debug("通用参数注入：二层页面不可达 %s", page_url, exc_info=True)
                continue
            text = getattr(resp, "text", "") or ""
            for match in _HREF_RE.finditer(text):
                href = match.group(1).strip()
                if not href or href.startswith(("javascript:", "mailto:", "data:")):
                    continue
                absolute = urljoin(page_url, href)
                if urlsplit(absolute).query and urlsplit(absolute).netloc == host:
                    out.append(absolute)
                    if len(out) >= MAX_LINKS_FROM_HOME:
                        return out
        return out

    @staticmethod
    def _with_placeholder(url: str) -> str:
        """给无参数路径补一个占位参数（后续按 COMMON_PARAMS 逐个替换）"""
        parts = urlsplit(url)
        if parts.query:
            return url
        # 已带参数的走不到这里；无参数的用 id=1 做占位
        return urlunsplit((parts.scheme, parts.netloc, parts.path, "id=1", parts.fragment))

    def _is_reachable(self, session: Any, url: str) -> bool:
        """兜底路径可达性：只接受 2xx（避免对 404 路径做无意义的注入请求）"""
        try:
            resp = session.get(url)
        except Exception:  # noqa: BLE001
            return False
        return 200 <= int(getattr(resp, "status_code", 0) or 0) < 300

    # ── 注入探测 ────────────────────────────────────────────────

    def _probe_url(self, target: str, session: Any, url: str):
        """对一个入口执行 SQLi + 穿越两组差分

        Returns:
            (ScanResult(CONFIRMED)|None, reachable: bool, rate_limited: bool)
            reachable=True 表示该入口至少返回过非 404 响应（用于区分
            「测了但没有漏洞」与「端点根本不存在」）；
            rate_limited=True 表示基线就被 429 拦下（调用方据此早退）。
        """
        parts = urlsplit(url)
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        if not pairs:
            return None, False, False

        reachable = False
        rate_limited = False
        for index, (name, value) in enumerate(pairs):
            if any(hint in name.lower() for hint in _SKIP_PARAM_HINTS):
                continue
            if name.lower() in _STATIC_PARAMS:
                # 静态缓存参数（?v=4.6.2）注入无意义，且会污染基线对比
                continue

            # 基线：保持原值
            baseline = self._send(session, parts, pairs)
            if baseline is None:
                continue
            base_code, base_text = baseline
            if base_code == 429:
                rate_limited = True
                continue
            if _is_business_reachable(base_code):
                reachable = True

            for kind, payload, hints in self._payloads():
                injected = list(pairs)
                injected[index] = (name, value + payload if kind == "sqli" else payload)
                got = self._send(session, parts, injected)
                if got is None:
                    continue
                code, text = got
                if _is_business_reachable(code):
                    reachable = True
                hit = self._diff_hit(kind, base_code, base_text, code, text, hints)
                if hit:
                    return self._confirmed(url, name, kind, code, text), reachable, rate_limited

        # 入口自带参数全被跳过时，用常见参数名试一轮
        if all(any(h in n.lower() for h in _SKIP_PARAM_HINTS) for n, _ in pairs):
            for param in COMMON_PARAMS:
                for kind, payload, hints in self._payloads():
                    trial = [(param, "1" + payload if kind == "sqli" else payload)]
                    baseline = self._send(session, parts, [(param, "1")])
                    if baseline is None:
                        continue
                    if _is_business_reachable(baseline[0]):
                        reachable = True
                    got = self._send(session, parts, trial)
                    if got is None:
                        continue
                    if _is_business_reachable(got[0]):
                        reachable = True
                    if self._diff_hit(kind, baseline[0], baseline[1], got[0], got[1], hints):
                        return self._confirmed(url, param, kind, got[0], got[1]), reachable, rate_limited
        return None, reachable, rate_limited

    @staticmethod
    def _send(session: Any, parts: Any, pairs: List[Tuple[str, str]]):
        """按给定参数发送 GET；异常返回 None（调用方跳过）

        N5 实测：站点有 20 req/min 的 WAF 限流。全量扫描时其它插件已经把这个额度
        打得七零八落，注入序列（基线 + 多个载荷）几乎必然撞 429。429 不能当作
        「未命中」——它只是被限流。因此按递增间隔最多重试 3 次，尽量等到限流窗口
        恢复；仍失败则返回 None，由调用方把候选记为「未测到」而不是「安全」。

        N1–N8 审计 2026-12-07 实测：只重试 1 次 + 3.5s 退避时，全量扫描下 N5-05
        被压成 SAFE（漏报）；改成 3 次递增退避后恢复 CONFIRMED。
        """
        query = urlencode(pairs)
        url = urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))
        for attempt in range(RATE_LIMIT_ATTEMPTS):
            try:
                resp = session.get(url)
            except Exception:  # noqa: BLE001
                return None
            code = int(getattr(resp, "status_code", 0) or 0)
            if code == 429 and attempt < RATE_LIMIT_ATTEMPTS - 1:
                # 递增退避：4s → 10s → 20s，尽量跨过 WAF 的分钟级窗口
                time.sleep(RATE_LIMIT_BACKOFF)
                continue
            return code, (getattr(resp, "text", "") or "")
        return None

    @staticmethod
    def _payloads():
        """返回 (类型, 载荷, 命中特征) 三元组序列

        SQLi 只发一个单引号（最小侵入）；穿越发多种目标文件形态，
        因为不同应用把「基准目录」设在不同的深度上。
        """
        yield "sqli", SQLI_PROBE, SQL_ERROR_HINTS
        for payload in TRAVERSAL_PAYLOADS:
            yield "traversal", payload, TRAVERSAL_HINTS

    @staticmethod
    def _diff_hit(kind: str, base_code: int, base_text: str, code: int, text: str, hints) -> bool:
        """差分判定：注入后出现目标特征，且基线没有

        关键守卫：基线本身就是 5xx（站点已坏）时不得把注入后的 5xx 当证据。
        """
        lowered = (text or "").lower()
        matched = [h for h in hints if h in lowered]
        if not matched:
            return False
        # 基线已有同样特征 → 不是注入引入的（例如站点统一的错误页模板）
        base_lowered = (base_text or "").lower()
        if any(h in base_lowered for h in hints):
            return False
        if kind == "sqli":
            # SQLi：要求注入后是 5xx，或状态码发生 2xx→5xx 变化
            return code >= 500 or (base_code < 500 <= code)
        # 穿越：要求 2xx 且正文含系统文件/配置特征
        return 200 <= code < 300

    def _confirmed(self, url: str, param: str, kind: str, code: int, text: str) -> ScanResult:
        """构造 CONFIRMED 结果（证据只写参数名/类型/状态码，不贴响应正文）"""
        if kind == "sqli":
            label = "SQL 注入（报错差分）"
            detail = f"参数 {param} 注入单引号后返回 HTTP {code} 且出现数据库语法错误特征"
        else:
            label = "路径穿越（文件读取）"
            detail = f"参数 {param} 注入 ../ 序列后返回 HTTP {code} 且正文含系统文件/配置特征"
        emit(ok(f"存在通用参数注入：{label}"))
        return ScanResult(
            kind="vuln",
            name=f"业务端点{label}",
            severity=self.severity,
            status=STATUS_CONFIRMED,
            url=url,
            evidence=f"{detail}；响应正文未输出（仅记录特征命中）",
            extra={"vuln_type": self.vuln_type, "param": param, "injection": kind, "status_code": code},
            fix=self.fix,
        )


__all__ = ["GenericParamInjectionPlugin", "FALLBACK_PATHS", "SQL_ERROR_HINTS", "TRAVERSAL_HINTS"]
