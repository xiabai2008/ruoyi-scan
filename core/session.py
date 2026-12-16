"""会话封装：Cookie / 代理 / 重试 / 连接池 / TLS / 超时熔断 / 令牌桶。

层：能力层（core）｜上游：engine/orchestrator/plugins｜下游：requests
先读：docs/CONCEPTS.md#11-限速预算熔断
"""

# 会话封装：Cookie / 代理 / 重试 / keep-alive / 连接池 / TLS 策略 / 超时熔断
from __future__ import annotations

import threading
import uuid
from typing import TYPE_CHECKING, Any, Dict, Optional, Tuple

import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.exceptions import InsecureRequestWarning
from urllib3.util.retry import Retry

from common.logger import get_logger
from config import settings
from core.http import host_of
from lib.rate_limit import TokenBucket

logger = get_logger(__name__)

if TYPE_CHECKING:
    from lib.proxy_pool import ProxyPool


# 行尾定向 ignore 的原因：CI 环境未安装 requests 类型桩，--ignore-missing-imports 使
# 基类退化为 Any，strict 模式禁止继承 Any；本地装有类型桩时该 ignore 属于未使用，
# 由 --no-warn-unused-ignores 压制，两种环境下均可通过。
class TargetUnresponsiveError(requests.exceptions.ConnectionError):  # type: ignore[misc]
    """连续超时熔断触发：目标接受 TCP 连接但不返回响应。

    继承 ConnectionError，使插件既有的 `except Exception` 语义完全不变——结果仍按三态
    纪律降级为 UNKNOWN，绝不会因为熔断而被误判为 SAFE。
    """


def is_timeout_error(exc: BaseException) -> bool:
    """判断异常是否为「超时」，含被 urllib3 重试包装后的形态。

    必要性：启用 Retry 的 HTTPAdapter 在重试耗尽后抛 MaxRetryError，requests 将其映射为
    ConnectionError——此时 `isinstance(exc, requests.exceptions.Timeout)` 为 False，超时
    语义已在包装中丢失。实测黑洞目标经 SessionManager 抛出的是 ConnectionError，只按最外层
    类型判断会导致熔断永不触发。故沿原因链（__cause__/__context__/urllib3 的 reason）判定。
    """
    seen: set[int] = set()
    cur: Optional[BaseException] = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, requests.exceptions.Timeout):
            return True
        # 类型名含 "timeout" 覆盖 urllib3 的 ConnectTimeoutError/ReadTimeoutError 与内置
        # TimeoutError（Python<3.10 的 socket.timeout 类型名即 timeout）。
        # 不再匹配异常消息文本：MaxRetryError/ConnectionError 的消息会内嵌请求 URL，
        # 目标路径恰含 "timeout"（如 /timeout.php）时会把连接失败误判为超时。
        if "timeout" in type(cur).__name__.lower():
            return True
        nxt = getattr(cur, "reason", None) or cur.__cause__ or cur.__context__
        if not isinstance(nxt, BaseException) and cur.args and isinstance(cur.args[0], BaseException):
            # 兜底：部分包装异常只把内层异常放进 args（如 requests 的
            # ConnectionError(MaxRetryError(...))），没有 reason/__cause__/__context__ 可循
            nxt = cur.args[0]
        cur = nxt if isinstance(nxt, BaseException) else None
    return False


class _HostBreaker:
    """按主机共享的超时熔断状态（见 SessionManager 中的使用说明）"""

    __slots__ = ("lock", "consecutive_timeouts", "tripped", "threshold")

    def __init__(self, threshold: int) -> None:
        self.lock = threading.Lock()
        self.consecutive_timeouts = 0
        self.tripped = False
        self.threshold = threshold


_HOST_BREAKERS: Dict[str, _HostBreaker] = {}
_HOST_BREAKERS_LOCK = threading.Lock()


def _host_breaker(host: str, threshold: int) -> _HostBreaker:
    """取（或惰性创建）指定主机的熔断状态

    按 host 分键而非全局单例：批量扫描多个目标时，某个死目标不应让其余目标被短路。
    """
    with _HOST_BREAKERS_LOCK:
        breaker = _HOST_BREAKERS.get(host)
        if breaker is None:
            breaker = _HostBreaker(threshold)
            _HOST_BREAKERS[host] = breaker
        else:
            # 已存在的熔断器同步更新阈值：_HOST_BREAKERS 是模块级共享的，
            # 否则后续不同 breaker_threshold 的实例（或配置变更）会被首个创建者的阈值静默覆盖
            with breaker.lock:
                breaker.threshold = threshold
        return breaker


def reset_host_breakers() -> None:
    """清空熔断状态（供测试隔离使用）"""
    with _HOST_BREAKERS_LOCK:
        _HOST_BREAKERS.clear()


class RequestCounter:
    """一次扫描内所有会话共享的请求计数器。

    为什么不能每个 SessionManager 各记各的：
      一次扫描会创建主会话、recon 临时会话、anonymous 未授权探测会话、
      isolated_auth_session 认证会话。旧实现每个实例的 request_count 独立，
      报告只写主会话，实测 R11 报告 7,185 / 网关日志 7,273（少 88 条）。

    本类还提供线程内插件作用域计数：引擎在插件执行线程调用 begin()/end()，
    _send 递增全局总数与当前线程的插件计数；匿名/隔离会话共享同一个
    RequestCounter，因此它们的请求也能归因到发起它的插件。
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._total = 0
        self._local = threading.local()

    def increment(self) -> None:
        with self._lock:
            self._total += 1
        if getattr(self._local, "depth", 0):
            self._local.count = getattr(self._local, "count", 0) + 1

    def value(self) -> int:
        with self._lock:
            return self._total

    def set(self, value: int) -> None:
        with self._lock:
            self._total = max(0, int(value))

    def begin(self) -> None:
        """开始当前线程的插件计数作用域（可嵌套，只归因最内层）。"""
        depth = getattr(self._local, "depth", 0)
        self._local.depth = depth + 1
        if depth == 0:
            self._local.count = 0

    def end(self) -> int:
        """结束当前线程作用域，返回期间请求数。"""
        depth = max(0, getattr(self._local, "depth", 0) - 1)
        count = getattr(self._local, "count", 0)
        self._local.depth = depth
        if depth == 0:
            self._local.count = 0
        return count


class SessionManager:
    """requests.Session 封装，统一 UA / 代理 / 超时 / keep-alive / 连接池 / 重试

    性能优化（P0）：
    - HTTPAdapter 连接池：pool_connections/pool_maxsize 随线程数动态调整
    - urllib3 Retry：网络抖动自动重试（total=2, backoff_factor=0.3），5xx 和连接错误触发
    - 线程安全请求计数：threading.Lock 保护 request_count

    D13：支持代理池轮换。传入 proxy_pool 时，每次请求自动从池中获取代理。

    口令字典：password_dict 为扫描级注入的字典路径（orchestrator 按 pass_level 设置），
    爆破类插件应优先读取本属性，而不是进程级 settings.PASSWORD_DICT（并发下会互相覆盖）。
    """

    password_dict: Optional[str] = None

    # 攻击面清单（D14 爬虫/JS 回流）：由 orchestrator 在侦察后写入，默认 None
    surface: Optional[Any] = None
    # 单目标时间预算截止点（monotonic 口径）；由 orchestrator 在引擎构造后写入，默认 None
    deadline: Optional[float] = None

    # F8：真实利用开关（默认 False；只有显式 --exploit 才允许写目标文件）
    exploit: bool = False

    def __init__(
        self,
        proxy: Optional[str] = None,
        timeout: Optional[int] = None,
        ua: Optional[str] = None,
        debug: bool = False,
        proxy_pool: Optional[ProxyPool] = None,
        pool_size: Optional[int] = None,
        max_retries: int = 2,
        verify: Optional[bool] = None,
        breaker_threshold: Optional[int] = None,
        rate: int = 0,
        rate_scope: str = "request",
        limiter: Optional[Any] = None,
        request_counter: Optional[RequestCounter] = None,
    ) -> None:
        """初始化统一的 requests 会话

        Args:
            proxy: 固定代理地址（配置了 proxy_pool 时被忽略）
            timeout: 单请求超时秒数（缺省用 settings.TIMEOUT）
            ua: User-Agent（缺省用 settings.DEFAULT_UA）
            debug: True 时逐请求打印方法/URL/状态/字节数到 stderr
            proxy_pool: 代理池（存在时优先于固定代理，每请求轮换取代理）
            pool_size: 连接池容量（下限 10，随线程数自动放大）
            max_retries: 网络抖动重试次数（仅 502/503/504 与连接错误触发）
            verify: 是否校验 TLS 证书（缺省用 settings.VERIFY_TLS）
            breaker_threshold: 连续超时熔断阈值（缺省用 settings.TIMEOUT_BREAKER_THRESHOLD）
            rate: 每秒 HTTP 请求数上限（0=不限速；仅 rate_scope="request" 生效）
            rate_scope: "request"=逐 HTTP 请求限速（默认）；"plugin"=交给引擎按插件限速，
                会话层不限速（v1.7.1 旧行为）
            limiter: 外部共享的 TokenBucket（一次扫描主会话 + recon 临时会话共用一个桶，
                否则两个会话各建桶会让实际 QPS 翻倍）
            request_counter: 外部共享的 RequestCounter（匿名/隔离会话必须传父会话的计数器，
                否则报告 request_count 只统计主会话）
        """
        # v2.5 Evidence：会话标识（随机值，不含 Cookie/口令），供证据字段引用
        self.session_id = uuid.uuid4().hex[:12]
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": ua or settings.DEFAULT_UA})
        self.proxy = proxy if proxy is not None else settings.PROXY
        self.timeout = timeout or settings.TIMEOUT
        self.proxy_pool = proxy_pool  # D13: 代理池
        # TLS 策略：默认不校验（内网自签名证书是若依部署常态，校验会让全部请求降级为
        # UNKNOWN 且无提示）；关闭校验时抑制 urllib3 的逐请求警告，否则会重现刷屏
        self.verify = settings.VERIFY_TLS if verify is None else verify
        self.session.verify = self.verify
        if not self.verify:
            urllib3.disable_warnings(InsecureRequestWarning)
        # 代理池优先：存在代理池时固定代理不生效，改为每请求从池中轮换
        if self.proxy and not self.proxy_pool:
            self.session.proxies.update({"http": self.proxy, "https": self.proxy})
        # P0: HTTPAdapter 连接池配置（随线程数动态调整，默认 pool_size=10）
        # 连接池容量下限 10：线程数较小时也保留余量，缓冲瞬时并发避免频繁建连
        _pool = max(pool_size or settings.THREADS or 10, 10)
        _retry = Retry(
            total=max_retries,
            backoff_factor=0.3,
            # 不尊重 Retry-After：限速站点常回 `429 + Retry-After: 30`，按它睡眠会让
            # 每次请求卡 30s、整站扫描从秒级变成"永不结束"（chaos ratelimit 实测 300s 超时）。
            # 扫描器的正确姿势是快速失败并把结论落成 UNKNOWN，而不是陪站点一起等。
            respect_retry_after_header=False,
            # 仅重试网关/服务不可用错误（502/503/504），
            # 不重试 500（应用错误可能包含漏洞证据，如 SQL 报错注入）
            status_forcelist=(502, 503, 504),
            # allowed_methods 只保留幂等方法：POST 可能触发副作用（登录/改密/任务执行），
            # 网关 5xx 或读超时被 urllib3 自动重发会重复执行同一动作，污染扫描结果
            allowed_methods=frozenset(["GET", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE"]),
        )
        _adapter = HTTPAdapter(
            pool_connections=_pool,
            pool_maxsize=_pool * 2,
            max_retries=_retry,
            pool_block=False,
        )
        self.session.mount("http://", _adapter)
        self.session.mount("https://", _adapter)

        # 请求计数（一次扫描所有会话共享；报告摘要与插件级归因共用）
        self._request_counter = request_counter or RequestCounter()
        self._count_lock = threading.Lock()  # 仅保护 short_circuited（历史字段）
        # 调试模式：打印每个请求的方法/URL/状态/响应大小到 stderr（不影响正常输出）
        self.debug = bool(debug)
        # 登录页探测结果（orchestrator 写入；None=未探测/失败，True/False=可用/明确无登录页）
        self.login_page_available: Optional[bool] = None

        # 请求级限速（v1.7.2）：默认 --rate 表示每秒 HTTP 请求数，令牌桶挂在统一请求
        # 出口 _send 上，单个插件内部连发的多个请求同样受约束（这正是现场触发 WAF
        # 的直接原因）。plugin 作用域退回 v1.7.1 行为：会话层不限速，交给引擎按插件
        # 启动节奏限速——两层永不叠加。
        self.rate = max(0, int(rate))
        self.rate_scope = rate_scope if rate_scope in ("request", "plugin") else "request"
        # request 作用域才在会话层限速；plugin 作用域交给引擎
        self._limiter: Optional[TokenBucket] = (
            limiter
            if limiter is not None
            else (TokenBucket(self.rate) if (self.rate > 0 and self.rate_scope == "request") else None)
        )

        # 超时熔断：目标「接受连接但永不响应」时，逐请求等满超时会把扫描拖成数分钟
        # 无效重试。状态按 host 存放在模块级（见 _HostBreaker 说明），因为一次扫描会
        # 创建多个 SessionManager（侦察/漏洞/爆破/认证链各自一个），实例级计数会让每个
        # 新实例重新积累阈值——实测 -p 模式因此仍有 120 秒无效等待。
        self._breaker_threshold = (
            breaker_threshold if breaker_threshold is not None else settings.TIMEOUT_BREAKER_THRESHOLD
        )
        self._last_host = ""
        self.short_circuited = 0  # 因熔断被立即失败的请求数（本实例计数，报告可用）

        # 显式低权账号（--surface-account）：由 orchestrator 在扫描前写入。
        # 只允许由 CLI 显式提供，不设环境变量/配置兜底——默认值会在真实客户环境里
        # 变成一个静默生效的假账号（Phase 5 P0-1 已删除硬编码靶场账号）。
        self.surface_account: Optional[Tuple[str, str]] = None
        # 本次扫描是否拿到了高权会话（file_upload 的「登录后上传」维度使用）
        self.authenticated: bool = False
        # 扫描级 OAST 客户端（--oast 启用时由 orchestrator 注入；插件通过
        # session.oast_client 取用，匿名/隔离会话不应丢失这个引用）
        self.oast_client: Any = None

    @property
    def request_count(self) -> int:
        """本扫描（含匿名/隔离/ recon 会话）的累计请求数。"""
        return self._request_counter.value()

    @request_count.setter
    def request_count(self, value: int) -> None:
        self._request_counter.set(value)

    def begin_plugin_metric(self) -> None:
        """引擎入口：开始当前线程的插件请求计数作用域。"""
        self._request_counter.begin()

    def end_plugin_metric(self) -> int:
        """引擎出口：结束插件作用域并返回该插件期间请求数。"""
        return self._request_counter.end()

    @property
    def breaker_tripped(self) -> bool:
        """最近请求过的主机是否已熔断（目标无响应）"""
        if not self._last_host:
            return False
        return _host_breaker(self._last_host, self._breaker_threshold).tripped

    def _check_breaker(self, url: str) -> None:
        """熔断已触发时立即失败，不再发起真实请求"""
        host = host_of(url)
        self._last_host = host
        if not _host_breaker(host, self._breaker_threshold).tripped:
            return
        with self._count_lock:
            self.short_circuited += 1
        # 消息刻意不含本次请求 URL：熔断时失败原因对所有路径都相同，带上 URL 会让
        # 每条路径的异常文本互不相同，下游按原因去重/聚合失效（实测目录扫描 696 条
        # 路径刷出 541 行、报告 evidence 被 696 个唯一原因撑爆）。引发熔断的目标主机
        # 已在 host 变量中，调用方的 ScanResult.url 也自带本次路径。
        raise TargetUnresponsiveError(
            f"连续 {self._breaker_threshold} 个请求超时，已判定目标无响应（{host}），短路后续请求"
        )

    def _note_outcome(self, url: str, timed_out: bool) -> None:
        """记录请求结果：超时累加并在达阈值时熔断，成功则复位计数"""
        self._last_host = host_of(url)
        breaker = _host_breaker(self._last_host, self._breaker_threshold)
        with breaker.lock:
            if not timed_out:
                breaker.consecutive_timeouts = 0
                return
            breaker.consecutive_timeouts += 1
            if breaker.consecutive_timeouts >= breaker.threshold and not breaker.tripped:
                breaker.tripped = True
                # 走 WARNING：默认日志级别下用户可见，说明「为什么后面全是 UNKNOWN」
                logger.warning(
                    "连续 %d 个请求超时，判定目标无响应：后续请求立即失败以避免无效重试（%s）",
                    breaker.consecutive_timeouts,
                    self._last_host,
                )

    def _send(self, method: str, url: str, **kwargs: Any) -> requests.Response:
        """统一请求出口：熔断检查 → 限速 → 代理轮换 → 发起请求 → 记录结果"""
        self._check_breaker(url)
        # 请求级限速：放在熔断之后（已熔断的目标不该再消耗令牌/睡眠）、真正发请求之前。
        # _limiter 为 None（--rate 0 或 plugin 作用域）时零开销。
        if self._limiter is not None:
            self._limiter.acquire()
        kwargs.setdefault("timeout", self.timeout)
        # D13：代理池轮换——每请求取一个代理，并把请求结果回写池健康度。
        # 固定代理（self.session.proxies）在 __init__ 已设置，此处只处理代理池路径。
        proxy_url: Optional[str] = None
        if self.proxy_pool:
            proxy_url = self._get_proxy_for_request()
            if proxy_url:
                kwargs.setdefault("proxies", {"http": proxy_url, "https": proxy_url})
        self._request_counter.increment()
        try:
            resp = self.session.request(method, url, **kwargs)
        except Exception as exc:
            self._record_proxy_result(proxy_url, success=False)
            # 仅「超时」计入熔断序列。其他异常（连接被拒/SSL 失败/协议错误）既不计入
            # 也不复位——复位只应发生在确实收到响应时，否则「超时与其他错误交替」的
            # 目标会让计数反复归零，熔断永不触发。
            if is_timeout_error(exc):
                self._note_outcome(url, timed_out=True)
            raise
        self._record_proxy_result(proxy_url, success=True)
        self._note_outcome(url, timed_out=False)
        self._log_debug(method.upper(), url, resp)
        return resp

    def _get_proxy_for_request(self) -> Optional[str]:
        """D13: 从代理池获取当前请求的代理"""
        if not self.proxy_pool:
            return self.proxy
        proxy = self.proxy_pool.get()
        return proxy

    def _record_proxy_result(self, proxy_url: Optional[str], success: bool) -> None:
        """D13: 记录代理使用结果"""
        if self.proxy_pool and proxy_url:
            self.proxy_pool.record_result(proxy_url, success)

    def _log_debug(self, method: str, url: str, resp: Any) -> None:
        """调试日志：方法 URL 状态码 响应字节，输出到 stderr"""
        if not self.debug:
            return
        try:
            code: Any = resp.status_code
            size: Any = len(resp.content or b"")
        except Exception:
            code = "?"
            size = "?"
        # 请求明细走 DEBUG 日志：默认 WARNING 级别下静默，
        # 排查时用 --debug 或 RUOYI_SCAN_DEBUG=1 打开
        logger.debug("%s %s -> %s (%s bytes)", method, url, code, size)

    def get(self, url: str, headers: Optional[Dict[str, str]] = None, **kwargs: Any) -> requests.Response:
        """发送 GET 请求（自动附加超时，计数并入报告统计）

        Args:
            url: 目标 URL
            headers: 附加请求头
        Returns:
            requests.Response
        """
        return self._send("GET", url, headers=headers, **kwargs)

    def post(
        self, url: str, headers: Optional[Dict[str, str]] = None, data: Optional[Dict[str, str]] = None, **kwargs: Any
    ) -> requests.Response:
        """发送 POST 请求（自动附加超时，计数并入报告统计）

        Args:
            url: 目标 URL
            headers: 附加请求头
            data: 表单数据
        Returns:
            requests.Response
        """
        return self._send("POST", url, headers=headers, data=data, **kwargs)

    def request(
        self, method: str, url: str, headers: Optional[Dict[str, str]] = None, **kwargs: Any
    ) -> requests.Response:
        """通用 HTTP 请求（支持 OPTIONS/TRACE 等非标准方法）"""
        return self._send(method, url, headers=headers, **kwargs)

    def anonymous(self) -> "SessionManager":
        """返回一个同配置但**不带任何认证 cookie**的独立会话

        用途：判定「未授权可达性」的插件必须在**完全未认证**的状态下探测。
        复用共享会话时，若调用方注入了 cookie（--auth / --auth-login），请求会直达
        业务层，服务端返回的业务错误（例如若依定时任务编辑接口对不存在的 jobId
        返回 code=500「定时任务不存在」）会被误读成「已绕过鉴权进入业务层」
        → 未授权可达性假阳性（实测 2026-10-29：若依 v4.8.3 靶场上「定时任务 RCE
        （未授权访问）」在 5 个站点全部误报）。

        与 core.login_chain.isolated_auth_session 的区别：那个是**带凭据登录**的
        隔离会话，用于「低权账号对照」类插件；这里要的是**完全匿名**的会话。

        Returns:
            新的 SessionManager 实例，配置（代理/超时/UA/TLS 策略）与当前一致，
            但 cookie 为空。调用方负责 close()。

        限速：必须显式把 rate/rate_scope/limiter 传给 clone，且 limiter 用父会话的
        同一个令牌桶。否则匿名探测会话会各自新建（或不建）桶，攻击面盘点等未授权
        探测路径的请求完全绕过 --rate 上限，一次扫描的实际 QPS 随之翻倍。
        """
        clone = SessionManager(
            proxy=self.proxy,
            timeout=self.timeout,
            ua=self.session.headers.get("User-Agent"),
            debug=self.debug,
            proxy_pool=self.proxy_pool,
            verify=self.verify,
            breaker_threshold=self._breaker_threshold,
            rate=self.rate,
            rate_scope=self.rate_scope,
            limiter=self._limiter,
            request_counter=self._request_counter,
        )
        clone.oast_client = self.oast_client
        return clone

    def close(self) -> None:
        """关闭底层 session（释放 keep-alive 连接与连接池）"""
        self.session.close()
