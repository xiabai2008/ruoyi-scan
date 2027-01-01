"""扫描引擎：并发调度 + 令牌桶限速 + 时间预算截止。

层：引擎层（core）｜上游：orchestrator｜下游：插件 verify / session
先读：docs/CONCEPTS.md#11-限速预算熔断
"""

# 扫描引擎：并发编排 + 令牌桶限速
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, cast

from common.logger import get_logger
from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN, ScanResult, UnknownReason
from core.evidence import build_exception_evidence, ensure_evidence
from lib.attribution import ATTR_KEY, classify
from lib.rate_limit import TokenBucket

if TYPE_CHECKING:
    from core.session import SessionManager

logger = get_logger(__name__)

# 结果严重度排序（path_scope="both" 双探时取更严重者）
_STATUS_RANK = {STATUS_SAFE: 0, STATUS_UNKNOWN: 1, STATUS_CONFIRMED: 2}


def _both_bases(target: str, root: str, api_base: str) -> List[str]:
    """path_scope="both" 的探测基准：API 前缀基准 + 站点根（+ 网关 context-path）。

    为什么需要这个 helper（v2.1 #122）：`plugin_target_for()` 对 JeecgBoot
    刻意返回**站点根**（它的插件路径自带 /jeecg-boot），于是 target == root，
    原来只比较 target/root 的实现会退化成单次探测，`/jeecg-boot/doc.html`
    这类文档端点永远探不到；而分离版（/prod-api）里 target 是带前缀的，
    却又因为另一处比较写成 exec_target（已被裁成 root）而退化。两处都表现为
    「both 只探根路径」→ R6/R7/R9/R10 的 Swagger 全部判 SAFE（GT 证明确实暴露）。

    顺序：前缀基准在前（结果相同的情况下 markdown 证据更好看），站点根兜底。
    """
    prefixed = root.rstrip("/") + api_base + "/" if api_base else ""
    seen = set()
    bases: List[str] = []
    for base in (prefixed, target, root):
        key = base.rstrip("/")
        if not key or key in seen:
            continue
        seen.add(key)
        bases.append(base)
    return bases


def _exception_unknown_reason(exc: Exception) -> str:
    """把插件执行异常归到可解释的原因码（v1.7 WP-1）。

    超时/连接类异常 → unreachable（用户可检查连通性）；其余（插件自身 bug、
    解析失败等）→ insufficient_evidence。不把插件 bug 伪装成网络问题。
    """
    try:
        from core.session import is_timeout_error

        if is_timeout_error(exc):
            return UnknownReason.UNREACHABLE.value
    except Exception:
        pass
    name = type(exc).__name__.lower()
    if "timeout" in name or "connection" in name or "maxretry" in name:
        return UnknownReason.UNREACHABLE.value
    return UnknownReason.INSUFFICIENT_EVIDENCE.value


def _exception_result(
    cls: type,
    exc: Exception,
    session: "SessionManager",
    exec_target: str,
    root_target: str,
    retry_count: int = 0,
) -> ScanResult:
    """异常路径统一结果：UNKNOWN 原因码不变 + 结构化异常证据（不泄露消息/堆栈）。"""
    return ScanResult(
        kind="error",
        name=getattr(cls, "name", cls.__name__),
        status=STATUS_UNKNOWN,
        evidence=f"执行异常: {exc}",
        unknown_reason=_exception_unknown_reason(exc),
        evidence_v2=build_exception_evidence(
            cls, exc, session, exec_target, root_target=root_target, retry_count=retry_count
        ),
    )


def _tag_source_plugin(result: ScanResult, plugin_cls: type) -> None:
    """在结果上记录产出它的插件注册名（与可变的展示用 result.name 解耦）。

    供 core.coverage.build_coverage 归属候选插件使用；放在 on_result 回调与去重之前，
    保证去重/落库/复扫路径都能拿到同一来源标识。不占用插件自填的 extra["plugin_name"]
    （部分插件在那里写的是英文 slug 而非注册名）。
    """
    result.extra = dict(result.extra or {})
    result.extra["source_plugin_name"] = str(getattr(plugin_cls, "name", plugin_cls.__name__))


class ScanEngine:
    """插件执行引擎：同步或并发运行插件，可选限速"""

    def __init__(
        self,
        threads: int = 1,
        rate: int = 0,
        deadline: Optional[float] = None,
        retry_count: int = 0,
    ) -> None:
        """初始化扫描引擎

        Args:
            threads: 并发执行插件的线程数（<=1 退化为串行）
            rate: 每秒插件启动数上限（0=不限速，令牌桶实现见 lib/rate_limit）。
                注意：这是插件级限速，不是逐 HTTP 请求限速——单个插件内部发出
                的多个请求不受此约束。CLI 默认的 --rate-scope request 由
                SessionManager 在请求出口限速，此时本参数必须传 0（避免双重限速）。
            deadline: time.monotonic() 口径的截止时间；超过后不再启动新插件，
                直接给 UNKNOWN。用于慢站/被限速目标（chaos slow 实测：2–5s/请求的
                站点会让一次 -p 跑过 5 分钟，操作者以为卡死）。None = 不限制
        """
        self.threads = max(1, threads)
        # v2.5 WP-3：复扫 attempt 序号（0=首次扫描；N=第 N 次复扫），写入证据审计字段
        self.retry_count = max(0, int(retry_count))
        self.rate = rate  # 每秒插件启动数上限，0 表示不限速
        self.deadline = deadline  # 单目标时间预算截止点（monotonic）
        # 令牌桶：rate<=0 时 acquire 自带短路，零额外开销
        self._bucket = TokenBucket(self.rate)
        # 插件级成本归因：每个插件耗时/请求数，供报告、终端事件与性能基线使用
        self.plugin_metrics: List[Dict[str, Any]] = []
        self._metrics_lock = threading.Lock()
        self._on_metric: Optional[Callable[[Dict[str, Any]], None]] = None

    def run(
        self,
        plugin_classes: List[type],
        target: str,
        session: SessionManager,
        on_result: Optional[Callable[[ScanResult], None]] = None,
        waf_bypass_coordinator: Optional[Any] = None,
        should_stop: Optional[Callable[[], bool]] = None,
        root_target: str = "",
        on_metric: Optional[Callable[[Dict[str, Any]], None]] = None,
        api_base: str = "",
    ) -> List[ScanResult]:
        """运行插件集合

        Args:
            plugin_classes: 插件类列表
            target: 目标 URL（已归一化）。若探到 API 前缀，这里已是带前缀的基准
            session: SessionManager 实例
            on_result: 每个结果回调 on_result(ScanResult)
            waf_bypass_coordinator: WAF 绕过协调器（D7，None 则不绕过）
            should_stop: 协作式取消检查（每插件入口调用；True 则不再启动新插件）
            root_target: **不带 API 前缀的站点根 URL**（F9）。为空时等价于 target。
                用于 path_scope="root"/"both" 的插件——它们探的是部署在 web 根的
                静态资源（.git/.env/备份/IDE 残留），加了前缀反而探不到。
            api_base: 本轮探测到的 API 前缀（如 /prod-api）。仅 path_scope="both"
                用：JeecgBoot 的 target 已被裁成站点根，需要它补出 context-path 基准。
        Returns:
            结果列表
        """
        results = []
        _root = root_target or target
        self._on_metric = on_metric

        def _target_for(cls: type) -> str:
            """按插件的 path_scope 选择探测基准（F9 单一入口）。

            v1.5.6 WP1 补充：插件路径自带前缀（`self_prefixes`）且与站点
            context-path 相同时，基准必须退回站点根——否则拼成双前缀，
            请求落到登录墙，本该 CONFIRMED 的项会判 SAFE（D1 实测）。
            """
            scope = getattr(cls, "path_scope", "api")
            if scope == "root":
                return _root
            # "both" 不在这里选基准：调用方用 _both_bases() 对每个基准各跑一次。
            # 插件自带的前缀与探测到的 context-path 重合 → 它自己会拼这一段
            self_prefixes = getattr(cls, "self_prefixes", ()) or ()
            if self_prefixes and _root != target:
                base = target[len(_root) :].strip("/")
                if base and ("/" + base) in self_prefixes:
                    return _root
            return target

        def _exec(cls: type) -> Optional[ScanResult]:
            """执行一个插件并记录耗时/请求数；无登录页时跳过爆破类。"""
            plugin_name = getattr(cls, "name", getattr(cls, "__name__", ""))
            started = time.monotonic()
            begin = getattr(session, "begin_plugin_metric", None)
            end = getattr(session, "end_plugin_metric", None)
            if callable(begin):
                begin()
            try:
                # 性能优化：登录页探测明确为 False 时，爆破类插件不执行。
                # 结果由插件声明（默认 UNKNOWN，Druid 按历史语义 SAFE），
                # 不发任何 HTTP 请求，保持结果集三态语义不变。
                if (
                    getattr(cls, "requires_login_page", False)
                    and getattr(session, "login_page_available", None) is False
                ):
                    skip_factory = getattr(cls, "no_login_page_result", None)
                    if callable(skip_factory):
                        return cast(ScanResult, skip_factory())
                return _exec_one(cls)
            finally:
                requests = int(end()) if callable(end) else 0
                metric = {
                    "plugin": plugin_name,
                    "duration_ms": round((time.monotonic() - started) * 1000, 2),
                    "requests": requests,
                }
                with self._metrics_lock:
                    self.plugin_metrics.append(metric)
                if self._on_metric is not None:
                    try:
                        self._on_metric(metric)
                    except Exception:
                        logger.debug("插件指标回调失败", exc_info=True)

        def _exec_one(cls: type) -> Optional[ScanResult]:
            # 协作式取消：立即停止启动新插件。已启动的插件无法强杀（requests
            # 不支持中断），但会在自身 HTTP 超时内结束，不会无限占住线程。
            if should_stop is not None and should_stop():
                return None
            # 时间预算：慢站/被限速时宁可留 UNKNOWN，也不要让整次扫描无限拖长
            if self.deadline is not None and time.monotonic() > self.deadline:
                return ScanResult(
                    kind="info",
                    name=getattr(cls, "name", cls.__name__),
                    status=STATUS_UNKNOWN,
                    evidence="超出扫描时间预算（--time-budget），本项未执行",
                    unknown_reason=UnknownReason.BUDGET_EXCEEDED.value,
                )
            # 执行前限速（单线程和多线程统一走此路径，线程安全）
            self._rate_limit()
            try:
                inst = cls()
                # ⚠ 共享会话存在「认证状态泄漏」风险：各插件复用同一个 SessionManager，
                # 而 job_invoke_target、cve_2025_46174_resetpwd_scope 等插件会在其上**登录**。
                # 登录状态会一直保留给后续插件，而其余插件普遍以「未认证基线」为前提判定，
                # 于是把「已认证下返回的 200」误读为「文件/接口存在」。
                # 注意：**不能用 cookie 快照/还原来做隔离**——已实测无效：
                # Shiro 把认证状态存在服务端 session（按 JSESSIONID 索引），
                # 把 cookie 还原成同一个 JSESSIONID，服务端仍视其为已认证。
                # 需鉴权的插件必须自建独立会话（见 plugins/ruoyi/job_invoke_target.py 的写法）。
                #
                # F9：按插件声明的 path_scope 选探测基准。分离版站点探到 /prod-api 后，
                # API 类插件要跟着前缀走，而根静态资源插件（.git/.env/备份）必须留在根路径。
                exec_target = _target_for(cls)
                # v1.6：path_scope="both" 表示「端点既可能在 API 前缀下，也可能在站点根」，
                # 引擎对每个基准各跑一次，取更严重的结果。
                #
                # 为什么需要（Y1 芋道实测 2026-11-03）：网关架构下 API 前缀归业务接口
                # （/admin-api/system/**），而 Swagger 文档归应用根
                # （/v3/api-docs 根路径 200+373KB，/admin-api/v3/api-docs 只有 48 字节错误页）。
                # 引擎探到前缀后把基准推过去，文档插件就整类漏报。
                #
                # 放在引擎而不是让每个插件自己拼：插件只需声明 both，不必各自实现双探
                # （file_read/file_read_path 各自维护 passwd 判定最后必须抽到 lib/matcher，
                #  就是「各写一遍然后漂移」的前车之鉴）。
                if getattr(cls, "path_scope", "api") == "both":
                    _pair = [
                        cast(ScanResult, inst.verify(base, session)) for base in _both_bases(target, _root, api_base)
                    ]
                    original = max(_pair, key=lambda r: _STATUS_RANK.get(r.status, 0))
                else:
                    original = cast(ScanResult, inst.verify(exec_target, session))
                # D7: WAF 绕过（仅当协调器存在且插件支持绕过且原结果非 CONFIRMED）
                if (
                    waf_bypass_coordinator is not None
                    and getattr(inst, "supports_waf_bypass", False)
                    and original.status != STATUS_CONFIRMED
                ):
                    try:
                        original = cast(
                            ScanResult, waf_bypass_coordinator.maybe_bypass(inst, exec_target, session, original)
                        )
                    except Exception as e:
                        # 绕过异常不降级为 SAFE，保持原状态；同时记录日志：
                        # 否则绕过失败（及其部分执行的副作用）只留在 extra 里，对操作者不可见
                        logger.exception("WAF 绕过执行失败，保持原判定: %s", e)
                        if not original.extra:
                            original.extra = {}
                        original.extra["waf_bypass_error"] = str(e)
                # 元信息回填：统一在此补齐 cve/cvss_vector/compliance/fix_detail/reproduce，
                # 只填空值不覆盖插件已写入的值。放在 WAF 绕过之后，保证绕过路径同样生效。
                enrich = getattr(inst, "enrich", None)
                if callable(enrich):
                    original = cast(ScanResult, enrich(original))
                # F13：需会话插件必须在结果回调（CLI 逐条打印）之前按认证纪律降级。
                # 旧行为：orchestrator 在 engine 返回后才统一降级，CLI 已按原状态打印
                # 「存在 XXX」，与 report.json 的 UNKNOWN 自相矛盾（2026-11-02 D1 实测）。
                # session.authenticated 由 orchestrator 调用本引擎前显式设置；未设置的
                # 调用方（单测/嵌入式 API）保持旧行为，不做提前降级。
                if getattr(cls, "requires_auth", False) and getattr(session, "authenticated", None) is False:
                    if original.status in (STATUS_CONFIRMED, STATUS_SAFE):
                        original.status = STATUS_UNKNOWN
                        original.evidence = (
                            "未取得高权会话（主扫描未认证），需登录的结论已在打印前降级为 UNKNOWN。"
                            f"原证据：{original.evidence}"
                        )
                        original.unknown_reason = UnknownReason.NO_SESSION.value
                # 声明依赖攻击面清单但清单缺失：测不了 ≠ 不存在。
                # 与 requires_auth 降级相邻，且必须在 extra 归属标注之前完成，
                # 保证终端打印与报告口径一致（同 F13 纪律）。
                if getattr(cls, "consumes_surface", False) and getattr(session, "surface", None) is None:
                    if original.status in (STATUS_CONFIRMED, STATUS_SAFE):
                        original.status = STATUS_UNKNOWN
                        original.unknown_reason = UnknownReason.INSUFFICIENT_EVIDENCE.value
                        original.evidence = (
                            "未获得攻击面清单（未启用 --crawl/--js-extract 或指定目录为空），"
                            f"本项未执行，已降级为 UNKNOWN。原证据：{original.evidence}"
                        )
                # 归属标注同样必须在回调（CLI 逐条打印）之前完成——与 F13 同一条纪律：
                # 终端与报告口径必须一致。放在 orchestrator 末尾时，终端打出
                # 「存在 Redis 未授权访问」而报告里标着「宿主级」，读者无从分辨
                # 这是本站点的漏洞还是这台机器上别的服务（2026-11-02 实测）。
                original.extra = dict(original.extra or {})
                original.extra[ATTR_KEY] = classify(_root, getattr(original, "url", "") or "")
                # v2.5 WP-3：复扫结果标注 attempt 序号（首次扫描不写，保持旧形状）
                if self.retry_count:
                    original.extra["attempt"] = self.retry_count + 1
                # v2.5 WP-2：证据由引擎统一封装（只填空值），保证终端与报告同口径
                ensure_evidence(inst, original, session, exec_target, root_target=_root, retry_count=self.retry_count)
                return original
            except Exception as e:
                # 网络异常等不阻断整体流程，判为 UNKNOWN（绝不判 SAFE）
                return _exception_result(cls, e, session, exec_target, _root, self.retry_count)

        # 单线程模式：按插件定义顺序串行执行，结果顺序稳定（多线程用 as_completed 无序）
        if self.threads <= 1:
            for cls in plugin_classes:
                res = _exec(cls)
                if res is None:  # 已取消：停止启动后续插件
                    break
                _tag_source_plugin(res, cls)
                results.append(res)
                if on_result:
                    on_result(res)
        else:
            with ThreadPoolExecutor(max_workers=self.threads) as ex:
                futures = {ex.submit(_exec, cls): cls for cls in plugin_classes}
                for fut in as_completed(futures):
                    res = fut.result()
                    if res is None:  # 已取消：跳过未执行项
                        continue
                    _tag_source_plugin(res, futures[fut])
                    results.append(res)
                    if on_result:
                        on_result(res)
        return results

    def _rate_limit(self) -> None:
        """令牌桶限速：保证每秒启动的插件数不超过 self.rate（线程安全）

        注意：限的是一个插件「开始执行」的速率（_exec 入口调用），不是插件内部
        逐 HTTP 请求的 QPS；单插件多请求的场景不受此约束。--rate-scope plugin
        （v1.7.1 旧行为）走这条路径；默认的 --rate-scope request 由
        SessionManager 在请求出口限速，此时引擎 rate 为 0。

        令牌桶算法见 lib/rate_limit.TokenBucket（锁内判定 + 锁外睡眠 + 醒来重竞争）。
        """
        self._bucket.acquire()
