"""Pytest 共享 fixture（tests/conftest.py）

消除测试文件中的重复 setup 代码：
- sys.path 注入（替代 39 处 sys.path.insert）
- mock_router / mock_network（替代 3 文件重复 patch 块）
- app / client（替代 4 文件重复 TestClient 创建）
- storage / registry / mock_registry（替代重复实例化）
- make_scan_request / sample_scan_request（替代 22 处 ScanRequest 构造）
- tmp_report_dir（统一临时目录风格）

注意：现有测试文件中的 sys.path.insert 和 fixture 定义不会立即删除，
新 fixture 供后续测试迁移使用，保证渐进式重构安全。
"""

import atexit
import concurrent.futures  # noqa: F401  # 见下方「进程退出安全网」：确保 _python_exit 先完成注册
import os as _os
import sys as _sys
import threading
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

# 确保项目根目录在 sys.path 中（替代各测试文件顶部的 sys.path.insert）
PROJECT_ROOT = str(Path(__file__).resolve().parent.parent)
if PROJECT_ROOT not in _sys.path:
    _sys.path.insert(0, PROJECT_ROOT)


# ── 进程退出安全网 ──────────────────────────────────────────────

# concurrent.futures 在 import 时通过 atexit.register(_python_exit) 注册了
# atexit handler，它会 join 所有 ThreadPoolExecutor 线程——包括 ScanEngine
# 内部线程池的非 daemon 线程。当 mock fixture 失效后后台线程加载真实插件
# 并发起 HTTP 请求，join 无限等待导致 pytest 进程挂起（CI D9 超时根因）。
#
# 解决方案：注册我们的 atexit handler，用 os._exit 绕过后续 atexit handler
# （包括 _python_exit）。atexit 按「后注册先执行」（LIFO）顺序调用，因此必须
# 保证 _python_exit 先于本 handler 注册：文件顶部强制 import concurrent.futures
# 完成注册后，本 handler 再注册，LIFO 下才会先于 _python_exit 执行。
_exit_code_holder = {"code": 0}


def _force_exit_bypass_thread_join():
    """绕过 concurrent.futures._python_exit，强制进程退出"""
    _sys.stdout.flush()
    _sys.stderr.flush()
    _os._exit(_exit_code_holder["code"])


atexit.register(_force_exit_bypass_thread_join)


# ── 输出静默：屏蔽插件 stdout 噪音 ──────────────────────────────


@pytest.fixture(autouse=True, scope="session")
def _quiet_reporter():
    """测试会话内启用 reporter 静默模式（autouse）

    插件与 core 的进度输出默认写 stdout，在测试中会淹没真正的失败信息
    （误报基线测试单次执行 51 插件 × 多条语料，此前会倾倒约 2 MB 文本）。
    这里统一切到静默模式；需要观察进度时设 RUOYI_SCAN_TEST_VERBOSE=1。
    """
    from lib.output import set_quiet

    verbose = _os.environ.get("RUOYI_SCAN_TEST_VERBOSE") == "1"
    set_quiet(not verbose)
    yield
    set_quiet(False)


# ── P0: mock_router / mock_network ──────────────────────────────


# ── P0: 禁网守卫 ───────────────────────────────────────────────

# 为什么要这道护栏（2026-12-05 立项，根因见 2026-12-04 的 commit 56aab27）：
#
# 编排层的网络点分散在 _stage_* 的各个阶段（preflight / detect_cms / detect_waf /
# detect_login_page / detect_blocked / find_origin_ip / detect_api_base …），
# 每个测试各自手写一份 patch 列表。于是每新增一个网络点，就有一批「伪单元测试」
# 静默恢复真实外网连接——它们不报错，只是每次在 CI 上真连外网，等到
# pytest-timeout 30s 才挂掉，表现为「随机红一个、重跑就过」的 flake。
#
# 护栏把这件事从「靠人记得 patch」变成「漏了就立刻失败」：
#   - 非回环地址的 connect / connect_ex / create_connection 一律抛 OutboundNetworkBlocked；
#   - 非回环域名的 getaddrinfo / gethostbyname 一律抛（否则 DNS 解析本身就要等超时）；
#   - 回环（127.0.0.0/8、::1、localhost）放行——本地监听型测试（portscan / OAST /
#     proxy_server）需要真实 socket。
# 真正需要外网的用例显式标 @pytest.mark.allow_network，默认跳过；
# 也可用环境变量 RUOYI_SCAN_TEST_ALLOW_NETWORK=1 整体放行（只应在本地排查时用）。

ALLOW_NETWORK_MARKER = "allow_network"
ALLOW_NETWORK_ENV = "RUOYI_SCAN_TEST_ALLOW_NETWORK"
STRICT_NETWORK_ENV = "RUOYI_SCAN_TEST_STRICT_NETWORK"

_LOCAL_HOSTS = {"localhost", "::1", "0.0.0.0", "", "ip6-localhost", "ip6-loopback"}


class OutboundNetworkBlocked(OSError):
    """测试期间尝试真实外网连接。

    继承 OSError 而不是 RuntimeError，是为了让插件既有的 except OSError
    分支照常把它当成「网络失败」——插件语义不变（测不到 != 安全），
    但失败是**立刻**发生的，而不是等 DNS + 连接超时（pytest-timeout 30s）。

    看到这个异常说明该用例的网络依赖没有被 mock 掉：请改用 requests_mock
    拦截，或给该用例加 @pytest.mark.allow_network_attempt（该用例就是要走
    网络失败路径），必要时才用 @pytest.mark.allow_network（真需要外网）。
    """


# 被拦截的真实外网连接（nodeid -> [(操作, 地址)]），用于会话末尾汇总
_BLOCKED_ATTEMPTS = {}
_ATTEMPT_LOCK = threading.Lock()


def _addr_host(addr) -> str:
    """取连接地址里的主机部分（非 tuple 视为本地路径/Unix socket，放行）。"""
    if isinstance(addr, (tuple, list)) and addr:
        return str(addr[0])
    return ""


def _is_local(host: str) -> bool:
    """回环地址放行；其余一律视为外网。"""
    host = host.strip().lower()
    if host in _LOCAL_HOSTS:
        return True
    return host.startswith("127.")


def pytest_sessionfinish(session, exitstatus):
    """记录最终 exitstatus，供 atexit handler 使用；严格模式下有违规外网则置失败"""
    _exit_code_holder["code"] = exitstatus
    if _os.environ.get(STRICT_NETWORK_ENV) == "1" and _BLOCKED_ATTEMPTS:
        session.exitstatus = 1
        _exit_code_holder["code"] = 1


def pytest_terminal_summary(terminalreporter):
    """汇总被拦截的真实外网连接

    默认只报告不失败（有些用例本来就要走网络失败路径，例如误报基线里的
    Redis / MinIO / RocketMQ socket 探测）。设 RUOYI_SCAN_TEST_STRICT_NETWORK=1
    时改为**失败**——用于「一个外网依赖都不许有」的严格档，CI 将启用该档。
    """
    if not _BLOCKED_ATTEMPTS:
        return
    writer = terminalreporter.write_line
    writer("")
    writer("被拦截的真实外网连接（%d 个用例）：" % len(_BLOCKED_ATTEMPTS))
    for nodeid in sorted(_BLOCKED_ATTEMPTS):
        for what, addr in _BLOCKED_ATTEMPTS[nodeid]:
            writer("    %s :: %s %s" % (nodeid, what, addr))
    if _os.environ.get(STRICT_NETWORK_ENV) == "1":
        writer(
            "    [失败] 严格模式：测试套件不允许存在真实外网依赖（请 mock 掉，或标 @pytest.mark.allow_network_attempt）"
        )
    else:
        writer("    [提示] 严格模式（%s=1）下这会判为失败" % STRICT_NETWORK_ENV)


def pytest_collection_modifyitems(config, items):
    """默认跳过标记了 allow_network 的用例（除非显式整体放行）。"""
    if _os.environ.get(ALLOW_NETWORK_ENV) == "1":
        return
    skip_marker = pytest.mark.skip(reason="该用例需要真实外网（设 {}=1 才跑）".format(ALLOW_NETWORK_ENV))
    for item in items:
        if ALLOW_NETWORK_MARKER in item.keywords:
            item.add_marker(skip_marker)


@pytest.fixture(autouse=True)
def _block_real_network(monkeypatch, request):
    """拦截真实外网连接（autouse）

    漏网的网络依赖会在这里立刻抛 OutboundNetworkBlocked，而不是挂到 pytest-timeout。
    标了 @pytest.mark.allow_network 的用例不拦截；标了 allow_network_attempt 的
    用例仍然被拦截（快失败），但不计入违规统计。
    """
    if _os.environ.get(ALLOW_NETWORK_ENV) == "1":
        yield
        return
    if ALLOW_NETWORK_MARKER in request.keywords:
        yield
        return
    counted = "allow_network_attempt" not in request.keywords

    import socket

    real_connect = socket.socket.connect
    real_connect_ex = socket.socket.connect_ex
    real_create_connection = socket.create_connection
    real_getaddrinfo = socket.getaddrinfo
    real_gethostbyname = socket.gethostbyname

    def _reject(addr, what):
        host = _addr_host(addr)
        if _is_local(host):
            return False
        # 只统计当前测试主线程的违规：API/编排用例会在后台线程里跑扫描，
        # 后台线程的 DNS 会在后续用例执行期间被本 guard 拦到，记到错误的 nodeid 上
        # （2026-12-06 ubuntu/py3.11 连续红：11-13 个无关用例被记名）。
        # 后台连接仍然被拦截（不漏网），但不作为“该用例自身有外网依赖”的证据。
        from threading import current_thread, main_thread

        if counted and current_thread() is main_thread():
            with _ATTEMPT_LOCK:
                _BLOCKED_ATTEMPTS.setdefault(request.node.nodeid, []).append((what, str(addr)))
        msg = (
            "测试期间禁止真实外网{what}：{addr}（目标主机 {host}）。"
            "请用 requests_mock / mock_network 夹具拦截，"
            "或给该用例加 @pytest.mark.allow_network 并说明理由。"
        ).format(what=what, addr=addr, host=host)
        raise OutboundNetworkBlocked(msg)

    def guarded_connect(self, address, *args, **kwargs):
        _reject(address, "连接")
        return real_connect(self, address, *args, **kwargs)

    def guarded_connect_ex(self, address, *args, **kwargs):
        _reject(address, "连接")
        return real_connect_ex(self, address, *args, **kwargs)

    def guarded_create_connection(address, *args, **kwargs):
        _reject(address, "连接")
        return real_create_connection(address, *args, **kwargs)

    def guarded_getaddrinfo(host, *args, **kwargs):
        if host is not None and not _is_local(str(host)):
            _reject((host, 0), "DNS 解析")
        return real_getaddrinfo(host, *args, **kwargs)

    def guarded_gethostbyname(host):
        if host is not None and not _is_local(str(host)):
            _reject((host, 0), "DNS 解析")
        return real_gethostbyname(host)

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", guarded_connect_ex)
    monkeypatch.setattr(socket, "create_connection", guarded_create_connection)
    monkeypatch.setattr(socket, "getaddrinfo", guarded_getaddrinfo)
    monkeypatch.setattr(socket, "gethostbyname", guarded_gethostbyname)
    yield


@pytest.fixture(autouse=True)
def _disable_real_preflight(monkeypatch):
    """测试默认不做真实网络预检（autouse）

    orchestrator 在扫描前会做 TCP/HTTP 预检；测试里的 example.com/target 并不可达，
    真实探测会让每个扫描用例等满超时。默认放行；需要验证失败路径的用例可在
    测试内再次 monkeypatch.setattr("core.orchestrator.preflight", ...) 覆盖。
    """
    monkeypatch.setattr("core.orchestrator.preflight", lambda url, timeout=5.0: (True, "", ""))


@pytest.fixture
def mock_router():
    """Mock core.orchestrator.Router，避免真实插件加载

    resolve() 和 resolve_by_name() 返回空列表，
    适用于不依赖具体插件逻辑的 orchestrator / API 测试。
    """
    with patch("core.orchestrator.Router") as mock:
        mock.return_value.resolve.return_value = []
        mock.return_value.resolve_by_name.return_value = []
        yield mock


@pytest.fixture
def mock_network(mock_router):
    """完整 mock：Router + detect_cms + detect_waf + load_plugins

    适用于 API 集成测试（test_api_scan / test_api_ws）和
    orchestrator 的 submit/run_sync 测试，避免真实网络请求和插件加载。

    注意：detect_cms 返回真实 FingerprintResult（而非裸 MagicMock），
    保证 fingerprint 事件 payload 可 JSON 序列化（WS 推送 / 历史落盘契约）。
    """
    from common.models import FingerprintResult

    with patch("core.orchestrator.detect_cms") as mock_cms, patch("core.orchestrator.detect_waf") as mock_waf, patch(
        "core.orchestrator.load_plugins"
    ) as mock_load, patch("lib.plugin_repo.load_user_installed_plugins", return_value=[]), patch(
        "lib.reachability.detect_blocked", return_value={"blocked": False}
    ), patch("lib.reachability.detect_auth_wall", return_value={"wall": False, "reason": "", "status": 0}), patch(
        "core.basepath.detect_api_base", return_value=""
    ), patch(
        "lib.reachability.detect_login_page",
        return_value={"available": None, "url": "", "status": 0, "reason": "test"},
    ):
        mock_cms.return_value = FingerprintResult(cms="", version="", confidence=0, matched=[])
        mock_waf.return_value = {"waf": "", "display": "", "bypass_hint": ""}
        mock_load.return_value = []
        yield {"router": mock_router, "cms": mock_cms, "waf": mock_waf, "load": mock_load}


# ── P0: app / client ────────────────────────────────────────────


@pytest.fixture
def app(tmp_path):
    """创建 FastAPI 应用（临时 SQLite 数据库）

    使用 tmp_path 自动清理，替代 tempfile.mkdtemp + shutil.rmtree 反模式。
    """
    from api.app import create_app

    db_path = str(tmp_path / "test_task.db")
    application = create_app(db_path=db_path)
    yield application


@pytest.fixture
def app_with_key(tmp_path):
    """创建带 API Key 鉴权的 FastAPI 应用"""
    from api.app import create_app

    db_path = str(tmp_path / "test_task_auth.db")
    application = create_app(api_key="test-secret-key", db_path=db_path)
    yield application


@pytest.fixture
def app_in_memory():
    """创建使用 :memory: SQLite 的 FastAPI 应用（无持久化）"""
    from api.app import create_app

    application = create_app(db_path=":memory:")
    yield application


@pytest.fixture
def client(app, mock_network):
    """FastAPI TestClient（自动管理 startup/shutdown）

    依赖 mock_network：确保 mock 在 client 之前 setup、之后 teardown，
    使 orchestrator.shutdown() 在 mock 仍生效时执行（避免后台线程脱离 mock 后
    加载真实插件并发起 HTTP 请求导致进程挂起）。
    """
    from starlette.testclient import TestClient

    with TestClient(app) as c:
        yield c


@pytest.fixture
def client_with_key(app_with_key, mock_network):
    """带 API Key 鉴权的 TestClient

    依赖 mock_network（同 client）：保证 mock 覆盖 TestClient 的
    startup/shutdown 生命周期，避免 orchestrator.shutdown() 阶段加载真实插件
    导致后台线程脱离 mock 后挂起。
    """
    from starlette.testclient import TestClient

    with TestClient(app_with_key) as c:
        yield c


@pytest.fixture
def client_factory(mock_network):
    """API Key / 调度参数可配置的 TestClient 工厂（E9 团队版测试用）

    用法：
        def test_xxx(client_factory):
            with client_factory(api_key="k1:read,k2:admin") as client:
                ...

    每次调用创建的临时目录由 fixture teardown 统一回收（此前 mkdtemp 无清理）。
    """
    import shutil
    import tempfile

    from starlette.testclient import TestClient

    from api.app import create_app

    tmp_dirs = []

    def _create(api_key="", schedule_expr="", schedule_target=""):
        tmp_dir = tempfile.mkdtemp(prefix="ruoyi_scan_e9_")
        tmp_dirs.append(tmp_dir)
        db_path = _os.path.join(tmp_dir, "tasks.db")
        app_inst = create_app(
            api_key=api_key,
            db_path=db_path,
            schedule_expr=schedule_expr,
            schedule_target=schedule_target,
        )
        return TestClient(app_inst)

    yield _create
    # TestClient 未关闭时 Windows 上 SQLite 句柄可能仍被占用，故 ignore_errors；
    # 目录入的是系统临时区，残留也只是可回收垃圾，不应让 teardown 报错
    for tmp_dir in tmp_dirs:
        shutil.rmtree(tmp_dir, ignore_errors=True)


# ── P1: storage / registry ──────────────────────────────────────


@pytest.fixture
def storage(tmp_path):
    """SQLite Storage 实例（临时数据库）"""
    from core.storage import Storage

    db_path = str(tmp_path / "test_storage.db")
    return Storage(db_path)


@pytest.fixture
def registry():
    """真实 TaskRegistry 实例（默认参数）"""
    from core.task_registry import TaskRegistry

    return TaskRegistry()


@pytest.fixture
def registry_factory():
    """TaskRegistry 工厂 fixture（支持自定义参数）

    用法：
        def test_xxx(registry_factory):
            reg = registry_factory(max_events_per_task=5, retention_seconds=0)
    """
    from core.task_registry import TaskRegistry

    def _create(**kwargs):
        return TaskRegistry(**kwargs)

    return _create


@pytest.fixture
def mock_registry():
    """MagicMock TaskRegistry（用于 orchestrator 异步提交测试）"""
    reg = MagicMock()
    return reg


@pytest.fixture
def orch(mock_registry, mock_router):
    """ScanOrchestrator 实例（带 mock registry + mock router）

    yield 后自动 shutdown，清理线程池。
    """
    from core.orchestrator import ScanOrchestrator

    orchestrator = ScanOrchestrator(registry=mock_registry)
    yield orchestrator
    try:
        orchestrator.shutdown()
    except Exception:
        pass


# ── P1: ScanRequest 工厂 ────────────────────────────────────────


@pytest.fixture
def make_scan_request():
    """ScanRequest 工厂 fixture（预设合理默认值）

    用法：
        def test_xxx(make_scan_request):
            req = make_scan_request(target='http://target:8080/', mode='p')
            req = make_scan_request(mode='u', threads=5)
    """
    from core.orchestrator import ScanRequest

    def _create(**kwargs):
        defaults = {
            "target": "http://example.com/",
            "mode": "p",
        }
        defaults.update(kwargs)
        return ScanRequest(**defaults)

    return _create


@pytest.fixture
def sample_scan_request(make_scan_request):
    """预构造的常用 ScanRequest（mode='p', target='http://example.com/'）"""
    return make_scan_request()


# ── P2: 临时目录辅助 ────────────────────────────────────────────


@pytest.fixture
def tmp_report_dir(tmp_path):
    """报告输出临时目录（替代 tempfile.TemporaryDirectory 反模式）"""
    report_dir = tmp_path / "reports"
    report_dir.mkdir(exist_ok=True)
    return report_dir
