# D9 FastAPI 应用工厂
#
# 创建 FastAPI 应用，注册路由与 WebSocket（人机界面是 desktop/，API 文档走 /docs）
# 绑定 TaskRegistry 和 ScanOrchestrator 到 app.state。
# D11：新增 API Key 鉴权中间件 + CORS 收紧 + SQLite 持久化
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api import metrics
from api.auth import ApiKeyMiddleware, get_api_key_from_env
from api.routes import agent, ai, plan, plugin, report, scan, system
from api.ws.handler import scan_ws
from common.console import force_utf8_stdio
from common.logger import get_logger
from core.orchestrator import ScanOrchestrator
from core.storage import DEFAULT_DB_PATH, Storage
from core.task_registry import TaskRegistry

logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """应用生命周期：startup 绑定 loop + 恢复历史 + 启动调度器，shutdown 清理资源"""
    import asyncio

    # Startup: 绑定 asyncio loop 到 registry（跨线程推送需要）
    loop = asyncio.get_running_loop()
    app.state.registry.bind_loop(loop)
    # D11：从 SQLite 恢复历史任务到内存
    if app.state.storage:
        app.state.registry.restore_from_storage(app.state.storage)
    # E9：启动定时扫描调度器（恢复 storage 中的任务 + --schedule 参数任务）
    if app.state.scheduler:
        app.state.scheduler.start()
    yield
    # Shutdown: 清理资源
    if app.state.scheduler:
        app.state.scheduler.shutdown()
    app.state.registry.unbind_loop()
    app.state.orchestrator.shutdown()


def create_app(
    api_key: str = "",
    cors_origins: list = None,
    db_path: str = "",
    schedule_expr: str = "",
    schedule_target: str = "",
    agent_allow_scan: bool = False,
    agent_allow_targets: list = None,
    agent_allow_target: list = None,
    agent_allow_cancel: bool = False,
) -> FastAPI:
    """创建 FastAPI 应用实例

    Args:
        api_key: API Key（空则从环境变量获取，仍空则仅允许本地访问）
        cors_origins: 允许的 CORS 源列表（None 默认仅 localhost）
        db_path: SQLite 路径（空则用默认 data/tasks.db）
        schedule_expr: E9 定时扫描表达式（cron 5 段式或 every:<秒>）
        schedule_target: E9 定时扫描目标 URL

    Returns:
        配置好的 FastAPI 应用
    """
    # 进程入口兜底：Web API 的启动横幅、运行日志与内置 Agent 的中文提示都走
    # stdout/stderr。Windows 控制台默认走 ANSI 代码页（英文系统 cp1252 /
    # 中文系统 GBK），未重配置时 print 抛 UnicodeEncodeError 让进程带
    # 退出码 1 崩掉。此处固定 UTF-8 + errors=replace：最坏情况乱码，
    # 绝不中断程序。
    force_utf8_stdio()
    app = FastAPI(
        title="若依综合漏洞检测 API",
        description="Ruoyi-Scan Web API — 提交扫描任务、实时事件推送、报告下载",
        version="1.0.0",
        docs_url="/docs",
        redoc_url="/redoc",
        lifespan=lifespan,
    )

    # D11：CORS 收紧（默认仅 localhost，可配置）
    if cors_origins is None:
        cors_origins = [
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "http://localhost:8000",
            "http://127.0.0.1:8000",
        ]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        # 鉴权走 X-API-Key 头而非 Cookie：关闭 credentials，避免过宽 Origin（如误配 "*"）
        # 时 Starlette 回显 Origin 导致跨域携带凭据（CSRF/凭据泄露）
        allow_credentials=False,
        # 仅开放 REST 实际用到的方法，收紧攻击面（无 PUT/PATCH）
        allow_methods=["GET", "POST", "DELETE"],
        allow_headers=["X-API-Key", "Content-Type", "Authorization"],
    )

    # D11：API Key 鉴权中间件
    # 未显式指定时回退到环境变量 RUOYI_SCAN_API_KEY；两者皆空则中间件降级为仅本地可访问
    key = api_key or get_api_key_from_env()
    app.add_middleware(ApiKeyMiddleware, api_key=key)

    # D11：SQLite 持久层
    storage = Storage(db_path or DEFAULT_DB_PATH)

    # 核心组件
    registry = TaskRegistry(storage=storage)
    orchestrator = ScanOrchestrator(registry=registry)
    # E9：定时扫描调度器
    scheduler = None
    # 调度器依赖可选（lib.scheduler 可能缺失）：加载失败时降级为无调度模式，不影响主功能
    try:
        from lib.scheduler import ScanScheduler

        scheduler = ScanScheduler(orchestrator=orchestrator, storage=storage)
    except Exception:
        logger.warning("调度器初始化失败，降级为无调度模式", exc_info=True)
        scheduler = None
    # add_job 单独捕获：单个错误的 --schedule 表达式不应连带禁用整个调度器
    # （否则 storage 中已持久化的任务在 startup 时也无法恢复），且需记录原始错误
    if scheduler is not None and schedule_expr and schedule_target:
        try:
            scheduler.add_job(schedule_expr, schedule_target, mode="u")
        except Exception:
            logger.warning("定时扫描任务注册失败（表达式或目标无效），调度器继续运行", exc_info=True)

    # v2.9 内置 Agent（枚依助手）：与 MCP 共用 lib/mcp_tools 工具层，扫描闸门配置独立
    from lib.agent_runtime import AgentRuntime

    raw_targets: list = []
    for value in (agent_allow_targets, agent_allow_target):
        if isinstance(value, str):
            raw_targets.append(value)
        elif value:
            raw_targets.extend(str(item) for item in value)
    agent_runtime = AgentRuntime(
        storage,
        registry=registry,
        orchestrator=orchestrator,
        allow_scan=bool(agent_allow_scan),
        allow_targets=tuple(raw_targets),
        allow_cancel=bool(agent_allow_cancel),
    )

    # 挂载到 app.state（路由通过 Depends 访问）
    app.state.agent_runtime = agent_runtime
    app.state.registry = registry
    app.state.orchestrator = orchestrator
    app.state.storage = storage
    app.state.api_key = key
    app.state.scheduler = scheduler

    # 注册 REST 路由
    app.include_router(scan.router, prefix="/api")
    app.include_router(report.router, prefix="/api")
    app.include_router(plugin.router, prefix="/api")
    app.include_router(system.router, prefix="/api")
    # v2.6 WP-I：AI 可选能力独立路由（不改核心 scan/report 响应契约）
    app.include_router(ai.router, prefix="/api")
    # v2.8：复扫规划（确定性排序 + 可选 AI 说明；落库后可读回）
    app.include_router(plan.router, prefix="/api")
    # v2.9 内置 Agent（枚依助手）
    app.include_router(agent.router, prefix="/api")
    # E9：定时扫描任务路由
    app.include_router(scan.schedule_router, prefix="/api")
    # D16：Prometheus 指标端点
    app.include_router(metrics.router, prefix="/api")

    # 注册 WebSocket 路由
    app.add_api_websocket_route("/ws/scan/{task_id}", scan_ws, name="scan_ws")

    return app
