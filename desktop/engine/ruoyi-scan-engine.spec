# -*- mode: python ; coding: utf-8 -*-
# Ruoyi-Scan 引擎打包 spec（PyInstaller onefile）
#
# 产物：desktop/engine/dist/ruoyi-scan-engine.exe
#   - 内嵌 Python 3.11/3.12 + fastapi/uvicorn + 全部 4 个插件包（ruoyi/spring/common/jeecgboot）
#   - data/（爆破字典）与 prompts/（AI 提示词）随包分发
#
# 关键设计：
#   1. plugins/ 用 datas 拷为源码目录而非 PYZ：
#      core/loader.discover_plugin_packages() 靠 os.listdir(plugins/) 扫描包目录，
#      onefile 解压后 BASE_DIR 指向 _MEIPASS，磁盘上有真实目录 → 发现机制零改动可用。
#   2. chains/ 同理（chains/registry.py 动态 import，且 excludedimports 需显式放行）。
#   3. hiddenimports 覆盖 uvicorn 标准安装的动态导入组件（websockets/httptools 等）。
#
# 构建命令（仓库根执行）：
#   pyinstaller desktop/engine/ruoyi-scan-engine.spec --noconfirm --distpath desktop/engine/dist --workpath desktop/engine/build

import os

from PyInstaller.utils.hooks import collect_data_files

try:
    # ddddocr 的 ONNX 模型是包内数据文件，不是 Python 模块；只靠 hiddenimports 不会进包。
    # 缺失模型时 ddddocr 可 import 但初始化/识别失败，冻结引擎的验证码登录会全部失效
    # （2026-12-16 桌面手测：源码 CLI 登录成功，桌面引擎 auth_status=failed）。
    # core/captcha_solver 使用 DdddOcr(show_ad=False) 的默认旧模型 common_old.onnx；
    # 只收集该模型，避免把未使用的 beta/det 模型（约 74MB）一并塞进安装包。
    DDDDOCR_DATAS = collect_data_files("ddddocr", includes=["common_old.onnx"])
except Exception:  # noqa: BLE001 - 未安装 OCR 依赖时仍允许构建，运行时会降级为无 OCR
    DDDDOCR_DATAS = []

REPO = os.path.abspath(SPECPATH + "/../..")  # desktop/engine → 仓库根

a = Analysis(
    [os.path.join(REPO, "desktop", "engine", "ruoyi_scan_engine.py")],
    pathex=[REPO],
    binaries=[],
    datas=[
        # 插件源码目录（discover_plugin_packages 依赖磁盘目录扫描）
        (os.path.join(REPO, "plugins"), "plugins"),
        # 利用链（chains/registry 动态导入）
        (os.path.join(REPO, "chains"), "chains"),
        # 爆破字典等数据文件（settings.BASE_DIR/data）
        (os.path.join(REPO, "data"), "data"),
        # 爆破字典等数据文件（settings.BASE_DIR/data）
        # prompts/：v2.6 M1 AI 提示词（lib/ai_prompts.py 从磁盘加载，固化进包避免丢文件）
        (os.path.join(REPO, "prompts"), "prompts"),
        # assets（若被 lib/ 或报告模板引用则一并带上，缺失不致命）
        (os.path.join(REPO, "assets"), "assets"),
    ]
    + DDDDOCR_DATAS,
    hiddenimports=[
        "uvicorn.logging",
        "uvicorn.loops",
        "uvicorn.loops.auto",
        "uvicorn.protocols",
        "uvicorn.protocols.http",
        "uvicorn.protocols.http.auto",
        "uvicorn.protocols.http.h11_impl",
        "uvicorn.protocols.http.httptools_impl",
        "uvicorn.protocols.websockets",
        "uvicorn.protocols.websockets.auto",
        "uvicorn.protocols.websockets.wsproto_impl",
        "uvicorn.protocols.websockets.websockets_impl",
        "uvicorn.lifespan",
        "uvicorn.lifespan.on",
        "uvicorn.lifespan.off",
        "anyio._backends._asyncio",
        # 插件/链/扫描器生态
        "plugins",
        "plugins.base",
        "plugins.ruoyi",
        "plugins.spring",
        "plugins.common",
        "plugins.jeecgboot",
        "chains",
        "api.app",
        "api.routes.scan",
        "api.routes.report",
        "api.routes.plugin",
        "api.routes.system",
        "api.routes.ai",
        # v2.6 M1 AI 底座：均通过 ai_bootstrap 的 importlib 动态加载，PyInstaller 静态分析发现不了
        "config.ai_settings",
        "lib.ai_bootstrap",
        "lib.ai_config",
        "lib.ai_gateway",
        "lib.ai_guard",
        "lib.ai_knowledge",
        "lib.ai_prompts",
        "lib.ai_render",
        "lib.ai_schemas",
        "lib.ai_setup",
        "lib.ai_triage",
        "lib.ai_report",
        "lib.ai_generator",
        "lib.ai_validate",
        "api.ws",
        "api.metrics",
        "api.auth",
        "api.deps",
        "lib.scheduler",
        # OCR 依赖：ddddocr 在 core/captcha_solver.py 的函数内动态 import，
        # 且模型是数据文件；必须同时进 hiddenimports 与 DDDDOCR_DATAS。
        "ddddocr",
        "onnxruntime",
        # cron 定时扫描：APScheduler 由 extra [schedule] 安装，缺失时仍降级运行
        "apscheduler",
        "apscheduler.schedulers",
        "apscheduler.schedulers.background",
        "apscheduler.triggers",
        "apscheduler.triggers.cron",
        "apscheduler.executors",
        "apscheduler.executors.pool",
        "tzlocal",
        "lib.namespace_guard",  # 顶层包名冲突检测（冻结环境会自动跳过，但需在包内避免构建告警）
        "lib.plugin_sdk",
        "lib.nuclei_loader",
        "core.orchestrator",
        "core.loader",
        "core.engine",
        "core.fingerprint",
        "core.waf_features",
        "core.report",
        "cli.serve_runner",
        "common.models",
        "common.logger",
        "config.settings",
        "reportlab",
        "docx",
        "openpyxl",
        "yaml",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        "tkinter",
        "matplotlib",
        "pytest",
        "setuptools",
        "PySide6",
        "PyQt5",
    ],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="ruoyi-scan-engine",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,  # 引擎日志可见：CI 冒烟与排障依赖 stdout
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
