# v2.5.0 发版检查清单

> 开发阶段按 `docs/_plan_v2.5_20261216.md` §3.3 **不 commit、不动靶场运行态、不改无关文件**。
> 本清单的第 4 节（提交/tag/发布）只在用户确认发版后由发布操作者执行。
> 发布前必须完成第 3 节的**电脑控制模拟人工桌面端手测**，发现 bug 修复并复测后才能打包。
> 本次 v2.5.0 发布由目标授权：在全部手测与门禁通过后执行了第 4 节。

## 0. 发版前代码冻结

- [x] 开发分支 `main` 起点 v2.4.0；开发期间不 commit
- [x] `git status` 仅含本版改动 + 并行在制品（`desktop-e2e/`、docx/pptx、`~$` 临时文件不纳入提交）
- [x] 82 个检测插件 `git diff -- plugins/` 为 0 行
- [x] 靶场运行态已恢复（本轮启动的业务靶场已停止；infra:mysql/redis/nginx 保持原运行态；签名靶场已停）
- [x] GT v1.2 独立探测记录 `data/verdict_experiment/gt_v12/`、报告集 `blind_v25/`、`docs/verdict_experiment_v2.5.md` 已入库

## 1. 版本位升级（2.4.0 → 2.5.0）

- [x] `config/settings.py`（运行时基准）
- [x] `pyproject.toml`
- [x] `desktop/package.json`
- [x] `desktop/package-lock.json`（根与 `packages[""]` 两处）
- [x] `desktop/src-tauri/tauri.conf.json`
- [x] `desktop/src-tauri/Cargo.toml`
- [x] `desktop/src-tauri/Cargo.lock`（仅 `ruoyi-scan-desktop` 包）
- [x] `README.md`（版本 + wheel 文件名）
- [x] `ROADMAP.md`（当前版本行）
- [x] `CHANGELOG.md` 增加 `## [2.5.0] - 2026-12-16`，保留 `[Unreleased]`
- [x] `release-notes/v2.5.0.md` 已定稿（去掉草稿标记，桌面手测完成）

> 注意：`pyproject.toml` 的 `pytest-timeout==2.4.0`、`desktop/package-lock.json` 的
> `@tauri-apps/plugin-process` 2.4.0、`Cargo.lock` 的 `tauri-plugin-process` 2.4.0
> 属于依赖版本，不能随版本号一起改。

## 2. 自动化门禁（发布前连续两轮通过）

```powershell
.venv\Scripts\python.exe -m pytest tests/ -q
$env:RUOYI_SCAN_TEST_STRICT_NETWORK='1'; .venv\Scripts\python.exe -m pytest tests/ -q
.venv\Scripts\ruff.exe check common/ core/ lib/ api/ plugins/ chains/ cli/ tests/ scripts/ main.py
.venv\Scripts\ruff.exe format --check common/ core/ lib/ api/ plugins/ chains/ cli/ tests/ scripts/ main.py
.venv\Scripts\python.exe -m mypy common/ --strict --ignore-missing-imports --no-warn-unused-ignores
.venv\Scripts\python.exe -m mypy core/ --strict --ignore-missing-imports --no-warn-unused-ignores
.venv\Scripts\python.exe scripts\check_version.py --tag v2.5.0
.venv\Scripts\python.exe scripts\check_plugin_count_ssot.py
.venv\Scripts\python.exe scripts\check_plugin_freshness.py
.venv\Scripts\python.exe scripts\export_plugin_list.py --check
.venv\Scripts\python.exe scripts\verification_matrix.py --check --max-none 0
.venv\Scripts\python.exe scripts\check_deps.py
.venv\Scripts\python.exe scripts\check_framework_registration.py
.venv\Scripts\python.exe scripts\export_capability_levels.py --check
.venv\Scripts\python.exe scripts\check_gt_v25.py --check
.venv\Scripts\python.exe scripts\check_auth_e2e.py
```

- [x] 全量 pytest 通过（`reports/_pytest_full_v25_final.log`，exit 0；含新增 API DTO/OCR 打包/GT 数据测试）
- [x] 严格禁网 pytest 通过（`RUOYI_SCAN_TEST_STRICT_NETWORK=1`，`reports/_pytest_strict_v25_final.log`，exit 0）
- [x] ruff check / format 通过（CI 全目录，407 files already formatted）
- [x] mypy common + core strict 通过（5 + 28 个源文件，Success）
- [x] 版本/插件数/新鲜度/插件清单/能力矩阵/依赖/框架注册/能力分级 全部通过
- [x] GT v1.2 门禁通过（有效判定率 ≥75%、Precision ≥80%、Wilson/口径齐、G3 ≥70%、auth SAFE 误报 0）
- [x] `scripts/check_evidence_contract.py <真实报告>` 通过（真实签名靶场 45 条：18 CONFIRMED / 19 SAFE 均带 evidence_v2 + coverage）
- [x] `scripts/check_sarif_schema.py <真实报告.sarif>` 通过（官方 OASIS 2.1.0 schema；18 条结果）
- [x] 签名靶场 E2E + 认证 E2E 正负向通过（RuoYi 45/18、Spring 29/20、Auth E2E exit 0）
- [x] 本机 nightly 等价验收通过：
      `lab/run_acceptance.py --baseline data/acceptance_baseline.json --output reports/_acceptance_local_v25.json`
      → 三靶 0 missing / 0 unexpected，safe 靶 0 CONFIRMED
- [x] 请求数对拍（v2.4.0 worktree vs v2.5，同靶同参数）≤ 10% 增幅：
      已验证匿名 1021→1021、认证 1022→1022（0 增长）
- [x] 能力分级：verified 13；新增/变更能力与 CI job 对应关系见 `docs/capability-levels.md`
- [x] 桌面端：`npm run lint` / `npm run test`（182 通过）/ `npm run check:tauri` / `npm run build` /
      `npm run smoke:ui` / `npm run check:fonts` / `npm run check:ui` 全部通过
- [x] 冻结 exe OCR 归档校验：`desktop/engine/dist/ruoyi-scan-engine.exe` 归档含 `ddddocr\common_old.onnx`；
      发布 workflow 新增 engine/CLI exe 的归档校验步骤（tag 构建时执行）
- [x] 本地 CLI exe 验证：`tools/cli_build/dist/ruoyi-scan.exe` 归档含 OCR 模型；对 R2 执行
      `--auth-login admin:admin123` → `meta.auth_status.admin=ok`、`Druid 弱口令爆破=CONFIRMED`、
      coverage 有效判定率 79.6%
- [x] 手工触发 `nightly-acceptance.yml`（run 49804329869，commit 83c0525）成功；关闭此前因基线漏登
      两个签名而挂起的 acceptance issue #137

> 本地验收证据：`reports/_acceptance_local_v25.json`（忽略文件，不随发布提交）；
> 请求数证据：`reports/_reqcmp/`（忽略文件，v2.4.0 worktree 已清理）。
> GT 结果证据：`docs/verdict_experiment_v2.5.md`。

## 3. 桌面端：电脑控制模拟人工手测（发版前必须完成）

环境：`desktop-e2e/` 通过 **WebView2 CDP** 驱动真正构建的桌面端，使用真实鼠标坐标点击、
键盘输入、截图，并收集 console error / pageerror / 失败请求（见 `desktop-e2e/README.md`）。

```powershell
# 1) 构建 v2.5.0 引擎 + 桌面端（本地未发布构建）
#    先按仓库既有流程重建 engine exe，再 npm run tauri build
# 2) 以 CDP 调试口启动真实安装包/可执行文件
cd desktop-e2e
.\launch-cdp.ps1
# 3) 逐页面、逐控件、逐弹窗点击 + 截图 + 收集异常
$env:PYTHONIOENCODING='utf-8'
& 'D:\tools\Python 3.12.9\python.exe' .\smoke.py
& 'D:\tools\Python 3.12.9\python.exe' .\explore.py
& 'D:\tools\Python 3.12.9\python.exe' .\inventory.py
& 'D:\tools\Python 3.12.9\python.exe' .\regress.py   # 历史 bug 回归
# 4) 扫描一次真实签名靶场，验证新建扫描、进度、完成态、报告导出、复制/保存
```

实际执行（WebView2 CDP 真实鼠标/键盘；原始截图与详细清单见 `desktop-e2e/BUG-v250.md`、`shots/v250-*.png`）：
- [x] 启动、窗口标题、品牌版本号 **v2.5.0**、引擎在线（首次解压期间短暂 OFFLINE，随后 ONLINE，无 console error）
- [x] 7 个导航页全部可点、无白屏、无 console error / pageerror（总览、扫描现场、漏洞库、资产管理、报告中心、定时任务、设置）
- [x] 总览页卡片、新建扫描、查看现场、全部结果、管理、优先处理（打开插件抽屉）
- [x] 命令面板（Ctrl+K）：打开、搜索、回车跳转、Esc 关闭、空结果文案、焦点恢复、浮层让位
- [x] 新建扫描弹窗：4 种模式、目标校验、连通性、认证/预算、引擎参数、插件选择/清空、6 种格式、非法代理拦截、Esc/取消/提交
- [x] 真实扫描（R2 认证）：开始、进度流、停止（cancelled）、完成、切换任务、历史记录；覆盖度与有效判定率写入报告
- [x] 漏洞库：搜索、严重度/类别筛选、空态、清除筛选、项目抽屉、用筛选结果扫描
- [x] 资产管理：目标过滤、扫描（预填目标）、查看（跳转现场）——该页无新增/编辑/删除/导入/导出入口
- [x] 报告中心：列表、HTML/JSON 导出（原生保存）、预览 HTML（iframe 内容含覆盖率）、批量重建 24 份、
      单任务重建、最近导出跨页保留、在资源管理器中定位
- [x] 定时任务：新建计划、6 个 cron 预置、模式、空目标校验、创建（APScheduler 非降级）、立即运行（预填新建扫描）、删除（二次确认）
- [x] 设置：6 个 tab、主题/字体/动效、12 个头像 + 自定义头像文件选择、代号/口头禅保存/重置、
      引擎重探测、非法地址拦截、恢复默认、指纹探测、检查更新失败提示、自定义主题导出/导入、项目主页
- [x] 更新检查：自动失败提示与手动检查错误提示（实测）；更新提示浮条需真实新版本，离线环境未触发，
      关闭按钮由 `desktop/tests/UpdateOverlay.test.tsx` 覆盖
- [x] 键盘快捷键：Esc、Ctrl+K、Ctrl+N、Ctrl+Enter、命令面板 Enter、浮层打开时 Ctrl+N/Alt+3 让位（实测）；
      Alt+1…7 逐键实测按顺序切到 7 个页面
- [x] 窗口：1440×900 实测；应用最小尺寸 1200×760 下 7 页无页面级横向滚动，新建扫描 footer 在视口内；
      漏洞库/资产表在 `.tbl-wrap` 内可横向滚动，总览长 URL 用小字省略、可在结果详情看完整地址；
      另跑过 1024×720/800×600 低于最小尺寸的探测，作为边界参考
- [x] 截图归档 `desktop-e2e/shots/v250-*.png`；问题与观察写入 `desktop-e2e/BUG-v250.md`
- [x] 发现的 bug 全部修复并复测；最后一次改动后重新构建桌面端（禁止用旧构建发布）

> 判断标准：复现步骤 + 截图 + 期望/实际，三件套齐全才算 bug；表格省略号等有意截断不算。
> 历史对照：`desktop-e2e/BUG-CANDIDATES.md`、`desktop-e2e/regress.py`；既有 v2.4.0 截图在 `desktop-e2e/shots/v240-*.png`。

## 4. 提交 / Tag / Release（仅在确认发版后执行）

```powershell
# 只暂存本版文件；不 add desktop-e2e/、docx/pptx、~$ 临时文件
git add .github api cli common config core data desktop docs lab lib main.py pyproject.toml `
  requirements-dev.txt schemas scripts tests tools CHANGELOG.md README.md ROADMAP.md release-notes
git commit -m "release: v2.5.0"
git push origin main
git tag -a v2.5.0 -m "v2.5.0: Coverage & Evidence"
git push origin v2.5.0
```

- [x] 提交前 `git status --short` 人工核对（仅本版改动；并行在制品未暂存）
- [x] CI / Release / Desktop Release workflow 全绿
      （tag CI 49803382152 / Release 49803382078 / Desktop Release 49803382422）
- [x] GitHub Release 已发布（非 draft）且正文使用 `release-notes/v2.5.0.md`：
      https://github.com/xiabai2008/ruoyi-scan/releases/tag/v2.5.0
- [x] 资产齐全：installer + sig、portable exe、CLI exe、wheel/sdist、latest.json、version.json、
      checksums-desktop.txt / checksums.txt、3 份 txt 文档、nuclei 模板包
- [x] `latest.json version == 2.5.0` 且 platform URL 指向 v2.5.0 安装包
- [x] PyPI `ruoyi-scan` 最新版 == 2.5.0（wheel + sdist）

## 5. 发布后复验

- [x] 资产完整性：GitHub Release API 返回的 SHA256 digest 与 `checksums-desktop.txt` 全部一致
      （含 `ruoyi-scan.exe` 4a530d4b…、portable、installer、latest.json、version.json 等）；
      本机直连 119MB CLI 资产下载被限速，未完成本地整包下载，完整性以服务端 digest 核验
- [x] 发布 job 的 OCR 归档校验（engine/CLI）与 portable/NSIS 安装冒烟全部通过
      （`SINGLE_EXE_SMOKE_OK` / `JOB_OBJECT_REAP_OK` / `INSTALLER_SMOKE_OK` / `UNINSTALL_CLEAN_OK`）
- [x] `ruoyi-scan.exe -V` == `ruoyi-scan 2.5.0`（Desktop Release job 的 CLI 冒烟实跑日志）；
      `--plugin-list` 82 个、`--chain-list`、7 格式扫描通过
- [x] 能力分级 verified 13 由 `scripts/export_capability_levels.py --check` 校验
      （docs/桌面端/--help 标记同源；CLI 无 `--capabilities` 选项）
- [x] `latest.json` 核验：version=2.5.0、platform URL 指向 v2.5.0 安装包、signature 440 字节、
      notes 来自 `release-notes/v2.5.0.md`；本机无法连更新源，未从旧版客户端实际触发更新提示
- [x] 回滚预案：v2.4.0 tag/Release 资产仍在；发布故障时撤销 Release 并重新发补丁版

## 6. 发布后通知

- [x] GitHub Release 说明使用 `release-notes/v2.5.0.md`
- [x] 告知用户：本版重点是覆盖率/证据/复扫/认证编排，不新增插件；P1 工作包已按计划裁剪
- [x] 并行在制品（`desktop-e2e/`、docx/pptx、`~$`）未纳入 release commit，仍保留在本地工作区
