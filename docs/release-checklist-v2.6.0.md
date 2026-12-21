# v2.6.0 发版检查清单

> 范围：WP-I 可选开关 + WP-A 底座收尾 + WP-B Triage v2 + WP-C Report v2 + 评测与门禁。
> WP-D/F/H/J、MCP 明确留到 v2.7.0（详见 `release-notes/v2.6.0.md`）。
> 本清单中的路径均在仓库工作区；证据文件位于 `artifacts/`（不入库，随本次交付保留在本地）。

## 1. 版本位升级（2.5.0 → 2.6.0）

- [x] `config/settings.py` `VERSION = "2.6.0"`
- [x] `pyproject.toml` `version = "2.6.0"`
- [x] `desktop/package.json` `version = "2.6.0"`
- [x] `desktop/src-tauri/tauri.conf.json` `version = "2.6.0"`
- [x] `desktop/src-tauri/Cargo.toml` `version = "2.6.0"`（`Cargo.lock` 同步）
- [x] `CHANGELOG.md` 新增 `## [2.6.0] - 2026-12-20`，保留 `[Unreleased]`
- [x] `release-notes/v2.6.0.md` 已定稿
- [x] `python scripts/check_version.py` → `全部一致：2.6.0`
- [x] `python scripts/check_version.py --tag v2.5.0` → 退出码 1（tag 与代码版本不一致被拦）

## 2. 能力分级与文档

- [x] `config/capability_levels.py`：`ai-triage` 升级 `verified`；`ai-report` 保持 `experimental`（真实模型质量待 nightly）；
      新增 `ai-optional`（可选开关与底座）；`ai-report` flags 增加 `ai_embed`
- [x] `python scripts/export_capability_levels.py` 重新生成 `docs/capability-levels.md` 与 `desktop/src/data/capabilities.ts`
- [x] `python scripts/export_capability_levels.py --check` → 38 项能力（已验证 14 / 实验性 22 / 仅代码 2）
- [x] `README.md` 版本号/示例版本/AI 能力表已更新；`docs/usage.md` AI 参数表已更新
- [x] 新增 `docs/release-checklist-v2.6.0.md`（本文件）与 `docs/verification-v2.6.0.md`（验收断言逐条对照）
- [x] 桌面截图已归档：`docs/images/v2.6.0-*.png`

## 3. 质量门禁（全量）

| 门禁 | 命令 | 结果 | 日志 |
|---|---|---|---|
| 单测 | `python -m pytest -q --benchmark-disable` | 2283 条用例（2282 passed / 1 skipped），退出码 0（无失败） | `artifacts/v260_final_pytest2.log` |
| 桌面 vitest | `cd desktop && npm test` | 20 文件 / 196 用例全过 | `artifacts/v260_final_vitest.log` |
| Ruff lint | `ruff check common/ core/ lib/ api/ plugins/ chains/ cli/ tests/ scripts/ main.py` | All checks passed | `artifacts/v260_final_checks.log` |
| Ruff format | `ruff format --check ...` | 437 files already formatted | 同上 |
| Mypy strict | `mypy common/ --strict`、`mypy core/ --strict`、`python scripts/run_mypy_strict.py` | 5/28/24 文件无错 | 同上 |
| 依赖清单 | `python scripts/check_deps.py` | 核心依赖仍只有 requests；dev 全精确锁版 | 同上 |
| 能力分级 | `python scripts/export_capability_levels.py --check` | 一致 | 同上 |
| 版本一致 | `python scripts/check_version.py` | 2.6.0 全一致 | 同上 |
| AI 契约脚本 | `python scripts/check_ai_contract.py --check` | 9 项全 `[OK]`，`AI_CONTRACT_OK` | `artifacts/v260_gate_examples.log` |
| AI 评测（triage） | `python scripts/eval_ai.py --suite triage --mock --check` | 276 样本 / 14 原因码；label=1.0（Wilson 下限 0.9863）/ schema=1.0 / deterministic_no_llm=1.0 / 对抗全过 | `artifacts/v260_final_checks.log` |
| AI 评测（report） | `python scripts/eval_ai.py --suite report --mock --check` | 12 样本；引用存在 1.0 / 数字一致 1.0 / 编造 CVE 0 / 编造 URL 0 / XSS 安全 1.0 / 基础报告未改 1.0 | 同上 |

## 4. 真实扫描与产物一致性（本地签名靶场）

- [x] 零配置扫描（vuln 靶场 `127.0.0.1:18080`）：退出码 0，`request_count=1016`，CONFIRMED 20 / SAFE 22 / UNKNOWN 11，
      有效判定率 77.8%；报告 `report.html/json/csv/sarif`（`artifacts/v260_scan_zero_vuln/`，日志 `artifacts/v260_scan_zero_vuln.log`）
- [x] 零配置扫描（safe 靶场 `127.0.0.1:18081`）：退出码 0，CONFIRMED **0** / SAFE 36 / UNKNOWN 18
      （`artifacts/v260_scan_zero_safe/`）
- [x] AI 开启扫描（同 vuln 靶场 + 本地回环假 LLM + `--ai-triage --ai-report zh --ai-embed`）：退出码 0，
      `request_count=1016`（与零配置完全一致），CONFIRMED 20 / SAFE 22 / UNKNOWN 11（逐条一致，归一化随机探针令牌后）
- [x] 核心报告零 AI 字段、键集合与零配置一致；`report.html` 不含 AI 横幅；独立增强版 `report.ai.html/pdf` 生成且不覆盖基础报告
- [x] 侧车 `report.ai.json`（report ready）、`unknown_triage.json`（11 组，LLM 3 / 规则 8）、`report.analysis.zh.md`（v2）
- [x] 审计 `artifacts/v260_ai_audit.jsonl` 4 条（triage 3 + report 1），无凭据原文
- [x] 汇总证据：`artifacts/v260_real_scan_summary.json`
- 说明：本次靶场同参数实测请求数 1016；与规划文档记录的 1021/1022 基线口径不同（靶场场景/参数差异），
  但 2.5.0 与 2.6.0 零配置/AI 开启均完全一致，本版 0 增长。

## 5. 打包与 build_info 门禁

- [x] `python scripts/build_desktop_engine.py` 构建引擎与 `build_info.json`（2.6.0，干净提交，`git_dirty=false`）
- [x] `RUOYI_ENGINE_PREBUILT=1 TAURI_SIGNING_PRIVATE_KEY=... npm run tauri build` 构建 2.6.0 桌面壳与 NSIS 安装包（含更新签名 `.sig`）
- [x] `python scripts/verify_desktop_build_info.py`（源码树与安装后状态两次）→ `BUILD_INFO_GATE_OK`
      （`artifacts/v260_final_installed_gate.log`）
- [x] 版本门禁：旧版本 build_info（2.5.0）在 2.6.0 源码下被拒（`engine_version`/`shell_version` 不一致，退出码 1）
- [x] `build.rs` 编译期校验 SHA256 / 大小 / git HEAD / 版本 / 资源副本（源码检查 + 测试覆盖）
- [x] 引擎归档包含 `lib.ai_knowledge` / `lib.ai_report` / `lib.ai_triage` / `api.routes.ai`（`pyi-archive_viewer -r -l` 验证）
- [x] 产物哈希（最终版，干净提交，2026-12-21 构建；日志 `artifacts/v260_clean_engine_build2.log`、`v260_clean_tauri_build4.log`、`v260_clean_cli_build.log`）：
  引擎 / 安装包 / CLI exe 的 sha256、大小、构建时间与 `git_head` 以 `artifacts/v260_release_final.json` 实测记录为准
  （避免文档内硬编码随提交前进而过期）；更新签名位于 `desktop/src-tauri/target/release/bundle/nsis/Ruoyi-Scan_2.6.0_x64-setup.exe.sig`
  （由 `.secrets/ruoyi-scan-updater.key` 生成，与 `tauri.conf.json` 内置公钥配对）
- 说明：最终构建来自干净提交（构建时 `git HEAD` 与 `build_info.git_head` 一致、`git_dirty=false`，代码树与已测提交 `cec7970` 完全一致）；
  正式发版打 Tag 后如需严格绑定 tag，可在 tag 上再跑一次构建并复验。
- 汇总证据：`artifacts/v260_release_final.json`

## 6. 升级路径（2.5.0 → 2.6.0）与回滚

- [x] 摸清本地 2.5.0 安装包：仓库内仅有 M1 期间以 2.5.0 版本号构建的安装包；为得到真实 v2.5.0 基线，
      从发布提交 `2c02f8e` 在独立 worktree 构建了 2.5.0 安装包与 CLI exe（归档于 `artifacts/v250_release/`）
- [x] 安装真实 2.5.0：健康检查 version=2.5.0；`/api/ai/status` 返回 404（确认无 AI 路由）；通过 API 完成一次扫描（54 条结果）
- [x] 准备存量用户数据：`%USERPROFILE%\Ruoyi-Scan\tasks.db`、报告、`user-marker.txt`；
      `~/.ruoyi-scan/ai.json`（标记配置）、`custom-2.5.txt`、既有 signing key 等
- [x] 2.6.0 静默覆盖升级：退出码 0；安装目录出现 `resources/build_info.json`（2.6.0）；卸载项版本 2.6.0；快捷方式保留 2 个
- [x] 升级后启动：health version=2.6.0；旧任务仍可读（status=done，54 条结果）；
      `~/.ruoyi-scan` 与 `%USERPROFILE%\Ruoyi-Scan` 文件哈希完全一致
- [x] 零配置存量用户（临时移走 ai.json）：`/api/ai/status` 返回 `enabled=false, configured=false, reason=not_configured`；
      GET 分析返回 disabled 信封；POST 触发返回 409；不创建 ai.json/ai_audit；应用未改配置
- [x] 旧库幂等迁移：`tasks.db` 新增 `ai_analyses`（含 model/prompt_version）与 `ai_audit` 表；既有 tasks/events/findings 保留
      （`artifacts/v260_db_check_final.json`）
- [x] 零配置行为等价：2.5.0 任务与 2.6.0 新任务各 54 条结果，排除随机令牌/时间/插件版本后逐条一致
      （`artifacts/v260_upgrade_compare.json`）
- [x] 引擎缓存替换：`%LOCALAPPDATA%\Ruoyi-Scan\engine\ruoyi-scan-engine.exe` 哈希由 2.5.0 变为 2.6.0，
      与 `build_info.engine_sha256` 一致；`.engine-stamp` 更新；`startup.log` 记录 `engine_version=2.6.0 shell_version=2.6.0`
- [x] 进程回收：关闭壳后 8123 端口无监听、无 `ruoyi-scan-engine` 残留进程（JobObject 生效）
- [x] 回滚：卸载 2.6.0（`uninstall.exe /S`）→ 安装目录与引擎缓存删除、快捷方式/卸载项清除、用户数据与配置保留；
      重装 2.5.0 后正常启动（health 2.5.0），能读取 2.6.0 创建的任务（54 条结果）并完成新扫描
- [x] 最终状态：再次安装 2.6.0 并验证安装目录 build_info 门禁通过；证据：
      `artifacts/v260_upgrade_phase1.json` / `phase2.json` / `phase2b.json` / `phase3.json` / `phase4.json`
- [x] 更新检测：本地 HTTP 提供 2.6.0 `version.json`/`latest.json`：
  - 2.5.0 源码 CLI `--check-update` 识别 `发现新版本 2.6.0`
  - 2.6.0 源码 CLI 与 2.6.0 冻结 CLI exe 均识别 `已是最新版本`
  - `latest.json` version=2.6.0、签名含 `Ruoyi-Scan_2.6.0_x64-setup.exe` 与 `version:2.6.0`
- [x] 一键更新（CLI 冻结版）：2.5.0 `ruoyi-scan.exe --self-update` 下载并校验 2.6.0 资产，自动替换重启后
      `-V` 输出 `ruoyi-scan 2.6.0`，文件 SHA256 与清单一致
- [x] 桌面端 Tauri 一键更新真实链路（本地 HTTP 扮演 release 端点，2026-12-21 20:17 实测，`artifacts/v260_updater_e2e/`）：
  - 基线：由 `.worktrees/v250-release` 源码构建的 2.5.0 测试壳（`Ruoyi-Scan_2.5.0_x64-test-setup.exe`，
    sha256 `708e6852…`），仅构建时用 `--config` 把 updater endpoints 覆盖为 `http://127.0.0.1:8765/latest.json`
    并开启 `dangerousInsecureTransportProtocol`（测试专用；仓库内产品配置仍为 GitHub Release `https://…/latest.json`）
  - 链路：启动 2.5.0 → 设置页自动检查发现 `发现新版本 v2.6.0` → 真实鼠标点击「下载并安装 v2.6.0」→
    下载 2.6.0 安装包（`GET /Ruoyi-Scan_2.6.0_x64-setup.exe 200`）→ Tauri 内置 Ed25519 公钥验签 →
    静默安装 → 自动重启；点击到 `/api/system/health` 返回 `version=2.6.0` 耗时 36.4s
  - 重启后：health `version=2.6.0`；设置页「当前版本 v2.6.0」；安装目录 `resources/build_info.json`
    与引擎哈希均与新构建一致，`verify_desktop_build_info.py` 安装后门禁 `BUILD_INFO_GATE_OK`
  - 证据：`result.json`（`UPDATER_E2E_OK`）、`latest.json`、`drive_update.py`、`http_server.log`、
    截图 `01_update_available.png` / `02_downloading.png` / `03_after_relaunch.png` / `04_after_settings.png`
  - 限制：真实 GitHub Release 端点在离线环境不可达，首次正式发版后仍需联网人工点一次更新确认
- [x] 最终版卸载复验（`artifacts/v260_updater_e2e/uninstall_final.log`）：`uninstall.exe /S` 后安装目录与引擎缓存
      删除、桌面/开始菜单快捷方式清除、卸载注册项 0 条、`tasks.db` 与 `signing.key` 哈希不变
      （`artifacts/v260_clean_uninstall_pre.txt` / `_post.txt`）
  - 说明：卸载器在资源管理器进程树中执行。工具沙箱会拦截对 Desktop/Start Menu 文件的删除，
    此前沙箱内观察到的“快捷方式残留”经复验为环境假象，Tauri 模板自身的 `IsShortcutTarget` 清理逻辑正常，
    因此已撤回临时加入的快捷方式兜底钩子（提交 `06b0292` 恢复原始 `installer-hooks.nsh`）
- [x] 最终状态：重装最终 2.6.0 安装包并启动，health `version=2.6.0`，安装后门禁 `BUILD_INFO_GATE_OK`；
      关闭应用后无 `ruoyi-scan-*` 进程、8123/9222/8765 端口无监听，已清除调试用环境变量

## 7. 桌面端 UI（真实 CDP 截图）

- [x] 零配置：LiveScan 顶部灰色「AI 增强 · 未启用（可选）」；Settings「AI 辅助（可选）」灰态卡片；
      Reports 不渲染 AI 面板；控制台无错误
- [x] 已启用（指向本地 fake LLM）：LiveScan 开关绿色「AI 增强 · 已开启」；Reports 生成 v2 解读并展示
      关键发现/修复优先级/局限；ResultDetail UNKNOWN 展示 AI 辅助解释（确定性映射/规则来源）；Settings 显示已开启状态
- [x] 截图：`docs/images/v2.6.0-zero-livescan-ai-switch.png`、`v2.6.0-zero-settings-ai-card.png`、
      `v2.6.0-enabled-livescan-ai-switch.png`、`v2.6.0-enabled-reports-ai-panel.png`、
      `v2.6.0-enabled-result-ai-triage.png`、`v2.6.0-enabled-settings-ai-card.png`
- [x] 结果 JSON：`artifacts/v260_ui_results_zero.json`、`artifacts/v260_ui_results_enabled.json`

## 8. 门禁触发示例

见 `artifacts/v260_gate_examples.log`：
- 旧版本 build_info（2.5.0）→ `BUILD_INFO_GATE_FAILED`，退出码 1；
- `check_version.py --tag v2.5.0` → 退出码 1；
- `check_ai_contract.py --check` → 9 项全 `[OK]`，`AI_CONTRACT_OK`。

## 9. 已知问题与待办（诚实清单）

1. **桌面端一键更新已在本地端点实测，真实 GitHub 端点仍待联网确认**：已用本地 HTTP 扮演 release 端点，
   从 2.5.0 测试壳完整跑通「检查更新 → 下载 → Ed25519 验签 → 静默安装 → 自动重启 → 2.6.0」（见 §6）；
   但测试壳的 updater 端点指向本地 HTTP，仓库内产品配置仍固定为 GitHub Release `latest.json`，
   离线环境无法访问。**首发（2.5.0 正式安装包 → 2.6.0）仍需联网后人工点一次更新确认**，并确认 GitHub
   Release 已上传 `Ruoyi-Scan_2.6.0_x64-setup.exe`、`.sig` 与 `latest.json`（含正确 signature/url）。
2. **真实模型质量评测**：已用提示词 v2.2.0 重跑本地 `qwen3.5:9b` 与 DeepSeek `deepseek-chat→deepseek-flash`
   真模型评测（triage 276 条 + report 12 条，见 `docs/verification-v2.6.0-live-models.md`）：
   Triage v2 两模型均 276/276 一致、84 条 LLM 触发样本 84/84 通过 Schema、0 次规则兜底（确定性 192 条
   仍 100% 且 0 次模型调用）；Report v2 两模型最终 10/10 ready，引用/数字/编造 CVE/编造 URL 全 0 问题，
   DeepSeek R-03 首轮编造 `ref_id` 被校验拦截并重试修正（重试率 0.1）。上一轮 F1–F5 缺陷（`<地址>` 占位符、
   中文标点 URL 边界、`SAFE` 禁用词误伤、标签边界、合规语义反转）均已消除。CI 仍只跑 mock 门禁，
   真模型评测为手动/nightly 记录；评测样本量小（84 条 LLM 触发 / 10 条报告，单轮），不构成统计保证。
3. **知识库检索来源已写入审计**：`ai_audit` 每条调用记录新增 `knowledge_sources` 字段
   （`id/source/title/score`，不含正文）；triage/report 的 prompt 实际检索到的来源随调用落盘。
4. **同时请求 triage + report 的侧车文件已按功能分文件**：report 写 `report.ai.json`、triage 写
   `triage.ai.json`，互不覆盖（`unknown_triage.json`、`report.analysis.<lang>.md` 与数据库
   `ai_analyses` 原本就独立保留）。
5. **默认口令对脱敏影响可读性**：事实包/提示词会按安全策略把 `admin/admin123` 这类默认口令对掩码为 `***/***`，
   因此报告解读中漏洞名可能显示为「后台默认口令（***/***）」；这是防凭据外发的有意行为。
6. **构建绑定干净提交**：最终安装包构建自干净提交（`git_dirty=false`，构建时 `git HEAD` 与 `build_info.git_head`
   一致，代码树与已测提交 `cec7970` 一致）；引擎/安装包/CLI 哈希与构建信息门禁结果见 `artifacts/v260_release_final.json`
   与 §5；正式发版打 Tag 后如需严格绑定 tag，可在 tag 上再构建复验。
7. **升级测试写入了本地用户数据**：`%USERPROFILE%\Ruoyi-Scan\tasks.db` 新增了测试任务（未删除既有任务）；
   本轮重装/卸载复验未改动用户数据（卸载前后 `tasks.db` 与 `signing.key` 哈希一致）；`~/.ruoyi-scan` 下的
   标记文件 `ai.json`、`custom-2.5.txt`、`user-marker.txt` 已在收尾清理（既有 signing key / 插件备份未改动）；
   当前本机保留最终安装的 2.6.0，无运行中进程/监听端口，测试用 WebView2 调试环境变量已清除。
8. **离线更新检查警告**：桌面端启动时若无法访问 GitHub，控制台会出现一条在线更新检查失败的 warning
   （既有行为，已优雅忽略；非 AI 功能错误）。
9. **未纳入本版范围**：WP-D 复扫规划器、WP-F 插件工厂、WP-H AI 检测面插件、WP-J 有界编排、MCP Server 均未实现，
   相关评测数据/门禁（plugin_tasks/probe_cases/orchestrator）留待 v2.7。
