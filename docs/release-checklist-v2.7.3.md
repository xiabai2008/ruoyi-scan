# v2.7.3 发版检查清单

> 基准：v2.7.2（tag `v2.7.2` = `b2105b1`，本版起点 `main` HEAD `efb8136`）之后的紧急 PATCH 版本。
> 版本号：`2.7.3`（仓库体例 `vMAJOR.MINOR.PATCH`）。
> 发布授权：瑞哥于 2027-01-01 在会话中明确指示「紧急发 v2.7.3 补丁版」「要合并」，并拍板把 P2-1、P2-2 一并修进本版。
> 与 v2.7.2 的关键流程差异：**`release-notes/v2.7.3.md` 与本清单先于打 tag 提交进 tag 指向的 commit 树**，杜绝 `notes` 为空。

## 1. 版本位升级（2.7.2 → 2.7.3）

- [x] `config/settings.py` `VERSION = "2.7.3"`（版本基准位）
- [x] `pyproject.toml` `version = "2.7.3"`
- [x] `desktop/package.json` `"version": "2.7.3"`
- [x] `desktop/src-tauri/tauri.conf.json` `"version": "2.7.3"`
- [x] `desktop/src-tauri/Cargo.toml` `version = "2.7.3"`（`Cargo.lock` 中 `ruoyi-scan-desktop` 已同步）
- [x] `api/auth.py` 注释、`README.md`（版本号与 wheel 文件名两处）、`docs/api.md` MCP 握手示例同步为 2.7.3
- [x] `CHANGELOG.md` 新增 `## [2.7.3] - 2027-01-01` 段，`[Unreleased]` 恢复 `（暂无）` 占位
- [x] `python scripts/export_plugin_list.py` 重新生成 `docs/promo/ruoyi-scan-plugins.txt`（v2.7.3，84 插件 / 28 CVE）
- [x] `python scripts/check_version.py --tag v2.7.3` → 全部一致：2.7.3，exit 0

## 2. 内容变更（全部来自实测复现，判定口径未放宽）

- [x] `fix/v272-field-test` 分支提交 `6bac3f6`（30 文件）：
  - PyPI wheel 与 `ruoyi-scan.exe` spec 补打 `prompts/ai/*.md`（修线上 `--agent` 必回 `prompt_unavailable`）；
  - `force_utf8_stdin()` + `_cache_key` 编码兜底修复冻结 exe 中文管道 `internal_error`；
  - `extra["source_plugin_name"]` 归属修复覆盖度漏算 + 护栏补采 `coverage.by_status`（修 5/5 `claim_mismatch`）；
  - 护栏 4 处绕过收紧（占位无数字限定、meta 紧邻锚定、否定排除不得不说、整 token 匹配消除同 ID 双报），成对回归全过；
  - 桌面降级气泡中文人性化；`AgentRuntime.status()` 运行时错误可见（`runtime_degraded` / `last_runtime_error`）+ 桌面状态灯联动与自动刷新；
  - 预检超时 `resolve_preflight_timeout`（8~30 秒随 `timeout` 缩放 + `RUOYI_SCAN_PREFLIGHT_TIMEOUT` 覆盖，CLI/API 同源）；
  - `release.yml` / `desktop-release.yml` 防复发门禁与新增 `scripts/check_cli_agent_smoke.py`。
- [x] 护栏只收紧未放宽；未新增或放宽任何插件 CONFIRMED 判定，`data/acceptance_baseline.json` 无需变更。

## 3. 本地门禁（在含版本号 2.7.3 的发布树上实跑，均记录真实退出码）

- [x] 全量 pytest（`--timeout=120`、严格禁网、JUnit XML）：**2716 条用例：2715 passed / 1 skipped / 0 failed / 0 errors**，exit 0（耗时 361.61s）
- [x] 覆盖率棘轮：core 81% / common 86% / lib 81% / api 86% / plugins 84% / chains 94%，六项 exit 0
- [x] 29 项静态/仓库/评测/E2E/回归门禁：29/29 全部 exit 0（`rel273_gates_summary.json`）：
  - ruff check、ruff format --check、mypy common/core/lib strict ×3；
  - `check_version --tag v2.7.3`、插件数 SSOT（84 插件 / 25 文件无漂移）、框架注册、插件新鲜度；
  - `export_plugin_list --check`、`export_capability_levels --check`、`verification_matrix --check --max-none 0`；
  - `verdict_experiment --check`、`check_gt_v25 --check`、`check_ai_contract --check`（护栏拦截与豁免未破）；
  - `eval_agent --check`、`eval_ai triage/report --mock --check`、`check_agent_gt_v12 --check`；
  - `mkdocs build --strict`（含本清单与新增测试报告文档）；
  - `check_agent_e2e` / `check_mcp_e2e` / `check_rescan_plan_e2e` / `check_workflow_e2e` / `check_auth_e2e` / `regression_ruoyi` / `regression_spring`。
- [x] 桌面端：`npm run lint`、vitest（**24 文件 / 235 用例全过**）、`npm run build`、`npm run check:tauri` 全 exit 0。
- [x] 本地预构建 wheel `ruoyi_scan-2.7.3-py3-none-any.whl`（**1,198,284 字节**）装入全新隔离 venv（`--system-site-packages`，`PYTHONPATH` 置空、非源码 cwd）：
  - `VERSION=2.7.3`、`cli.runner.__file__` 指向新 venv 的 `site-packages`、5 个提示词 `try_load_prompt` 全 True；
  - venv 入口 `ruoyi-scan.exe` 跑 `scripts/check_cli_agent_smoke.py`：正常中文管道问答与 `auth_error` 如实降级全部通过（exit 0，横幅 `Version:2.7.3`）。
- [x] 冻结 exe 冒烟脚本反向验证：拿旧 v2.7.2 官方 `ruoyi-scan.exe` 跑 `check_cli_agent_smoke.py`，准确以 **exit 1** 拦下 `提示词加载失败`（证明防复发门禁有效）。
- [x] `release.yml` 与 `desktop-release.yml` 修改后 YAML `safe_load` 通过；全部 12 段 `pwsh` `run` 块经 PowerShell AST 解析（剥离外层 `GitHub ${{ }}` 占位符后）0 语法错误。
- [x] 暂存 diff 密钥样式扫描（`sk-` / `ghp_` / `AKIA` / `AIza` / PEM / `Bearer` 长串）：0 命中；未读取任何真实密钥文件内容。

## 4. 提交、推送与 tag（主线执行状态）

- [ ] 修复分支与版本提交合入 `main`（待本清单提交后合并并核对合并树与已测树 diff 为空）
- [ ] 推送 `main`（经 `github-443` SSH 443 通道；本地与远端 `origin/main` 一致）
- [ ] 注解 tag `v2.7.3` 打在上面合并提交，且 `git cat-file -e v2.7.3:release-notes/v2.7.3.md` 与 `git cat-file -s` 非空校验通过
- [ ] 推送 tag 并记录 tag 触发的 `Ruoyi-Scan CI` / `Release` / `Desktop Release` run ID 与结论（全部 success 才进入下一步）

## 5. GitHub Release 与 PyPI（待发布后回填）

- [ ] Release `v2.7.3` 非草稿、非 prerelease；正文来自 `release-notes/v2.7.3.md`（非自动生成说明）
- [ ] 14 个资产齐全且全部 `state=uploaded`，大小与 sha256 已回填下表：

  | 资产 | 字节 | sha256 |
  |---|---:|---|
  | （待发布后回填） | — | — |

- [ ] `checksums.txt`（3 条）与 `checksums-desktop.txt`（9 条）下载校验全部通过
- [ ] `latest.json` / `version.json` 中：`version` / `tag` = `2.7.3` / `v2.7.3`，**`notes` 非空且含 v2.7.3 定稿内容**，内部 sha256 与线上 exe 附件一致
- [ ] PyPI `ruoyi-scan` 发布页 `https://pypi.org/pypi/ruoyi-scan/2.7.3/` 可访问，`info.version = 2.7.3` 且为项目 latest，wheel 与 sdist 的 sha256 与 GitHub Release 资产一致、`yanked=False`

## 6. 线上产物独立复验（发布后真实下载，不采信本机构建冒充）

- [ ] **PyPI 线上 wheel**：装进干净 venv 在非源码目录跑 `VERSION`、5 个提示词、`check_cli_agent_smoke` 等价入口测试 + 真实 DeepSeek（`deepseek-chat`）`--agent` 提问复验
- [ ] **Release 线上 `ruoyi-scan.exe`**：下载后在隔离临时目录跑中文 UTF-8 管道 `--agent`（无 `PYTHONUTF8`），确认 0 `prompt_unavailable` / 0 `internal_error` 且真实回答正常
- [ ] **线上桌面产物与在线更新**：桌面资产（安装包 / 单 exe / `.sig`）校验通过，内嵌引擎 `build_info.json` 版本与 sha256 匹配；旧版 2.7.2 桌面端在线更新能正确识别 `2.7.3`（签名字段与 URL 就绪）
- [ ] 本清单与线上实测结果一并回填提交推送到 `main`（回填在 tag 之后，**不移动 tag**），确认 `main` 分支 CI 全绿
