# v2.7.3 发版检查清单

> 基准：v2.7.2（tag `v2.7.2` = `b2105b1`，本版起点 `main` HEAD `efb8136`）之后的紧急 PATCH 版本。
> 版本号：`2.7.3`（仓库体例 `vMAJOR.MINOR.PATCH`）。
> 发布授权：瑞哥于 2027-01-01 在会话中明确指示「紧急发 v2.7.3 补丁版」「要合并」，并拍板把 P2-1、P2-2 一并修进本版。
> 与 v2.7.2 的关键流程差异：**`release-notes/v2.7.3.md` 与本清单先于打 tag 提交进 tag 指向的 commit 树**，最终 `latest.json` / `version.json` 的 `notes` 非空。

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

- [x] `fix/v272-field-test` 分支提交 `6bac3f6105dd6086f39b51c8f5b0b7de634f9d10`（30 文件）：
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
- [x] 29 项静态/仓库/评测/E2E/回归门禁：29/29 全部 exit 0：
  - ruff check、ruff format --check、mypy common/core/lib strict ×3；
  - `check_version --tag v2.7.3`、插件数 SSOT（84 插件 / 25 文件无漂移）、框架注册、插件新鲜度；
  - `export_plugin_list --check`、`export_capability_levels --check`、`verification_matrix --check --max-none 0`；
  - `verdict_experiment --check`、`check_gt_v25 --check`、`check_ai_contract --check`（护栏拦截与豁免未破）；
  - `eval_agent --check`、`eval_ai triage/report --mock --check`、`check_agent_gt_v12 --check`；
  - `mkdocs build --strict`（含本清单与新增测试报告文档）；
  - `check_agent_e2e` / `check_mcp_e2e` / `check_rescan_plan_e2e` / `check_workflow_e2e` / `check_auth_e2e` / `regression_ruoyi` / `regression_spring`。
- [x] 桌面端：`npm run lint`、vitest（**24 文件 / 235 用例全过**）、`npm run build`、`npm run check:tauri` 全 exit 0。
- [x] 本地预构建 wheel `ruoyi_scan-2.7.3-py3-none-any.whl`（1,198,284 字节）装入全新隔离 venv：非源码 cwd 下 5 个提示词全 True、入口 `ruoyi-scan.exe` 跑中文管道冒烟脚本通过。
- [x] 冻结 exe 冒烟脚本反向验证：拿旧 v2.7.2 官方 `ruoyi-scan.exe` 跑 `check_cli_agent_smoke.py`，准确以 **exit 1** 拦下 `提示词加载失败`。
- [x] `release.yml` 与 `desktop-release.yml` YAML `safe_load` 通过；PowerShell 门禁段在真实 `pwsh` 进程中对全齐/缺失 4 场景运行验证通过。
- [x] 暂存 diff 密钥样式扫描：0 命中；全程未读取任何真实密钥文件内容。

## 4. 提交、推送与 tag 核对（已完成）

- [x] 提交链：修复提交 `6bac3f6` → 版本提交 `a481b15`（`chore/version`）→ 合入 main 提交 `cd0a91a` → workflow PowerShell 插值修正提交 `2cfa8793bd0fd18912ad3f5ff2c708559c6c23d0` → 最终合入 main 提交 **`3638b63efa4c692c10b161505a9c6c2884f675df`**。
- [x] 远端 `main` 已推送到 `3638b63efa4c692c10b161505a9c6c2884f675df`（与本地一致；`git diff` 与已测发布树相比产品代码零差异，仅 workflow 插值修正）。
- [x] 注解 tag `v2.7.3`（tag 对象 `5c2ea0f5edf15ac1521a32d67aa5ace8f5615c77`）指向 `3638b63efa4c692c10b161505a9c6c2884f675df`，tag 类型 `tag`；tag 树内 `release-notes/v2.7.3.md` 大小 **9438 字节**（非空）。
- [x] tag 触发的 workflow 全部 **success**：
  - `Ruoyi-Scan CI` run `53116945806` → **success**
  - `Release` run `53116945856` → **success**（`wait-ci` 等 CI 绿灯后构建、SLSA attestation、冒烟、PyPI 发布全绿）
  - `Desktop Release` run `53116945880` → **success**（CI 内 Tauri minisign 签名、引擎/CLI/Tauri/NSIS/卸载全部冒烟通过，含新增的冻结 CLI `--agent` 中文管道冒烟）
  - main 分支 push 触发的 `Ruoyi-Scan CI`（`53116931998`）、`CodeQL`（`53116932079`）、`Scorecard`（`53116932040`）在 `3638b63e` 上均已 **success**。

## 5. GitHub Release 与 PyPI（已从线上真实拉取核验）

- [x] Release 地址：https://github.com/xiabai2008/ruoyi-scan/releases/tag/v2.7.3 （`isDraft=false`、`isPrerelease=false`）
- [x] Release 正文 = `release-notes/v2.7.3.md`（正文长度 5298 字符，以 `# v2.7.3 发布说明` 开头，非自动生成说明）。
- [x] **14 个资产**全部 `state=uploaded`；全部下载到独立目录核对，SHA256 与 GitHub 官方 asset digest API **14/14** 一致：

  | 资产 | 字节 | sha256 |
  |---|---:|---|
| `Ruoyi-Scan_v2.7.3_x64-setup.exe` | 126,958,618 | `d4a77400ce86513d3eb537aca808260192dc4a33be877366ec64d3992ffd06e4` |
| `Ruoyi-Scan_v2.7.3_x64-setup.exe.sig` | 440 | `f396e21b13264b3c3b0142df38f973dd83c079dc2ed22ef08cbe75e3ee0e584b` |
| `checksums-desktop.txt` | 814 | `9ed6bbddde860ac238c440623a682f86e26f4c47c86a3c0d544285731a02a063` |
| `checksums.txt` | 315 | `9124b0f7378f36bf5869a78125a017c669dda55b2bcde1dae85131711c085a76` |
| `latest.json` | 10,273 | `b35415fceeaf756332b615f4df2573778091666c5e6caeaadeed994264da7ee1` |
| `ruoyi-nuclei-templates-v2.7.3.zip` | 7,008 | `40af3826fa8017445f11faba8ca5bb46b724d8c2121c781913077c47c6cbc392` |
| `ruoyi-scan-command-manual.txt` | 37,071 | `867b194bb55be688270fc955e2c0eba1d3d52440e4094362fc78f78ad029cf33` |
| `ruoyi-scan-desktop.exe` | 136,685,056 | `d7395f95b366824194d3bff121734ac366a117862e456a64bf9c2ba9d8a91975` |
| `ruoyi-scan-plugins.txt` | 34,066 | `cbc864c2d174211af01f1e050fdd5ce2b99bf08f6b7b0b3aa8fb215f9d0c201e` |
| `ruoyi-scan-usage-guide.txt` | 23,625 | `dff00d292d111499f7a01d99f745f7b83c57e63aeabcc83b19c0fdd95a68b03f` |
| `ruoyi-scan.exe` | 119,359,555 | `f6019a067015c4533fe46882771c71a01b11d649010c6186a505eeef51edebef` |
| `ruoyi_scan-2.7.3-py3-none-any.whl` | 1,198,200 | `2c4322e623911eccdae42dc95312cb98d33c7200950ba0a83c1aadc4ddcb7fcc` |
| `ruoyi_scan-2.7.3.tar.gz` | 1,449,516 | `db5cfee8686155f39228b418d814dbdbc4a8d3b52d4eb840b346aed9d9d044d4` |
| `version.json` | 10,798 | `eee0ef294777bc5e4c7be24d9694d8b6ccc778f1080da3de5ea7a11973b3dc51` |

- [x] 两份校验文件下载校验通过：`checksums.txt`（3 条）+ `checksums-desktop.txt`（9 条）= **12 条全部通过**。
- [x] 在线更新清单 `latest.json`：`version = "2.7.3"`、URL 指向 `v2.7.3` 安装包、**`notes` 长度 5298 字符（非空，与 Release 定稿正文一致）**、`signature` 与 `.sig` 附件逐字节一致（`latest_sig_match=True`）。
- [x] `version.json`：`version="2.7.3"`、`tag="v2.7.3"`、`pip.version="2.7.3"`、`notes` 非空、`assets.cli.sha256` 与 `assets.desktop.sha256` 均与实下文件一致（`True` / `True`）。
- [x] PyPI 已发布：https://pypi.org/pypi/ruoyi-scan/2.7.3/ —— `info.version = "2.7.3"`，项目 latest 同为 **`2.7.3`**，发布通道为 GitHub Actions OIDC Trusted Publishing（本机凭据未参与）：

- ruoyi_scan-2.7.3-py3-none-any.whl：1,198,200 bytes，upload_time `2027-01-01T09:21:29.487612Z`，sha256 `2c4322e623911eccdae42dc95312cb98d33c7200950ba0a83c1aadc4ddcb7fcc`，yanked=`False`，与 GitHub Release 同名资产 sha256 一致=`True`
- ruoyi_scan-2.7.3.tar.gz：1,449,516 bytes，upload_time `2027-01-01T09:21:31.247718Z`，sha256 `db5cfee8686155f39228b418d814dbdbc4a8d3b52d4eb840b346aed9d9d044d4`，yanked=`False`，与 GitHub Release 同名资产 sha256 一致=`True`

## 6. 线上产物独立复验（全部从线上真实地址下载/安装后实测）

- [x] **线上 PyPI 包（`pip install ruoyi-scan==2.7.3` 从 PyPI 源安装进全新无 system-site-packages 的干净 venv）**：
  - 安装 exit 0；`importlib.metadata.version("ruoyi-scan")=2.7.3`、`config.settings.VERSION=2.7.3`，`cli.runner` 从新 venv `site-packages` 加载，5 个提示词 `try_load_prompt` **全 True**；
  - venv 入口 `ruoyi-scan.exe` 跑本地假模型中文 UTF-8 管道冒烟脚本 **exit 0**；
  - 真实 DeepSeek（无 `PYTHONUTF8`/`PYTHONIOENCODING`，隔离 `USERPROFILE`）两问全过：问任务列表正常列出真实任务（2.7s）；v2.7.2 上 5/5 必降级的任务查报告题**正常回答、0 降级标记**（4.4s）。
- [x] **线上 Release `ruoyi-scan.exe`**：
  - 本地假模型中文管道冒烟脚本 **exit 0**；
  - 真实 DeepSeek（不设 `PYTHONUTF8`/`PYTHONIOENCODING`）两问全过：任务列表查询正常（7.5s），任务报告查询正常回答、0 `prompt_unavailable` / 0 `internal_error` / 0 `claim_mismatch`（9.5s）。
- [x] **线上桌面单文件壳 `ruoyi-scan-desktop.exe` 内嵌引擎**：
  - 从内嵌 `build_info.json` 按 sha256 提取引擎（113,110,998 字节，`engine_version=2.7.3`、`shell_version=2.7.3`），SHA256 与 `build_info.json` 完全一致；
  - 在隔离 `USERPROFILE`、隔离端口 `18124` 启动后健康检查返回 `version=2.7.3`、`/api/agent/status` 为 `ready`（`runtime_degraded=False`）；
  - 真实 DeepSeek `POST /api/agent/chat` 查报告返回 `status="ok"`、`error=""`、回复 1633 字符（耗时 4.4s），测试后进程已关停，未触碰用户 8123 引擎与桌面实例。
- [x] 线上 `wheel` / `tar.gz` 与 Release 同名资产 sha256 一致；全程用户真实 `C:\Users\HZR\.ruoyi-scan\ai.key` 的 mtime 未变（`key_mtime_unchanged=True`）。
- [x] 本清单与实测报告附录一并回填提交推送进 `main`（回填在 tag 之后，**不移动 tag `v2.7.3`**）。

## 7. 发版过程偏差与处置留痕（诚实记录）

- 首次打 tag 指向 `cd0a91a561fdb453773bf096df784d1dd8893a75` 时，新加的 `Desktop Release` 前置校验 `Verify release notes present` 在 3 分钟内失败（run `53116602911`）：PowerShell 字符串里把环境变量写成了裸变量 `$REF_NAME`，把 `$name.md` 写成了属性访问，导致路径拼成 `release-notes/.md`。
- 当时 `Release`（run `53116602939`）仍处于 `wait-ci` 阶段。我们在 3 分钟内通过监控发现后**立即调用 GitHub API 取消 `Release` run**，随后核实其终态为 `completed / cancelled`，且 `https://pypi.org/pypi/ruoyi-scan/2.7.3/json` 返回 **HTTP 404**——确认**没有任何 PyPI 包或 Release 资产被提前发布**。
- 修正写法为 `${env:REF_NAME}` 与 `${name}`（提交 `2cfa879`），并新增提取 YAML 原文到 `.ps1` 用真实 `pwsh` 执行的正反向运行时测试（4 场景全部通过，拦截路径字符串完整）。
- 因 GitHub Actions 重跑仍读取 tag 指向提交里的 workflow 文件，故将注解 tag `v2.7.3` **前移到包含该 workflow 修正的合并提交 `3638b63efa4c692c10b161505a9c6c2884f675df`**。已核对 `cd0a91a` 与新 tag 提交的 diff **仅含 `.github/workflows/desktop-release.yml` 一个文件，产品代码逐字节不变**；最终只由新 tag 触发的三趟全绿 run 发布产物，保证了 PyPI wheel 与 GitHub Release wheel sha256 一致。
- 过程教训：YAML `run` 脚本的 PowerShell 语法解析通过不等于运行时变量插值正确，今后修改 workflow 内嵌 PowerShell 必须先抽取 `run` 块在本地 `pwsh` 里跑一遍正/反用例再推 tag。
