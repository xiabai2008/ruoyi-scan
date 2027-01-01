# v2.7.2 发版检查清单

> 基准：v2.7.1（tag `v2.7.1`）之后的 PATCH 版本。发布对象：`main` 分支自 `ec03b93` 之后的全部提交。
> 版本号：`2.7.2`（仓库体例为 `vMAJOR.MINOR.PATCH`）。

## 1. 版本位升级（2.7.1 → 2.7.2）

- [x] `config/settings.py` `VERSION = "2.7.2"`（版本基准位；仓库无 `config/settings.json`）
- [x] `pyproject.toml` `version = "2.7.2"`
- [x] `desktop/package.json` `"version": "2.7.2"`
- [x] `desktop/src-tauri/tauri.conf.json` `"version": "2.7.2"`
- [x] `desktop/src-tauri/Cargo.toml` `version = "2.7.2"`（`Cargo.lock` 中 `ruoyi-scan-desktop` 同步）
- [x] `api/auth.py` 注释、`README.md`、`docs/api.md`、插件清单同步为 2.7.2
- [x] `CHANGELOG.md` 新增 `## [2.7.2] - 2027-01-01` 段，按仓库惯例保留空的 `[Unreleased]`
- [x] `python scripts/export_plugin_list.py` 重新生成 `docs/promo/ruoyi-scan-plugins.txt`（v2.7.2），`--check` 通过
- [x] `python scripts/check_version.py --tag v2.7.2` → 全部一致：2.7.2

## 2. 内容变更（本次发布的功能口径）

- [x] 内置 Agent（枚依助手）声明核验护栏的**误降级收敛**（分支 `fix/agent-claim-guard` / 提交 `0250231`）：
  - 占位/示例形态的 task ID（`task-xxx` / `task_xxxx` / `last_task_id`）与问句形态的引号示例不再算声明；
  - 任务 ID 合法基准扩到「本轮证据 + 会话已知 `last_task_id` + 引擎存储里真实存在的任务」；
  - 否定语境（「我不能假装已经提交扫描」）不再被当成扫描提交声明；
  - 计数分隔符改为只在同一行内匹配，列表序号不再误伤。
- [x] 无 task_id 时工具子集自动补 `list_tasks`，提示词升 `agent-v1.4.0`
- [x] 新增 `tests/test_agent_claim_false_positive.py`（**24 条**）作为误报回归
- [x] `docs/agent-claim-guard-2027-01.md` 留档排查报告（改前 60 轮 4 次误降级 → 改后 90 轮 0 次）
- [x] **拦截强度未放宽**：伪造 task_id、伪造计数、只读轮宣称已提交扫描、白名单外目标、
      取消扫描的独立授权，五条护栏全部照旧生效
- [x] 未改动任何判定口径、护栏阈值与功能代码；`data/acceptance_baseline.json` 无需变更

## 3. 仓库门禁（本地复核）

- [x] `scripts/check_version.py --tag v2.7.2` → 六处版本位全部 2.7.2，exit 0
- [x] `scripts/check_plugin_count_ssot.py` → 84 个插件，25 个文件无漂移
- [x] `scripts/export_plugin_list.py --check` → 84 个插件 / 28 个 CVE
- [x] `scripts/export_capability_levels.py --check` → 47 项能力（已验证 18 / 实验性 27 / 仅代码 2）

## 4. 上游 CI 核对（只读）

版本提交 `b2105b1` 对应的上游 workflow：

- `Ruoyi-Scan CI` run `53083110105` → **success**
- `CodeQL` run `53083110161` → **success**
- `Docs Site` run `53083110206` → **success**
- `Scorecard` run `53083110108` → **success**
- `Configured Graph Update: pip in /.` run `53083113475` → **success**

## 5. 桌面端产物

桌面端产物由 `desktop-release.yml` 在 tag 推送后于 GitHub Actions 的 windows runner 上构建，
`.sig` / `latest.json` / `version.json` / `checksums-desktop.txt` 全部由 CI 出，
本机产物**未参与发布**（本机没有 Tauri 签名私钥，打包时报
`A public key has been found, but no private key`）。

## 6. 发布结果

### 提交与 tag

- [x] 声明核验修复合并提交 `bbe9ff4`（双父 `ec03b93` + `0250231`）；
      版本位统一升级提交 `de65ba0`；合进 main 的合并提交 `b2105b1`
- [x] push `origin/main`（本地与远端一致，HEAD = `b2105b1`）
- [x] 注解 tag `v2.7.2` → 提交 `b2105b1`，已推送到 origin
      （`git cat-file -t v2.7.2` → `tag`；`git rev-list -n 1 v2.7.2` → `b2105b1e1c1fd4e8f6346d93ad30685a580856ee`）
- [x] tag 触发的 workflow 全部绿：
  - `Ruoyi-Scan CI` run `53084431538` → **success**（22 个作业，21 绿 1 skip）
  - `Release` run `53084431541` → **success**（版本闸门 / 构建 / SLSA attestation / 冒烟门禁 / PyPI 发布全绿）
  - `Desktop Release` run `53084431522` → **success**（CI 内 Tauri minisign 签名）
  - `CodeQL` / `Docs Site` / `Scorecard` / 依赖图更新由 main 分支 push 触发，见第 4 节

### GitHub Release

- [x] https://github.com/xiabai2008/ruoyi-scan/releases/tag/v2.7.2（非草稿 `isDraft=false`、非预发布 `isPrerelease=false`）
- [x] 正文 = `release-notes/v2.7.2.md`
      （说明：tag 提交内尚无 `release-notes/v2.7.2.md`，CI 首跑回退了 GitHub 自动生成说明，
      发布后已用定稿发布说明更新正文；后续版本应先提交发布说明文件再打 tag）
- [x] 14 个资产，与 v2.7.1 的资产集一致，全部 `state=uploaded`：

  | 资产 | 字节 | sha256 |
  |---|---:|---|
  | `ruoyi_scan-2.7.2-py3-none-any.whl` | 1,187,333 | `f18c1941f9763a966800a254c362c790d977c61a1d6c01afe0d6e3d6154366cb` |
  | `ruoyi_scan-2.7.2.tar.gz` | 1,435,174 | `a5db2acf5a9d6ac139a3b30dfd89475f747f47c1c612d21b19493123b8e79543` |
  | `checksums.txt` | 315 | `4ce69e4c539056a150324d362f2803ade709c568bf3d83bf5caf71e2705e02af`（3 条） |
  | `ruoyi-nuclei-templates-v2.7.2.zip` | 7,008 | `745e5ae2c38f24378fa256c4627b07ed55333673d8b4387370aa0aee255af342` |
  | `Ruoyi-Scan_v2.7.2_x64-setup.exe` | 126,954,003 | `165a94d993ab4f5197816b8e3ddfc43b13c495186e28933ebb3273ecb59b0c60` |
  | `Ruoyi-Scan_v2.7.2_x64-setup.exe.sig` | 440 | `e3d5cb9ddb9e8123992bdce5a2bf2dd7f6bf950b7f78fc382b78c30da12f133c` |
  | `ruoyi-scan-desktop.exe` | 136,680,960 | `d84cf3094d6de029c62f31ca8b763027247274015a7e2c08a438c188eba21ec8` |
  | `ruoyi-scan.exe` | 119,347,040 | `6135a5ce7f7d4ab0d38e4e0fd6f96867f0a5c5a8269042952df17d18b4209354` |
  | `ruoyi-scan-command-manual.txt` | 37,071 | `867b194bb55be688270fc955e2c0eba1d3d52440e4094362fc78f78ad029cf33` |
  | `ruoyi-scan-usage-guide.txt` | 23,625 | `dff00d292d111499f7a01d99f745f7b83c57e63aeabcc83b19c0fdd95a68b03f` |
  | `ruoyi-scan-plugins.txt` | 34,066 | `a1b11014f227e422ac65d096a8d6e59d6d1f636fb2c5c6cfb8f9304c0c9551f5` |
  | `checksums-desktop.txt` | 814 | `562fbe3727850796edb7caccc717474f70698f45c32c3930205eb31a02151246`（9 条） |
  | `latest.json` | 717 | `5860dd282632e74b61314a86ad17bb3dc495c8f7dc7e3af398a6b3f0b1e18b6b`（version=2.7.2 / tag=v2.7.2） |
  | `version.json` | 1,242 | `b3019fa822be2040cb874e218f4bd33feffb03797400c73df80ad179dc2e7fd6`（pip=ruoyi-scan 2.7.2） |

- [x] `latest.json` / `version.json` 内记录的 sha256 与线上附件逐项一致
      （setup `165a94d9…`、CLI `6135a5ce…`）
- [x] 说明：本次 `latest.json` / `version.json` 的 `notes` 字段为空（CI 构建时
      `release-notes/v2.7.2.md` 尚未进入 tag 提交）；不影响在线更新的版本号 / URL /
      sha256 / 签名校验

### PyPI

- [x] 已发布：https://pypi.org/pypi/ruoyi-scan/2.7.2/ —— `info.version = 2.7.2`，项目 latest 亦为 2.7.2
- [x] wheel：`ruoyi_scan-2.7.2-py3-none-any.whl`（1,187,333 bytes），
      upload_time `2027-01-01T03:59:37Z`，sha256 `f18c1941…`（与 Release 资产一致），`yanked=False`
- [x] sdist：`ruoyi_scan-2.7.2.tar.gz`（1,435,174 bytes），
      upload_time `2027-01-01T03:59:39Z`，sha256 `a5db2acf…`（与 Release 资产一致），`yanked=False`
- [x] 发布通道：GitHub Actions OIDC Trusted Publishing（`release.yml` 的
      `pypa/gh-action-pypi-publish@release/v1` 步骤，`Publish to PyPI` 步骤 success）；
      仓库 secrets 只有 `TAURI_SIGNING_PRIVATE_KEY`，**未配置 `PYPI_API_TOKEN`**，本机无凭据参与

### 产物体检

- [x] 线上 14 个资产全部下载并按 `checksums.txt`（3 条）/ `checksums-desktop.txt`（9 条）校验 → **12/12 全部通过**
- [x] 线上 wheel 解包扫描（259 个文件）：**0 命中真实密钥**（`sk-` 长串 / `Bearer` + 长 token /
      `AKIA` / `ghp_` / `AIza` / PEM 私钥头 / JWT 形态）、**0 命中本机绝对路径**
      （`D:\HZR_PROJECTS`、`C:\Users\HZR`，正斜杠与反斜杠两种写法均查）
- [x] 线上 sdist 解包扫描（466 个文件）：0 命中真实密钥与本机绝对路径；
      5 处 `sk-` 形态命中全部是**测试假串**，逐条核对原文如下（均为仓库既有测试夹具，非真实凭据）：
  - `tests/test_agent_tool_redaction_failclosed.py`：`sk-fake-raw-secret-should-not-leak`（假密钥断言）
  - `tests/test_ai_api.py`：`sk-should-not-be-accepted`（拒绝路径断言）
  - `tests/test_ai_config_api_route.py`：`sk-should-not-accepted`（拒绝路径断言）
  - `tests/test_ai_gateway_anthropic.py`：`sk-anthropic-secret`（mock 断言）
  - `tests/test_jeecg_airag_app.py`：`sk-live-prompt-secret`（脱敏断言）
- [x] wheel 侧宽口径复核：`sk-` 形态 9 处命中全部为 CSS 类名（`.risk-sk-high` 等）与
      代码常量；32 位 hex 2 处为公开的 favicon MD5 与 RuoYi-Vue-Plus 客户端标识，均非密钥
- [x] 说明：本机 `desktop/src-tauri/target/release` 下的 2.7.2 未签名产物**未参与发布**；
      线上 exe / setup.exe 均由 CI 的 windows runner 构建，签名（`.sig`）由仓库 secret
      `TAURI_SIGNING_PRIVATE_KEY` 生成，本机无该私钥，故未手工拼签名、未用本机产物冒充

### 回填

- [x] 本文件（`docs/release-checklist-v2.7.2.md`）与 `release-notes/v2.7.2.md` 一并回填进 `main`
- [x] 回填提交推送后，`main` 分支的 `Ruoyi-Scan CI` / `CodeQL` / `Docs Site` / `Scorecard`
      重新跑一轮并全部 success
