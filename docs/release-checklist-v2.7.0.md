# v2.7.0 发版检查清单

> 基准：v2.6.1（tag `v2.6.1`）之后的 MINOR 版本。发布对象：`main` 分支自 `bc56d78` 之后的全部提交。
> 版本号：`2.7.0`（仓库体例为 `vMAJOR.MINOR.PATCH`，MINOR 位补 0；历史 tag 为 v2.6.1 / v2.6.0 / v2.5.0）。

## 1. 版本位升级（2.6.1 → 2.7.0）

- [x] `config/settings.py` `VERSION = "2.7.0"`（版本基准位；仓库无 `config/settings.json`）
- [x] `pyproject.toml` `version = "2.7.0"`
- [x] `desktop/package.json` `"version": "2.7.0"`
- [x] `desktop/src-tauri/tauri.conf.json` `"version": "2.7.0"`
- [x] `desktop/src-tauri/Cargo.toml` `version = "2.7.0"`（`Cargo.lock` 中 `ruoyi-scan-desktop` 同步）
- [x] `CHANGELOG.md` 新增 `## [2.7.0] - 2026-12-31`，按仓库惯例保留空的 `[Unreleased]`
- [x] `release-notes/v2.7.0.md` 已定稿
- [x] `README.md` 版本与 wheel 示例更新为 2.7.0
- [x] `docs/api.md` MCP 握手示例版本号更新为 2.7.0
- [x] `python scripts/export_plugin_list.py` 重新生成 `docs/promo/ruoyi-scan-plugins.txt`（v2.7.0），`--check` 通过
- [x] `python scripts/check_version.py --tag v2.7.0` → 全部一致：2.7.0

## 2. 本地构建验证（release.md 步骤 1）

- [x] `python -m build` → `ruoyi_scan-2.7.0-py3-none-any.whl`（1,173,407 bytes）
- [x] `ruoyi_scan-2.7.0.tar.gz`（1,414,999 bytes）
- [x] SHA256：
  - `bf1c10223d5e566a23d55c254230647b05eba1ff0a3a6e78a6dcb6a42a3e7d98  ruoyi_scan-2.7.0-py3-none-any.whl`
  - `629417de142ba3fe59a4a79e0fcc17d3f899a6f3a2d80e3bfc3c9466b333ee18  ruoyi_scan-2.7.0.tar.gz`
- [x] 全新 venv 装 whl 后 `ruoyi-scan -V` → `ruoyi-scan 2.7.0`；`ruoyi-scan -h` 退出码 0

## 3. 仓库门禁（本地）

- [x] `scripts/check_version.py --tag v2.7.0`
- [x] `scripts/export_plugin_list.py --check`（84 个插件 / 28 个 CVE）
- [x] `scripts/export_capability_levels.py --check`（45 项：已验证 18 / 实验性 25 / 仅代码 2）
- [x] `scripts/check_deps.py`（jsonschema 为唯一范围约束例外）
- [x] `mkdocs build --strict`（exit 0）

## 4. 上游 CI 核对（只读）

发布前对 `bc56d78`（版本提交之前）核对了 `Ruoyi-Scan CI`（run `52946517117`）：

- Windows py3.11 / py3.12 作业：**绿**（此前因 cp1252 编码崩溃而红的两个用例已由本版
  的 UTF-8 兜底修好）；
- 此前被 skip 的 Signature Labs E2E / Auth E2E / MCP E2E：**本轮真实跑起来且全绿**；
- 唯一红项：`Rescan Plan E2E`——失败点在 `Set up job` 的 action 解析阶段
  （`Unable to resolve action actions/checkout@3d3c42e…`，GitHub 服务端
  `UnresolvableActionDownloadInfoException`），**失败发生在任何仓库代码执行之前**，
  与本版改动无关；重跑 6 次 + 全新 `workflow_dispatch` 均复现。

排查结论与处理（见 CHANGELOG「CI 作业接线修好」条）：

- `ci.yml` 三处 `actions/setup-python` 的 pin 被写成 41 位，已改回 40 位合法 SHA；
- 对照作业（同结构 3.11 / 3.12 / 最小作业）全部正常执行，且与失败作业跑在同一 runner
  区域与镜像上；改 id、改显示名、调整文件内位置均无效 → 故障绑定在该作业的服务端 plan 条目；
- 删除原作业定义，用全新 id `e2e-rescan-storage-check` + 全新显示名重建等价作业（检查内容不变）。

## 5. 桌面端产物

桌面端产物由 `desktop-release.yml` 在 tag 推送后于 GitHub Actions 的 windows runner 上构建
（本机工作树无 `node_modules`，不本地伪造产物），包含：
`Ruoyi-Scan_2.7.0_x64-setup.exe`、`ruoyi-scan-desktop.exe`、`ruoyi-scan.exe`、
命令速查 / 使用指导 / 插件清单三个 txt 与 `checksums-desktop.txt`。

## 6. 发布结果

### 提交与 tag

- [x] 版本提交（版本位 + CI 接线修复）`45559ac` → `1cb87e6`；发版记录提交 `c681ded`；
- [x] push `origin/main`（`bc56d78..c681ded`，本地与远端一致）
- [x] 注解 tag `v2.7.0` → 提交 `c681ded`，已推送
- [x] tag 触发的 CI：`Ruoyi-Scan CI` run `52973925098` → **success**（全作业绿）
- [x] `Release` run `52973925208` → **success**；`Desktop Release` run `52973925130` → **success**

### GitHub Release

- [x] https://github.com/xiabai2008/ruoyi-scan/releases/tag/v2.7.0（非草稿、非预发布）
- [x] 正文 = `release-notes/v2.7.0.md`；14 个资产：
  - `ruoyi_scan-2.7.0-py3-none-any.whl`（1,173,326 bytes）
  - `ruoyi_scan-2.7.0.tar.gz`（1,413,238 bytes）
  - `checksums.txt`（315 bytes，3 条：whl / sdist / nuclei 模板包）
  - `ruoyi-nuclei-templates-v2.7.0.zip`（7,008 bytes）
  - `Ruoyi-Scan_v2.7.0_x64-setup.exe`（126,926,498 bytes）+ `.sig`（440 bytes）
  - `ruoyi-scan-desktop.exe`（136,635,904 bytes）、`ruoyi-scan.exe`（119,324,644 bytes）
  - `ruoyi-scan-command-manual.txt`、`ruoyi-scan-usage-guide.txt`、`ruoyi-scan-plugins.txt`
  - `checksums-desktop.txt`（814 bytes，9 条）、`latest.json`、`version.json`
- [x] `version.json` → version=2.7.0 / tag=v2.7.0

### PyPI

- [x] 已发布：https://pypi.org/pypi/ruoyi-scan/2.7.0/ （whl + sdist 两个文件）
- [x] PyPI 上的 SHA256 与 Release `checksums.txt` 一致：
  - whl `b48b5b33f3807e9a4e0aa225963350d8606db08f2d673248e416ea3a6cf5ba32`
  - sdist `d99e721e6ef50d74d8c4080e49c6bb5a9623ccf4d67fa2aa3ee2f6295cf1df8e`
- 说明：仓库未配置 `PYPI_API_TOKEN` secret，发布走 PyPI OIDC Trusted Publisher（由
  `release.yml` 自动完成），无需本机凭据。
