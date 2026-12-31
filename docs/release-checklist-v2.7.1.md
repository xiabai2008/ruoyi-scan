# v2.7.1 发版检查清单

> 基准：v2.7.0（tag `v2.7.0`）之后的 PATCH 版本。发布对象：`main` 分支自 `2f4dfb9` 之后的全部提交。
> 版本号：`2.7.1`（仓库体例为 `vMAJOR.MINOR.PATCH`）。

## 1. 版本位升级（2.7.0 → 2.7.1）

- [x] `config/settings.py` `VERSION = "2.7.1"`（版本基准位；仓库无 `config/settings.json`）
- [x] `pyproject.toml` `version = "2.7.1"`
- [x] `desktop/package.json` `"version": "2.7.1"`
- [x] `desktop/src-tauri/tauri.conf.json` `"version": "2.7.1"`
- [x] `desktop/src-tauri/Cargo.toml` `version = "2.7.1"`（`Cargo.lock` 中 `ruoyi-scan-desktop` 同步）
- [x] `CHANGELOG.md` 新增 `## [2.7.1] - 2027-01-01`，按仓库惯例保留空的 `[Unreleased]`
- [x] `release-notes/v2.7.1.md` 已定稿
- [x] `README.md` 版本与 wheel 示例更新为 2.7.1
- [x] `docs/api.md` MCP 握手示例版本号更新为 2.7.1
- [x] `python scripts/export_plugin_list.py` 重新生成 `docs/promo/ruoyi-scan-plugins.txt`（v2.7.1），`--check` 通过
- [x] `python scripts/check_version.py --tag v2.7.1` → 全部一致：2.7.1

## 2. 本地构建验证（release.md 步骤 1）

- [x] `python -m build` → `ruoyi_scan-2.7.1-py3-none-any.whl`（1,184,077 bytes）
- [x] `ruoyi_scan-2.7.1.tar.gz`（1,430,869 bytes）
- [x] SHA256（本机构建）：
  - `74005d33c55d3fb5ecdc6df79fbb6debc289fb539e9ae511bc65e2f0cf835555  ruoyi_scan-2.7.1-py3-none-any.whl`
  - `cc06554e9a295307e37bf9036a72963214b8ae163c5a0fd681d09b4e5fbc861d  ruoyi_scan-2.7.1.tar.gz`
- [x] 全新 venv 装 whl 后 `ruoyi-scan -V` → `ruoyi-scan 2.7.1`；`ruoyi-scan -h` 退出码 0
  （本机冒烟用 `venv --system-site-packages` + `pip install --no-deps`：只验证本包本身的
  安装与入口，`requests` 取自宿主 venv，不联网）
- 说明：本地 `dist` 与 CI 线上附件的 sha256 可能不同（归档内嵌时间戳 / 打包环境差异），
  以线上附件哈希为准；差异拆包比对结论见第 6 节。

## 3. 仓库门禁（本地）

- [x] `scripts/check_version.py --tag v2.7.1`
- [x] `scripts/export_plugin_list.py --check`（84 个插件 / 28 个 CVE）
- [x] `scripts/export_capability_levels.py --check`（47 项：已验证 18 / 实验性 27 / 仅代码 2）
- [x] `scripts/check_deps.py`（jsonschema 为唯一范围约束例外）
- [x] `mkdocs build --strict`（exit 0）

## 4. 上游 CI 核对（只读）

版本提交 `1e98492` 对应的上游 workflow：

- `Ruoyi-Scan CI` run `53002554659` → **success**
- `CodeQL` run `53002554714` → **success**
- `Docs Site` run `53002554728` → **success**
- `Scorecard` run `53002554719` → **success**

## 5. 桌面端产物

桌面端产物由 `desktop-release.yml` 在 tag 推送后于 GitHub Actions 的 windows runner 上构建
（本机没有 Tauri 签名私钥，打包时报 `A public key has been found, but no private key`，
因此 `.sig` / `latest.json` 必须由 CI 出，本机产物不得当作已签名资产）：

`Ruoyi-Scan_v2.7.1_x64-setup.exe`、`ruoyi-scan-desktop.exe`、`ruoyi-scan.exe`、
命令速查 / 使用指导 / 插件清单三个 txt、`checksums-desktop.txt`、`latest.json`、`version.json`。

## 6. 发布结果

（发布后回填）