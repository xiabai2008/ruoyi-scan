# v2.7.0 发版检查清单

> 基准：v2.6.1（tag `v2.6.1`）之后的 MINOR 版本。发布对象：`main` 分支自 `bc56d78` 之后的全部提交。
> 版本号：`2.7.0`（仓库体例为 `vMAJOR.MINOR.PATCH`，MINOR 位补 0；历史 tag 为 v2.6.1 / v2.6.0 / v2.5.0）。

## 1. 版本位升级（2.6.1 → 2.7.0）

- [x] `config/settings.py` `VERSION = "2.7.0"`（版本基准位）
- [x] `pyproject.toml` `version = "2.7.0"`
- [x] `desktop/package.json` `"version": "2.7.0"`
- [x] `desktop/src-tauri/tauri.conf.json` `"version": "2.7.0"`
- [x] `desktop/src-tauri/Cargo.toml` `version = "2.7.0"`（`Cargo.lock` 中 `ruoyi-scan-desktop` 同步）
- [x] `CHANGELOG.md` 新增 `## [2.7.0] - 2026-12-31`，按仓库惯例保留空的 `[Unreleased]`
- [x] `release-notes/v2.7.0.md` 已定稿
- [x] `README.md` 版本与 wheel 示例更新为 2.7.0
- [x] `docs/api.md` MCP 握手示例的版本号更新为 2.7.0
- [x] `python scripts/export_plugin_list.py` 重新生成 `docs/promo/ruoyi-scan-plugins.txt`（v2.7.0），`--check` 通过
- [x] `python scripts/check_version.py --tag v2.7.0` → 全部一致：2.7.0

> 说明：仓库不存在 `config/settings.json`，版本基准位是 `config/settings.py`（`scripts/check_version.py` 的基准文件）。

## 2. 本地构建验证（release.md 步骤 1）

- [x] `python -m build` → `ruoyi_scan-2.7.0-py3-none-any.whl`（1,173,407 bytes）
- [x] `ruoyi_scan-2.7.0.tar.gz`（1,414,999 bytes）
- [x] SHA256：
  - `bf1c10223d5e566a23d55c254230647b05eba1ff0a3a6e78a6dcb6a42a3e7d98  ruoyi_scan-2.7.0-py3-none-any.whl`
  - `629417de142ba3fe59a4a79e0fcc17d3f899a6f3a2d80e3bfc3c9466b333ee18  ruoyi_scan-2.7.0.tar.gz`
- [x] 全新 venv 装 whl 后 `ruoyi-scan -V` → `ruoyi-scan 2.7.0`，`ruoyi-scan -h` 退出码 0

## 3. 仓库门禁（本地）

- [x] `scripts/check_version.py --tag v2.7.0`
- [x] `scripts/export_plugin_list.py --check`（84 个插件 / 28 个 CVE）
- [x] `scripts/export_capability_levels.py --check`（45 项：已验证 18 / 实验性 25 / 仅代码 2）
- [x] `scripts/check_deps.py`（jsonschema 为唯一范围约束例外）
- [x] `mkdocs build --strict`（exit 0）

## 4. 上游 CI（只读核对 + 推送后轮询）

见第 6 节的运行号与结论。

## 5. 桌面端产物

桌面端产物由 `desktop-release.yml` 在 tag 推送后于 GitHub Actions 的 windows runner 上构建
（本机工作树无 `node_modules`，不本地伪造产物），含：
`Ruoyi-Scan_<version>_x64-setup.exe`、`ruoyi-scan-desktop.exe`、`ruoyi-scan.exe`、
三个速查/清单 txt 与 `checksums-desktop.txt`。

## 6. 发布结果

（发版完成后回填：提交号、tag、Release 链接、资产清单、PyPI 状态）
