# v2.4.0 发版检查清单

> 仅在用户明确确认发版后执行。此前版本位保持 2.3.0，`main` 继续开发。

## 0. 发版前代码冻结

- [ ] `git status` 仅含 `desktop-e2e/`（按惯例不提交）
- [ ] `main` 与远端一致；最新 tag 仍为 `v2.3.0`
- [ ] 确认 `RELEASE-READINESS-v2.4.0.md` 的 A/B/C/D 全部勾选

## 1. 版本位升级（2.3.0 → 2.4.0）

```powershell
# 用脚本/手工同步 6 处 SSOT + 两个 lock
config/settings.py
pyproject.toml
desktop/package.json
desktop/package-lock.json   # 2 处
desktop/src-tauri/tauri.conf.json
desktop/src-tauri/Cargo.toml
desktop/src-tauri/Cargo.lock
README.md                   # 版本 + wheel 文件名
ROADMAP.md                  # 当前版本行
```

- [ ] `python scripts/check_version.py --tag v2.4.0` 通过
- [ ] CHANGELOG 增加 `## [2.4.0] - 日期`（保留 Unreleased 内容）
- [ ] release-notes/v2.4.0.md 去掉 DRAFT 标记并定稿

## 2. 产物与门禁

```powershell
.venv\Scripts\python.exe -m pytest tests/ -q
$env:RUOYI_SCAN_TEST_STRICT_NETWORK='1'; .venv\Scripts\python.exe -m pytest tests/ -q
.venv\Scripts\ruff.exe check common/ core/ lib/ api/ plugins/ chains/ cli/ tests/ scripts/ main.py
.venv\Scripts\ruff.exe format --check common/ core/ lib/ api/ plugins/ chains/ cli/ tests/ scripts/ main.py
.venv\Scripts\python.exe scripts\check_version.py --tag v2.4.0
.venv\Scripts\python.exe scripts\check_plugin_count_ssot.py
.venv\Scripts\python.exe scripts\check_plugin_freshness.py
.venv\Scripts\python.exe scripts\export_plugin_list.py --check
.venv\Scripts\python.exe scripts\verification_matrix.py --check --max-none 0
.venv\Scripts\python.exe scripts\check_deps.py
.venv\Scripts\python.exe scripts\check_framework_registration.py
.venv\Scripts\python.exe scripts\export_capability_levels.py --check
```

- [ ] 全部通过，且**连续两轮**通过
- [ ] `npm run lint` / `npm run test` / `npm run check:tauri`（desktop）
- [ ] 更新 `docs/promo/ruoyi-scan-plugins.txt`、`docs/verification-matrix.md` 并提交

## 3. Tag / Release

```powershell
git add -A
git commit -m "release: v2.4.0"
git push origin main
git tag -a v2.4.0 -m "v2.4.0: 2025–2026 只读检测能力 + 本地真实 HTTP 集成测试"
git push origin v2.4.0
```

- [ ] CI / Release / Desktop Release 三个 workflow 全绿
- [ ] GitHub Release 已发布（非 draft）
- [ ] 资产齐全：installer、portable exe、CLI exe、wheel/sdist、latest.json、checksums、docs
- [ ] `latest.json version == 2.4.0` 且 URL 指向 v2.4.0 安装包
- [ ] PyPI `ruoyi-scan` 最新版 == 2.4.0

## 4. 发布后复验

- [ ] 下载 `ruoyi-scan.exe`，SHA256 与 `checksums-desktop.txt` 一致
- [ ] `ruoyi-scan.exe -V` == 2.4.0
- [ ] `--plugin-list` 含全部 77 个插件（新 POC 在列）
- [ ] `--cve-offline` 查询新增 CVE（如 CVE-2026-108878 / 108676）
- [ ] 桌面端更新提示可检测到 2.4.0（latest.json）
- [ ] 回滚预案：保留 v2.3.0 tag/资产；如发布故障，撤销 Release 并重新发补丁版

## 5. 发布后通知

- [ ] GitHub Release 说明使用 release-notes/v2.4.0.md
- [ ] 告知用户：只读检测新增、UNKNOWN 边界、无需低权账号时部分能力不可判定
- [ ] 未自动发布的开发提交/文档继续保留在 main
