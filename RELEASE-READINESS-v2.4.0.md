# v2.4.0 发布就绪清单（持续开发目标）

> 状态：**v2.4.0 已发布（2026-12-07）**。tag `v2.4.0`、GitHub Release、PyPI wheel/sdist
> 均已产出；桌面安装包由 `Desktop Release` 工作流构建后附到同一 Release。

## 当前基线（自动统计）

| 指标 | 当前值 | v2.4.0 目标 | 状态 |
|---|---|---|---|
| 插件总数 | 82（common 21 / jeecgboot 20 / ruoyi 25 / spring 14 / yudao 2） | ≥77 | ✅ |
| 离线 CVE 库 | 76 条 / 36 组件 | ≥76 | ✅ |
| 能力矩阵 | L3 10 / L2 34 / L1 41 / none 0 | none 0 | ✅ |
| 插件清单 CVE | 26 个 | 随数据增长 | ✅ |
| 真实 HTTP 集成测试 | 5 个能力族 | ≥5 | ✅ |
| N1–N8 GT 检出率 | 12/13（92%） | ≥11/13 | ✅ |
| 桌面端 UX | 7 页零运行时错误 + 4 项体验修复 | 无 bug | ✅ |
| main CI | 连续绿 | 连续绿 | ✅（最终待新提交验证） |

## 验收门禁（每批必跑）

```powershell
.venv\Scripts\python.exe -m pytest tests/ -q
$env:RUOYI_SCAN_TEST_STRICT_NETWORK='1'; .venv\Scripts\python.exe -m pytest tests/ -q
.venv\Scripts\ruff.exe check common/ core/ lib/ api/ plugins/ chains/ cli/ tests/ scripts/ main.py
.venv\Scripts\ruff.exe format --check common/ core/ lib/ api/ plugins/ chains/ cli/ tests/ scripts/ main.py
.venv\Scripts\python.exe scripts\check_version.py
.venv\Scripts\python.exe scripts\check_plugin_count_ssot.py
.venv\Scripts\python.exe scripts\check_plugin_freshness.py
.venv\Scripts\python.exe scripts\export_plugin_list.py --check
.venv\Scripts\python.exe scripts\verification_matrix.py --check --max-none 0
.venv\Scripts\python.exe scripts\check_deps.py
.venv\Scripts\python.exe scripts\check_framework_registration.py
.venv\Scripts\python.exe scripts\export_capability_levels.py --check
```

## 已完成能力

- **Jeecg AI/RAG 只读**：`/airag/app`、`/airag/prompts`、`/airag/video|voice/listByUser`
  （CVE-2026-108878 / 108664 / 108672；字段名/条数证据，不输出 prompt/shareToken/URL）。
- **Jeecg 组织/配置只读**：`/sys/api/getRolesByUserId`、`/system/sysUgroupUser/*`、
  `/sys/ugroup/*`、公告附件 ZIP（CVE-2026-108676）。
- **Jeecg 导出越权扩展**：岗位/租户/评论/部门角色 exportXls（CVE-2025-10980/10981、2026-108887/108888）。
- **RuoYi 注册前置条件**：CVE-2026-132286 只读判定，空凭据不创建账号。
- **真实 HTTP 集成测试**：sys_api、export、depart_head、AI RAG、用户组 5 个族。
- **数据**：离线 CVE 76 条；插件引用编号离线覆盖率 100%。

## 发版动作（已执行）

1. 将版本位从 2.3.0 升到 2.4.0（5 个 SSOT 文件 + lock）；
2. 完成 [release-notes/v2.4.0.md](release-notes/v2.4.0.md) 最终稿并核对 CHANGELOG；
3. 按 [docs/release-checklist-v2.4.0.md](docs/release-checklist-v2.4.0.md) 跑双轮门禁；
4. 打 tag、推 CI、检查 Release 资产、PyPI/latest.json、下载 `-V`/`--plugin-list` 复验；
5. 通知用户升级（桌面端应用内更新 / pip）。

> 以上步骤仅在用户明确确认发版后执行。
