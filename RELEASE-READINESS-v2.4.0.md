# v2.4.0 发布就绪清单（持续开发目标）

> 目标：在 `main` 上持续开发到**真正可发版**的水平，完成发版前验证后停下来等用户确认；
> 本清单存在期间**不打 tag、不发布 Release/PyPI/桌面包**，版本保持 2.3.0。

## 当前基线（v2.3.0 之后）

| 指标 | 当前值 | v2.4.0 目标 |
|---|---|---|
| 插件总数 | 71（jeecgboot 15） | **≥77** |
| 离线 CVE 库 | 71 条 / 36 组件 | **≥76 条** |
| 能力矩阵 | L3 10 / L2 34 / L1 30 / none 0 | none 0，L1 随新 POC 增长 |
| 插件清单 CVE | 21 个 | 随新增数据增长 |
| 真实 HTTP 集成测试 | 3 个能力族（sys_api / export / depart_head） | **≥5 个能力族** |
| main 提交（自 v2.3.0） | 15 个 | 持续累积 |
| main CI | 绿 | 连续绿 |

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

## 差距清单（按优先级）

### A. 只读 POC（需 +6 个插件，优先 2025–2026 已公开 PoC）

来源：公开 PoC 仓库 `AnkesKasty/cve-request-poc/JeecgBoot`（只取只读部分）。

- [ ] Jeecg AI 应用定义读取：`/airag/app/listDict` + `/airag/app/queryById`
  （CVE-2026-108878；prompt/shareToken/knowledgeIds 等）
- [ ] Jeecg AI 提示词读取：`/airag/prompts/list` + `/airag/prompts/queryById`
  （CVE-2026-108664；content/modelParam/createBy）
- [ ] Jeecg AI 视频/语音历史读取：`/airag/video/listByUser`、`/airag/voice/listByUser`
  （CVE-2026-108672 等；只报记录条数，不输出 prompt/audio URL）
- [ ] Jeecg 用户组成员读取：`/system/sysUgroupUser/list`、`queryById`
  （并入现有组织 POC 之外，作为独立越权面）
- [ ] Jeecg 公告/文件只读：公开 PoC 中 `announcement_file_download` 等只读链路
- [ ] RuoYi 只读配置风险：注册功能前置条件（CVE-2026-132286 只读判定）
  或缓存接口未授权（只读 GET，需确认不触发注入）

### B. 真实 HTTP 集成测试（需覆盖 ≥5 个族）

- [x] `/sys/api` 凭据读取（含登录/token/password）
- [x] 导出接口越权（未登录/low-priv）
- [x] 部门负责人信息
- [ ] AI RAG 只读（app/prompt/history）
- [ ] 用户组或公告只读

### C. 数据与文档

- [ ] 离线 CVE ≥76 条；新增 CVE 均标 `published/source`
- [ ] 插件清单 / 能力矩阵 / 计数 SSOT / README / ROADMAP / wiki 同步
- [ ] `CHANGELOG.md` Unreleased 完整
- [ ] `release-notes/v2.4.0.md` 草稿
- [ ] 发版前检查：版本位、tag、PyPI、latest.json、NSIS 包、下载后 `-V`/`--plugin-list`

## 发版条件（满足后等用户确认）

1. 上述 A/B/C 全部勾选；
2. 全量门禁 + main CI 连续两次绿；
3. 新 POC 均有 CONFIRMED / SAFE / UNKNOWN 用例，且不泄露密钥/凭据/ID 值；
4. 输出发版建议（版本号、条目、风险、升级方式），**不自动发布**。
