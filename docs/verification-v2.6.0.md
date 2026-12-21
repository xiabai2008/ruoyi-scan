# v2.6.0 验收断言逐条对照

> 对照基准：`docs/plan_v2.6_ai/README.md`（范围：WP-I、WP-A 收尾、WP-B、WP-C、评测与门禁）。
> WP-D/F/H/J、MCP 不在本版范围，对应断言标注“不适用（v2.7）”。
> 证据文件位于 `artifacts/`（本地工作区保留，不入库）；截图位于 `docs/images/v2.6.0-*.png`。

## 1. §12.1 验收总表

| # | 检查项 | 结果 | 证据/说明 |
|---|---|---|---|
| 1 | 全量单测与类型 | ✅ | `artifacts/v260_final_pytest2.log`（2283 条用例：2282 passed / 1 skipped，退出码 0）；`artifacts/v260_final_vitest.log`（20 文件 / 196 用例）；`artifacts/v260_final_checks.log`（ruff/mypy strict 全过） |
| 2 | 默认行为不变 | ✅ | 真实靶场零配置扫描：2.5.0 与 2.6.0 均 54 条结果、CONFIRMED 21/SAFE 22/UNKNOWN 11（归一化随机令牌后逐条一致）；2.6.0 零配置/AI 开启 `request_count` 均 1016；82 插件 0 改动（`git diff --name-only -- plugins/` 为空）。注：规划记录的 1021/1022 为另一靶场口径，本次同参数对比 0 增长 |
| 3 | AI 不篡改判定 | ✅ | `check_ai_contract.py`：假 LLM 返回 `CONFIRMED`/非法 Schema/坏引用/拒答均降级规则，三态不变；`tests/test_ai_triage_v2.py`、`tests/test_ai_schemas.py`、`tests/test_ai_artifacts.py` |
| 4 | 脱敏与审计 | ✅ | `check_ai_contract.py` 检查发往 LLM payload 与 `ai_audit.jsonl` 不含 `secret123/hunter2/supersecret123/JSESSIONID=`；真实扫描审计 4 条无凭据（`artifacts/v260_ai_audit.jsonl`）；`tests/test_ai_guard.py`、`test_ai_report_v2.py` |
| 5 | 生成代码安全 | ⚠️ 部分（WP-F 不适用） | WP-A 的 AST 策略仍保留并由 `tests/test_ai_guard.py` 覆盖；WP-F 沙箱/工厂 v2 不在 v2.6 范围（v2.7） |
| 6 | 报告兼容与安全 | ✅ | 核心报告/增强导出隔离测试（`test_ai_report_v2.py`、`test_ai_api.py`）；XSS 用例转义；引用/数字校验 100%；`--report-schema=v1` 既有测试通过；真实扫描 `report.html` 无 AI 横幅、`report.ai.html` 独立 |
| 7 | AI 评测达标 | ✅（mock）/ ✅（真实模型手动评测） | `eval_ai.py --suite triage --mock --check`：276 样本、14 原因码、label=1.0、schema=1.0、对抗全过；`--suite report --mock --check`：12 样本、引用/数字 1.0、编造 CVE/URL=0、XSS 安全 1.0。真实模型（提示词 v2.2.0，本地 `qwen3.5:9b` + DeepSeek）：Triage 276/276 一致、84/84 Schema、0 规则兜底；Report 两模型 10/10 ready，引用/数字/编造 0 问题，详见 `docs/verification-v2.6.0-live-models.md`（手动/nightly 记录，不在 CI 运行） |
| 8 | GT / 误报门禁 | ✅ | 全量 pytest 含 `test_verdict_experiment.py`/`test_verdict_gt.py` 等 GT 门禁测试通过；本地 safe 靶场零配置扫描 CONFIRMED=0（`artifacts/v260_scan_zero_safe/`） |
| 9 | 能力分级与 SSOT | ✅ | `export_capability_levels.py --check`：38 项（verified 14 / experimental 22 / code-only 2）；`check_deps.py` 核心依赖仍只有 requests |
| 10 | API / 桌面 | ✅ | `tests/test_ai_api.py`、`tests/test_ai_mode_switch.py`；桌面 vitest 196 用例；真实 CDP 截图与交互（见第 4 节） |
| 11 | MCP（若纳入） | — 不适用（v2.7） | 本版不实现 MCP |
| 12 | 零配置默认形态 | ✅ | `check_ai_contract.py`：`--help` 无 AI 警告/无 traceback、不 import `lib.ai_*`；`tests/test_ai_zero_config.py`；零配置真实扫描与 2.5.0 结果一致；桌面零配置截图无 AI 面板、仅灰色可选入口 |
| 13 | 开关优先级与一键启用 | ✅ | `tests/test_ai_config.py`、`tests/test_ai_setup.py`；`check_ai_contract.py` 优先级矩阵/kill switch/损坏配置/项目禁 Key；`--ai-setup --non-interactive` 幂等/权限 0600/用户 ACL/非 TTY 不挂起 |
| 14 | 产物一致性（AI 开/关） | ✅ | `check_ai_contract.py` 产物等价；`tests/test_ai_artifacts.py` 七种 status 信封同构；真实扫描零配置 vs AI：报告键集合/coverage/risk/unknown_reasons/归一化结果一致，无 AI 字段；增强导出独立不覆盖 |
| 15 | 降级静默与按需加载 | ✅ | `check_ai_contract.py` 11 种故障注入（401/403/404/429/500/超时/断连/拒答/非 JSON/空/非法 Schema）+ 超预算：无异常/无 traceback、信封状态与原因正确、审计记账；`test_ai_zero_config.py` 模拟 ImportError → unavailable；`check_deps.py` 无新增核心依赖 |
| 16–20 | WP-J 工具/编排/实验/桌面三态（除 WP-I 开关） | — 不适用（v2.7） | WP-J 明确不做；桌面三态开关本身属于 WP-I，已实现并验证（见 §13.9 I-9 相关部分） |

## 2. §13.9 WP-I 验收矩阵

| # | 场景 | 结果 | 证据 |
|---|---|---|---|
| I-1 | 零配置 `--help`/扫描/报告/API/桌面 | ✅ | 静态+运行期无 AI 导入；零配置真实扫描 exit=0、无 AI 输出；桌面截图 `docs/images/v2.6.0-zero-*.png`；API 返回 disabled 信封 |
| I-2 | 优先级矩阵 | ✅ | `test_ai_config.py` + `check_ai_contract.py config_priority`；`--ai-status` 输出来源 |
| I-3 | Kill switch | ✅ | `--ai-disabled` / `RUOYI_AI_DISABLED=1` 覆盖配置与功能旗标，0 次调用；`test_ai_mode_switch.py` API 返回 409 |
| I-4 | 一键启用/诊断 | ✅ | `test_ai_setup.py`（非 TTY 不挂起、预设幂等、Key 不回显、0600/ACL、`--from-env` 引用、`--disable` 保留配置、doctor 连通性）；本地回环假 LLM 验证 |
| I-5 | 产物一致性 | ✅ | 见 §12.1 #14；`tests/test_ai_report_v2.py::test_xss_enhanced_export_and_sidecar_files` |
| I-6 | 故障注入 | ✅ | `check_ai_contract.py degradation_matrix` + `tests/test_ai_gateway.py` |
| I-7 | 按需加载 | ✅ | `tests/test_ai_zero_config.py`（`lib.ai_gateway` ImportError 模拟 → unavailable，无 traceback）；`check_deps.py` |
| I-8 | 未启用入口与文案 | ✅ | `--help` 分组「AI 增强（可选，未配置时使用规则/模板）」；桌面未启用隐藏 AI 分析面板、仅 Settings 灰卡 + LiveScan 灰开关；API 状态/读取/409 符合 §13.2 |
| I-9 | 编排开关三态与中途切回 | ⚠️ 部分 | 桌面三态开关、持久化、预检、降级、重试已实现并测试（`AiModeSwitch.test.tsx`、`test_ai_mode_switch.py`、真实 UI 截图）；WP-J 编排执行/中途切回/决策链路不在本版范围 |

## 3. WP-B / WP-C 专项断言

### WP-B Triage v2（§6.2）

| 断言 | 结果 | 证据 |
|---|---|---|
| 聚类键 `(unknown_reason, plugin_name)` | ✅ | `tests/test_ai_triage_v2.py::test_cluster_key_is_reason_and_plugin` |
| 14 原因码确定性映射到 7 类，仅 3 个原因码调用 LLM | ✅ | `test_deterministic_mapping_covers_all_14_reasons_without_llm`；真实扫描 11 组中 LLM 3 / 规则 8 |
| 7 类标签固定；三态判定词 Schema 拒绝 | ✅ | `tests/test_ai_schemas.py`、`test_ai_triage_v2.py::test_malicious_or_invalid_llm_output_falls_back` |
| `evidence_refs` 必须真实存在；非法则降级 | ✅ | 同上 + `check_ai_contract.py` 对抗 |
| 失败/超预算/拒答静默回退规则 | ✅ | `execute_triage` 状态测试；故障注入矩阵 |
| 核心报告零改动；侧车 `AIEnvelope` + `unknown_triage.json` 兼容 | ✅ | `test_ai_artifacts.py`、`test_ai_api.py`、真实扫描 `unknown_triage.json`/`report.ai.json` |
| 存储表 `ai_analyses` 幂等迁移 | ✅ | `tests/test_ai_artifacts.py::test_storage_ai_tables_migrate_old_db_without_model_columns`；升级后 `tasks.db` 表/列检查 |
| 桌面端 UNKNOWN 详情侧车面板 | ✅ | `desktop/tests/AiPanels.test.tsx`；截图 `v2.6.0-enabled-result-ai-triage.png` |
| 不变量：假 LLM 输出 CONFIRMED/SAFE 不改变三态 | ✅ | `test_ai_triage_v2.py`、`check_ai_contract.py` |

### WP-C Report v2（§6.3）

| 断言 | 结果 | 证据 |
|---|---|---|
| 确定性事实包（脱敏、截断、缺失信息、合规缺口、UNKNOWN 分布） | ✅ | `tests/test_ai_report_v2.py::test_build_fact_pack_*` |
| 引用必须存在；禁止编造 CVE/URL；数字一致；无新判定语义 | ✅ | `test_validate_report_v2_output_*`；`check_ai_contract.py report_citations_export` |
| 校验失败修复重试一次再降级模板 | ✅ | `test_generate_report_v2_ready_retry_fallback_and_skip`（含 `["fabricated_cve","ok"]` 重试成功） |
| 事实包 prompt 始终合法 JSON、大小受控 | ✅ | `test_large_fact_pack_prompt_stays_valid_json_and_bounded`（修复了真实大报告 12000 字符截断问题） |
| 侧车 `report.ai.json` + `report.analysis.<lang>.md`；无 CONFIRMED/UNKNOWN 跳过 LLM | ✅ | `test_generate_report_v2_*`；真实扫描 `report.ai.json` ready、`report.analysis.zh.md` v2 |
| `--ai-report --embed` / API export 生成独立 `report.ai.html/pdf`，不覆盖基础报告 | ✅ | `test_xss_enhanced_export_and_sidecar_files`、`test_ai_api.py`；真实扫描产出 `report.ai.html/pdf` 且基础报告未改 |
| XSS/外链图片转义 | ✅ | 单测 + eval report `xss` 样本 + 真实扫描 mock xss 测试 |
| API `analyze` 缓存/force、`export`、权限、不接收 Key | ✅ | `tests/test_ai_api.py` |
| 桌面 Reports AI 面板 + 导出按钮，未启用隐藏 | ✅ | `desktop/tests/AiPanels.test.tsx`；截图 `v2.6.0-enabled-reports-ai-panel.png` |

## 4. 真实扫描、升级与 UI 证据索引

| 内容 | 路径 |
|---|---|
| 零配置 vuln 扫描报告/日志 | `artifacts/v260_scan_zero_vuln/`、`artifacts/v260_scan_zero_vuln.log` |
| 零配置 safe 扫描报告/日志 | `artifacts/v260_scan_zero_safe/`、`artifacts/v260_scan_zero_safe.log` |
| AI 开启 vuln 扫描报告/日志/侧车 | `artifacts/v260_scan_ai_vuln/`、`artifacts/v260_scan_ai_vuln.log`、`artifacts/v260_ai_audit.jsonl` |
| 零配置 vs AI 等价汇总 | `artifacts/v260_real_scan_summary.json` |
| 2.5.0 安装/数据准备 | `artifacts/v260_upgrade_phase1.json` |
| 2.5.0 → 2.6.0 覆盖升级 | `artifacts/v260_upgrade_phase2.json` |
| 2.6.0 零配置存量用户行为 | `artifacts/v260_upgrade_phase2b.json` |
| 卸载 2.6.0 + 回滚 2.5.0 | `artifacts/v260_upgrade_phase3.json` |
| 最终重装 2.6.0 + 安装目录门禁 | `artifacts/v260_upgrade_phase4.json` |
| 2.5.0 vs 2.6.0 结果逐条对比 | `artifacts/v260_upgrade_compare.json` |
| 旧库迁移后的表结构/计数 | `artifacts/v260_db_check_final.json` |
| 更新检测与 CLI 一键自更新 | `artifacts/v260_update_test.json`、`artifacts/v260_update_check_*.log`、`artifacts/v260_selfupdate_250.log` |
| build_info / 版本 / AI 契约门禁示例 | `artifacts/v260_gate_examples.log` |
| 最终全量检查日志 | `artifacts/v260_final_checks.log`、`artifacts/v260_final_pytest.log`、`artifacts/v260_final_vitest.log` |
| 真实模型评测（v2.2.0） | `docs/verification-v2.6.0-live-models.md`、`artifacts/v260_live_eval_v220/`、`artifacts/v260_live_eval_deepseek_v220/`、`artifacts/v260_live_cost_v220.json` |
| 最终干净构建（干净提交，dirty=false） | `artifacts/v260_clean_engine_build2.log`、`artifacts/v260_clean_tauri_build4.log`、`artifacts/v260_clean_cli_build.log`、`artifacts/v260_final_installed_gate.log`、`artifacts/v260_release_final.json` |
| 桌面一键更新真实链路（本地端点） | `artifacts/v260_updater_e2e/`（`result.json`、`latest.json`、`drive_update.py`、截图） |
| 最终版卸载复验 | `artifacts/v260_updater_e2e/uninstall_final.log`、`artifacts/v260_clean_uninstall_pre.txt` / `_post.txt` |
| 桌面零配置/已启用截图 | `docs/images/v2.6.0-*.png` |
| 桌面 UI 交互结果 | `artifacts/v260_ui_results_zero.json`、`artifacts/v260_ui_results_enabled.json` |

## 5. 尚未满足/未测项（与发布检查单一致）

1. 真实模型评测未在 CI 执行：已完成提示词 v2.2.0 的手动真模型评测（本地 `qwen3.5:9b` + DeepSeek，
   见 `docs/verification-v2.6.0-live-models.md`）；CI 仍只跑 mock 门禁，真模型为手动/nightly 记录。
2. 桌面端 Tauri 自动更新已用本地 HTTP 端点实测完整链路（2.5.0 测试壳 → 下载 → 验签 → 静默安装 → 重启 → 2.6.0，
   `artifacts/v260_updater_e2e/`）；真实 GitHub Release 端点在离线环境不可达，首发仍需联网人工点一次更新确认。
3. ~~知识库检索来源 ID 仅在 prompt 中携带，未持久化进 `ai_audit`~~ → 已修：`ai_audit` 记录新增
   `knowledge_sources`（`id/source/title/score`，不含正文），triage/report 调用实际检索到的来源随调用落盘。
4. ~~同时启用 triage+report 时 `report.ai.json` 由后者覆盖~~ → 已修：按功能分文件，report 写
   `report.ai.json`、triage 写 `triage.ai.json`（各功能独立文件与数据库记录均保留）。
5. ~~当前构建为 dirty 工作树（`git_head=2c02f8e`），正式发布前需提交并重建~~ → 已重建：最终构建来自干净提交
   （`git_dirty=false`，构建时 `git HEAD` 与 `build_info.git_head` 一致），门禁 `BUILD_INFO_GATE_OK`，
   构建提交与哈希见 `artifacts/v260_release_final.json` 与 `docs/release-checklist-v2.6.0.md` §5。

> 真实模型评测（本地 `qwen3.5:9b` + 云端 DeepSeek `deepseek-chat→deepseek-flash`）已完成，
> 详见 [docs/verification-v2.6.0-live-models.md](computer:///d:/HZR_PROJECTS/ruoyi-scan/docs/verification-v2.6.0-live-models.md)；
> 原“真实模型质量未在 CI 运行”的说明更新为：mock 仍在 CI 常驻，真实模型评测改为手动/nightly 记录。
