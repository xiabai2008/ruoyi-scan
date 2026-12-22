# v2.6.1 验收记录（用户体验实测报告 BUG-01..05）

- 测试日期：2026-12-22
- 基线：v2.6.0（commit `427cd45`）+ 修复提交 `041590f`
- 环境：Windows 10.0.26300 x64 · Python 3.12.9（仓库 `.venv`）· 本地签名靶场 `lab/server.py`（`LAB_MODE=vuln`，端口 18080）

## 1. 问题对照

| 编号 | 报告现象 | 修复后行为 | 验证 |
| --- | --- | --- | --- |
| BUG-01 | 降级时仍打印绿色「AI 分析已生成 / AI 增强版报告已生成」 | 仅 `status=ready` 打印绿色成功行；其余输出黄色 `[!]AI 分析不可用（status=…，reason=…），已回退规则/模板模式：<路径>`；增强版提示「使用模板/规则内容」；`--ai-strict` 先降级后退出码 3（含 `disabled`）；triage 降级明确规则映射 | `test_ai_feedback_v261.py` 5 条 + CLI 冒烟 2 组 |
| BUG-02 | 模板固定写「未配置 LLM API Key」；`--ai-verbose` 是死旗标 | 模板说明按 `status/reason` 渲染（中英文 reason 映射）；`--ai-verbose` 输出 `[i]AI 回退详情：status=… reason=… warnings=… model=… provider=…` | `test_bug02_*` 3 条 + CLI 冒烟 |
| BUG-03 | 仅 `ollama` 预设写超时/思考参数；非 ollama 落回 20s deadline | `lmstudio`/`vllm` 预设写 `reasoning_effort=none`、`timeout_sec=120`、`deadline_sec=120`；`openai-compatible` 写 `timeout_sec=120`、`deadline_sec=120` 且不发送 `reasoning_effort`；`DEFAULT_DEADLINE_SEC` 与网关默认 120s | `test_bug03_*` 2 条 |
| BUG-04 | 显式 `--ai-config` 缺失/损坏被静默忽略 | 输出 `[!]AI 配置加载失败：<路径>（config_not_found|invalid_json|…），已按未配置处理`，随后提示配置无效并降级；侧车 `reason=invalid_config` | `test_bug04_*` + CLI 冒烟 |
| BUG-05 | kill switch 仍提示「需要 AI 可运行 --ai-setup」 | 输出「AI 已被强制关闭（--ai-disabled / RUOYI_AI_DISABLED），本次使用规则/模板模式」；不再出现 `--ai-setup` 引导 | `test_bug05_*` + CLI 冒烟 |

## 2. 真实 CLI 冒烟输出摘录

### 2.1 显式配置不存在（`--ai-config artifacts/does_not_exist_ai.json --ai-report zh --ai-embed`）

```
[*]AI 漏洞分析生成中（zh）...
[!]AI 配置加载失败：D:\HZR_PROJECTS\ruoyi-scan\artifacts\does_not_exist_ai.json（config_not_found），已按未配置处理
AI 配置无效，本次使用规则/模板模式（可运行 --ai-status 查看详情）
[!]AI 分析不可用（status=not_configured，reason=invalid_config），已回退规则/模板模式：artifacts/v261_cli_badcfg\report.analysis.zh.md
[!]AI 不可用（status=not_configured，reason=invalid_config），增强版报告使用模板/规则内容：artifacts\v261_cli_badcfg\report.ai.html
[!]AI 不可用（status=not_configured，reason=invalid_config），增强版报告使用模板/规则内容：artifacts\v261_cli_badcfg\report.ai.pdf
```

`report.analysis.zh.md` 头部：

```
# AI 分析（模板模式）

> AI 建议，仅供参考；最终判定以三态引擎与人工复核为准。

> 由 Ruoyi-Scan 模板化生成（AI 不可用：配置文件无效或不存在，reason=invalid_config；已回退模板模式）。
```

退出码 0；无「AI 分析已生成 / AI 增强版报告已生成」绿色成功行；日志 `artifacts/v261_cli_badcfg.log`。

### 2.2 kill switch + `--ai-verbose`（`--ai-config .v26test/ai_preset_ollama.json --ai-report zh --ai-disabled --ai-verbose`）

```
[*]AI 漏洞分析生成中（zh）...
AI 已被强制关闭（--ai-disabled / RUOYI_AI_DISABLED），本次使用规则/模板模式
[!]AI 分析不可用（status=disabled，reason=disabled_by_kill_switch），已回退规则/模板模式：artifacts/v261_cli_disabled\report.analysis.zh.md
[i]AI 回退详情：status=disabled reason=disabled_by_kill_switch model=Qwen3.5-4B:32k provider=openai-compatible
```

`report.ai.json`：`status=disabled, reason=disabled_by_kill_switch, enabled=false`；退出码 0；日志 `artifacts/v261_cli_disabled.log`。

## 3. 自动化用例

`tests/test_ai_feedback_v261.py`（10 条，全部通过）：

1. `test_bug01_bug02_not_configured_report_and_embed_do_not_claim_success`
2. `test_bug01_ready_report_still_prints_success`
3. `test_bug02_fallback_reason_rendered_in_template_and_verbose_line`
4. `test_bug02_verbose_off_has_no_extra_line`
5. `test_bug02_template_summary_reason_mapping_zh_en`
6. `test_bug05_kill_switch_hint_does_not_promote_ai_setup`
7. `test_bug04_explicit_config_missing_and_corrupt_are_visible`
8. `test_bug01_strict_exit_reports_reason_after_degraded_line`
9. `test_bug03_all_presets_declare_timeout_and_deadline`
10. `test_bug03_openai_compatible_setup_writes_timeout_without_reasoning_effort`

全量回归：`2294 tests / 0 failures / 0 errors / 1 skipped`（`artifacts/v261_pytest2.log`、`artifacts/v261_pytest.xml`）；
桌面 vitest 20 文件 / 196 用例全过（`artifacts/v261_vitest.log`）。

## 4. 打包产物

见 `artifacts/v261_release_final.json` 与 `docs/release-checklist-v2.6.1.md` 第 5 节；
`verify_desktop_build_info.py` 输出 `BUILD_INFO_GATE_OK`。
