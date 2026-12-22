# v2.6.1 发版检查清单

> 范围：修复 v2.6.0 用户体验实测报告（`outputs/RuoYi-Scan_v2.6.0_实测报告.md`）中的
> BUG-01..05；不新增 AI 能力、不改变三态判定与核心报告结构。
> 证据文件位于 `artifacts/`（不入库，随本次交付保留在本地）。

## 1. 版本位升级（2.6.0 → 2.6.1）

- [x] `config/settings.py` `VERSION = "2.6.1"`
- [x] `pyproject.toml` `version = "2.6.1"`
- [x] `desktop/package.json` `version = "2.6.1"`
- [x] `desktop/src-tauri/tauri.conf.json` `version = "2.6.1"`
- [x] `desktop/src-tauri/Cargo.toml` `version = "2.6.1"`（`Cargo.lock` 中 `ruoyi-scan-desktop` 同步）
- [x] `CHANGELOG.md` 新增 `## [2.6.1] - 2026-12-22`，保留 `[Unreleased]`
- [x] `release-notes/v2.6.1.md` 已定稿
- [x] `README.md` 版本与 wheel 示例更新为 2.6.1
- [x] `python scripts/export_plugin_list.py` 重新生成 `docs/promo/ruoyi-scan-plugins.txt`（v2.6.1），`--check` 通过
- [x] `python scripts/check_version.py` → `全部一致：2.6.1`

## 2. 修复项与代码位置

| 编号 | 修复 | 代码位置 |
| --- | --- | --- |
| BUG-01 | 终端提示按 `AIEnvelope.status` 区分成功/降级；降级输出黄色 `[!]AI 分析不可用（status=…，reason=…）`，增强版提示使用模板/规则内容；`--ai-strict` 新增覆盖 `disabled`；triage 降级明确「使用确定性规则映射」 | `cli/reporting.py`、`lib/ai_triage.py` |
| BUG-02 | 模板来源说明/末尾提示按真实 `status/reason` 渲染；`--ai-verbose` 输出 `[i]AI 回退详情：status=… reason=… warnings=… model=… provider=…`（report/triage/embed 去重，不输出 Key） | `lib/ai_report.py`、`lib/ai_feedback.py`、`cli/reporting.py`、`lib/ai_triage.py` |
| BUG-03 | `lmstudio`/`vllm` 预设新增 `reasoning_effort=none`、`timeout_sec=120`、`deadline_sec=120`；`openai-compatible` 预设新增 `timeout_sec=120`、`deadline_sec=120`（不强制发送 `reasoning_effort`）；`DEFAULT_DEADLINE_SEC` 与网关默认值 20s → 120s | `config/ai_settings.py`、`lib/ai_gateway.py` |
| BUG-04 | 显式 `--ai-config` 缺失/损坏/校验失败输出 `[!]AI 配置加载失败：<路径>（原因），已按未配置处理` | `lib/ai_feedback.py`、`lib/ai_report.py`、`lib/ai_triage.py`、`cli/reporting.py` |
| BUG-05 | kill switch 提示改为「AI 已被强制关闭（--ai-disabled / RUOYI_AI_DISABLED）…」；配置关闭/功能未启用/配置无效/缺 Key 分别给出对应文案 | `lib/ai_feedback.py` |

## 3. 质量门禁（全量）

| 门禁 | 命令 | 结果 | 日志 |
|---|---|---|---|
| 单测 | `python -m pytest -q --benchmark-disable --junitxml=artifacts/v261_pytest.xml` | 2294 条用例（2293 passed / 1 skipped / 0 failed / 0 errors） | `artifacts/v261_pytest2.log`、`artifacts/v261_pytest.xml` |
| 新增回归 | `python -m pytest tests/test_ai_feedback_v261.py -q` | 10 passed | 同上 |
| 桌面 vitest | `cd desktop && npm test` | 20 文件 / 196 用例全过 | `artifacts/v261_vitest.log` |
| Ruff lint | `ruff check common/ core/ lib/ api/ plugins/ chains/ cli/ tests/ scripts/ main.py` | All checks passed | 本地输出 |
| Ruff format | `ruff format --check ...` | 440 files already formatted | 本地输出 |
| Mypy strict | `python scripts/run_mypy_strict.py` | 24 个模块无错 | 本地输出 |
| 依赖清单 | `python scripts/check_deps.py` | 核心依赖仍只有 requests；dev 全精确锁版 | 本地输出 |
| 能力分级 | `python scripts/export_capability_levels.py --check` | 38 项能力一致（已验证 14 / 实验性 22 / 仅代码 2） | 本地输出 |
| 版本一致 | `python scripts/check_version.py` | 2.6.1 全一致 | 本地输出 |
| AI 契约脚本 | `python scripts/check_ai_contract.py --check` | 9 项全 `[OK]`，`AI_CONTRACT_OK` | 本地输出 |
| AI 评测（triage） | `python scripts/eval_ai.py --suite triage --mock --check` | 276 样本 / 14 原因码；label=1.0（Wilson 0.9863）/ schema=1.0 / deterministic_no_llm=1.0 / 对抗全过 | `AI_EVAL_OK` |
| AI 评测（report） | `python scripts/eval_ai.py --suite report --mock --check` | 12 样本；引用存在 1.0 / 数字一致 1.0 / 编造 CVE 0 / 编造 URL 0 / XSS 安全 1.0 / 基础报告未改 1.0 | `AI_EVAL_OK` |

## 4. 真实 CLI 冒烟（本地签名靶场 `127.0.0.1:18080`，`LAB_MODE=vuln`）

- [x] 显式 `--ai-config` 不存在 + `--ai-report zh --ai-embed`：
  - 退出码 0；输出 `[!]AI 配置加载失败：…（config_not_found），已按未配置处理`、
    `AI 配置无效，本次使用规则/模板模式`、`[!]AI 分析不可用（status=not_configured，reason=invalid_config），已回退规则/模板模式：…`、
    `[!]AI 不可用（…），增强版报告使用模板/规则内容：…`；
  - 不出现绿色「AI 分析已生成 / AI 增强版报告已生成」；
  - `report.analysis.zh.md` 模板说明为 `AI 不可用：配置文件无效或不存在，reason=invalid_config；已回退模板模式`；
  - 证据：`artifacts/v261_cli_badcfg.log`、`artifacts/v261_cli_badcfg/`
- [x] `--ai-disabled --ai-verbose` + 真实配置（Ollama 预设文件）：
  - 退出码 0；输出 `AI 已被强制关闭（--ai-disabled / RUOYI_AI_DISABLED），本次使用规则/模板模式`、
    `[!]AI 分析不可用（status=disabled，reason=disabled_by_kill_switch）…`、
    `[i]AI 回退详情：status=disabled reason=disabled_by_kill_switch model=… provider=…`；
  - 侧车 `report.ai.json`：`status=disabled, reason=disabled_by_kill_switch, enabled=false`；
  - 证据：`artifacts/v261_cli_disabled.log`、`artifacts/v261_cli_disabled/`

## 5. 打包与 build_info 门禁

- [x] 提交 `041590f`（干净工作树，`git_dirty=false`）
- [x] `python scripts/build_desktop_engine.py` → 引擎 2.6.1
  （sha256 `fd96be2ce15be88fdbc3ff9c8a75d02552ed424217b5420ea3357103aa75fb33`，112,108,429 bytes，构建时间 `2026-12-22T04:57:41Z`）
- [x] `RUOYI_ENGINE_PREBUILT=1 TAURI_SIGNING_PRIVATE_KEY=... npm run tauri build` → 桌面壳 2.6.1 + NSIS 安装包 + `.sig`
  - `Ruoyi-Scan_2.6.1_x64-setup.exe`：sha256 `0e14b89d58d0ac93a02e0152992920f1067019840cc1cf99ff0d2caeb04194b8`，126,095,579 bytes
  - 更新签名：`desktop/src-tauri/target/release/bundle/nsis/Ruoyi-Scan_2.6.1_x64-setup.exe.sig`
    （由 `.secrets/ruoyi-scan-updater.key` 生成，与 `tauri.conf.json` 内置公钥配对）
- [x] `python scripts/verify_desktop_build_info.py` → `BUILD_INFO_GATE_OK`（源码树）
- [x] CLI 单文件构建：`tools/cli_build/dist/ruoyi-scan.exe -V` → `ruoyi-scan 2.6.1`
  （sha256 `6142f26fc6cac2722d1182547424b5b0d65e4b85a766f0686c4a2b370df02ba6`，41,163,799 bytes）
- [x] 更新清单：`artifacts/v261_release/version.json`、`latest.json`（version=2.6.1，签名与 `.sig` 一致）
- [x] 汇总证据：`artifacts/v261_release_final.json`
- 说明：以上构建均基于干净提交 `041590f`；正式发布时若需严格绑定 tag，可在 tag 上由 CI 重新构建。

## 6. 未在本次范围

- 未执行 2.6.0 → 2.6.1 桌面覆盖升级/卸载的真实安装链路复验（2.6.1 仅版本位与 Python 侧代码变更，
  Tauri 壳/NSIS 模板/updater 配置与 2.6.0 完全一致；如需可按 `docs/release-checklist-v2.6.0.md` 第 6 节复跑）。
- 真实模型（Ollama / DeepSeek）未在本轮重跑；BUG-03 的预设配置落盘与默认 deadline 由单测覆盖，
  BUG-01/02/04/05 由真实 CLI + 假 LLM 服务与本地签名靶场冒烟覆盖。

## 7. 正式发布记录（2026-12-22）

- [x] push `main`（`427cd45..07b857f`）与 annotated tag `v2.6.1`（tag 对象 `abcaf18` → 提交 `07b857f`）
- [x] `Ruoyi-Scan CI`（run `50978346498`）→ `success`（含此前修复的 Windows CI UTF-8 build-info gate）
- [x] `Release`（run `50978346501`）→ `success`：等待 CI 绿灯后构建 wheel/sdist/checksums/nuclei 模板包并上传 GitHub Release，PyPI 发布成功（`https://pypi.org/pypi/ruoyi-scan/2.6.1/json` HTTP 200）
- [x] `Desktop Release`（run `50978346561`）→ `success`：CI 重建引擎/CLI/NSIS 安装包/便携版并上传 Release（CI 安装包 sha256 `52c16404…`，与本机构建 `0e14b89d…` 哈希不同但代码一致）
- [x] Release：`https://github.com/xiabai2008/ruoyi-scan/releases/tag/v2.6.1`（非草稿/非预发布，正文为 `release-notes/v2.6.1.md`，14 个资产）
- [x] 下载资产复验：`checksums-desktop.txt` 9/9 一致、`checksums.txt` 3/3 一致；`latest.json` version=2.6.1、签名与 `.sig` 一致；`version.json` version/tag 正确；wheel 安装后版本 2.6.1；公开 `latest.json` HTTP 200
- [x] 汇总证据：`artifacts/v261_publish_record.json`
