# 插件工厂可行性验证（独立真值 + 真实复核 + 晋升演练）

> 2026-12-30 更新：模板从 1 类扩为 4 类（`authz_scope_check` / `path_traversal_read` / `error_sqli` /
> `template_injection`），新增三类草稿与独立证据；同时修正已入库 CVE-2025-46175 插件的模块/类
> 文档字符串（去 docstring 后 AST 与旧版一致，判定逻辑未变）。用户随后只批准 `cve_2025_14856_cache_ssti`
> 正式入库（受影响范围按 v4.8.2 实测对齐为 `<=4.8.2`、`vuln_type=ssti`，见 §8），文件读取与 SQLi
> 草稿仍保持 `pending`；真实仓库现为 **84 个插件**。
>
> 2026-12-27 更新：用户已批准 CVE-2025-46175 草稿正式入库并确定 CVSS 按实测 `PR:L`；
> 已在真实工作树走完「重新验证（3 轮 + 真实抓包重录）→ review --approve --confirm →
> 注册 plugin_list → 补录离线 CVE 库 → 清单 82→83 → SSOT/文档/验证矩阵/测试 → 全量门禁 → 本地提交」。
> 真实仓库现在为 **83 个插件**，新插件位于 `plugins/ruoyi/cve_2025_46175_authrole_scope.py`，
> 真实草稿 `review.json` 为 `approved`（正式晋升细节见 §3.8）。
> 下文 §0–§3.7 记录晋升前的窄验证/演练阶段（当时真实仓库 `plugins/` 零改动、草稿 pending），
> 仅做本地分支提交（不 push、不合并 main、不打 tag、不发布）。

## 0. 结论（TL;DR）

- **独立真值已落地**：`lab_case.json` 绑定 `plugin_factory/truth_evidence/cve_2025_46175/manifest.json`，
  用 SHA256 锁定 **NVD 公告 + 修复提交补丁 diff + 4.8.0/修复版源码快照 + 真实目标双向响应抓包**；
  `validate` 输出 `lab_consistent`（靶场自洽）与 `real_target_verified`（真实目标已验证）两个独立状态；
  `review` 闸门强制复核独立证据清单与哈希，**缺独立证据、证据被篡改、清单路径穿越均拒绝批准**。
- **真实复核做到 Tier C（真实软件双向验证）**：本机下载官方 RuoYi v4.8.0 源码，使用 JDK 8 +
  独立 MySQL 8 编译运行漏洞版（`127.0.0.1:18102`）；修复版运行官方修复提交 `f935b278` 提交点的
  `SysUserController.java`（`127.0.0.1:18103`，探测角色补授 `system:user:edit` 以建立对照组）。
  漏洞版「直接 HTTP 抓包 + 草稿插件沙箱判定」均 **CONFIRMED**（`/system/user/authRole/1` 渲染出
  `loginName=admin`）；修复版均 **SAFE**（返回 HTTP 200 错误页，含「没有权限访问用户数据！」）。
  复核过程中发现并修正了草稿原先两处想当然的真值：真实表单 id 是 `form-user-add`（不是
  `form-user-authRole`），且 4.8.0 的 `authRole` GET 并没有 `@RequiresPermissions`（仅登录态保护）。
- **晋升链路已在临时副本完整走通**：批准 → 补录离线 CVE 库（CVE-2025-46175）→ 注册 `plugin_list` →
  更新插件清单、SSOT 计数、文档、测试断言与验证矩阵 → 副本内提交 → 全量门禁（含全量 pytest 覆盖率、
  ruff、mypy strict、仓库门禁、AI 契约、桌面端 lint/test/build）全绿。副本路径、提交号与逐步结果见第 3.6 节
  与 `plugin_factory/evidence/15_promotion_rehearsal.json`；演练阶段真实仓库未执行批准动作；
  **2026-12-27 用户批准后已正式晋升（见 §3.8）**。
- **`lib/ai_validate.py` 直写 plugins/ 已收口**：AI 生成插件的默认落盘位置与通过结论全部改为
  `plugin_factory/staging/ai/` 隔离暂存区，任何结论都不再返回/写入 `plugins/`；正式入库必须走
  `plugin_factory` 审核闸门。原有三态验证与降级行为保留，测试同步更新。
- **仍不建议直接投入完整产品**：模板已覆盖 4 类（数据权限越权 / 路径穿越 / 报错 SQLi / 模板表达式注入），
  其他类别（未授权、上传、反序列化等）仍未覆盖；AI 真实模型调用仍未跑；
  沙箱是 AST + 子进程 + audit hook 的工具链级隔离（非 OS 级）；真实复核是本地自建官方实例，不是外部
  真实客户目标；修复版采用提交点整文件（含版本间权限注解），细节见 §3.3 局限。

## 1. 选了哪个漏洞与理由

**CVE-2025-46175（RuoYi ≤ 4.8.0，SysUserController.authRole 缺少 checkUserDataScope）**

- 独立来源真值：
  - NVD：`CVE-2025-46175` 描述为「Ruoyi v4.8.0 Incorrect Access Control，SysUserController.authRole
    方法缺少 checkUserDataScope 权限校验」，CVSS 3.1 7.5 HIGH（NVD 向量标 `PR:N`，实务上该端点仍受
    Shiro 登录态保护，需已认证低权账号，按项目既有 CVE-2025-46174 口径实测为 `PR:L`）；
  - 修复提交：官方提交 `f935b2782f4237cdbcc13bdce76703e82c42f4fe` 的实际补丁 diff 只在 `authRole`
    方法里 `selectUserById` 之前增加一行 `userService.checkUserDataScope(userId);`；
  - 源码复核：v4.8.0 的 `authRole` GET 方法未标注 `@RequiresPermissions`（仅 Shiro authc 登录态），
    方法体里没有 `checkUserDataScope`；
  - 真实响应：见 §3.3。
- 确定性本地复现、不依赖外网：登录低权账号 → `POST /system/user/list` 取可见用户 → 对照可见用户与
  不可见用户（userId=1）的 `GET /system/user/authRole/{userId}`。vuln 返回渲染出目标登录名的表单，
  safe 返回「没有权限访问用户数据」。
- 只读：只发登录 + 列表 + GET 页面请求，不写角色/不改密码、不做破坏性利用。
- 当前 82 个插件未覆盖：已有同族插件覆盖 CVE-2025-46174（resetPwd），没有 authRole。

## 2. 目录与脚本

| 路径 | 作用 |
|---|---|
| `plugin_factory/specs/cve_2025_46175.json` | 结构化漏洞假设 + lab_case 草稿 + 真实页面标记 + 真值证据引用 |
| `plugin_factory/specs/plain_description.txt` | 纯自然语言输入（演示兜底） |
| `plugin_factory/templates.py` | 确定性插件模板 / lab_case 模板 / 兜底骨架（输出已符合 ruff format） |
| `plugin_factory/ai_assist.py` | 可选 AI（仅环境变量启用；不读任何 key 文件；失败降级） |
| `plugin_factory/contract.py` | spec 契约 + `lib.plugin_sdk.check_plugin` + 哈希（CRLF 归一化） |
| `plugin_factory/truth.py` | **独立真值证据校验**：清单/文件哈希/独立来源/真实目标已验证状态判定 |
| `plugin_factory/truth_evidence/cve_2025_46175/` | 独立证据原件与 manifest（NVD/补丁/源码快照/真实双向抓包） |
| `plugin_factory/sandbox.py` / `sandbox_runner.py` | AST 白名单 + 独立子进程 + audit hook |
| `plugin_factory/lab_runner.py` | 运行 lab 并叠加草稿 lab_case 路由（声明式，不执行草稿代码） |
| `plugin_factory/validate.py` | vuln/safe 多次验证 + 真值对照 + 独立证据状态 + 稳定性判断 |
| `plugin_factory/real_verify.py` | **真实目标复核**（仅回环地址）：真实抓包 + 沙箱插件判定，产出 `real_response` 证据 |
| `plugin_factory/review.py` | 审核闸门：拒绝/批准/哈希/稳定性/独立证据强制核对/不可覆盖/路径穿越 |
| `plugin_factory/drafting.py` | 草稿落盘（隔离目录） |
| `plugin_factory/promotion.py` | **晋升演练编排器**：临时副本内完整晋升 + 全量门禁 |
| `scripts/plugin_factory.py` | CLI：draft / validate / truth / real-verify / audit / boundary-probe / review / selftest / rehearse-promotion |
| `plugin_factory/drafts/cve_2025_46175/` | 已验证草稿（已正式入库，见 §3.8） |
| `plugin_factory/drafts/template_fallback_demo/` | AI 不可用兜底草稿（需人工补全） |
| `plugin_factory/evidence/` | 每条命令的实际输出（可复跑） |
| `tests/test_plugin_factory.py` | 自动化测试（草稿/兜底/AI/沙箱/独立证据/闸门） |

## 3. 实际结果

### 3.1 草稿生成（确定性模板 + 契约校验 + AI 降级）

复跑：`python scripts/plugin_factory.py draft --spec plugin_factory/specs/cve_2025_46175.json --force`

- `contract_ok: true`、`ast_ok: true`、`needs_human_completion: []`、`lab_case_incomplete: false`；
- 生成文件：`plugin.py`（PluginBase 子类 + 三态 ScanResult）、`lab_case.json`（含
  `truth_evidence.manifest` 引用与兜底状态说明）、`spec.json`、`draft_report.json`、`review.json(pending)`；
- 模板已按真实页面修正：`FORM_MARKER = 'id="form-user-add"'`，生成产物直接通过
  `ruff check` 与 `ruff format --check`（避免「草稿自洽但入库格式门禁失败」）。

AI 不可用兜底复跑：
`python scripts/plugin_factory.py draft --spec plugin_factory/specs/plain_description.txt --draft-id template_fallback_demo --ai --force`
- `generation.mode = "template_fallback"`、`ai_status = "unavailable"`（未配置 `RUOYI_AI_MODEL`）；
- `needs_human_completion` 非空；`validate template_fallback_demo` 退出码 1，`verdict = inconsistent`，
  兜底草稿不会被自动放行（证据见 `evidence/05_fallback_draft.json`、`06_fallback_validate.txt`）。

### 3.2 独立真值与自动验证（两个状态严格分开）

复跑：`python scripts/plugin_factory.py truth cve_2025_46175` 与 `validate cve_2025_46175 --runs 3`

- 独立证据清单：`plugin_factory/truth_evidence/cve_2025_46175/manifest.json`（所有文件哈希锁定）：
  - `advisory`：NVD API 2.0 原始响应（`nvd_cve_2025_46175.json`）；
  - `fix_diff`：RuoYi 修复提交 `f935b278` 的实际补丁（`ruoyi_fix_f935b278.patch`，仅 1 行插入）；
  - `source_snapshot`：v4.8.0 与修复提交点 `SysUserController.java` 源码快照 +
    `GlobalExceptionHandler_v4.8.0.java`（解释修复版错误页形态）；
  - `real_response`：真实目标双向响应抓包（`real_target_verification.json`，见 §3.3）。
- 状态分离（`validation.json` / `review.json` / `status` 均可见）：
  - `lab_consistent: true`（靶场自洽，3 轮重复验证一致：vuln=CONFIRMED、safe=SAFE、无沙箱拦截）；
  - `real_target_verified: true`（存在真实响应双向证据且 `verified=true`）；
  - `truth_verification.verification_level = real_target_verified`；
  - 若只有公告/补丁而无真实抓包：`real_target_verified=false`、`verification_level=independent_evidence_only`
    （仍可记录靶场自洽，但不能声称「真实目标已验证」）；
  - 若没有任何独立来源证据：`independent_evidence.ok=false`，`review_blockers` 非空，审核拒绝批准。
- 3 轮逐轮结果与上一轮一致：每轮独立靶场子进程 + 独立沙箱子进程，vuln CONFIRMED / safe SAFE。
- **注意**：真实复核发现原草稿表单标记错误，已按真实页面修正为 `form-user-add` 并重跑验证；
  这也是「靶场自洽 ≠ 真实目标已验证」的实证。

### 3.3 真实复核（Tier C：真实 RuoYi 4.8.0 双向验证）

复跑命令（仅 127.0.0.1；本机需 JDK 8 + MySQL 8，证据在 `truth_evidence/.../real_target_verification.json`）：

```bash
python scripts/plugin_factory.py real-verify cve_2025_46175   --vulnerable-target http://127.0.0.1:18102/ --fixed-target http://127.0.0.1:18103/
```

| 项 | 漏洞版 | 修复版 |
|---|---|---|
| 目标 | `http://127.0.0.1:18102/` | `http://127.0.0.1:18103/` |
| 构建 | 官方 tag `v4.8.0` 源码，JDK 8 + 独立 MySQL 8（库 `ry_matrix_480`） | v4.8.0 源码 + 官方修复提交 `f935b278` 提交点 `SysUserController.java` |
| 登录账号 | 探测专用低权账号 `scanner_low`（数据范围仅部门 105） | 同左，另补授 `system:user:edit` 以建立对照组 |
| `/system/user/authRole/1` 真实响应 | HTTP 200 HTML，`id="form-user-add"`，`loginName="admin"` | HTTP 200 错误页，含「没有权限访问用户数据！」；对照组 userId=2 正常渲染 `loginName="ry"` |
| 直接 HTTP 抓包结论 | **CONFIRMED** | **SAFE** |
| 草稿插件沙箱判定 | **CONFIRMED** | **SAFE** |
| 证据 | `real_target_verification.json`（`verified: true`，body 摘要与哈希，不含 Cookie/口令） | 同左 |

复核带来的三处修正/发现：
1. 真实页面表单 id 是 `form-user-add`；原草稿假设 `form-user-authRole` 会在真实目标上漏报（UNKNOWN）；
2. v4.8.0 的 `authRole` GET 没有 `@RequiresPermissions`（原描述写「持有 system:user:authRole 权限」
   不准确），真实条件是「任意已登录低权账号」；
3. 修复提交点的整文件相对 v4.8.0 还包含版本间加入的 `@RequiresPermissions` 注解；若只把补丁单行
   `checkUserDataScope` 打到 4.8.0，官方 `DataScopeAspect` 会因 `PermissionContextHolder` 为空
   把非超管全部拒绝（插件保守判 UNKNOWN 而非 SAFE）。因此修复版采用官方修复提交点文件，并给探测
   角色补授 `system:user:edit` 以验证「对照组可用 + 越权目标被拒」。

诚实局限：
- 仅在本地回环地址自建官方实例上验证，不是外部真实客户/公网目标；
- 使用本地独立测试库与专用低权账号，登录链使用项目自带验证码 OCR；
- 抓包只保留状态码、关键标记、响应摘要与 body 哈希，不保存完整会话 Cookie 与账号口令；
- 修复版变体（提交点整文件 vs 单行补丁）行为差异已如实记录，未把「单行补丁版」冒充成完整修复版。

### 3.4 人工审核闸门（独立证据强制核对）

- 隔离加载审计：`python scripts/plugin_factory.py audit`（`evidence/03_audit.json`）
  - `plugin_count_runtime: 82`（未变），2 个草稿 `under_plugins_dir: false`、
    `present_in_scanner_runtime: false`，`drafts_loaded_by_scanner: false`；
  - `python main.py --plugin-list` 中检索 `authRole|CVE-2025-46175`：`contains_draft=False`。
- 批准前置条件（代码强制，`review.py`）：
  - 显式 `--confirm`、非空 `--reviewer/--reason`、`validation` 为 `consistent`、≥3 轮稳定、
    `truth_consistent`、plugin/lab_case/spec 哈希未变、AST/契约通过、无待人工补全项；
  - **独立真值证据**：验证记录里必须有 `truth_verification.independent_evidence.ok=true`，且审核时
    重新校验 manifest 文件哈希与条目一致；缺独立证据、清单被篡改、路径穿越、manifest 不一致均拒绝；
  - 批准记录明确写出 `lab_consistent`、`real_target_verified`、`verification_level`、证据来源清单。
- **探针是否依赖靶场布置**（`plugin_factory/lab_dependency.py`，2026-12-31 补齐）：
  - 口径：探针端点**只由本草稿的 lab_case 建模**（框架签名靶场 `lab/<框架>.py` 未建模该端点）
    **且**该草稿没有真实目标双向验证证据 → 判定「探针依赖靶场布置」；
    端点属于框架公开端点、或已有真实目标双向抓包、或端点无法静态识别 → 不判定（宁可漏标，不误伤）；
  - 命中时：`validate` 把它写进 `truth_verification.review_blockers`，
    `review approve` **直接拒绝**并给出可读提示（「探针依赖靶场布置……需补真实目标双向抓包证据」）；
  - 单独复跑：`python scripts/plugin_factory.py lab-dependency <draft_id>`（命中时退出码 1）。
- 拒绝路径实测（`evidence/07_review_refusal_without_confirm.txt`、`08_selftest.json`）：
  - 不带 `--confirm`：`exit=1`，`[REFUSED] 审核闸门拒绝: 缺少 --confirm 显式确认，拒绝入库`；
  - `draft_id="../escape"`：`非法 draft_id（拒绝路径穿越/空值）`；
  - 验证后篡改 `plugin.py`：`草稿内容在验证后被修改（plugin_sha256 不匹配），拒绝批准`；
  - 去掉 `lab_case.truth_evidence` 的草稿：靶场验证仍可 `consistent`（lab_consistent=true），但
    `real_target_verified=false`、`independent_evidence.ok=false`，审核拒绝并提示「缺少独立真值证据」；
  - 重复轮数不足、目标已存在、已 reject 再 approve、证据哈希不匹配均拒绝（测试覆盖）。
- 隔离入库与真实状态：`selftest` 在临时 `dest_root` 演练批准成功（目标
  `plugins/ruoyi/cve_2025_46175_authrole_scope.py`，`repo_plugins_untouched: true`）；
  演练阶段真实仓库中草稿 `review.json` 为 `pending`（`evidence/12_status.json`）；
  2026-12-27 正式晋升后已为 `approved`（见 §3.8）。

### 3.5 执行边界（实际做到的限制 + 诚实缺口）

（沿用上一轮实现：AST 白名单 + 独立子进程 `python -I -B` + Python audit hook + 只允许
`127.0.0.1:<lab_port>` 网络；越界探针 6 类尝试全部 `blocked: true`，见 `evidence/04_boundary_probe.json`；
不是内核级沙箱，Windows 无内存上限，只读允许范围含标准库/依赖库/仓库受控代码目录。）

### 3.6 晋升演练（临时副本内完整走通，真实仓库 plugins/ 不变）

演练器：`python scripts/plugin_factory.py rehearse-promotion`（证据：
`plugin_factory/evidence/15_promotion_rehearsal.json`；副本路径、逐步结果与全量门禁结果写在同一 JSON）。
演练只操作当前工作树的临时副本（位于 `.gitignore` 忽略的 `lab/version_matrix/out/promotion_rehearsal_*`）；
演练阶段真实仓库没有批准草稿、没有改 `plugins/`、真实草稿 `review.json` 仍为 `pending`（正式晋升另见 §3.8）。

步骤与结果（以副本内实际输出为准）：

最终运行副本：`lab/version_matrix/out/promotion_rehearsal_20261226_235043`（gitignored），
副本内基线提交 `df0639f` → 晋升提交 `4fe1b33`；`result.ok=true`、`all_gates_green=true`、
`failed_gates=[]`、31 项门禁全部 exit=0、真实仓库校验 `real_plugins_unchanged=true`、
`real_draft_review_status=pending`。

| 步骤 | 做了什么 | 结果 |
|---|---|---|
| 1 复制与基线 | 复制工作树（排除 `.git`/虚拟环境/构建产物/敏感文件名）并 `git init` 基线提交 | ok，基线 `df0639f` |
| 2 审核批准 | 副本内走 `review --approve --confirm`，校验独立证据/真实复核/哈希/3 轮稳定 | exit=0，`status=approved`，目标 `plugins/ruoyi/cve_2025_46175_authrole_scope.py`；`lab_consistent=true`、`real_target_verified=true`、`verification_level=real_target_verified`，证据 manifest 哈希与工作树一致 |
| 3 注册 plugin_list | 副本 `plugins/ruoyi/__init__.py` 登记 `Cve202546175AuthRoleScopePlugin` | ok（import + plugin_list 各 1 行） |
| 4 补录离线 CVE 库 | 副本 `data/component_cve_map.json` 加入 CVE-2025-46175，执行 `build_offline_cve.py --merge` | exit=0，离线库条目 `{id: CVE-2025-46175, component: ruoyi, cvss: 7.5, severity: HIGH, published: 2025-11-26, source: NVD}` |
| 5 更新插件清单 | 副本执行 `export_plugin_list.py` | exit=0，清单变成「共 83 个插件」并含 CVE-2025-46175 索引 |
| 6 更新 SSOT/文档/矩阵/测试 | 计数与分项、验收基线登记、测试断言、晋升测试、`verification_matrix.py` L3 映射与文档生成 | ok（矩阵新增 L3 行；需同步的旧数量断言/基线已一并更新） |
| 7 副本提交 | 副本内本地提交晋升改动 | ok，晋升提交 `4fe1b33` |
| 8 全量门禁 | ruff check/format、mypy strict、17 项仓库静态门禁与 AI 契约/评测、全量 pytest+覆盖率棘轮、回归、桌面端 lint/test/build | 31 项全部 exit=0（含全量 pytest exit=0、6 项覆盖率棘轮、桌面端三件套） |

> 说明：演练首次运行暴露了 3 个真实晋升缺口并已修复：①模板生成的插件不符合 `ruff format --check`
> （已修正模板引号/空行/折行）；②新增插件未登记 `data/acceptance_baseline.json`（已加晋升步骤登记到
> `allowed_confirmed`）；③插件工厂两个测试断言耦合「插件尚未入库/离线库尚无该 CVE」状态（已改成
> 与晋升状态无关的断言）。最终运行全绿。

### 3.7 `lib/ai_validate.py` 直写 plugins/ 收口

- 收口前：`decide_install_path(pass)` 直接返回 `plugins/<category>/<file>.py`，
  `validate_generated_source` 直接写入该路径，`--ai` 默认也直接写入 `plugins/<category>/`——等于绕过审核闸门。
- 收口后：
  - `decide_install_path` 对 pass/unverified 只返回 `plugin_factory/staging/ai/<category>/` 与
    `plugin_factory/staging/ai/_quarantine/`（永不返回 `plugins/` 路径，并做路径包含校验）；
  - `validate_generated_source` 只写隔离暂存区，返回 `requires_review=true`、
    `review_gate="plugin_factory.review"`、`direct_plugins_install_blocked=true`；
  - `ai_generator._write_source` 默认目录改为 `staging_output_dir(category)`，`--ai` 生成即进入暂存区；
    `--ai-validate` 通过后仍留在暂存区并提示必须人工复核 + 走审核闸门；unverified 进 `_quarantine`；
    fail 删除；
  - `.gitignore` 忽略 `plugin_factory/staging/`；
  - 保留原有三态验证、分类白名单（`known_categories`）、降级行为与 CLI 参数，不破坏既有功能；
  - 测试：`tests/test_ai_g3.py` 的落盘纪律断言改为只允许暂存区；新增
    `validate_generated_source` 不写 plugins/ 与 `_write_source` 默认暂存区的回归测试。

### 3.8 正式晋升（真实仓库，2026-12-27）

用户决定：批准 CVE-2025-46175 草稿正式入库；插件元数据 CVSS 向量按实测标 `PR:L`
（`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`，与同族 CVE-2025-46174 一致），
NVD 官方向量 `PR:N` 保留在 `truth_evidence` 清单并注明差异。

真实仓库执行结果：

| 步骤 | 结果 |
|---|---|
| 1 修改元数据 + 重生成草稿 | spec `cvss_vector` 改为 `PR:L`；`draft --force` 生成最终插件 `plugin_sha256=6b92f210…17f2`（模板输出通过 ruff format） |
| 2 真实抓包重录 | 重起本机真实 RuoYi 4.8.0 漏洞版/修复版（仅 127.0.0.1），`real-verify` 重新抓包；`verified=true`，漏洞版均 CONFIRMED、修复版均 SAFE，证据 `plugin_sha256` 与最终插件一致 |
| 3 刷新清单哈希 + 3 轮 validate | manifest 各证据文件哈希刷新；validate 3 轮 `verdict=consistent`、`stable=true`、`lab_consistent=true`、`real_target_verified=true`、`verification_level=real_target_verified`；`plugin_sha256` 与 manifest 哈希自洽 |
| 4 审核批准 | `review cve_2025_46175 --approve --reviewer user-approved --confirm` exit=0，`status=approved`；插件写入 `plugins/ruoyi/cve_2025_46175_authrole_scope.py`；真实草稿 `review.json` 最终为 `approved` |
| 5 注册 plugin_list | `plugins/ruoyi/__init__.py` 增加 import 与 plugin_list 登记；`main.py --plugin-list` 显示「已加载插件列表（83 个）」并含新插件/CVE-2025-46175 |
| 6 补录离线 CVE 库 | `component_cve_map.json` 加入 CVE-2025-46175；`build_offline_cve.py --merge` exit=0；离线库条目含 `cvss=7.5 / HIGH` |
| 7 导出插件清单 | `export_plugin_list.py` 生成「共 83 个插件，27 个 CVE」 |
| 8 SSOT/文档/测试/矩阵 | 计数 82→83 与分项同步；验收基线登记到 `allowed_confirmed`；测试数量断言更新；新增 `tests/test_cve_2025_46175_plugin.py`；验证矩阵加 L3 映射并重新生成文档 |
| 9 门禁与本地提交 | 所有静态/AI/仓库门禁、全量 pytest 与 6 项覆盖率棘轮、桌面端 lint/test/build 通过；本地提交（不 push / 不合并 / 无 tag） |

## 4. 哪些成立 / 哪些不成立 / 卡点

**成立**：
- 独立真值证据清单（NVD + 补丁 diff + 源码快照 + 真实双向抓包）哈希锁定，审核闸门强制核对，
  缺独立证据不可批准；「靶场自洽」与「真实目标已验证」在 validate/review/status 中明确分开；
- 真实 RuoYi 4.8.0 双向验证：漏洞版直接抓包与草稿插件均 CONFIRMED，修复版均 SAFE；
- 晋升演练在临时副本完整跑通（批准 → 补录离线 CVE → 注册 plugin_list → 更新清单/SSOT/文档/矩阵 →
  全量门禁全绿）；2026-12-27 用户批准后已在真实仓库正式晋升（83 插件、草稿 approved，见 §3.8）；
- `lib/ai_validate.py` / `lib/ai_generator.py` 不再直接写 `plugins/`，改为隔离暂存区 + 审核闸门；
- 模板产物格式符合 ruff format；既有 82 插件与默认行为未被破坏。

**不成立 / 尚未验证（卡点）**：
1. **模板覆盖有限**：已覆盖 4 类（`authz_scope_check` / `path_traversal_read` / `error_sqli` /
   `template_injection`），未授权、文件上传、反序列化等类别仍需各自模板与独立真值；三类新草稿中仅缓存 SSTI 已按用户批准入库，文件读取与 SQLi 仍在审核闸门前（pending）。
2. **AI 真实调用未跑**：仍只有「未配置降级」与 mock 结构化输出证据。
3. **沙箱非 OS 级强隔离**：Windows 无内存限制；只读允许范围偏宽（受控代码目录）；不保证原生级绕过。
4. **审核闸门是工具链级**：有仓库写权限的人仍可手工复制文件或伪造证据，但清单哈希/路径/状态检查已
   把绕过门槛抬高；正式产品化仍需仓库分支保护/签名/CI 强制。
5. **真实复核范围**：本地自建官方实例 + 测试账号，不是外部真实客户目标；修复版使用提交点文件并补授
   `system:user:edit`（细节与单行补丁差异见 §3.3）。
6. **离线 CVE 库与真实晋升只在副本演练**：真实仓库的离线库、plugin_list、文档矩阵尚未改动，
   等用户审核批准真实草稿后再按演练步骤落地。

## 5. 判断：是否值得继续做完整插件工厂

**建议继续，但按窄步骤扩展，不直接做完整产品。**

推荐顺序：
1. 先让用户人工审核真实草稿（证据已齐：独立真值 + 真实 RuoYi 4.8.0 双向复核），决定是否按副本演练
   结果正式入库；正式入库时复用 `rehearse-promotion` 的步骤清单；
2. 扩 2–3 个不同类别模板（只读未授权、报错 SQLi、文件读取），每个都配独立真值证据与真实版本复核；
3. 补一次 AI 真实模型调用评测（只做结构化槽位，仍不信任 AI 决定真值/模板）；
4. 正式化前考虑把审核闸门接入 CI/分支保护，并继续收窄沙箱权限（OS 级隔离可选）。

## 6. 复跑命令清单

```bash
python scripts/plugin_factory.py draft --spec plugin_factory/specs/cve_2025_46175.json --force
python scripts/plugin_factory.py truth cve_2025_46175
python scripts/plugin_factory.py validate cve_2025_46175 --runs 3
python scripts/plugin_factory.py audit
python scripts/plugin_factory.py boundary-probe
python scripts/plugin_factory.py draft --spec plugin_factory/specs/plain_description.txt --draft-id template_fallback_demo --ai --force
python scripts/plugin_factory.py validate template_fallback_demo --runs 1   # 预期 exit 1 (inconsistent)
python scripts/plugin_factory.py review cve_2025_46175 --approve --reviewer reviewer-a --reason "lab consistent"  # 预期拒绝：缺 --confirm
python scripts/plugin_factory.py selftest
python scripts/plugin_factory.py rehearse-promotion --draft-id cve_2025_14856_cache_ssti   # 临时副本完整晋升 + 全量门禁（真实仓库不变）
python -m pytest tests/test_plugin_factory.py tests/test_ai_g3.py tests/test_ai_generator.py -q
```

真实复核需要本机 JDK 8 + MySQL 8（或使用 `lab/version_matrix/run_matrix.py` 启动独立 MySQL），
命令见 §3.3；所有扫描/复核目标仅使用 `127.0.0.1`。

证据目录：`plugin_factory/evidence/`（01–18，其中 13 独立真值、15 晋升演练、16 AI 收口、17 工作树门禁、18 正式晋升）；
独立证据原件在 `plugin_factory/truth_evidence/cve_2025_46175/`。
注意：不要对 `plugin_factory/drafts/` 跑 `ruff format`（草稿是待审核产物，格式化会改变验证哈希；
如误改需重新 validate；模板已保证生成的插件本身符合格式门禁）。

## 7. 多模板扩展与文案修正（2026-12-30）

### 7.1 三类新模板与独立证据（SSTI 已入库，文件读取与 SQLi 保持 pending）

| 草稿 / 模板 | 漏洞点 / CVE | 独立真值证据（manifest 哈希锁定） | 真实复核（仅 127.0.0.1） | 3 轮 validate |
|---|---|---|---|---|
| `cnvd_2021_01931_file_read` / `path_traversal_read` | RuoYi < v4.5.1 `GET /common/download/resource` 的 `resource` 参数路径穿越读取任意文件（CNVD-2021-01931）；修复 v4.5.1 `FileUtils.checkAllowDownload` 拦截 `..` + 扩展名白名单 | 公开复现资料 + 官方修复提交 `18f6366f2e` diff + v4.5.0/v4.5.1 `CommonController`/`FileUtils` 源码快照 + 真实双向响应抓包 | 漏洞版 v4.5.0（18120）：读到约定标记，直接抓包与插件均 CONFIRMED；修复版 v4.5.1（18121）：空响应，均 SAFE | 3 轮 `consistent`/`stable`，vuln CONFIRMED、safe SAFE 零误报 |
| `ruoyi_role_datascope_sqli` / `error_sqli` | RuoYi < v4.6.2 只读接口 `POST /system/role/list` 的 `params[dataScope]` 报错注入；无专属 CVE，官方修复提交 `e1cab589f2` 自 v4.6.2 起在 `DataScopeAspect.doBefore` 生效 `clearDataScope`（同提交另一处 `ancestors` 拼接对应 CVE-2023-49371）；实测边界 v4.6.0/v4.6.1 仍受影响、v4.6.2 起修复 | 官方修复提交 `e1cab589f2` diff + v4.6.0/v4.8.0 `DataScopeAspect` 源码快照 + 真实双向响应抓包 | 漏洞版 v4.6.0（18122）：注入响应含 `XPATH syntax error: '~ry_factory_460~'`，基线为正常列表，抓包与插件均 CONFIRMED；修复版 v4.8.0（18102）：注入与基线均返回正常列表 JSON，均 SAFE | 3 轮 `consistent`/`stable`，vuln CONFIRMED、safe SAFE 零误报 |
| `cve_2025_14856_cache_ssti` / `template_injection`（已入库） | RuoYi <= v4.8.2 `POST /monitor/cache/getNames` 将可控 `fragment` 拼入 Thymeleaf 视图名（CVE-2025-14856）；NVD 原文 up to 4.8.1，本机 v4.8.2 实测仍复现故按实测写 `<=4.8.2`（删除无证据下限 `>=3.0`）；修复提交 `31928998d2`（随 v4.8.3 发布）改为硬编码 fragment 常量 | NVD CVE-2025-14856 公告 + 官方修复提交 `31928998d2` diff + v4.8.0/v4.8.3 `CacheController` 源码快照 + 真实 v4.8.2/v4.8.3 双向响应抓包 | 漏洞版官方 v4.8.2（18124）：`__${7*7}__` 触发 HTTP 500，基线/普通无效 fragment 不触发，抓包与插件均 CONFIRMED；修复版官方 v4.8.3（18125）：表达式 fragment 响应与基线完全一致，均 SAFE | 3 轮 `consistent`/`stable`，vuln CONFIRMED、safe SAFE 零误报 |

局限：SSTI 探针只用无害算术表达式，证明的是用户输入进入视图名解析（v4.8.x 的 Thymeleaf 防护抛
`TemplateProcessingException` / HTTP 500），不等同于已证明 RCE（`vuln_type` 由 `rce` 改为 `ssti`，描述中
引用 NVD code injection 时明确标注本地未验证 RCE）；SQLi 类别无专属 CVE，以官方修复提交为独立来源；
三类真实复核均为本地自建的官方版本实例（JDK8/JDK17 + 独立 MySQL，回环地址），不是外部客户目标。

### 7.2 已入库 CVE-2025-46175 文案修正（判定逻辑未变）

- 之前由草稿直接入库的插件模块/类文档字符串仍写「plugin_factory 模板草稿（未审核，不进入 plugins/）」，与已入库事实不符；
- 现在 `spec.lifecycle="admitted"`，模板 `_status_strings` 按生命周期输出「已审核入库插件（plugins/ruoyi/）」/「检测插件（已审核入库）」；
  草稿生命周期仍输出「plugin_factory 模板草稿（未审核，不进入 plugins/）」/「plugin_factory 草稿」；
- 审核闸门新增 `--allow-replace`：仅当目标已存在且去掉 Module/Class/Function docstring 后 AST 完全一致才允许替换，
  否则拒绝；批准记录写入 `docstring_only_replacement: true`。本次替换 `git diff` 仅模块与类两处 docstring；
- 修正后重跑真实 RuoYi 4.8.0 双向抓包（漏洞版 18102 CONFIRMED / 修复版 18103 SAFE）、更新证据清单哈希与 3 轮 validate
  （`consistent`/`stable`/`real_target_verified=true`），再经 `review --approve --allow-replace --confirm` 重新批准，
  审核 reason 写明「文案修正、判定逻辑未变」。真实插件数仍为 83。

### 7.3 新模板晋升演练（仓库副本，真实仓库不变）

演练对象：待审核的新模板草稿 `cve_2025_14856_cache_ssti`（`template_injection`）。
演练器：`python scripts/plugin_factory.py rehearse-promotion --draft-id cve_2025_14856_cache_ssti`；
副本位于 gitignored `lab/version_matrix/out/promotion_rehearsal_20261230_130431`，
证据：`plugin_factory/evidence/19_multi_template_promotion_rehearsal.json`。

- 结果：`ok=true`、`all_gates_green=true`、`failed_gates=[]`；8 个步骤全部 ok、31 项门禁全部 exit=0；
  副本基线提交 `f12e189` → 晋升提交 `3f256f4`；
- 审核闸门在副本中批准 `cve_2025_14856_cache_ssti`，目标 `plugins/ruoyi/cve_2025_14856_cache_ssti.py`，
  `lab_consistent=true`、`real_target_verified=true`、`verification_level=real_target_verified`；
- 离线库补录 `CVE-2025-14856`（`published=2025-12-18`、`source=NVD`、`cvss=2.1` LOW，对应 NVD CVSS 4.0 baseScore），
  `component_cve_map.json` + `build_offline_cve.py --merge` 与 `export_plugin_list.py`（84 个插件，28 个 CVE）通过；
  副本内插件计数 83→84、ruoyi 26→27，测试数量断言、验收基线、验证矩阵与晋升测试同步更新；
- 真实仓库核对：`real_plugins_unchanged=true`（真实 plugins/ 无新增插件）、真实草稿 `review.json` 仍为 `pending`。

> 演练第一次运行只暴露了晋升生成测试文件的引号风格未过 `ruff format --check`（已改为双引号生成），
> 其余 30 项门禁与全部晋升步骤一次通过；第二次完整运行全绿。

### 7.4 ruff 覆盖 `plugin_factory/` 的配置说明

- `.github/workflows/ci.yml`：ruff check 与 ruff format --check 目标列表加入 `plugin_factory/`（原先只覆盖 common/core/lib/api/plugins/chains/cli/tests/scripts/main.py），
  让插件工厂代码与仓库其它代码受同一 lint/format 门禁约束；本地门禁与晋升演练 `lint_targets` 同步加入 `plugin_factory/`。
- `pyproject.toml`：新增 `[tool.ruff] extend-exclude` 排除 `plugin_factory/drafts`、`truth_evidence`、`evidence`、`staging`。
  原因：草稿是待审核产物（格式化会改变验证哈希，README 已明确禁止直接格式化）、证据目录含原始公开资料/抓包快照，均非分发代码；
  排除后 `plugin_factory/` 的现行代码仍被完整纳入 lint/format。

### 7.5 本轮门禁与本地提交

- 真实工作树门禁：ruff check/format（含 `plugin_factory/`）、mypy common/core strict + `run_mypy_strict.py`、
  仓库静态门禁脚本、AI 契约/评测 mock、全量 pytest + 6 项覆盖率棘轮、回归脚本、桌面端 lint/test/build，
  结果见 `plugin_factory/evidence/20_worktree_gates_20261230.json`。
- 改动仅在分支 `feat/auto-20261226-bdb2d595` 本地提交，不 push、不合并 main、不打 tag、不发布。

## 8. 后续：SSTI 正式入库与 `sql_inject_role` 核对（2026-12-30）

### 8.1 受影响版本范围对齐（`cve_2025_14856_cache_ssti`）

- NVD 原文为「RuoYi up to 4.8.1」，原 spec 写 `>=3.0,<=4.8.2`：下限 3.0 无实测证据，4.8.2 未实测；
- 本机下载官方标签 `v4.8.2` 源码（JDK8 + 独立 MySQL，库 `ry_factory_482`，实例 `127.0.0.1:18124`）实测：
  `POST /monitor/cache/getNames` 的表达式 `__${7*7}__` 仍触发 HTTP 500，基线 fragment 200、普通无效 fragment 200，
  注入仍可复现（`direct_status=CONFIRMED`）；
- 官方标签 `v4.8.3`（含修复提交 `31928998d2`，JDK17 + 独立 MySQL，实例 `127.0.0.1:18125`）实测：
  表达式 fragment 响应与基线完全一致（同一 body 哈希），`SAFE`；
- 结论：`affected_versions` 改为 `<=4.8.2`（按 v4.8.2 实测扩展 NVD 的 up to 4.8.1 一版；删除无证据的 `>=3.0`），
  `vuln_type` 由 `rce` 改为 `ssti`，`description` 引用 NVD「code injection」但明确本地证据只到视图名表达式解析、未验证 RCE；
  `fix` / `fix_detail` 同步写明修复提交随 v4.8.3 发布；真实抓包已替换为 v4.8.2 vs v4.8.3 并更新 manifest 哈希。

### 8.2 SSTI 正式晋升结果

- 重生成草稿（`lifecycle="admitted"`）→ 真实 v4.8.2/v4.8.3 双向复核 `verified=true` → 3 轮 validate
  `consistent`/`stable`/`real_target_verified=true` → `review --approve --reviewer user-approved --confirm
  --allow-replace`（`review.json` 为 `approved`，reason 写明用户批准入库与版本范围依据）；
- 注册 `plugin_list`、补录离线 CVE 库（`CVE-2025-14856`，`cvss=2.1` LOW）、`export_plugin_list.py` 输出
  「84 个插件，28 个 CVE」、SSOT 83→84（ruoyi 26→27）、测试数量/验收基线/验证矩阵同步更新；
- 文件读取与 SQLi 草稿未批准，保持 `pending`。

### 8.3 `sql_inject_role.py` 核对与修正

- 真实实例复核（官方标签源码自编译，admin 会话，`POST /system/role/list` 的 `params[dataScope]`）：
  v4.6.0（18122）`CONFIRMED`；v4.6.1（18126）`CONFIRMED`；v4.6.2（18127）`SAFE`；v4.7.8（18128）`SAFE`；
  v4.8.0（18102）`SAFE`；v4.8.3（18125）`SAFE`（注入响应与基线一致，无 XPATH 报错差分）；
- 旧记录对照：`lab/REAL-RUOYI.md`（2026-07-17）曾记录官方 4.7.8 role/dept 注入 CONFIRMED、响应
  `XPATH syntax error: '~ry~'`；本轮按旧载荷原样在官方 4.7.8 上以 admin 会话、未认证请求、旧硬编码
  JSESSIONID Cookie 三种条件复测均未复现（正常列表 JSON / 重定向登录页）。旧记录来源**无法确定**：
  行为级仿真靶场假设已排除（`lab/realistic/server.py` 与 `lab/SCENARIO-AUDIT.md` 于 2026-10-27 提交
  `bad7a20` 才入库，晚于 2026-07-17 旧记录（`620fa05`/`e8ae309`）；旧记录响应含 MyBatis jar 路径堆栈行
  与 1213 字节形态，仿真靶场不会输出 jar 路径行，仅 `XPATH syntax error: '~ry~'` 字面子串一致）；`lab/VULN-REINTRODUCE.md`
  记载的「在真实 4.7.8 环境回退 mapper 制造注入」与旧记录堆栈形态相符，但未经证实，只能作为候选；
  当时旧插件（提交 11f154f）判定规则为 `'运行时异常' in text or 'database()' in text`。原始记录保留并在
  `lab/REAL-RUOYI.md` 末尾追加对照说明；
- 源码边界：`SysRoleServiceImpl.selectRoleList` 带有 `@DataScope`，`DataScopeAspect.doBefore` 自 v4.6.2 起
  调用 `clearDataScope` 清空外部 `params[dataScope]`；v4.6.0/v4.6.1 无此调用，v4.6.2+ 有；修复边界 v4.6.2；
- 修改：`affected_versions` 定为 `>=3.0,<4.6.2`（覆盖仍受影响的 4.6.0/4.6.1，不跳过 4.7.x 已修复版本）；
  修正模块 docstring/升级建议（4.6.2+）/注释；判定逻辑未改；测试更新 `test_version_matrix.py`（含新增版本
  适用性回归）与 `test_ruoyi_versions.py` 的 4.7.8/4.8.3 计数断言；
- 后续已统一口径（2026-12-30 追加）：`sql_inject_dept.py` 在真实 4.6.0/4.6.1/4.6.2/4.7.8/4.8.0/4.8.3 实测
  为 4.6.0/4.6.1 CONFIRMED、4.6.2 起 SAFE，`affected_versions` 收窄为 `>=3.0,<4.6.2`；`chains/ruoyi_sql_to_rce.py`
  的 GET `dataScope` 形态在 4.6.0/4.6.1 只返回「不支持' GET'请求」而判 SAFE，已改为 POST `params[dataScope]`
  并实测 4.6.0/4.6.1 CONFIRMED、4.6.2 起 SAFE，链范围同步为 `>=4.0,<4.6.2`；文档口径同步见
  `docs/version-matrix.md`、`contrib/awesome-poc/`、`lab/version_matrix/ANALYSIS.md`；完整证据：
  `plugin_factory/evidence/21_sql_inject_role_real_check.json` 与 `plugin_factory/evidence/23_sql_inject_dept_real_check.json`。

### 8.4 本轮门禁

- 真实工作树全量门禁（ruff 含 `plugin_factory/`、mypy strict、仓库门禁脚本、全量 pytest+覆盖率棘轮、回归、AI 契约/评测 mock、
  桌面端 lint/test/build）结果见 `plugin_factory/evidence/22_worktree_gates_20261230.json`；真实复核使用的 Java 与独立 MySQL 已停止。
