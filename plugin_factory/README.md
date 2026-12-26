# 插件工厂可行性验证（最小闭环）

> 本轮目的：拿一个真实漏洞验证「草稿生成 → 自动验证 → 人工审核闸门 → 执行边界」是否成立，
> 不是做完整产品。所有产物在隔离目录 `plugin_factory/`，不改现有 82 个插件、不改 main、
> 只做本地分支提交（不 push、不打 tag、不发布）。

## 0. 结论（TL;DR）

- **最小闭环成立**：CVE-2025-46175 走通模板草稿 → 隔离验证 → 拒绝/隔离入库演练，
  3 轮重复验证稳定（vuln = CONFIRMED、safe = SAFE，无沙箱拦截事件），
  现有门禁全绿（插件数 82、清单、新鲜度、能力矩阵等均未变）。
- **但「方向可行」有条件**：本轮 lab_case 真值来自公开咨询 + 同族插件模式，**尚未在真实
  RuoYi 4.8.0 二进制上复核**；自动验证的「一致」只证明草稿插件符合这份草稿真值，
  不能等同于「真实目标可复现」。人工审核必须复核真值来源，否则最大的坑仍在。
- **不建议立刻做完整产品**；建议先补「真值独立确认 + 真实版复核 + 离线 CVE 收录 +
  多模板/晋升流程」，再决定是否扩成正式功能。

## 1. 选了哪个漏洞与理由

**CVE-2025-46175（RuoYi ≤ 4.8.0，SysUserController.authRole 缺少 checkUserDataScope）**

- 真实公开漏洞：NVD 描述为「RuoYi v4.8.0 Incorrect Access Control，authRole 方法缺少
  checkUserDataScope 权限校验」，修复提交 `f935b2782f4237cdbcc13bdce76703e82c42f4fe`。
- 确定性本地复现、不依赖外网：登录低权账号 → `POST /system/user/list` 取可见用户 →
  对照可见用户与不可见用户（userId=1）的 `GET /system/user/authRole/{userId}`。
  vuln 返回渲染出目标登录名的表单，safe 返回「没有权限访问用户数据」。
- 只读：只发登录 + 列表 + GET 页面请求，不写角色/不改密码、不做破坏性利用。
- **当前 82 个插件未覆盖**：已有插件覆盖同族 CVE-2025-46174（resetPwd），
  没有 CVE-2025-46175/authRole。
- 本地靶场可承载：复用仓库 lab 的登录链路与低权账号 `scanner_low`，新增声明式
  lab_case 路由即可，不改 `lab/server.py`。

未选其它候选的原因：
- CVE-2026-134925（role view 反射 XSS）：公开细节不足（端点/参数未披露完整），容易编造；
- CVE-2023-49371（`/system/dept/edit` SQLi）：命中写接口，容易产生副作用且与已有 SQLi 插件重叠；
- CVE-2024-57436（系统监控 sessionId）：NVD CVSS 3.1 PR:H 与 GHSA 4.0 PR:N 公开口径冲突，
  匿名探测在真实目标上可能恒 SAFE。

## 2. 目录与脚本

| 路径 | 作用 |
|---|---|
| `plugin_factory/specs/cve_2025_46175.json` | 结构化漏洞假设 + lab_case 草稿 + 真值来源 |
| `plugin_factory/specs/plain_description.txt` | 纯自然语言输入（演示兜底） |
| `plugin_factory/templates.py` | 确定性插件模板 / lab_case 模板 / 兜底骨架 |
| `plugin_factory/ai_assist.py` | 可选 AI（仅环境变量启用；不读任何 key 文件；失败降级） |
| `plugin_factory/contract.py` | spec 契约 + `lib.plugin_sdk.check_plugin` + 哈希 |
| `plugin_factory/sandbox.py` / `sandbox_runner.py` | AST 白名单 + 独立子进程 + audit hook |
| `plugin_factory/lab_runner.py` | 运行 lab 并叠加草稿 lab_case 路由（声明式，不执行草稿代码） |
| `plugin_factory/validate.py` | vuln/safe 多次验证 + 真值对照 + 稳定性判断 |
| `plugin_factory/review.py` | 审核闸门：拒绝/批准/哈希/稳定性/不可覆盖/路径穿越 |
| `plugin_factory/drafting.py` | 草稿落盘（隔离目录） |
| `scripts/plugin_factory.py` | CLI：draft / validate / audit / boundary-probe / review / selftest |
| `plugin_factory/drafts/cve_2025_46175/` | 已验证草稿（pending，未入库） |
| `plugin_factory/drafts/template_fallback_demo/` | AI 不可用兜底草稿（需人工补全） |
| `plugin_factory/evidence/` | 每条命令的实际输出（可复跑） |
| `tests/test_plugin_factory.py` | 12 个自动化测试（草稿/兜底/AI/沙箱/闸门） |

## 3. 四件事的实际结果

### 3.1 草稿生成（确定性模板 + 契约校验 + AI 降级）

复跑：`python scripts/plugin_factory.py draft --spec plugin_factory/specs/cve_2025_46175.json --force`

实际输出（`evidence/01_draft.json` 摘要）：
- `contract_ok: true`、`contract_errors: []`、`contract_warnings: []`
- `ast_ok: true`、`needs_human_completion: []`、`lab_case_incomplete: false`
- 生成文件：`plugin.py`（PluginBase 子类 + 三态 ScanResult）、`lab_case.json`
  （vuln 期望 CONFIRMED / safe 期望 SAFE，含真值来源）、`spec.json`、`draft_report.json`、`review.json(pending)`

AI 不可用兜底复跑：
`python scripts/plugin_factory.py draft --spec plugin_factory/specs/plain_description.txt --draft-id template_fallback_demo --ai --force`

实际输出（`evidence/05_fallback_draft.json`）：
- `generation.mode = "template_fallback"`、`ai_used = false`、`ai_status = "unavailable"`
  （未配置 `RUOYI_AI_MODEL`）
- `needs_human_completion` 非空（3 项：实现探测/补 lab_case/补真值来源）
- `contract_ok: true`，但 `check_plugin` 告警「含 4 个 TODO 标记」
- 对它跑验证：`validate template_fallback_demo` 退出码 1，`verdict = inconsistent`，
  issues 明确列出待人工补全项（`evidence/06_fallback_validate.txt`）——兜底草稿不会被自动放行。

AI 可用路径：`ai_assist` 只从环境变量启用（不读取任何 key 文件），
输出经 schema 校验后仍强制走模板渲染；单元测试用 mock 覆盖了「AI 返回结构化字段 →
template+ai、契约/AST 通过，但 lab_case 真值仍标记需人工补全」；本机未配置 AI，未真实联网调用。

### 3.2 自动验证（vuln 应报 / safe 不误报 / 稳定性 / 真值对照）

复跑：`python scripts/plugin_factory.py validate cve_2025_46175 --runs 3`

实际结果（`evidence/02_validate.json`）：
- `verdict: "consistent"`、`stable: true`、`truth_consistent: true`、`issues: []`
- 3 轮逐轮结果完全一致：

| 轮次 | vuln 靶场 | safe 靶场 | safe 误报 | 沙箱拦截事件 |
|---|---|---|---|---|
| 1 | CONFIRMED（低权 scanner_low 越权渲染 userId=1，泄露登录名 admin） | SAFE（被拒：没有权限访问用户数据） | 否 | 无 |
| 2 | CONFIRMED | SAFE | 否 | 无 |
| 3 | CONFIRMED | SAFE | 否 | 无 |

- 每轮都是独立靶场子进程 + 独立沙箱插件子进程（不是同进程跑 3 次）。
- 对照的真值：`vuln expected=CONFIRMED`、`safe expected=SAFE`，来自草稿 `lab_case.json`；
  `truth_provenance` 写明来源与「尚未在真实 RuoYi 4.8.0 二进制上复核，需人工审核确认」。
- **诚实限制**：本轮草稿插件与 lab_case 由同一任务/同一作者产出，验证只能证明
  「插件与草稿真值自洽」，不能独立证明「真实漏洞可复现」。这是当前最大卡点，
  必须在人工审核/后续真实版复核中解决。

### 3.3 人工审核闸门（默认隔离、显式动作、不可绕过检查）

- 隔离加载审计：`python scripts/plugin_factory.py audit`（`evidence/03_audit.json`）
  - `plugin_count_runtime: 82`（未变），2 个草稿 `under_plugins_dir: false`、
    `present_in_scanner_runtime: false`，`drafts_loaded_by_scanner: false`。
  - `python main.py --plugin-list` 中检索 `authRole|CVE-2025-46175`：`contains_draft=False`
    （`evidence/10_scanner_plugin_list_check.txt`）。
- 拒绝路径实测：
  - 不带 `--confirm`：`exit=1`，`[REFUSED] 审核闸门拒绝: 缺少 --confirm 显式确认，拒绝入库`
    （`evidence/07_review_refusal_without_confirm.txt`）
  - `draft_id="../escape"`：`非法 draft_id（拒绝路径穿越/空值）`
  - 验证后篡改 `plugin.py`：`草稿内容在验证后被修改（plugin_sha256 不匹配），拒绝批准`
  - 重复轮数不足 3 轮、目标插件文件已存在、草稿已被 reject 后再次 approve：均拒绝（测试覆盖）
- 隔离入库演练：`python scripts/plugin_factory.py selftest`（`evidence/08_selftest.json`）
  - 在临时 `drafts_root`/`dest_root` 演练批准成功，目标落在
    `plugins/ruoyi/cve_2025_46175_authrole_scope.py`，`repo_plugins_untouched: true`
  - 批准只复制插件文件，不自动注册 `plugin_list`；返回 followups（补 `plugin_list` 登记、
    更新清单/文档、补验证证据、真实目标复核真值、**离线 CVE 库未收录 CVE-2025-46175 需补录**）。
- 真实仓库中的草稿 `review.json` 仍为 `pending`（`evidence/12_status.json`）；没有改动 `plugins/`。

### 3.4 执行边界（实际做到的限制 + 诚实缺口）

草稿插件运行时实际限制（`plugin_factory/sandbox.py` + `sandbox_runner.py`）：
1. **AST 白名单**：只允许 `plugins.base` / `common.models` / `core.http` / `core.login_chain` /
   `core.lowpriv` / `lib.colors` / `lib.output` / `config` / `json` / `re` / `__future__`；
   禁止 `open/eval/exec/compile/__import__/getattr/...`、危险属性、dunder 名称、相对导入。
2. **独立子进程**：`python -I -B -X utf8`，最小环境变量（不带代理/API Key），单次超时 20s 强杀；
   不让插件进程直接继承扫描器进程状态。
3. **Python audit hook**（加载草稿前安装）：
   - 写文件（任何写/创建/追加/删除/重命名/chmod）→ 拒绝；
   - 读取 Python 标准库/第三方库目录、仓库受控代码目录（core/common/plugins/lib/config/chains）
     之外的文件 → 拒绝（受控目录允许只读是为了 login_chain 等仓库模块懒加载）；
   - DNS / 非回环 / 非当前靶场端口的网络连接 → 拒绝（只允许 `127.0.0.1:<lab_port>`）；
   - 子进程/命令执行（`subprocess.Popen`、`os.system`、`os.exec*`、`os.spawn*`、`os.fork`）→ 拒绝。
4. **靶场用例声明式加载**：`lab_case.json` 只是响应路由 JSON，由受控 `lab_runner.py` 叠加到
   本地 lab Flask app；不执行草稿生成的 lab 代码。

越界探针实测：`python scripts/plugin_factory.py boundary-probe`（`evidence/04_boundary_probe.json`）
- AST 层检出 9 条违规（禁止导入 os/socket/subprocess、open、`__name__`、`.connect` 等）；
- 绕过 AST 直接在运行时执行探针，6 类尝试全部 `blocked: true`（PermissionError）：
  `file_write`、`file_read_outside_stdlib`、`network_dns`、`network_connect_external`、
  `process_exec`、`os_remove`；`file_created: false`。

**没做到/局限（必须写清）**：
- 不是内核级强沙箱：没有 OS 级文件/网络/进程隔离（未用容器/AppContainer/Job Object/独立低权用户），
  只是「AST 白名单 + 子进程 + Python audit hook」纵深；Windows 下也没有内存上限（只有超时强杀）。
- audit hook 是 CPython 层防护；虽然 AST 禁止 ctypes/dunder/危险导入，但若未来允许执行任意原生代码，
  仍需容器/VM/AppContainer 等 OS 级沙箱。
- 为了 login_chain 懒加载，只读允许了标准库/依赖库与仓库受控代码目录；不是「全盘禁读」；
  真正敏感路径（仓库外文件、.env、密钥文件等）不在允许范围，写/命令/外网连接全部拒绝。
- 代价：评测脚本必须清楚区分「AST 拒绝」与「运行时拦截」；`boundary-probe` 故意带 `skip_ast=True`
  只为验证第二层，正常 `validate` 路径永远走 AST 检查。

## 4. 哪些成立 / 哪些不成立 / 卡点

**成立**：
- 结构化模板能稳定产出符合仓库契约的插件草稿与对应 lab_case 草稿（contract/AST 零错误）；
- AI 不可用时有明确模板兜底与待人工补全标记，且兜底稿无法通过验证/审批；
- 本地靶场 vuln/safe 双模式可复跑、3 轮稳定且与草稿真值一致，安全侧零误报；
- 草稿默认隔离、扫描器不加载（82 插件不变，--plugin-list 无草稿）；
- 审核闸门有显式确认、路径/哈希/轮数/覆盖/状态检查，演练批准可落地但真实草稿保持 pending；
- 沙箱对写文件/外网/DNS/进程执行/库外读文件有实际拦截，不只是文档声明；
- 新增文件不破坏现有门禁（11 项仓库门禁全部 exit=0，见 `evidence/11_existing_gates.txt`）。

**不成立 / 尚未验证（卡点）**：
1. **真值独立性不足**：lab_case 真值是本轮按公开咨询 + 同族 CVE 模式编写的，未用真实 RuoYi 4.8.0
   响应/源码/补丁双向验证；验证通过只代表「插件 ↔ 草稿靶场」自洽。这是方向最大的风险。
2. **AI 真实调用未跑**：只验证了「未配置降级」与 mock 的结构化输出路径；没有真实模型调用证据。
3. **模板覆盖单一**：只有 `authz_scope_check` 一类；SQLi/SSTI/文件读取/未授权等类别仍需各自模板，
   不能从 1 个样例推出全类可行。
4. **晋升流程未闭环到真实 plugins/**：离线 CVE 库缺 CVE-2025-46175（`check_plugin_freshness`
   会红）、`plugin_list` 登记、插件清单/SSOT 文档、verification_matrix/GT 证据均未做；本轮刻意不改 plugins/。
5. **闸门是工具链级而非密码学强制**：有仓库写权限的人仍可手工伪造 validation.json 或复制文件；
   `lib/ai_validate.py` 原有路径仍会直接把 pass 写入 plugins/（本轮按要求不改现有代码），
   正式化时必须统一收口。
6. **沙箱非 OS 级强隔离**：Windows 无内存限制；只读允许范围偏宽（受控代码目录），
   对原生级绕过不做保证。

## 5. 判断：是否值得继续做完整插件工厂

**有条件值得，但先做窄验证，不建议直接投入做完整产品。**

建议的最小下一步扩展（按优先级）：
1. **把真值从「草稿」升级为「人工确认的独立证据」**：为 lab_case 增加来源材料（NVD/补丁 diff/
   真实响应抓包/真实版本复核命令），在审核环节强制核对；把「lab 一致」与「真实目标已验证」
   分成两个明确状态，禁止用前者冒充后者。
2. **用真实 RuoYi 4.8.0 做一次 Tier B 复核**（或至少抓取真实 authRole 响应）验证本漏洞真值与
   safe 响应形态；同时补齐离线 CVE 库条目，走一次真实的「approve → 注册 plugin_list → 清单/文档/
   门禁/验收全绿」晋升，验证审批后的完整工程链路。
3. **再扩 2–3 个不同类别的模板**（只读未授权、报错 SQLi、文件读取），每个都配独立真值来源，
   才能判断模板化能否覆盖常见新 CVE。
4. 正式化前统一收口 `lib/ai_validate.py` 的直接入 plugins/ 路径，并在审核通过后仍要求显式注册
   （保持「判定权在引擎、人工是最后闸门」）。

如果时间紧（例如毕设交付优先），建议把本原型保留为实验性可行性证据，不进入主发布链路。

## 6. 复跑命令清单

@@```bash
python scripts/plugin_factory.py draft --spec plugin_factory/specs/cve_2025_46175.json --force
python scripts/plugin_factory.py validate cve_2025_46175 --runs 3
python scripts/plugin_factory.py audit
python scripts/plugin_factory.py boundary-probe
python scripts/plugin_factory.py draft --spec plugin_factory/specs/plain_description.txt --draft-id template_fallback_demo --ai --force
python scripts/plugin_factory.py validate template_fallback_demo --runs 1   # 预期 exit 1 (inconsistent)
python scripts/plugin_factory.py review cve_2025_46175 --approve --reviewer reviewer-a --reason "lab consistent"  # 预期拒绝：缺 --confirm
python scripts/plugin_factory.py selftest
python -m pytest tests/test_plugin_factory.py -q
@@```

证据目录：`plugin_factory/evidence/`（01–12）。注意：不要对 `plugin_factory/drafts/`
跑 `ruff format`（草稿是待审核产物，格式化会改变验证哈希；如误改需重新 validate）。
