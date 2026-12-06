# Ruoyi-Scan 桌面端 v2.1 体验缺陷审计与修复报告

- 审计对象：`D:\HZR_PROJECTS\ruoyi-scan\desktop`（Tauri 2 + React 19 + TS）
- 构建版本：**2.1.0**（`desktop/package.json`、`src-tauri/tauri.conf.json`、产物 FileVersion 均为 2.1.0）
- 审计方式：真实构建 release 版 → 开启 WebView2 CDP（9222）→ Playwright 真实鼠标/键盘操作 → 每步截图 + DOM/console/请求观测
- 证据目录：`desktop-e2e/shots/`（本报告引用的图片都在这里）
- 靶场：`127.0.0.1:19101/19102`（nginx），真实跑过 1 次综合扫描

## 0. 先决条件核验（按要求）

| 检查项 | 结果 |
|---|---|
| 源码版本 `desktop/package.json` | 2.1.0 ✅ |
| 源码版本 `src-tauri/tauri.conf.json` | 2.1.0 ✅（未改动版本号） |
| 旧 `target/release/ruoyi-scan-desktop.exe` | 2026-12-05 10:17 构建，确为旧版 ❌→ 已重新构建 |
| 旧进程 PID 68912 / 9222 端口 | 进程不存在、端口空闲（另清理了上一轮遗留的 v1.4.0 引擎进程与 vite dev） |
| 界面左上角版本 | **`v2.1.0 · ONLINE`** ✅（截图 `00-launch.png`） |

### 构建时必须先重建引擎，否则会被旧引擎“假通过”

`npm run tauri build` 只编译 Tauri 壳，**不会重建** `desktop/engine/dist/ruoyi-scan-engine.exe`。
本次开始构建时该引擎产物是 **2026-11-20 10:40** 的旧文件（对应 v2.0.0 版本位），而左上角版本号读的是
内嵌引擎的 `/api/system/version`。如果只跑 `npm run tauri build`：

1. 会被嵌入旧引擎；
2. 界面左上角仍显示 **v2.0.0**，看起来像“没构建成功”，其实壳是新的。

实际执行：
1. 用既有 `.venv-build` 从当前源码重建 PyInstaller 引擎（30s，产物 33,105,779 字节）；
2. 单独启动新引擎验证 `/api/system/version` → `2.1.0`；
3. `npm run tauri build -- --no-bundle` 重新打包壳（内嵌新引擎）。

> 说明：完整 `npm run tauri build` 的最后一步 NSIS 打包需要从 GitHub 下载 `nsis-3.13.zip`，
> 本机 GitHub 不通会卡住；本次用 `--no-bundle` 构建可执行文件用于审计，
> 未修改任何构建配置。便携版 exe 即 `desktop/src-tauri/target/release/ruoyi-scan-desktop.exe`。

## 1. 审计方法与基线

- 逐页冒烟：7 个导航页逐页截图；console / pageerror / requestfailed 基线为 **0**。
- 检测器提示：`扫描现场`、`漏洞库` 各 40 处“溢出”经看图确认是表格/日志的 `text-overflow: ellipsis`
  有意截断，**未当作 bug**。
- 端到端：新建扫描 → 真实扫描 `http://127.0.0.1:19102/`（48 插件、约 21s）→ 进度/日志/结果/报告连贯。
- 窗口边界：Tauri 配置 `minWidth=1200 / minHeight=760`，实际窗口无法缩到 1024×720 以下；
  用 CDP viewport 模拟补齐了 1024×720 / 800×600 的布局检查（见 §2.2、§4.7）。

## 2. Bug 清单（均已复现、已修复）

### BUG-1【高】扫描模式点击后没有任何视觉反馈（用户上报）

- **复现**：`Ctrl+N` 打开新建扫描 → 点击「目录扫描 / 漏洞检测 / 登录爆破」。
- **实际**：`aria-pressed` 确实从 `true` 切到目标项，但四张模式卡的背景色全部保持 `rgb(255,255,255)`，
  用户完全看不出选中了哪个；默认的「综合扫描」也没有高亮（见 `80-modes-before.png`、`81-modes-after.png`，
  两张截图点击前后像素级一致）。
- **期望**：选中的模式卡有明确选中态。
- **根因**：`styles/pop.css` 的选中样式写成 `.mode[aria-checked="true"]`，而
  `components/NewScanDialog.tsx:285` 实际输出的是 `aria-pressed`。选择器永远匹配不到。
- **修复**：`pop.css` 改为 `.mode[aria-pressed="true"]`（`components` 侧 `aria-pressed` 语义本身是对的）。

### BUG-2【高】新建扫描弹窗底部主按钮被裁切，点到被裁区域会直接关闭弹窗

- **复现**：默认窗口 1440×900 → `Ctrl+N` → 弹窗内容高度 881px，而 `.modal` 只能显示 847px。
  「开始扫描」按钮只露出上半截；在按钮中心（y≈877，已超出弹窗裁剪区）点击，弹窗直接消失、没有校验提示。
- **实际**：主操作按钮不可完整看到；点击其下半部分会命中 `.backdrop` 的 `onMouseDown`，弹窗关闭，
  已输入的目标被丢弃。1024×720 下底部按钮完全在视口外（`91-1024x720-newscan.png`）。
- **期望**：内容区滚动，标题与底部主操作固定可见，任何位置点击都不应误关弹窗。
- **根因**：`.modal { overflow:auto }` 让整个弹窗（含 footer）一起滚动，且没有把 `.modal-b` 设为滚动容器。
- **修复**（`pop.css`）：`.modal` 改 flex 纵向布局 + `overflow:hidden`；`.modal-b` 设
  `flex:1; min-height:0; overflow:auto`；`.modal-h/.modal-f` 固定不滚。与既有的 `.drawer` 结构保持一致。

### BUG-3【高】设置页服务地址：非法输入提示“保存成功”，随后全站离线；空输入无反馈；“恢复默认”不生效

- **复现**：设置 → 引擎与更新 → 服务地址填 `127.0.0.1:8123`（缺协议）→ 点「保存并连接」。
- **实际**：
  - 右下角 toast 显示「后端地址已保存 127.0.0.1:8123」，4s 内运行状态变成 **离线**；
  - 「最近错误」显示 `Unexpected token '<', "<!DOCTYPE "... is not valid JSON`（WebView 把相对请求打到了 tauri.localhost）；
  - 点「恢复默认」后输入框变成默认值，但页面头部副标题、侧栏和实际请求仍指向坏地址，需再手动点一次保存；
  - 清空输入后点保存完全无提示。
  截图：`42-settings-invalid-base.png`、`43-settings-restore-default.png`。
- **期望**：非法地址在落库前就被拦住；保存结果按真实连接结果提示；「恢复默认」立即生效。
- **根因**：`applyBase()` 只 `trim` 后直接 `setApiBase`，没有 URL/协议校验，且无条件弹成功 toast；
  「恢复默认」只调用 `setBaseInput()`，没有应用；`refreshHealth()` 不返回结果，调用方无法判断成败。
- **修复**：
  - `AppCtx.refreshHealth()` 返回本次探测是否成功（`Promise<boolean>`）；
  - `Settings.applyBase()` 用 `new URL()` 校验 `http/https`，非法/空地址直接 toast 且不落库；
    落库后按探测结果提示「已保存」或「地址已保存，但连接失败」；
  - 新增 `resetBase()`，「恢复默认」同时应用默认地址并重新探测。

### BUG-4【中】更新提示浮层没有关闭入口，且每页常驻遮挡右下角内容

- **复现**：有可更新版本时（GitHub 不可达，无法自然触发；用 `App.tsx` 现有 `.upd` JSX 结构注入同款浮层复现，
  CSS/布局/遮挡关系都是真实的）。
- **实际**：浮层固定 `right:22 bottom:22`，实测 rect `(1261,817) 157×61`，DOM 内 **0 个关闭按钮**；
  在报告中心页盖住「最近导出」面板（`31-update-overlay-reports-injected.png`），在资产管理页盖住内容区，
  切换到任何页面都在（`30-update-overlay-overview-injected.png`、`31b-update-overlay-assets-injected.png`）；
  唯一交互是点击整块浮层 → 清提示并强制跳到设置页。
- **期望**：可单独关闭，不强制跳转；不再遮挡时可正常操作下方内容。
- **根因**：`App.tsx` 把浮层整体渲染为一个 `<button>`，没有「稍后 / 关闭」出口。
- **修复**：改为卡片 `div`（`role=status`）+「去安装」+「×（关闭更新提示）」两个按钮；`pop.css` 补样式。
  关闭只清本次会话提示，不改变页面。

### BUG-5【中】在线更新检查在断网时长时间卡「检查中…」，自动检查失败又完全静默

- **复现**：断网/ GitHub 不可达（本机常态）→ 设置 → 引擎与更新。
- **实际**：
  - 进入页面 1.8s 后自动检查，30s 后仍显示「检查中…」且「检查更新」按钮全程 disabled；
  - 自动检查最终失败后，界面被清空为“什么都没发生”，与「当前已是最新版本」无法区分
    （`40-settings-update-auto.png`）。
- **期望**：有明确超时；失败要留下可感知、可重试的提示。
- **根因**：
  - `services/updater.ts` 调用 `mod.check()` 未传 `timeout`，Tauri updater 默认无超时；
  - `Settings.runUpdateCheck` 的 `catch` 在 `auto=true` 时清空 `updateMsg` 且不设置 `updateErr`，静默吞掉失败。
- **修复**：
  - `checkForUpdate(timeoutMs=12000)` 显式传 `{ timeout }`；
  - 自动检查失败显示「自动检查更新失败（网络不可用？），可手动重试」，手动检查失败保留错误详情；
  - 检查开始、失败、重试时复位下载进度条（此前失败会残留上一次百分比）。

### BUG-6【中】报告中心：所选格式与任务实际格式不匹配时，「生成并下载」点了没有任何反应

- **复现**：新建扫描时只勾 JSON+CSV（取消 HTML）→ 扫描完成（任务仅有 `json/csv` 报告）→
  报告中心默认仍勾着 HTML → 点「生成并下载」。
- **实际**：按钮可点（`disabled=false`），点击后 **不弹保存框、无 toast、无错误横幅、无 busy 文案**，
  用户以为卡住。证据：`71-reports-silent-noop.png` 及对应探测日志
  （当前任务 API formats=`['json','csv']`，已选 HTML，点击后 2s 内无任何变化）。
- **根因**：`Reports.tsx` 的 disabled 只判断 `fmts.size===0`；真正执行时
  `avail = current.formats.filter(f => fmts.has(f))` 为空数组，`download()` 首行 `if (list.length===0) return;` 静默返回。
- **修复**：
  - 切换任务时把已选格式收敛到该任务真实拥有的格式；
  - 任务没有的格式按钮直接 `disabled` 并给出 title（“该任务没有 xx 报告文件，可先重建报告”）；
  - 下载按钮改用 `canDownload`（要求至少有一个可导出的已选格式）；
  - 多格式导出时用户取消保存改为中止整批（`break`，旧实现 `continue` 会继续弹下一个格式的框）。

### BUG-7【中低】扫描完成瞬间「已用时」跳成 00:00:00

- **复现**：真实扫描 `19102`，任务在 WS 侧 `complete` 后立刻截图。
- **实际**：进度 100%、结果 48 条、状态已完成，但「已用时」显示 `00:00:00`
  （`63-e2e-done.png`）；约 2.5s 后（任务列表轮询刷新）才变回真实时长。
- **期望**：完成瞬间就显示真实耗时。
- **根因**：`LiveScan` 终态耗时只读 `active.duration`，而 `active` 来自 2.5s 轮询的任务列表；
  WS `complete` 事件里的权威 `duration` 没有被保存，终态瞬间读到的仍是运行中快照的 `duration=0`。
- **修复**：`useScanConsole` 状态增加 `duration`，在 `complete` 事件与任务快照初始化时写入；
  `LiveScan` 终态优先用 `console.duration`。

### BUG-8【低】Ctrl+K 在命令面板打开时无法关闭（上一轮修复引入的回归）

- **复现**：`Ctrl+K` 打开命令面板 → 再按一次 `Ctrl+K`。
- **实际**：面板保持打开（探测日志 `palette 1 → 1`）。快捷键语义本是 toggle。
- **根因**：为修复“浮层叠加”把早退条件写成 `if (dialogOpen || cmdOpen) return;`，把 Ctrl+K 的 toggle 也挡掉了。
- **修复**：调整 `App.tsx` 全局键盘处理顺序：`dialogOpen` 时整体让位 → Ctrl+K 先处理 toggle →
  其余快捷键在 `cmdOpen` 时再让位。修复后 Ctrl+K 可开可关，且面板开着时 Ctrl+N / Alt+1–7 仍不生效。

### BUG-9【低】「重置操作员」静默把已关闭的「扫描播报 / 操作员音效」重新打开

- **复现**：设置 → 操作员·枚依 → 关闭「扫描播报」「操作员音效」→ 点「重置」。
- **实际**：两个开关都变回开启（探测：`before {false,false} → after {true,true}`；
  `47-settings-operator-before-reset.png`、`48-settings-operator-after-reset.png`）。
- **根因**：`resetOperator()` 直接使用 `defaultOperator()`，而默认值里 `speak/sound=true`。
- **修复**：重置只恢复头像/代号/口头禅，保留当前 `speak/sound` 媒体偏好。

### BUG-10【低】漏洞库分类计数不随严重度/关键词变化，0 结果时也没有“清除筛选”入口

- **复现**：漏洞库 → 选「高危」→ 观察分类胶囊；或搜索不存在关键词。
- **实际**：选「高危」后仍显示「漏洞利用 54」，点进去只有 **32 行**；搜不到时提示
  “换个关键词，或清掉筛选再试”，但页面上没有任何清除按钮（`51-vulndb-high.png`、
  `52-vulndb-high-vuln.png`、`53-vulndb-high-brute-empty.png`、`54-vulndb-keyword-empty.png`）。
- **期望**：分面计数与当前筛选一致；提供一键清除。
- **修复**：分类/全部计数改为按“除分类外的当前条件”重算；有筛选时显示「清除筛选」按钮。

### BUG-11【低】报告中心把「取消/失败任务」也标成「历史报告已失效」，标题统计也把可重建任务算作“有报告”

- **实际**：取消任务（有 3 条结果、从未生成过报告）在下拉中显示「（历史报告已失效，可重建）」；
  页头写“N 个任务有报告”但其中包含 formats 为空的旧任务。
- **修复**：只有 `status=done` 且无报告才叫“历史失效”，其余显示「无报告文件，可重建」；
  页头区分“有可下载报告”和“可按结果明细重建”；批量重建弹窗文案同步。

### BUG-12【低】开关语义错误：`role=switch` 却用 `aria-pressed`

- **实际**：所有设置开关 DOM 上 `aria-checked` 为 null，读屏会把 switch 恒读成关闭。
- **修复**：`pop.tsx` 的 `Toggle` 改 `aria-checked`，`pop.css` 选择器同步改 `[aria-checked="true"]`。

### BUG-13【低】命令面板缺少 combobox / aria-activedescendant 语义

- **实际**：输入框只有 `aria-label`，上下键移动高亮时读屏不播报当前项。
- **修复**：输入框补 `role=combobox`、`aria-expanded`、`aria-controls="cmd-list"`、
  `aria-autocomplete="list"`、`aria-activedescendant`；选项补稳定 `id`。

### BUG-14【低】报告中心「最近导出」换页即丢，与“本次会话记录”的语义不符

- **根因**：`exports` 是组件内 state，而 `App.tsx` 用 `key={view}` 让页面切走即卸载。
- **修复**：改为模块级 `sessionExports` + state 初始化/同步，切页返回仍保留本次会话记录。

### BUG-15【中低】实时流重连最多 6 次后放弃，界面没有任何“重连”入口（代码级修复）

- **根因**：`backend.openTaskSocket` 退避 6 次后不再重连，`onState("closed")` 后
  `LiveScan` 只显示「ws 已断开」，用户只能切任务再切回来。
- **修复**：`LiveScan` 增加连接代次 `wsRetry`，运行中且 `wsState==="closed"` 时在终端标题栏显示「重连」按钮，
  点击后重建 WebSocket 并补播事件。
- **验证限制**：要自然触发“6 次退避耗尽”需让后端断连 >30s，有破坏性，本次未做该破坏性回归；
  修复本身是纯前端增量（不改变原有自动重连逻辑）。

## 3. 未修复 / 不属于 bug 的观察

| 项 | 结论 |
|---|---|
| 扫描现场 / 漏洞库各 40 处“溢出” | 表格省略号有意截断，检测器误报，未改 |
| 800×600 / 1024×720 布局 | 受 `minWidth=1200/minHeight=760` 限制，真实窗口缩不到；CDP 模拟下无横向滚动，仅标题换行（800 宽）与弹窗底部按钮不可见（已由 BUG-2 修复解决） |
| 断网时无“发现新版本”浮层 | 预期行为（检查失败，不应提示有更新），未改 |
| 扫描完成瞬间操作员仍显示“扫描中”约 2.5s | 任务列表轮询延迟，非本次主诉；`已用时` 已修，其余未改，避免大改状态机 |

## 4. 修改文件清单

| 文件 | 对应 bug |
|---|---|
| `desktop/src/styles/pop.css` | BUG-1（mode 选择器）、BUG-2（modal 布局）、BUG-4（upd 样式）、BUG-12（switch 选择器） |
| `desktop/src/App.tsx` | BUG-4（更新浮层）、BUG-8（Ctrl+K 顺序） |
| `desktop/src/components/pop.tsx` | BUG-12（aria-checked）、焦点归还 `isConnected` 防护 |
| `desktop/src/components/CommandPalette.tsx` | BUG-8 配合、BUG-13 |
| `desktop/src/components/NewScanDialog.tsx` | 上一轮已修的高级参数复位（本次复核保留） |
| `desktop/src/views/Settings.tsx` | BUG-3、BUG-5、BUG-9、主题编辑器回填、日夜分段选中态 |
| `desktop/src/state/AppCtx.tsx` | BUG-3（refreshHealth 返回结果） |
| `desktop/src/state/PersonaCtx.tsx` | BUG-9 |
| `desktop/src/services/updater.ts` | BUG-5（timeout） |
| `desktop/src/views/VulnDb.tsx` | BUG-10 |
| `desktop/src/views/Reports.tsx` | BUG-6、BUG-11、BUG-14 |
| `desktop/src/views/LiveScan.tsx` | BUG-7、BUG-15 |
| `desktop/src/state/useScanConsole.ts` | BUG-7（duration） |

## 5. 回归验证（最终构建）

最终产物：

- `desktop/src-tauri/target/release/ruoyi-scan-desktop.exe`
- 构建时间 2026-12-06 01:04:46，FileVersion **2.1.0**，大小 56,515,072 字节
- SHA256 `95FFAC2968AF23062E4198A06EC7A5A871553568C372C73DF3CB3C864F134CEA`
- 启动后左上角显示 **v2.1.0 · ONLINE**（`00-final-home.png`），内嵌引擎 `/api/system/version` = 2.1.0

回归脚本：`desktop-e2e/regress.py`（19 项断言）+ `desktop-e2e/duration_regress.py`（真实扫描完成瞬间耗时）。
**19/19 PASS，duration 专项 PASS。**

| # | 回归点 | 结果 | 关键证据 |
|---|---|---|---|
| 0 | 版本 v2.1.0 | PASS | `v2.1.0 · ONLINE` |
| 1 | BUG-1 模式选中态 | PASS | 点「目录扫描」后该卡 `aria-pressed=true`、背景 `rgb(43,92,255)`，其余仍白（`82-modes-fixed.png`） |
| 2 | BUG-2 footer 可见 | PASS | 1440×900 footer bottom=873 < 900；1024×720 bottom=693 < 720（`83-modal-footer-fixed.png`、`83b-modal-footer-1024.png`） |
| 3 | BUG-2 空目标校验不关窗 | PASS | 点击后 `.err="目标 URL 不能为空"` 且 dialog 仍在 |
| 4 | BUG-3 非法地址拦截 | PASS | toast「地址格式无效 需以 http:// 或 https:// 开头」，仍在线（`84-settings-invalid-base-fixed.png`） |
| 5 | BUG-3 恢复默认生效 | PASS | 副标题变为 `http://127.0.0.1:8123`、在线（`85-settings-restore-fixed.png`） |
| 6 | BUG-5 自动检查失败提示 | PASS | 13.9s 出现「自动检查更新失败（网络不可用？），可手动重试」（`86-update-auto-fail-visible.png`）；手动检查 12s 超时并显示错误（`86b-update-manual-fail-visible.png`） |
| 7 | BUG-8 Ctrl+K 可开可关 | PASS | open=1 → 再按 → close=0 |
| 8 | BUG-10 分面计数 | PASS | 高危下 rows=35，chips=`全部 35 / 漏洞利用 32 / 爆破 3`；「清除筛选」存在并恢复 63 行（`91-vulndb-facets-fixed.png`、`92-vulndb-cleared.png`） |
| 9 | BUG-12 switch 语义 | PASS | 所有 switch `aria-checked=true/false`，`aria-pressed` 为 null |
| 10 | BUG-9 重置保留媒体偏好 | PASS | 关闭播报/音效后重置，仍为 false/false（`90-operator-reset-fixed.png`） |
| 11 | BUG-6 不可用格式置灰 | PASS | 只有 json/csv 的任务：HTML/PDF/DOCX/XLSX `disabled`，JSON 自动选中（`87-reports-format-fixed.png`） |
| 12 | BUG-6 下载真正执行 | PASS | 原生保存框保存成功，文件存在，导出记录=1（`88-reports-export-fixed.png`） |
| 13 | BUG-14 导出记录跨页保留 | PASS | 切走再回，exports=1（`88b-reports-history-kept.png`） |
| 14 | BUG-13 combobox 语义 | PASS | `role=combobox / aria-controls=cmd-list / aria-activedescendant=cmd-opt-0` |
| 15 | BUG-7 完成瞬间耗时 | PASS | 真实扫描（API duration 14.53s）：页面立即显示 `已用时 00:00:14`（`94-duration-done.png`） |
| 16 | 更新浮层关闭 | PASS | 单测 `tests/UpdateOverlay.test.tsx`：检查发现新版本后浮层出现，点「关闭更新提示」后消失且页面不跳转 |
| 17 | 端到端扫描 | PASS | 提交仅 1 次 POST `/api/scan`（Ctrl+Enter 连按两次未重复建任务）；WS 连接、48 条结果、报告文件 json/csv 均生成 |

- 回归过程中 console 出现的 warning 均来自“断网检查 GitHub 更新 / 回归脚本主动 reload 打断在途 IPC”，
  非页面错误；正常使用时仅 `[app] 在线更新检查失败，已忽略` 一条，属预期环境限制。
- 自动化测试：`npm run test` → **18 个文件 / 178 个用例全部通过**（新增 `tests/UpdateOverlay.test.tsx`）；
  `npm run lint` → 0 错误；`npx tsc --noEmit` → 0 错误。

### 证据截图索引（`desktop-e2e/shots/`）

| 用途 | 文件 |
|---|---|
| 版本基线 | `00-launch.png`、`00-final-home.png` |
| BUG-1 修复前/后 | `80-modes-before.png`、`81-modes-after.png`、`82-modes-fixed.png` |
| BUG-2 修复前/后 | `10-newscan-open.png`、`91-1024x720-newscan.png`、`83-modal-footer-fixed.png`、`83b-modal-footer-1024.png` |
| BUG-3 | `42-settings-invalid-base.png`、`43-settings-restore-default.png`、`84-settings-invalid-base-fixed.png`、`85-settings-restore-fixed.png` |
| BUG-4 | `31-update-overlay-reports-injected.png`、`30-update-overlay-overview-injected.png`、`31b-update-overlay-assets-injected.png` |
| BUG-5 | `40-settings-update-auto.png`、`86-update-auto-fail-visible.png`、`86b-update-manual-fail-visible.png` |
| BUG-6/14 | `71-reports-silent-noop.png`、`87-reports-format-fixed.png`、`88-reports-export-fixed.png`、`88b-reports-history-kept.png` |
| BUG-7 | `63-e2e-done.png`（修复前 00:00:00）、`94-duration-done.png`（修复后 00:00:14） |
| BUG-9 | `47-settings-operator-before-reset.png`、`48-settings-operator-after-reset.png`、`90-operator-reset-fixed.png` |
| BUG-10 | `51-vulndb-high.png`、`52-vulndb-high-vuln.png`、`54-vulndb-keyword-empty.png`、`91-vulndb-facets-fixed.png` |
| 端到端 | `60-e2e-newscan-filled.png`、`62-e2e-progress-*.png`、`63-e2e-done.png` |
| 窗口边界 | `90-1024x720-*.png`、`90-800x600-*.png` |

## 6. GitHub 发布结果（v2.1.1）

审计时发现：修复只存在于本地工作区，GitHub 上 `v2.1.0` Release 仍是带 bug 的旧产物。
网络恢复后，已按仓库自带的发布流水线发布补丁版 **v2.1.1**：

| 项 | 结果 |
|---|---|
| 提交 | `9a2c0cd fix(v2.1.1): 桌面端体验缺陷修复 15 项 + 发布位与说明`，已推送 `main` |
| Tag | `v2.1.1`（annotated，已推送） |
| GitHub Release | https://github.com/xiabai2008/ruoyi-scan/releases/tag/v2.1.1 （已标记为 latest） |
| CI | `Ruoyi-Scan CI`、`Release`、`Desktop Release` 三个 workflow 全部 **success** |
| 桌面资产 | `Ruoyi-Scan_v2.1.1_x64-setup.exe`（NSIS 安装包）、`ruoyi-scan-desktop.exe`（免安装单文件）、`ruoyi-scan.exe`（CLI）、`.sig`、`latest.json`、`version.json`、checksums、命令手册/使用指导/插件清单 |
| 在线更新清单 | `latest.json` 的 `version=2.1.1`，Windows 平台 URL 指向 `v2.1.1/Ruoyi-Scan_v2.1.1_x64-setup.exe`，签名存在 |
| PyPI | `ruoyi-scan` 最新版本 = **2.1.1**（wheel + sdist 已发布） |

### 下载产物的最终验证（不是只看 CI 绿灯）

从 GitHub Release 重新下载 `ruoyi-scan-desktop.exe`：

- SHA256 `0e811e3c8dfa88439f68c1b367cd22da4fc84523006ae2d9e4a0298e4cd13fdc`
  与 Release 内 `checksums-desktop.txt` **完全一致**；
- 文件属性 FileVersion / ProductVersion = **2.1.1**；
- 真实启动该下载版（CDP 接管）后左上角显示 **v2.1.1 · ONLINE**；
- 在下载版里点击「目录扫描」→ 卡片高亮 `rgb(43,92,255)`、`aria-pressed=true`
  → 用户从 GitHub 下载到的产物确认已包含修复（`95-github-release-v2.1.1-fixed.png`）。

因此：

- **新用户**访问 `releases/latest` 会直接拿到 v2.1.1 修复版；
- **已安装 2.1.0 的用户**会因 `latest.json` 版本更高而收到应用内更新提示；
- `v2.1.0` Release 作为历史版本保留（未覆盖其资产）；如需连历史下载页也替换，可再单独覆盖资产，
  但常规做法是让 latest 指向修复版。

## 7. 备注

1. 审计开始时工作区里已存在上一轮对 BUG-1（浮层叠加）、命令面板空态文案、新建扫描高级参数沿用的
   未提交修复与测试；本次重新验证后保留，并在此基础上继续审计/修复其余问题。
2. `desktop-e2e/` 为本次新增的审计脚本与截图目录，保留在本地，不进入发布提交。
3. 早先受 GitHub 不通影响，本地只做了 `--no-bundle` 构建；网络恢复后，v2.1.1 的
   NSIS 安装包与在线更新清单已由仓库 CI（`Desktop Release` workflow）完整构建并上传，
   未手工改动任何构建配置。


