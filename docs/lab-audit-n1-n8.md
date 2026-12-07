# Ruoyi-Scan × N1–N8 靶场检出率审计（2026-12-07）

> 方法：8 座新靶场逐个启动（用完即停，单个占内存），用 **完整 ruoyi-scan**（非单测）扫描 vuln 姿态，
> 再按 `docs/N{1..8}/ground_truth.json` 用独立 Python 脚本手工复测，逐条对拍。
> 靶场侧脚本：`scripts/lab.py up Nx --lab-mode vuln`（用 `D:\tools\Python 3.12.9\python.exe`）。
> 扫描报告留存：`reports_scan/N{1..8}/report.json`。

## 1. 总览：检出率

| 指标 | 数值 |
|---|---|
| ground truth 用例总数 | 56 |
| GT 期望 CONFIRMED 用例 | **13** |
| ruoyi-scan 命中 GT CONFIRMED | **1**（N8-06 `.git/config`） |
| **GT 检出率** | **7.7 %**（1/13） |
| GT 期望 UNKNOWN 用例被误判 SAFE | 1（N5-04 伪造 `.git/config`） |
| 扫描器 CONFIRMED 总数 | 18 |
| 其中误报 | ≥9（上传 5 + 部门树 4） |
| 其中 GT 外真阳性 | 5–7（Swagger 暴露、Nacos/Plus 探测） |

## 2. 逐站对拍

| 站点 | GT 用例 | GT CONFIRMED | 扫描器 CONFIRMED | 命中 GT | 漏检 | 误报 |
|---|---:|---:|---:|---:|---|---|
| N1 人力（RuoYi-Vue 3.9.2 + SSO） | 8 | 1 | 3 | 0 | N1-03 薪资越权 | — |
| N2 不动产（RuoYi-Cloud） | 7 | 2 | 3 | 0 | N2-03 内部头绕过、N2-04 actuator 前缀 | — |
| N3 电力营销（4.8.3 + HMAC） | 7 | 2 | 1 | 0 | N3-05 签名绕过、N3-06 `.yml.bak` 备份 | 上传 |
| N4 医院报销（4.7.8） | 6 | 1 | 2 | 0 | N4-03 单据 IDOR | 上传、部门树 |
| N5 县医院门户（WAF/限流） | 7 | 1 | 0 | 0 | N5-05 `news?id=1'` 注入 | —（但 N5-04 误判 SAFE） |
| N6 图纸档案（4.8.0，多步） | 8 | 1 | 2 | 0 | N6-07 下载参数穿越 | 上传、部门树 |
| N7 机械厂（4.6.2 + Python 遗留） | 6 | 2 | 2 | 0 | N7-03 SQLite 注入、N7-04 CSV 备份 | 上传、部门树 |
| N8 自来水（4.5.1 遗留接口） | 7 | 3 | 5 | **1**（`.git`） | N8-05 `/test/debug`、N8-07 `/backup/` 列表 | 上传、部门树（+2 条 POST 注入待复核） |

## 3. 13 条 GT 真阳性的漏检根因

| 编号 | 用例 | 扫描器结论 | 根因归类 |
|---|---|---|---|
| N1-03 | 低权读全员薪资（3120 条） | 无此插件，未发现 | **R1 业务端点无通用越权探测** |
| N2-03 | 加 `X-Internal-Service` 头读 502 条用户 | 无此能力 | **R2 自定义请求头绕过不支持** |
| N2-04 | `/api/portal/actuator/env` 200 泄露 | 只探 `/actuator` | **R3 actuator 固定在根路径** |
| N3-05 | 备份取密钥 → HMAC 签名读 4000 客户 | 无此能力 | **R4 签名接口与凭据链不支持** |
| N3-06 | `/backup/application.yml.bak` 200 | **SAFE（错）** | **R5 备份检测只看固定文件名** |
| N4-03 | 低权读他人报销单 | 无此插件 | R1 |
| N5-05 | `/portal/news?id=1'` → 500 SQL 语法错 | 0 命中 | **R6 无通用参数级 SQLi 探测** |
| N6-07 | `download?fileName=../../application.yml` 200 | `任意文件读取`=SAFE | **R7 穿越只测固定路径不带参数** |
| N7-03 | `/legacy/report?id=1'` → SQLite 500 | 0 命中 | R6 + **R8 非 Java 技术栈不识别** |
| N7-04 | `/legacy/backup/report_2021.csv` 200 | SAFE | R5 |
| N8-05 | `/test/debug` 环境信息泄露 | 0 命中 | **R9 无测试/调试端点字典** |
| N8-07 | `/backup/` 目录可列 | SAFE | **R10 不解析目录列表** |
| N8-06 | `/.git/config` | **CONFIRMED ✅** | — |

## 4. 误报清单

| 插件 | 出现站点 | 事实 | 问题 |
|---|---|---|---|
| 任意文件上传（high） | N3/N4/N6/N7/N8 | 用 **admin 已认证会话**上传 `.html` 成功 | 角色语义错误：admin 上传是产品正常功能，却按 `PR:N` 高危上报 |
| 部门树越权访问 | N4/N6/N7/N8 | 低权账号读 `treeData`，证据自述「返回 **2 字节** JSON」 | 空响应被当作越权证据；RuoYi 的 `treeData` 本就是登录即可用 |
| 备份文件泄露 = SAFE（N3） | N3 | 实际 `/backup/application.yml.bak` 可下载 | **错误 SAFE 比 UNKNOWN 更危险**：把真漏洞判成安全 |

## 5. 改良计划

### P0（直接决定检出率，本轮必做）

| 编号 | 改进 | 覆盖漏检 | 验收 |
|---|---|---|---|
| I1 | **通用参数级 SQLi 探测**：对爬取/发现的 GET 参数注入 `'`、比较 500/SQL 关键字差分 | N5-05、N7-03 | 两站均 CONFIRMED，safe 姿态 SAFE |
| I2 | **通用参数级路径穿越探测**：对 `fileName`/`path`/`file` 类参数注入 `../../` 并识别配置正文 | N6-07 | N6 CONFIRMED，safe 404→SAFE |
| I3 | **备份/敏感文件检测重写**：内置目录列表解析 + `.bak/.old/.zip/.sql/.yml` 变体 + 兜底路由识别 | N3-06、N7-04、N8-07 | 三站 CONFIRMED；N5 假 `.git` 仍 UNKNOWN |
| I4 | **调试/测试端点字典**：`/test/debug`、`/actuator` 前缀变体、`/druid`、`/swagger` 之外补充 debug/env 类 | N8-05 | CONFIRMED |
| I5 | **actuator 前缀自适应**：从页面/JS/网关线索推断前缀，而非只探根路径 | N2-04 | CONFIRMED |
| I6 | **上传插件按维度定级**：匿名→high PR:N；登录后→medium/low PR:L，名称区分 | 5 站误报 | 不再出现 GT 外 high |
| I7 | **越权判定拒绝空响应**：`treeData` 2 字节/空数组不得作为越权证据 | 4 站误报 | 部门树不再误报 |

### P1（认证与链式能力）

| 编号 | 改进 | 覆盖 |
|---|---|---|
| I8 | **SSO/自定义登录流程**：`--auth-login sso:<account>` 或 `--login-flow` 模板（取 code→callback→token） | N1-03 及其它 SSO 站 |
| I9 | **自定义头鉴权注入**：`--auth header="X-Internal-Service: v"` 参与越权矩阵 | N2-03 |
| I10 | **签名接口支持**：`--auth param-sign=hmac-sha256:secret` + 从备份自动提取密钥 | N3-05 |
| I11 | **业务 IDOR 通用探测**：对 `/{id}` 数字路径做低权 vs 高权差分（响应含他人姓名/金额） | N1-03、N4-03 |

### P2（体验与工程）

| 编号 | 改进 |
|---|---|
| I12 | 扫描报告按「GT 能力族」输出覆盖度统计（C1–C12），便于靶场对拍 |
| I13 | `--lab-audit` 子命令：自动起停单站靶场、扫描、对拍 ground truth、出检出率表 |
| I14 | 非 Java 技术栈识别（Python/SQLite 遗留）加入指纹与判定说明 |

## 6. 目标

完成 P0+P1 后，GT 检出率目标 **≥11/13（85%）**，误报 **0**；
再做全量回归 + 桌面端体验测试，确认无 bug 后打包 v2.4.0。

## 7. P0 完成情况（2026-12-07，commit 1f472cc）

逐项实现并在同一批靶场上复跑验证：

| 改进 | 落地 | 复跑证据 |
|---|---|---|
| I1 通用参数 SQLi | `plugins/common/generic_param_injection.py` | N5-05 ✗→**CONFIRMED**、N7-03 ✗→**CONFIRMED** |
| I2 通用参数穿越 | 同上（6 种穿越载荷） | N6-07 ✗→**CONFIRMED**（需 `../../application.yml`，非 `/etc/passwd`） |
| I3 备份检测扩展 | `plugins/common/backup_scan.py` | N3-06 ✗→**CONFIRMED**、N7-04 ✗→**CONFIRMED** |
| I4 调试端点 | `plugins/common/debug_endpoint.py` | N8-05 ✗→**CONFIRMED** |
| I5 actuator 前缀 | `lib/actuator_paths.py` + `plugins/spring/actuator_unauth.py` | N2-04 ✗→**CONFIRMED**（`/api/portal/actuator/env`） |
| I6 上传按维度定级 | `plugins/ruoyi/file_upload.py` | 5 站不再报 high 误报，改报 medium「任意扩展名上传（需登录）」 |
| I7 越权空响应守卫 | `plugins/ruoyi/cve_2025_70986_select_dept_tree.py` | N4/N6/N7/N8 的部门树误报消失 |

**P0 后检出率：9/13（69%）**，误报从 9 条降到 0 条（GT 口径）。

未覆盖的 4 条全部是认证/授权链能力，属于 P1：
- N1-03 低权读全员薪资（需 SSO 登录 + 业务 IDOR 探测）
- N2-03 自定义头绕过（`X-Internal-Service`）
- N3-05 备份取密钥 → HMAC 签名读客户
- N4-03 报销单 IDOR

### 实现过程中发现的两个关键陷阱

1. **只拼根路径的前缀假设**：N2 的 `/actuator` 在根路径返回 200 JSON，但 `/actuator/env`
   需认证；真实暴露在 `/api/portal/actuator/env`。若「根前缀拿到 SAFE 就返回」，
   这条真阳性会永久漏报 —— 必须只在 CONFIRMED 时提前返回。
2. **静态资源污染候选池**：N7 首页唯一带参数的链接是 `ry-ui.css?v=4.6.2`，
   旧逻辑「收集到入口就跳过兜底」导致真实注入点永远测不到。现已过滤静态后缀 +
   静态参数名，并把内置兜底改为「始终追加（可达性 gated）」。

## 8. P1 完成情况（2026-12-07）

| 改进 | 落地 | 复跑证据 |
|---|---|---|
| I8 SSO 授权码登录 | `core/login_chain.py`（`/sso/login` → code → `/sso/callback` → token） | N1 低权会话可建立（N1-03 前置） |
| I9 自定义头鉴权绕过 | `plugins/common/header_auth_bypass.py` | N2-03 ✗→**CONFIRMED**（匿名 403 / 带头 200+502 行） |
| I10 签名接口绕过 | `plugins/common/signed_api_bypass.py` | N3-05 ✗→**CONFIRMED**（4000 条客户数据） |
| I11 业务数据越权 | `plugins/common/business_data_scope.py` | N1-03 ✗→**CONFIRMED**（数据范围缺失）、N4-03 ✗→**CONFIRMED**（对象级 IDOR） |

**P1 后检出率：12/13（92%）**，仅 N5-05 在全量扫描下因靶场 WAF 限流未取到基线（见下）。

### P1 实现的四个关键教训

1. **爬虫会把自己注销**：N4 低权菜单页含 `/logout`，BFS 抓到后 GET 掉，会话立即失效，
   后续所有请求变成登录页 HTML，IDOR 判定静默失效。已加破坏性路径黑名单
   （logout/delete/update/save/edit…）——**任何带会话的爬取都必须有这道门**。
2. **JS 渲染的列表页没有详情链接**：N4 的 `/biz/reimburse` HTML 里没有任何
   `/biz/reimburse/1001` 链接，只有 `onclick="$.table.search()"`。因此不能靠「发现自己的
   id」，改用固定 id 梯子（1,2,3,100,1001,1002,2001,2002,1000,2000）直接探测。
3. **必须先自举本人身份，否则自己那条记录会被当成他人记录**：
   两阶段——先从 `owner 字段 == 登录名` 的记录学本人姓名（N4 由此学到「赵敏」），
   再判定「人名不在身份集合且 owner 也不是本人」的记录。这正是三态纪律要求的
   「没有身份基准就不下结论」。
4. **密钥里的 `#` 不是 YAML 注释**：N3 的 `sign.secret: GnDl@2022#SignKey`，
   用 `[^\s#]+` 解析会被截断成 `GnDl@2022`，签名永远验不过。只有「空白 + #」才是注释。

### 已知限制：WAF 限流目标上的参数注入

N5 的 WAF 是 20 req/min。全量扫描（82 插件）时请求额度被前面的插件打光，
`通用参数注入` 的基线请求只能拿到 429，因此该站在全量扫描下判 **UNKNOWN**
（不是 SAFE）。单独运行该插件时实测 **CONFIRMED**，能力本身有效。

已做的工程处理：
- 429 重试 2 次 + 4s 退避；
- 连续两个候选被限流即**早退**并如实报 UNKNOWN（避免 506s 空转，现为 113s）；
- 收紧「可达」判定：401/403/429 不算「已测试」，避免给出假 SAFE。
- 后续可做：全局自适应降速（检测到 429 时下调 `--rate`），已记入 ROADMAP。


