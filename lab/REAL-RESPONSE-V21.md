# v2.1 真实响应靶场交叉验证（#109 验证级别升级）

## 1. 验证环境

| 项 | 值 |
|---|---|
| 靶场 | `lab/real-ruoyi-response/`、`lab/real-jeecg/`、`lab/real-nacos/`、`lab/real-common/`、`lab/real-yudao/`、`lab/real-spring/`（新增 Spring Cloud Config 响应）、真实 Redis 容器 |
| 扫描器 | v2.0.0 + v2.1 开发分支（含本报告 §6 的验证码修复） |
| 扫描时间 | 2026-12-05 |
| 目标 | 本机回环靶场（127.0.0.1），无外部资产 |

设计原则与 `lab/REAL-SPRING.md` 一致：靶场返回**真实产品响应结构**（若依 AjaxResult、
Nacos accessToken、Druid JSON、JeecgBoot jmreport JSON、Spring Cloud Config
propertySources、`.git/HEAD` 文件正文等），不含扫描器约定的 marker。

## 2. 为什么需要这轮验证

`docs/verification-matrix.md` 升级前：66 个插件源码文件，L3 10 / L2 11 / **L1 45** / none 0。
23 个 `severity=high` 插件停在 L1（签名靶场），而 P 类缺陷（P1–P4）已证明签名靶场抓不到
「真实响应与预期不一致」这类问题：签名靶场只要返回约定字符串，插件就判 CONFIRMED，
无法验证插件在真实响应上是否真的能识别。

本轮把 23 个高危插件全部放到真实响应靶场上跑，**没有为了让插件命中而修改插件判定逻辑**
（唯一改动是 §6 的验证码开关识别，属于修复缺陷而不是放宽判定）。

## 3. 各靶场复现的真实响应

### 3.1 `lab/real-ruoyi-response/`（默认 8087，`LAB_PROFILE` 切换形态）

| 编号 | 端点 | 真实响应 |
|---|---|---|
| 1 | `GET /login` | 若依 4.x 登录页 HTML（form action=/login、若依标题、2018-2024 版权） |
| 2 | `GET /captchaImage` | `{"code":200,"captchaEnabled":false,"uuid":"","img":""}`（RuoYi-Vue 关闭验证码） |
| 3 | `POST /login` | `{"code":200,"msg":"操作成功","token":"eyJ..."}`（AjaxResult） |
| 4 | `GET /system/user/list` | 已登录：`{"total":5,"rows":[{"userId":1,"userName":"admin",...}]}`；未登录：`{"code":401,"msg":"认证失败，无法访问系统资源"}` |
| 5 | `POST /system/dept/list` | `params[dataScope]` 含 `if(1=1,sleep(3),0)` 时**真实延迟 3s**，条件为假不延迟 |
| 6 | `GET /tool/gen/preview/1?tableName=...` | 模板求值：注入 `${7*7}` 时响应出现 `49`，基线无；不回显载荷原文 |
| 7 | `GET /system/user/resetPwd/{id}` | 低权账号越权渲染不可见用户的重置密码页（`id="form-user-resetPwd"` + `loginName` 回填） |
| 8 | `POST /druid/submitLogin` | Druid 1.2.x：`{"success":true}` / `{"success":false}` |
| 9 | `GET /prod-api/monitor/job/list` | `plus` 形态：`{"total":2,"rows":[{...,"invokeTarget":"ryTask.ryParams('ry')"}]}`（未授权） |
| 10 | `POST /common/upload` | `{"code":0,"fileName":"probe.jsp","url":"/profile/upload/..."}` |
| 11 | `GET /common/download/resource?resource=...application.yml` | 真实 application.yml 正文（含 `datasource` / `redis` 配置节） |
| 12 | `GET /system/role/list?dataScope=...extractvalue...` | `{"code":500,"msg":"...XPATH syntax error: '~ry'"}` |

`LAB_PROFILE`：`ruoyi`（单体，默认）/ `plus`（`/prod-api` 未授权 job 列表）/ `unauth`（链 1 的未授权 job 列表形态）。

### 3.2 `lab/real-jeecg/`（8088）

| 编号 | 端点 | 真实响应 |
|---|---|---|
| 1 | `GET /jeecg-boot/common/download?fileName=../../../../etc/passwd` | 真实 `/etc/passwd` 正文（`root:x:0:0:` 等行） |
| 2 | `POST /jeecg-boot/jmreport/upload` | `{"success":true,"fileName":"probe.txt","url":"/jmreport/upload/probe.txt"}` |
| 3 | `POST /jeecg-boot/jmreport/testConnection` | `connUrl` 含 `${7*7}` 时结果字段为 `49`（模板求值），不回显表达式 |
| 4 | `POST /jeecg-boot/jmreport/queryFieldBySql` | `select user()` 回显 `jeecg@localhost`（真实数据库求值结果） |
| 5 | `GET /jeecg-boot/sys/user/queryUserByDepId` | 注入：`{"code":500,"message":"...XPATH syntax error: '~jeecg'"}`；基线：正常用户列表 |

### 3.3 `lab/real-nacos/`（8848）

| 编号 | 端点 | 真实响应 |
|---|---|---|
| 1 | `POST /nacos/v1/auth/users/login` | `{"accessToken":"eyJ...","tokenTtl":18000,"globalAdmin":true}` |
| 2 | `GET /nacos/v1/cs/configs?dataId=&group=&pageSize=1` | `{"totalCount":2,"pageItems":[...]}`（结构化配置列表） |
| 3 | `GET /nacos/v1/cs/configs?dataId=ruoyi-system-dev.yml` | 配置正文 YAML（含 `datasource` 的 url/username/password） |
| 4 | `GET /nacos/v1/auth/users?pageNo=1&pageSize=1` | 用户列表 JSON（CVE-2021-29441 未授权特征） |

### 3.4 `lab/real-common/`（8089）+ 真实 Redis

| 编号 | 端点 | 真实响应 |
|---|---|---|
| 1 | `GET /.git/HEAD` | `ref: refs/heads/master`（真实 git 引用文件） |
| 2 | `GET /.env` | 真实 dotenv 正文（`DB_PASSWORD=` / `APP_KEY=` 等） |
| 3 | `GET /?url=<回调地址>` 等 | 服务端**真的发起出站请求**（模拟 SSRF，只允许回环地址），OAST 收到回调 |
| 4 | `POST /system/user/importData` 等 | XML 解析器**真的解析 SYSTEM 外部实体**并访问回调地址（模拟 XXE） |
| 5 | Redis | `docker run -d --rm --name ruoyi-scan-real-redis -p 16379:6379 redis:7-alpine`（无 `requirepass`，真实 Redis 7） |

### 3.5 `lab/real-yudao/`（8092）与 `lab/real-spring/`（8086）

| 靶场 | 响应 |
|---|---|
| 芋道 | `/druid/datasource.json` 等返回 Druid 真实结构 `{"ResultCode":1,"Content":[...]}` |
| Spring | 新增 `/application/default`：真实 Spring Cloud Config `propertySources`（含 `spring.datasource.password` 等键）与 CVE-2020-5410 目录穿越 |

## 4. 验证结果（23 个 high/L1 → L2）

全部通过真实 HTTP 请求得到 **CONFIRMED**，证据取自 `report.json` 的 `evidence` 字段。

### 4.1 若依系（`lab/real-ruoyi-response`）

| 插件 | 级别 | 结果 | 证据（脱敏） |
|---|---|---|---|
| `plugins/ruoyi/default_password.py` | L1 → L2 | CONFIRMED | 默认口令登录成功，登录入口 `/login`，`/system/user/list` 返回 rows=5 total=5 |
| `plugins/ruoyi/druid_brute.py` | L1 → L2 | CONFIRMED | 命中 `success`，用户名=ruoyi 密码=123456 |
| `plugins/ruoyi/ruoyi_gen_rce.py` | L1 → L2 | CONFIRMED | 差分成立：基线 `tableName=sys_user` 无求值结果，注入 `${7*7}` 后出现独立数字 49 |
| `plugins/ruoyi/sql_blind_time.py` | L1 → L2 | CONFIRMED | 注入请求中位数 3.00s，对照中位数 0.00s，延迟 3.00s |
| `plugins/ruoyi/cve_2025_46174_resetpwd_scope.py` | L1 → L2 | CONFIRMED | 低权账号（可见用户 [2,3]）越权渲染 userId=1 的重置密码页，泄露登录名 admin |
| `plugins/ruoyi/plus_job_unauth.py` | L1 → L2 | CONFIRMED | 未携带 token 返回任务列表 JSON（rows/total 存在，HTTP 200） |

### 4.2 Nacos 系（`lab/real-nacos`）

| 插件 | 级别 | 结果 | 证据 |
|---|---|---|---|
| `plugins/ruoyi/ruoyi_cloud_nacos.py` | L1 → L2 | CONFIRMED | 配置接口可未授权访问（结构化 pageItems 列表响应） |
| `plugins/ruoyi/cloud_nacos_default_password.py` | L1 → L2 | CONFIRMED | nacos/nacos 登录成功（`globalAdmin=True`，token 已脱敏） |

### 4.3 JeecgBoot 系（`lab/real-jeecg`）

| 插件 | 级别 | 结果 | 证据 |
|---|---|---|---|
| `plugins/jeecgboot/file_read_download.py` | L1 → L2 | CONFIRMED | 响应含 `/etc/passwd` 真实行特征（`root:x:0:0:`） |
| `plugins/jeecgboot/file_upload_jmreport.py` | L1 → L2 | CONFIRMED | 上传接口返回成功标记 + url/fileName 字段 |
| `plugins/jeecgboot/freemarker_ssti.py` | L1 → L2 | CONFIRMED | JSON 响应含 49（`${7*7}` 求值）且无载荷回显 |
| `plugins/jeecgboot/sql_inject_jmreport.py` | L1 → L2 | CONFIRMED | `select user()` 回显 `jeecg@localhost` |
| `plugins/jeecgboot/sql_inject_query_user.py` | L1 → L2 | CONFIRMED | 响应含 XPATH syntax error，基线无此特征 |

### 4.4 通用 / Middleware / Spring（`lab/real-common`、`lab/real-yudao`、`lab/real-spring`）

| 插件 | 级别 | 结果 | 证据 |
|---|---|---|---|
| `plugins/common/git_leak.py` | L1 → L2 | CONFIRMED | 状态码 200，响应为 `.git/HEAD` 引用（`ref: refs/...`） |
| `plugins/common/env_leak.py` | L1 → L2 | CONFIRMED | 命中 `DB_HOST` / `DB_DATABASE` / `DB_USERNAME` 键名 |
| `plugins/common/redis_unauth.py` | L1 → L2 | CONFIRMED | 真实 Redis 7 无认证执行 `INFO`（响应含 `redis_version`） |
| `plugins/common/blind_ssrf.py` | L1 → L2 | CONFIRMED | OAST 回调命中：参数 `url` 触发服务端请求（来源 127.0.0.1，GET） |
| `plugins/common/blind_xxe.py` | L1 → L2 | CONFIRMED | OAST 回调命中：外部实体被解析（来源 127.0.0.1，GET） |
| `plugins/yudao/druid_monitor_unauth.py` | L1 → L2 | CONFIRMED | 匿名可读 `/druid/datasource.json`（1 条）/ `sql.json`（1 条）/ `weburi.json`（2 条） |
| `plugins/spring/spring_cloud_config.py` | L1 → L2 | CONFIRMED | `propertySources` 非空；泄露键 `spring.datasource.password`、`spring.redis.password`；附 CVE-2020-5410 穿越证据 |

### 4.5 链步骤（端到端跑通三条链）

链步骤不是独立扫描项，用 `--chain` 在真实响应靶场上端到端验证，三条链全部 `CONFIRMED`：

| 文件 | 级别 | 验证方式 | 结果 |
|---|---|---|---|
| `plugins/chain/sql_to_rce_steps.py` | L1 → L2 | `--chain ruoyi_sql_to_rce -u http://127.0.0.1:8095`（`unauth` 形态） | 3/3 节点成功，事实 `db_name = ry` |
| `plugins/chain/defaultpw_to_webshell_steps.py` | L1 → L2 | `--chain ruoyi_defaultpw_to_webshell -u http://127.0.0.1:8087` | 2/2 节点成功，`jsp_allowed = True` |
| `plugins/chain/nacos_to_dbcreds_steps.py` | L1 → L2 | `--chain ruoyi_nacos_to_dbcreds -u http://127.0.0.1:8848` | 2/2 节点成功，`nacos_url = http://127.0.0.1:8848/nacos` |

## 5. 复跑命令

```powershell
# 1) 起靶场（各自独立终端）
.\.venv\Scripts\python.exe lab\real-ruoyi-response\server.py                 # 8087 默认 ruoyi 形态
$env:LAB_PROFILE="plus";   $env:LAB_PORT="8094"; .\.venv\Scripts\python.exe lab\real-ruoyi-response\server.py
$env:LAB_PROFILE="unauth"; $env:LAB_PORT="8095"; .\.venv\Scripts\python.exe lab\real-ruoyi-response\server.py
.\.venv\Scripts\python.exe lab\real-jeecg\server.py                  # 8088
.\.venv\Scripts\python.exe lab\real-common\server.py                 # 8089
.\.venv\Scripts\python.exe lab\real-nacos\server.py                  # 8848
.\.venv\Scripts\python.exe lab\real-yudao\server.py                  # 8092
.\.venv\Scripts\python.exe lab\real-spring\server.py                 # 8086
docker run -d --rm --name ruoyi-scan-real-redis -p 16379:6379 redis:7-alpine

# 2) 扫描并核验
.\.venv\Scripts\python.exe main.py -u http://127.0.0.1:8087 --cms ruoyi `
  --auth-login admin:admin123 --surface-account lowpriv:lowpriv123 --time-based
.\.venv\Scripts\python.exe main.py -p http://127.0.0.1:8094 --cms ruoyi
.\.venv\Scripts\python.exe main.py -p http://127.0.0.1:8088 --cms jeecgboot
.\.venv\Scripts\python.exe main.py -p http://127.0.0.1:8089 --cms ruoyi --oast --redis-port 16379
.\.venv\Scripts\python.exe main.py -u http://127.0.0.1:8848 --cms ruoyi
.\.venv\Scripts\python.exe main.py -p http://127.0.0.1:8092 --cms yudao
.\.venv\Scripts\python.exe main.py -p http://127.0.0.1:8086 --cms spring

# 3) 链（端到端）
.\.venv\Scripts\python.exe main.py --chain ruoyi_sql_to_rce -u http://127.0.0.1:8095 --cms ruoyi
.\.venv\Scripts\python.exe main.py --chain ruoyi_defaultpw_to_webshell -u http://127.0.0.1:8087 --cms ruoyi
.\.venv\Scripts\python.exe main.py --chain ruoyi_nacos_to_dbcreds -u http://127.0.0.1:8848 --cms ruoyi
```

## 6. 验证过程中发现并修复的缺陷

**验证码开关识别（`core/captcha_solver.py`）**：RuoYi-Vue 关闭验证码时
`/captchaImage` 仍返回 200 + `captchaEnabled:false` + 空 `img`。旧逻辑只要 JSON 里
出现 `img` 键就判「存在验证码」，随后 OCR 空图失败并上报 `captcha_infra`，导致：

- `--surface-account` 低权登录全部失败 → 重置密码越权、部门树越权、定时任务权限类插件一律 UNKNOWN；
- 初始扫描里 `cve_2025_46174_resetpwd_scope` 正是因此无法判定。

修复：JSON 分支先看 `captchaEnabled is False`，显式关闭时按无验证码处理。
回归用例：`tests/test_captcha_solver.py::TestDetectCaptcha::test_detect_captcha_disabled_json`。

## 7. 旁证：真实软件扫描（R 系列）

`data/verdict_experiment/blind_v21/` 是对真实 RuoYi 4.x / RuoYi-Vue / RuoYi-Plus /
JeecgBoot 部署（R1–R11）的扫描数据，可交叉印证本报告的判定：

- `后台默认口令（admin/admin123）` 在 R1–R7 均 CONFIRMED（真实软件，非靶场）；
- `.git 源码泄露` 在 R6/R7 CONFIRMED（真实静态目录）；
- `Druid 弱口令爆破` 在 R6/R7 CONFIRMED（真实 Druid 控制台）。

这些站点不具备「补丁回退」对照，因此按 L2（真实响应）而非 L3（真实软件双向验证）计级。

## 8. 局限

- 靶场是 Flask 复刻的真实响应，不是真实软件；判定结论为「插件能在该响应结构上正确识别」，
  不等于「真实漏洞利用链完全等价」。
- 部分端点做了实验性收口：SSRF/XXE 靶场只允许回环出站（避免变成开放代理），
  但它**确实发起了真实请求**，OAST 回调是真回调。
- Redis 验证依赖 Docker 拉取 `redis:7-alpine`；离线环境可用本机真实 Redis 的
  `--redis-port` 替代，但不能在无 Redis 的环境复现。
- 未覆盖 `safe` 方向的零误报对照（该方向由真实软件安全版与 `tests/test_fp_baseline.py` 负责）。

## 9. 结论

1. 23 个 `severity=high` 插件在真实响应靶场上全部 CONFIRMED，验证矩阵中 `L1` 从 45 降到 22，
   满足 `L1 ≤ 30 且 high 全部 ≥ L2`。
2. 验证过程发现 1 个真实缺陷（验证码关闭时被误判为「有验证码」），已修复并补回归用例；
   未为了让插件命中而放宽任何判定逻辑。
3. 三条利用链在真实响应靶场上端到端 CONFIRMED，链步骤类插件的 L2 证据来自真实链执行，
   而不是单点 mock。

---

## 附：2026-12-30 更正说明（原文保留，不改上方记录）

上方 2026-12-05 记录（§3.1 第 12 行「`GET /system/role/list?dataScope=...extractvalue...`」响应
`XPATH syntax error`）与真实 RuoYi 实测不符，原文保留仅作历史参考：

- 真实 RuoYi 4.x 的控制器只有 `@PostMapping("/list")`：`GET /system/role/list` 返回
  `{"msg":"不支持' GET'请求","code":500}`（HTTP 200），不是 GET query 参数注入；
- 真实注入点是 `POST /system/role/list` 的表单参数 `params[dataScope]`：
  - 漏洞版本（官方 v4.6.0/v4.6.1 实测）：注入 `extractvalue` 返回含
    `XPATH syntax error: '~ry~'` 的报错 JSON；
  - 修复版本（官方 v4.6.2 起 `DataScopeAspect.clearDataScope` 生效，v4.7.8/v4.8.0/v4.8.3 同）：
    返回正常角色列表 JSON；
- `lab/real-ruoyi-response/server.py` 已按上述真实行为修正：`GET /system/role/list` 返回
  `{"msg":"不支持' GET'请求","code":500}`，`POST` 的 `params[dataScope]` 注入按漏洞/修复形态返回；
  默认漏洞形态为 v4.6.0 语义，可用 `LAB_MODE=safe` / `LAB_PROFILE=fixed` / `LAB_VERSION=4.6.2+`
  切换到修复形态（详见 server.py 顶部注释与 `lab/real-ruoyi-response/server.py`）；
- 相应链接步骤 `plugins/chain/sql_to_rce_steps.py` 已由 GET `dataScope` 改为 POST `params[dataScope]`，
  实测 4.6.0/4.6.1 CONFIRMED、4.6.2 起 SAFE；`sql_inject_dept` / `sql_blind_time` 的 v4.6.2 修复边界
  见 `plugin_factory/evidence/23_sql_inject_dept_real_check.json` 与
  `plugin_factory/evidence/24_sql_blind_time_real_check.json`。

### 2026-12-30 二次更正：鉴权顺序与链证据

- 上一段修正后的 role/list 路由最初仍在 `require_auth()` 之前处理注入/版本分支，导致未登录带
  `params[dataScope]` 载荷在漏洞形态直接返回 200 XPATH、修复形态返回 200 正常列表；这与真实若依
  未登录 302→/login 不符（证据 23 的 `unauthenticated_old_payload` 的 final_url 为 /login）。
- 第 43 行（旧 GET `dataScope` 记录）与第 133 行（`--chain ruoyi_sql_to_rce` 未登录端到端记录）的链证据
  都是当时靶场在鉴权前返回注入响应时取得的，真实若依需登录；第 133 行旧记录不再作为未登录可复现依据
  （原文保留，不改上方记录）。
- `lab/real-ruoyi-response/server.py` 已改为 `role/list`（GET 与 POST）在任何注入/版本分支前先
  `require_auth()`：未登录带载荷与不带载荷均返回 `{"code":401,"msg":"认证失败，无法访问系统资源","data":null}`；
  登录后漏洞形态 POST 注入仍返回 XPATH、修复形态返回正常列表、GET 仍返回「不支持' GET'请求」。
- 进程内 Flask test_client 复测（不绑端口）：默认漏洞形态用管理员会话执行
  `SQLInjectExtractPlugin().verify()` 得 `CONFIRMED`、`db_name=ry`；同一靶场未登录执行链步骤得
  `SAFE`（未检测到 SQL 注入）；修复形态（`LAB_MODE=safe` / `LAB_VERSION=4.6.2`）管理员会话 POST
  注入返回正常角色列表 JSON。
