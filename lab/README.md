# 若依漏洞扫描器 — 本地验证靶场（Tier A 签名靶场）

> **用途**：在**合法、零风险**的前提下验证 `Ruoyi-Scan` 插件化扫描器的判定逻辑。
> 本靶场不发起任何对第三方资产的请求，仅供本地对拍（scanner ↔ target）。
>
> ⚠️ 真实目标只能是你**有权限测试**的资产（自建靶场 / 授权渗透 / 厂商 SRC 在 scope 内）。
> 严禁对 FOFA / Shodan 批量拉取的若依资产发起扫描，这属于非法侵入。

---

## 1. 靶场形态

| 项目 | 说明 |
|---|---|
| 技术栈 | Python Flask（无需 Java / Maven） |
| 模式 | `vuln`（全漏洞开启）/ `safe`（全修复，零漏洞）双模式 |
| 端口 | 环境变量 `LAB_PORT` 控制，默认 `8080` |
| 覆盖 | 精确复现 11 个插件的请求路径与判定签名 |

靶场响应特征与插件判定一一对应，因此可反向验证：
- **漏报**：vuln 模式下某 POC 未报 `CONFIRMED` → 插件判定逻辑缺陷
- **误报**：safe 模式下某 POC 误报 `CONFIRMED` → 插件判定过宽

---

## 2. 快速启动

### 方式 A：直接运行（推荐，秒级）

```bash
cd lab/
pip install -r requirements.txt

# vuln 模式（应全 CONFIRMED）
LAB_MODE=vuln LAB_PORT=8080 python server.py

# safe 模式（应全 SAFE，零误报）
LAB_MODE=safe LAB_PORT=8081 python server.py

# 可选：在登录页显示演示账号提示（源码不落任何凭据字面量）
LAB_DEMO_CRED="admin / admin123" LAB_MODE=vuln python server.py
```

### 方式 B：Docker

```bash
cd lab/
docker compose up --build        # 默认 vuln 模式，端口 8080
# 切换 safe 模式：编辑 docker-compose.yml 中 LAB_MODE=safe 后重跑
```

### 拟真前端（2026-10 新增）

靶场浏览器观感对齐真实 RuoYi-Vue，便于教学演示与人工访问：

- `/` 登录页：RuoYi-Vue 风格完整登录表单，可真实提交登录（vuln 模式登录成功并跳转后台，safe 模式返回「用户或密码错误」）
- `/index` 后台首页：侧边栏 + 统计卡 + 系统信息表，带 vuln/safe 模式徽章
- 全站 404：Spring Boot Whitelabel 错误页风格（与真实若依行为一致）

> 约束：以上页面均不改变插件判定签名——`<title>`、漏洞端点响应体、状态码零改动，
> vuln/safe 双模式对拍结果与升级前完全一致（已实测）。修改模板时注意：
> 页面文本不得含 WAF 裸子串关键词（如色值 `#f59a23` 会触发 F5 误判）、
> 版权年份结束年不得落在 `core/ruoyi_versions.py` 收录区间（详见 `server.py` 头部注释）。

---

## 3. 与扫描器对拍

另开终端，在**项目根目录**运行扫描器（需已装 `requests`）：

```bash
# vuln 模式对拍
python main.py -u http://127.0.0.1:8080

# safe 模式对拍（重点验证零误报）
python main.py -u http://127.0.0.1:8081
```

---

## 4. 预期结果表

### 4.1 VULN 模式（应全部命中）

| 插件 | 预期输出 | 判定签名 |
|---|---|---|
| 指纹识别 | `cms=ruoyi 置信度=0.70` | `login:RuoYi` + `keyword:RuoYi` |
| 任意文件读取 | `存在` | 响应含 `root:x:0:0` |
| 定时任务调用目标未校验 | `存在` | edit 写入后 list 回读可见（`job_invoke_target`，原名 `file_read_time`） |
| POST 报错注入（role） | `存在` | 响应含 `运行时异常` + `extractvalue` |
| POST 报错注入（dept） | `存在` | 响应含 `database()` |
| 任意文件上传 | `存在` | JSON 含 `url` 或 `fileName` |
| 定时任务 RCE | `存在` | 未鉴权进入业务层（code=200/500） |
| Thymeleaf/SpEL 注入 | `存在` | 响应含 `49` + 引擎关键字 |
| 未授权访问批量 | `存在` | Actuator/Druid/Swagger/后台 任一暴露 |
| 后台默认口令 | `存在` | 登录返回 `token` |
| Druid 弱口令爆破 | `登录成功 user=ruoyi pwd=123456` | JSON `success==true` |

### 4.2 SAFE 模式（应全部未命中，零误报）

- 9 个漏洞插件全部输出 `不存在`
- Druid 爆破**全部 `登录失败`**（旧逻辑 `"success":false` 子串误判已修复）

---

## 5. 已通过对拍验证的修复

在执行对拍过程中，发现并修复了以下真实缺陷：

| 缺陷 | 修复 |
|---|---|
| `druid_brute.py` 用 `'success' in text` 子串匹配，把 `{"success":false}` 误判为命中 | 改为解析 JSON 严格比对 `success is True`；非 JSON 退化为精确子串 `"success":true` |
| 靶场 safe 响应曾含 `success` 关键字 | 改为 `{'code':0,'message':'用户名或密码错误'}` |
| 回归测试 `test_hit_correct_password` mock 用裸 `success` 适配旧逻辑 | 改为合法 JSON `{"success": true, ...}` |

配套回归测试（无靶场也能跑）：`python tests/regression_ruoyi.py` → **30/30 通过**。

---

## 6. 覆盖范围说明（签名 vs 真实）

本靶场是**签名级**验证——验证的是「插件的匹配逻辑是否正确」，而非「真实漏洞的可利用性」。
例如：
- 文件上传插件验证的是「响应含 url/fileName 即判命中」，并未真的在靶场上写入 Webshell；
- 定时任务 RCE 验证的是「未鉴权进入业务层即判存在」，并未真的反弹 Shell。

若需验证**真实利用链路**（真实文件落地、真实命令执行），见 **Tier B（真实 RuoYi 部署）** 计划。

---

## 7. Tier B 计划（真实 RuoYi，待执行）

- `docker-compose` 起 MySQL + 构建/运行官方 RuoYi（JDK + Maven 或预构建 jar）
- 提供「漏洞重引入」说明（精确 `file:line`），使真实环境可验证文件上传与定时任务 RCE 的真实利用
- 与 Tier A 的差异：接近实战，但构建重、启动慢

> 是否执行 Tier B 由使用者决定；Tier A 已能满足「判定逻辑可信验证」的核心目标。

## 8. 真实响应靶场（v2.1，#109 验证级别升级）

与「签名靶场」互补：签名靶场返回约定 marker，只验证判定逻辑自洽；真实响应靶场返回
**真实产品响应结构**，验证插件在真实响应上能否识别。目录与端口：

| 目录 | 端口 | 覆盖 |
|---|---|---|
| `lab/real-ruoyi-response/` | 8087（`LAB_PROFILE=plus`→8094、`unauth`→8095） | 若依登录 / AjaxResult / sys_user 列表 / 代码生成预览 / dataScope 时间盲注 / Druid 登录 / 未授权 job 列表 |
| `lab/real-jeecg/` | 8088 | passwd 正文 / jmreport 上传与 SQL / queryUserByDepId 报错注入 |
| `lab/real-common/` | 8089 | 真实 `.git/HEAD`、`.env`；真实出站 SSRF/XXE（配合 `--oast`） |
| `lab/real-nacos/` | 8848 | Nacos accessToken / pageItems 列表 / 配置正文 |
| `lab/real-yudao/` | 8092 | Druid 监控 `ResultCode/Content` JSON |
| `lab/real-spring/` | 8086 | Spring Actuator 真实响应 + Spring Cloud Config `/application/default` |

验证结果、每插件证据与复跑命令见 [REAL-RESPONSE-V21.md](REAL-RESPONSE-V21.md)。

> 2026-12-30 更新：`lab/real-ruoyi-response/server.py` 增加版本/形态开关（只影响 `/system/role/list` 的 `dataScope` 注入分支，且 GET/POST 都先鉴权）：
> - 默认（无环境变量）为 v4.6.0 漏洞形态：未登录返回 `{"code":401,"msg":"认证失败，无法访问系统资源","data":null}`；登录后 `GET /system/role/list` 返回 `{"msg":"不支持' GET'请求","code":500}`，`POST /system/role/list` 的 `params[dataScope]` 注入返回 `XPATH syntax error: '~ry~'`；
> - `LAB_VERSION=4.6.2+`（4.6.2 / 4.7.8 / 4.8.0 / 4.8.3 等）、`LAB_MODE=safe/fixed` 或 `LAB_PROFILE=safe/fixed` → 修复形态：登录后 POST 的 `params[dataScope]` 注入返回正常角色列表 JSON；
> - `LAB_PROFILE=plus` / `unauth` 保持原有 /`prod-api` job 列表形态，可与上述开关组合；`LAB_PROFILE` 其余值（如默认 `ruoyi`）不改变漏洞默认形态。
Redis 未授权用真实容器：`docker run -d --rm -p 16379:6379 redis:7-alpine`。

> 这些靶场同样只用于本机/授权测试；SSRF/XXE 靶场只允许回环出站，不会被当成开放代理。



## v2.4.0 新只读 POC 验收靶场

`lab/real-jeecg-v240/` 是 2026-12-06 新增的 JeecgBoot 3.9.5 响应形态靶场，用于验证
v2.4.0 的 AI/RAG、用户组、公告附件、`/sys/api`、导出与 RuoYi 注册前置条件等只读能力：

```powershell
cd lab/real-jeecg-v240
$env:LAB_MODE="vuln"; $env:LAB_PORT="19400"
python server.py
# 另一终端在项目根执行：
python main.py -u http://127.0.0.1:19400/ --cms jeecgboot -p `
  --surface-account low:lowpass --report <dir> --report-format json `
  --no-pause --no-cta --skip-preflight
```

实测结果见 `lab/real-jeecg-v240/VERIFY-v2.4.0.md`：vuln 12 个 CONFIRMED（含 JimuReport / Nacos 3.x / 字典 SQLi / 部门用户列表）、
Jeecg 与 RuoYi 两种 CMS 的 safe 模式均 0 误报，evidence 无敏感值泄漏。
