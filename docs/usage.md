# Ruoyi-Scan 用户指南

> 版本：2.0.0 ｜ 作者：XIABAI ｜ 适用对象：安全工程师 / 渗透测试人员 / DevSecOps 工程师
>
> 本指南详细说明 Ruoyi-Scan 的安装、各扫描模式、配置、模板、WAF 绕过、利用链、报告输出、Web API、认证扫描、分布式扫描、CI/CD 集成、OAST / Cloud 能力与在线更新等内容。所有示例命令均可直接复制运行。

---

## 目录

- [安装方式](#安装方式)
  - [源码安装](#源码安装)
  - [Docker 安装](#docker-安装)
  - [依赖要求](#依赖要求)
- [扫描模式详解](#扫描模式详解)
  - [-p 漏洞检测模式](#-p-漏洞检测模式)
  - [-m 目录扫描模式](#-m-目录扫描模式)
  - [-u 综合扫描模式](#-u-综合扫描模式)
  - [-l 登录爆破模式](#-l-登录爆破模式)
  - [-f 批量扫描模式](#-f-批量扫描模式)
  - [--passive 被动代理模式](#--passive-被动代理模式)
- [配置文件](#配置文件)
- [扫描模板](#扫描模板)
- [WAF 绕过](#waf-绕过)
- [漏洞利用链](#漏洞利用链)
- [报告输出](#报告输出)
- [Web API 服务](#web-api-服务)
- [MCP Server（外部 AI 助手接入）](#mcp-server外部-ai-助手接入)
- [内置 Agent（枚依助手）](#内置-agent枚依助手)
- [认证扫描](#认证扫描)
- [分布式扫描](#分布式扫描)
- [CI/CD 集成](#cicd-集成)
- [性能优化](#性能优化)
- [参数速查](#参数速查按功能分组)

---

## 安装方式

Ruoyi-Scan 采用 PEP 621 元数据规范，提供源码安装与 Docker 安装两种方式。**核心依赖仅 `requests`（零系统级依赖）**，`requests-mock` 仅用于测试；其余能力通过可选依赖组按需启用。

### 源码安装

适合二次开发、调试或需要最新未发布特性的场景：

```bash
# 1. 克隆仓库
git clone https://github.com/xiabai2008/Ruoyi-Scan.git
cd Ruoyi-Scan

# 2. 可编辑模式安装（修改源码即时生效）
pip install -e .

# 3. 按需安装可选依赖（开发场景推荐 dev + all）
pip install -e ".[dev,all]"

# 4. 按需安装特定功能组（推荐生产环境，减小依赖体积）
pip install -e ".[report]"          # PDF / Word / Excel 报告增强
pip install -e ".[serve]"           # FastAPI Web API + WebSocket（交互文档 /docs）
pip install -e ".[distributed]"     # Redis 分布式扫描（master/worker）
pip install -e ".[yaml]"            # --config YAML 配置文件支持
pip install -e ".[lab]"             # 内置 Flask 靶场环境
pip install -e ".[adversarial]"     # 对抗型传输层（Scrapling，约 150MB+ 浏览器二进制）

# 5. 组合安装
pip install -e ".[report,serve,yaml]"

# 6. 直接通过 main.py 运行
python main.py -p http://target:8080/

# 7. 运行测试验证安装
python -m pytest tests/ -q
python tests/regression_ruoyi.py
python tests/regression_spring.py
```

> 提示：可编辑模式（`-e`）下，`ruoyi-scan` 命令同样可用，且对源码的修改立即生效，适合插件开发与调试。

#### 各可选依赖组说明

| 依赖组 | 启用的功能 | 包含的 Python 包 | 推荐场景 |
|--------|-----------|-----------------|---------|
| （核心） | 漏洞检测、指纹识别、三态判定、HTML/JSON/CSV/SARIF 报告、CLI、插件 SDK | `requests`、`requests-mock` | 所有场景必装 |
| `report` | PDF / Word / Excel 报告 | `reportlab`、`python-docx`、`openpyxl` | 需要交付正式报告 |
| `serve` | Web API 服务、WebSocket 实时推送、OpenAPI 文档 | `fastapi`、`uvicorn[standard]` | 团队共享、远程调用 |
| `distributed` | Redis Master-Worker 分布式扫描 | `redis` | 大规模批量扫描 |
| `yaml` | `--config` YAML 配置文件 | `pyyaml` | 复杂参数固化 |
| `lab` | 内置 Flask 靶场（用于测试） | `flask` | 本地验证、POC 开发 |
| `adversarial` | 对抗型传输层（Scrapling 指纹伪装 / 隐身浏览器，绕过 CF/JS 挑战） | `scrapling[fetchers]`（含 playwright / patchright / curl_cffi，需另装浏览器二进制） | 目标启用 Cloudflare Turnstile / JS 挑战 |
| `all` | 上述除 `adversarial` 外的全部 | 除 Scrapling 外 | 全功能体验（不含约 150MB+ 浏览器二进制） |
| `dev` | 测试与开发工具 | `pytest`、`ruff`、`mypy` 等 | 贡献代码、运行测试 |

### Docker 安装

生产推荐的隔离部署方式，提供多阶段构建、非 root 用户运行的安全镜像。

**1. 构建镜像**

```bash
docker build -t ruoyi-scan .
```

**2. 单次扫描任务**

```bash
# 基本扫描
docker run --rm ruoyi-scan -p http://target:8080/

# 扫描并将报告挂载到宿主机
docker run --rm -v "$(pwd)/reports:/app/reports" ruoyi-scan \
  -p http://target:8080/ --report /app/reports --report-format all

# 使用环境变量传递 API Key
docker run --rm -e RUOYI_SCAN_API_KEY=your-secret ruoyi-scan \
  -p http://target:8080/ --api-key your-secret
```

**3. 启动 Web API 服务**

```bash
docker run --rm -p 8000:8000 ruoyi-scan \
  --serve --host 0.0.0.0 --port 8000

# 带鉴权
docker run --rm -p 8000:8000 \
  -e RUOYI_SCAN_API_KEY=your-secret \
  ruoyi-scan --serve --host 0.0.0.0 --port 8000 --api-key your-secret
```

**4. Docker Compose 一键部署（推荐）**

```bash
# 启动全部服务（扫描器 + API + 2 个签名靶场）
docker compose up -d

# 扫描内置靶场
docker compose run --rm scanner -p http://lab-ruoyi:8080/ --report /app/reports

# 启动监控栈（Prometheus + Grafana）
docker compose --profile monitor up -d
# Grafana:      http://localhost:3000  (admin/admin)
# Prometheus:   http://localhost:9090

# 清理
docker compose down
```

| 服务 | 端口 | 说明 |
|------|------|------|
| scanner | - | 扫描器 CLI（通过 `docker compose run` 调用） |
| api | 8000 | FastAPI Web API + WebSocket（交互文档 `/docs`） |
| lab-ruoyi | 8080 | 若依签名靶场（vuln 模式） |
| lab-spring | 8091 | Spring Boot 签名靶场（vuln 模式） |
| prometheus | 9090 | 指标采集（需 `--profile monitor`） |
| grafana | 3000 | 监控面板（需 `--profile monitor`） |

### 依赖要求

| 类别 | 要求 | 说明 |
|------|------|------|
| Python 版本 | **3.8+**（推荐 3.10 ~ 3.12） | 已在 3.8 / 3.9 / 3.10 / 3.11 / 3.12 测试通过 |
| 操作系统 | 跨平台 | Windows / Linux / macOS 均可 |
| 核心依赖 | `requests>=2.28`、`requests-mock>=1.11` | 零系统级依赖 |
| Docker | Docker 20.10+、Docker Compose v2+ | 仅 Docker 部署场景需要 |
| Redis | Redis 6.0+ | 仅 `--distributed` 模式需要 |

#### 可选依赖与功能对照表

| 功能 | 需要的依赖组 | 关键参数 |
|------|------------|---------|
| PDF / Word / Excel 报告 | `report` | `--report-format pdf/docx/xlsx` |
| Web API | `serve` | `--serve` |
| 分布式 Master-Worker | `distributed` | `--distributed master/worker` |
| YAML 配置文件 | `yaml` | `--config config.yaml` |
| 内置靶场 | `lab` | 源码仓库内：`LAB_MODE=vuln python lab/server.py`（`lab/README.md` 有全部档位） |
| 对抗型传输层 | `adversarial` | `--adversarial-transport` |
| 其余全部能力 | `all` | 一键全开（不含 `adversarial`） |

---

## 扫描模式详解

Ruoyi-Scan 提供 6 种扫描模式，覆盖从单点验证到全量攻防演练的不同场景。

### -p 漏洞检测模式

**适用场景**：已知目标为若依/Spring Boot 系统，需快速验证已知漏洞（POC 检测）。这是最常用的模式，仅做存在性验证，不做实际破坏。

**核心特性**：
- 自动指纹识别（favicon hash + 特征路径 + 关键字）
- 多版本适配（RuoYi 4.2 / 4.7 / v5 版本感知 POC 过滤）
- 三态判定：CONFIRMED（确认存在）/ SAFE（确认不存在）/ UNKNOWN（无法判定）
- 63 个 POC：若依 23 个 + Spring Boot 14 个 + 通用 16 个 + JeecgBoot 8 个 + 芋道 2 个

**示例命令**：

```bash
# 1. 基础漏洞扫描
ruoyi-scan -p http://target:8080/

# 2. 跳过指纹识别，手动指定 CMS
ruoyi-scan -p http://target:8080/ --cms ruoyi
ruoyi-scan -p http://target:8080/ --cms spring

# 3. 配合并发与限速（生产环境推荐）
ruoyi-scan -p http://target:8080/ --threads 10 --rate 20 --timeout 10

# 4. 通过代理扫描（如 BurpSuite 调试）
ruoyi-scan -p http://target:8080/ --proxy http://127.0.0.1:8080

# 6. 启用 WAF 自动绕过
ruoyi-scan -p http://target:8080/ --bypass-waf auto

# 7. 生成全格式报告
ruoyi-scan -p http://target:8080/ --report ./reports --report-format all

# 8. 启动 OAST 回调服务器（带外盲漏洞验证用，独立进程）
# 扫描侧带外验证（Log4j/盲 SSRF/盲 XXE）
ruoyi-scan -p http://target/ --oast --oast-host <目标可达IP> --oast-bind 0.0.0.0

# 只启动独立回调服务器
# 扫描侧带外验证（Log4j/盲 SSRF/盲 XXE）
ruoyi-scan -p http://target/ --oast --oast-host <目标可达IP> --oast-bind 0.0.0.0

# 只启动独立回调服务器
ruoyi-scan --oast-server

# 9. 启用业务逻辑检测（IDOR / 越权 / 参数篡改 / 竞争条件）
ruoyi-scan -p http://target:8080/ --logic-scan
```

**输出说明**：
- 实时输出至 stdout：每个 POC 的执行结果（CONFIRMED/SAFE/UNKNOWN）；stderr 只有运行期 WARNING/调试日志
- 退出码：普通扫描 0 = 扫描完成（无论是否发现漏洞）；`--ci` 模式 0=通过 / 1=发现超阈值漏洞 / 2=扫描异常；
  参数错误 = 2；目标不可达（预检失败）= 3（`EXIT_UNREACHABLE`）；批量部分目标未扫到 = 4（`EXIT_PARTIAL`）
- 报告文件：根据 `--report` 与 `--report-format` 生成到指定目录
- 三态纪律：`SAFE` 必须带判定证据；插件返回空证据的 SAFE 会被统一降级为 `UNKNOWN`（不可复核的结论不冒充"确认不存在"）

### -m 目录扫描模式

**适用场景**：探测目标的隐藏路径、备份文件、敏感目录（如 `/druid/`、`/actuator/`、`/.git/`），用于信息收集阶段。

**示例命令**：

```bash
# 1. 基础目录扫描
ruoyi-scan -m http://target:8080/

# 2. 高并发扫描（注意目标承受能力）
ruoyi-scan -m http://target:8080/ --threads 20 --rate 50

# 3. 通过代理池轮换 IP（避免被封）
ruoyi-scan -m http://target:8080/ \
  --proxy-file proxies.txt --proxy-rotate round-robin

# 4. 结合爬虫深入发现
ruoyi-scan -m http://target:8080/ --crawl --crawl-depth 3 --crawl-max-pages 100

# 5. 子域名枚举 + 目录扫描
ruoyi-scan -m http://target.com/ --subdomain

# 6. JS 端点提取（从 JS 文件中提取 API 路径）
ruoyi-scan -m http://target:8080/ --js-extract
```

**字典文件**：内置字典位于 `data/` 目录，覆盖若依/Spring 常见路径。

### -u 综合扫描模式

**适用场景**：一站式完整渗透测试，自动执行「目录扫描 + 漏洞检测 + 登录爆破」三阶段，适合对单个目标做全面体检。

**示例命令**：

```bash
# 1. 综合扫描（一站式）
ruoyi-scan -u http://target:8080/

# 2. 指定口令字典级别
ruoyi-scan -u http://target:8080/ --pass-level top100     # 快速
ruoyi-scan -u http://target:8080/ --pass-level top1000    # 平衡
ruoyi-scan -u http://target:8080/ --pass-level full       # 全量（耗时较长）

# 3. 综合扫描 + 端口扫描 + 服务识别
ruoyi-scan -u http://target:8080/ --portscan

# 4. 综合扫描 + 业务逻辑漏洞检测
ruoyi-scan -u http://target:8080/ --logic-scan \
  --logic-endpoints endpoints.txt --logic-concurrency 20

# 5. 综合扫描 + 全格式报告
ruoyi-scan -u http://target:8080/ --report ./reports --report-format all

# 6. 使用 deep 模板（深度扫描）
ruoyi-scan -u http://target:8080/ --template deep

# 7. 自定义 context-path（二开/非标准部署）
#    扫描器默认自动探测（含 Set-Cookie Path / 302 Location / JS baseURL 线索），
#    探测不出时用 --base-path 显式指定
ruoyi-scan -u http://target:8080/ --base-path /portal

# 8. Redis 跑在非默认端口
ruoyi-scan -u http://target:8080/ --redis-port 16379
```

**执行阶段**：
1. **指纹识别**：判定 CMS 类型与版本
2. **目录扫描**：探测敏感路径与备份文件
3. **漏洞检测**：执行对应版本的 POC
4. **登录爆破**：基于识别到的登录入口尝试弱口令

### -l 登录爆破模式

**适用场景**：已知目标登录入口，需进行弱口令爆破。支持验证码自动处理（OCR 识别 / 跳过 / 自动探测三种模式）。

**示例命令**：

```bash
# 1. 基础登录爆破
ruoyi-scan -l http://target:8080/login

# 2. 指定字典级别
ruoyi-scan -l http://target:8080/login --pass-level top1000

# 3. 全量字典爆破（耗时较长）
ruoyi-scan -l http://target:8080/login --pass-level full --threads 5 --rate 10

# 4. 通过代理爆破（避免触发 WAF）
ruoyi-scan -l http://target:8080/login --proxy http://127.0.0.1:8080
```

**验证码处理策略**：
- **自动探测**（默认）：检测到验证码自动调用 OCR
- **OCR 识别**：使用本地 OCR 引擎识别图形验证码
- **跳过**：忽略验证码字段（适用于无验证码场景）

> 没有可用的 OCR 后端时（提示 `captcha_infra ... 后端=none`），所有需要登录的检测项都会落到
> `UNKNOWN`——这是正确判定，但不代表目标没问题。三条出路：
> 1. 下载官方**单文件桌面端 / CLI exe**：已内置 ddddocr 默认模型，开箱即可识别验证码（v2.5.0 起）；
> 2. 源码 / pip 安装：`pip install ddddocr` 启用验证码识别（本项目未提供 `[ocr]` extra）；
> 3. 用浏览器登录后 `--auth "cookie: JSESSIONID=..."` 复用已有会话（推荐，不依赖识别率）。

### -f 批量扫描模式

**适用场景**：对大量目标进行统一扫描，生成批量汇总报告。适合资产盘点、合规检查、护网行动前摸底。

**targets.txt 文件格式**：

```text
# 每行一个目标 URL，# 开头为注释，空行自动忽略
# 支持 http/https，可带端口

# 若依系统
http://10.0.0.1:8080/
http://10.0.0.2:8080/
https://ruoyi.example.com/

# Spring Boot 系统
http://10.0.0.3:9090/
http://spring.example.com/

# 带路径的目标
http://10.0.0.4:8080/ruoyi/
```

**示例命令**：

```bash
# 1. 批量漏洞扫描
ruoyi-scan -f targets.txt -p --report ./batch_reports

# 2. 批量综合扫描（耗时较长，建议配合分布式）
ruoyi-scan -f targets.txt -u --report ./batch_reports --report-format all

# 3. 批量扫描 + 限速（避免对网络造成压力）
ruoyi-scan -f targets.txt -p --threads 20 --rate 100 --timeout 10

# 4. 批量扫描 + 异步引擎（千级目标推荐）
ruoyi-scan -f targets.txt -p --async --async-workers 50

# 5. 批量扫描 + 分布式（万级目标推荐）
# 见「分布式扫描」章节

# 6. 批量扫描 + CI 模式（合规检查）
ruoyi-scan -f targets.txt -p --ci --severity-threshold high
```

**批量报告**：
- 输出两层报告：
  - 汇总：`batch_report.html` / `batch_report.csv`；
  - 每目标：`<host_port>_<YYYYmmdd_HHMMSS>.<ext>`（格式由 `--report-format` 决定，默认 all）
- 额外生成一份汇总报告 `summary.<ext>`，包含所有目标的漏洞统计
- 汇总报告包含：目标总数、漏洞总数、按严重度分布、按 CMS 分布、TOP 10 漏洞类型

### --passive 被动代理模式

**适用场景**：通过浏览器代理正常访问目标，扫描器自动捕获流量并扫描，无需主动发起请求。适合「人工浏览 + 自动扫描」组合，可绕过主动扫描的 WAF 检测。

**工作原理**：
1. Ruoyi-Scan 启动一个本地 HTTP/HTTPS 代理服务器
2. 浏览器配置代理指向 Ruoyi-Scan
3. 用户正常浏览目标站点
4. 扫描器捕获所有 HTTP 流量，自动去重并执行 POC 检测

**配置步骤**：

```bash
# 1. 启动被动代理（默认 127.0.0.1:8080）
ruoyi-scan --passive

# 2. 自定义监听地址与端口
ruoyi-scan --passive --passive-host 0.0.0.0 --passive-port 9090

# 3. 启用报告输出
ruoyi-scan --passive --report ./passive_reports --report-format all
```

**浏览器代理配置**（以 Firefox 为例）：

1. 打开 `about:preferences`
2. 搜索「网络设置」→ 点击「设置...」
3. 选择「手动代理配置」
4. HTTP 代理：`127.0.0.1`，端口：`8080`
5. 勾选「也将此代理用于 HTTPS」
6. 点击「确定」

**Chrome 命令行启动**：

```bash
# Windows
chrome.exe --proxy-server="http://127.0.0.1:8080"

# Linux / macOS
google-chrome --proxy-server="http://127.0.0.1:8080"
```

**配合 BurpSuite 上游代理**：

```bash
# Ruoyi-Scan 作为下游，BurpSuite 作为上游
ruoyi-scan --passive --passive-port 8080 --proxy http://127.0.0.1:8888
# 浏览器 → Ruoyi-Scan(8080) → BurpSuite(8888) → 目标
```

> 提示：被动模式不会主动发起任何请求到目标，仅分析浏览器实际访问的 URL，对目标零压力，是合规扫描的首选方式。

---

## 配置文件

通过 `--config` 参数加载 YAML 配置文件，将常用参数固化，避免每次扫描都输入长串命令。**CLI 参数优先级高于配置文件**，便于临时覆盖。

### 启用前提

YAML 配置文件功能需要安装 `yaml` 可选依赖：

```bash
pip install "ruoyi-scan[yaml]"
# 或
pip install pyyaml
```

### 完整配置示例

创建 `config.yaml`：

```yaml
# Ruoyi-Scan 完整配置文件示例
# 所有字段均可选，未配置的字段使用默认值

# ── 扫描模式 ──
# mode: p | m | u | l | passive | serve
# 与 CLI 的 -p/-m/-u/-l/--passive/--serve 对应
mode: p
target: http://target:8080/
targets_file: targets.txt        # 批量扫描目标文件（mode 为批量时使用）
cms: ruoyi                        # 手动指定 CMS，留空则自动指纹识别
category: ruoyi                   # 插件类别 ruoyi/spring/common

# ── 扫描模板 ──
template: deep                    # quick/deep/compliance/dengbao

# ── 网络与并发 ──
threads: 10                       # 并发线程数
rate: 20                          # 每秒请求数（0=不限速）
timeout: 10                       # 请求超时秒数
proxy: http://127.0.0.1:8080      # 代理地址
proxy_file: proxies.txt           # 代理池文件
proxy_rotate: round-robin         # 代理轮换策略 round-robin/random/least-fail
debug: false                      # 调试模式

# ── 信息收集 ──
crawl: true                       # 启用主动爬虫
crawl_depth: 3                    # 爬虫最大深度
crawl_max_pages: 100              # 爬虫最大页面数
subdomain: false                  # 子域名枚举
js_extract: true                  # JS 端点提取
portscan: false                   # 端口扫描
ports: "22,80,443,3306,6379,8080" # 自定义端口列表

# ── 登录爆破 ──
pass_level: top1000               # 口令字典级别 top100/top1000/full

# ── WAF 绕过 ──
bypass_waf: auto                  # auto/on/off

# ── 漏洞利用链 ──
chain: ruoyi_sql_to_rce           # 执行指定的利用链

# ── 认证扫描 ──
auth:
  - "cookie: SESSIONID=abc123"
  - "bearer: eyJhbGciOi..."
auth_file: auth.txt               # 从文件加载认证信息
auth_login: "admin:admin123"      # 自动登录

# ── 报告输出 ──
report: ./reports                 # 报告输出目录
report_format: all                # html/json/csv/pdf/docx/xlsx/sarif/all
no_dedup: false                   # 关闭结果去重
lang: zh                          # 报告语言 zh/en
diff: old_report.json             # 与历史扫描对比
save_baseline: false              # 保存为基线

# ── OAST 带外检测 ──
oast: false                       # 启用扫描侧带外验证（Log4j/盲 SSRF/盲 XXE）
oast_host: 127.0.0.1               # 目标可达的回调地址
oast_bind: ""                     # 监听地址（默认同 oast_host；远程常填 0.0.0.0）
oast_port: 0                      # HTTP 回调端口，0=自动分配
oast_tcp_port: 0                  # Log4j TCP 回调端口，0=自动；远程需固定并放行
oast_timeout: 8.0                 # 单次回调等待秒数

# ── 业务逻辑检测 ──
logic_scan: false                 # 业务逻辑漏洞检测
logic_endpoints: endpoints.txt    # 业务端点列表
logic_concurrency: 20             # 竞争条件检测并发数

# ── 异步引擎 ──
async: false                      # 启用异步引擎
async_workers: 10                 # 异步并发线程数

# ── 分布式扫描 ──
distributed: standalone           # master/worker/standalone
redis_url: redis://localhost:6379/0
distributed_rate: 100             # 分布式全局限速
worker_max_tasks: 0               # Worker 最大任务数
distributed_timeout: 600          # 分布式超时秒数

# ── 结果缓存 ──
cache: true                       # 启用 SQLite 缓存
cache_ttl: 3600                   # 缓存有效期秒数
cache_db: ./cache/scan_cache.db   # 缓存数据库路径

# ── Web API 服务 ──
serve: false
host: 127.0.0.1          # 默认仅本机；对外监听改为 0.0.0.0
port: 8000
api_key: your-secret-key
cors_origins: "https://scanner.internal,https://admin.internal"
db_path: ./data/tasks.db

# ── CI/CD 集成 ──
ci: false                         # CI 模式
severity_threshold: high          # CI 失败阈值 low/medium/high

# ── SIEM 集成 ──
siem_export: ecs                  # ecs/cef/leef/json
siem_output: ./siem/events.json
siem_syslog: "10.0.0.100:514"
siem_protocol: udp                # udp/tcp

# ── 通知 ──
notify:
  - "webhook:https://hooks.slack.com/services/xxx"
  - "mail:security@example.com"
```

### 使用配置文件

```bash
# 加载配置文件运行
ruoyi-scan --config config.yaml

# 配置文件 + CLI 参数混用（CLI 优先级更高）
ruoyi-scan --config config.yaml -p http://other-target:8080/ --threads 20

# 配置文件中的 threads=10 会被 CLI 的 --threads 20 覆盖
# 配置文件中的 target 会被 CLI 的 -p 参数覆盖
```

### CLI 参数优先级说明

优先级从高到低：

1. **CLI 显式参数**（最高优先级）
   - 例：`--threads 20` 覆盖配置文件中的 `threads: 10`
2. **配置文件中的参数**
   - 例：`config.yaml` 中的 `timeout: 10`
3. **内置默认值**（最低优先级）
   - 例：CLI 未指定时 `threads` 默认为 1（`--template quick/deep` 会覆盖为 5/20）

**优先级规则**：
- CLI 参数一旦显式指定，配置文件中同名字段失效
- CLI 未指定的字段，使用配置文件中的值
- 配置文件未指定的字段，使用内置默认值
- 配置文件不存在或字段缺失不影响运行（仅记录警告）

---

## 扫描模板

为简化不同场景下的参数组合，Ruoyi-Scan 内置 4 种扫描模板板，覆盖快速验证、深度渗透、合规检查、护网行动四类典型场景。

### 四种模板说明

| 模板 | 用途 | 适用场景 | 关键参数 |
|------|------|---------|---------|
| `quick` | 快速扫描 | 资产盘点、初步摸底、CI 流水线 | 低并发、TOP100 字典、仅高危 POC、无爬虫、无爆破 |
| `deep` | 深度扫描 | 完整渗透测试、漏洞挖掘 | 高并发、全量字典、全量 POC、爬虫深度 3、启用 OAST |
| `compliance` | 合规扫描 | ISO 27001 / PCI DSS / 等保测评 | 全量 POC、SARIF 报告、CVE 映射、OWASP Top 10 映射 |
| `dengbao` | 等保专项 | 网络安全等级保护测评 | 等保 2.0 合规映射、中文报告、严重度分级、合规结论 |

### 模板差异对比

| 维度 | quick | deep | compliance | dengbao |
|------|-------|------|-----------|---------|
| 并发线程数 | 5 | 20 | 10 | 10 |
| 请求速率（QPS） | 20 | 50 | 30 | 30 |
| POC 范围 | 仅高危 | 全部 | 全部 | 全部 |
| 字典级别 | top100 | full | top1000 | top1000 |
| 爬虫 | 关闭 | 开启（深度 3） | 关闭 | 关闭 |
| 端口扫描 | 关闭 | 开启 | 关闭 | 关闭 |
| OAST 带外检测 | 关闭 | 开启 | 关闭 | 关闭 |
| 业务逻辑检测 | 关闭 | 开启 | 开启 | 开启 |
| 报告格式 | JSON | all | SARIF + JSON | HTML + PDF |
| 报告语言 | zh | zh | en | zh |
| CVE 映射 | 关闭 | 关闭 | 开启 | 开启 |
| 合规映射 | 无 | 无 | OWASP Top 10 | 等保 2.0 |

### 查看可用模板

```bash
# 列出所有可用模板及其参数
ruoyi-scan --template-list
```

输出示例：

```
可用扫描模板：
┌──────────────┬──────────────────┬─────────────────────────┐
│ 模板名称     │ 用途             │ 关键参数                │
├──────────────┼──────────────────┼─────────────────────────┤
│ quick        │ 快速扫描         │ threads=5 rate=20       │
│ deep         │ 深度扫描         │ threads=20 rate=50      │
│ compliance   │ 合规扫描         │ report=sarif cve=on     │
│ dengbao      │ 等保专项         │ report=html+pdf lang=zh │
└──────────────┴──────────────────┴─────────────────────────┘
```

### 使用模板

```bash
# 快速扫描（CI 流水线推荐）
ruoyi-scan -p http://target:8080/ --template quick

# 深度扫描（完整渗透测试）
ruoyi-scan -u http://target:8080/ --template deep

# 合规扫描（生成 SARIF + OWASP 映射）
ruoyi-scan -p http://target:8080/ --template compliance

# 等保专项（生成中文 HTML + PDF 报告）
ruoyi-scan -p http://target:8080/ --template dengbao

# 模板 + CLI 参数混用（CLI 覆盖模板参数）
ruoyi-scan -p http://target:8080/ --template deep --threads 30 --rate 100
```

### 自定义模板方法

#### 方式一：通过配置文件自定义

创建 `my_template.yaml`，参照「配置文件」章节填写参数，然后通过 `--config` 加载：

```bash
ruoyi-scan --config my_template.yaml -p http://target:8080/
```

#### 方式二：继承内置模板并覆盖

```yaml
# my_deep.yaml — 基于 deep 模板，调整并发与限速
template: deep        # 继承 deep 模板
threads: 30            # 覆盖并发数
rate: 100              # 覆盖限速
crawl_depth: 5         # 加深爬虫深度
```

```bash
ruoyi-scan --config my_deep.yaml -u http://target:8080/
```

#### 方式三：编写 Python 脚本调用

```python
from core.runner import ScanRunner

runner = ScanRunner(
    target="http://target:8080/",
    template="deep",
    threads=30,
    rate=100,
)
runner.run()
```

---

## WAF 绕过

Ruoyi-Scan 内置 11 种 WAF 绕过策略，配合三态判定保护矩阵与成功率追踪，能在检测到 WAF 时自动调整请求特征，提升 POC 命中率。

### 三种模式

通过 `--bypass-waf` 参数控制：

| 模式 | 行为 | 适用场景 |
|------|------|---------|
| `auto`（默认） | 先探测是否存在 WAF，检测到则自动启用绕过策略 | 推荐生产环境使用 |
| `on` | 强制启用 WAF 绕过（无论是否检测到 WAF） | 已知目标有 WAF，跳过探测阶段 |
| `off` | 禁用 WAF 绕过，使用原始请求 | 调试、无 WAF 环境加速扫描 |

### 使用方式

```bash
# 自动模式（默认，推荐）
ruoyi-scan -p http://target:8080/ --bypass-waf auto

# 强制启用
ruoyi-scan -p http://target:8080/ --bypass-waf on

# 禁用绕过
ruoyi-scan -p http://target:8080/ --bypass-waf off
```

### 11 种绕过策略

| 编号 | 策略名称 | 原理 | 典型对抗的 WAF |
|------|---------|------|---------------|
| 1 | 大小写混淆 | 将关键字大小写混写（`SeLeCt`） | 基于正则的 WAF |
| 2 | URL 编码 | 对 payload 进行 URL 编码（`%53%45%4C%45%43%54`） | 字符串匹配 WAF |
| 3 | 双重 URL 编码 | 二次 URL 编码绕过解码层 | 多层解码 WAF |
| 4 | Unicode 编码 | 使用 Unicode 转义（`\u0053`） | 字符集处理 WAF |
| 5 | HTML 实体编码 | 使用 HTML 实体（`&#83;`） | XSS 过滤器 |
| 6 | 注释混淆 | 插入 SQL 注释（`S/**/ELECT`） | SQL 注入 WAF |
| 7 | 空字节填充 | 在 payload 中插入 `%00` | C 语言解析差异 WAF |
| 8 | 分块传输编码 | 使用 `Transfer-Encoding: chunked` | 内容长度检测 WAF |
| 9 | HTTP 参数污染 | HPP 技术（`?id=1&id=1'`） | 参数解析差异 WAF |
| 10 | 请求方法变换 | GET ↔ POST ↔ PUT 切换 | 方法白名单 WAF |
| 11 | 头部伪装 | 修改 `User-Agent`、`X-Forwarded-For` 等 | 基于 IP/UA 的 WAF |

### 对抗型传输层（Scrapling）

11 种策略作用于请求内容本身；当目标启用 Cloudflare Turnstile、JS 挑战或更强的浏览器指纹校验时，
`--bypass-waf` 可能全部失效。此时可启用引擎级兜底：

```bash
# 1. 安装可选依赖（默认不装，含约 150MB+ 浏览器二进制）
pip install "ruoyi-scan[adversarial]"

# 2. 扫描时显式开启
ruoyi-scan -p http://target:8080/ --adversarial-transport
```

- **能力**：Scrapling 隐身浏览器解 CF/JS 挑战 + TLS / 浏览器指纹伪装
- **默认关闭**：不安装、不开启时零额外开销
- **与 WAF 绕过的关系**：`--bypass-waf` 负责 payload 变形，本开关负责传输层 / 浏览器层绕过，二者可叠加
- **判定纪律不变**：传输层只影响能否拿到响应，最终仍按 CONFIRMED / SAFE / UNKNOWN 三态判定

### 工作流程

1. **WAF 探测**：发送特征请求，根据响应判断是否存在 WAF（识别主流 WAF：阿里云、腾讯云、Cloudflare、ModSecurity 等）
2. **策略选择**：根据 WAF 类型从 11 种策略中选择最可能有效的组合
3. **三态判定保护**：每条策略执行后判定 CONFIRMED/SAFE/UNKNOWN，避免误判
4. **成功率追踪**：记录每种策略的成功率，动态调整后续请求的策略选择
5. **自动降级**：若所有策略均失败，标记为 UNKNOWN 而非误报

### 成功率追踪

Ruoyi-Scan 持续记录每种绕过策略的成功率，并在扫描结束后输出统计：

```
WAF 绕过策略统计：
┌────────────────┬──────────┬──────────┬──────────┐
│ 策略           │ 尝试次数 │ 成功次数 │ 成功率   │
├────────────────┼──────────┼──────────┼──────────┤
│ 大小写混淆     │ 15       │ 12       │ 80.0%    │
│ URL 编码       │ 15       │ 10       │ 66.7%    │
│ 双重 URL 编码  │ 10       │ 8        │ 80.0%    │
│ 注释混淆       │ 12       │ 9        │ 75.0%    │
│ ...            │ ...      │ ...      │ ...      │
└────────────────┴──────────┴──────────┴──────────┘
```

该统计也会写入 JSON 报告的 `waf_bypass_stats` 字段，便于后续分析与策略优化。

---

## 漏洞利用链

漏洞利用链（Chain）将多个漏洞串联成 DAG（有向无环图）拓扑，实现「单点突破 → 横向扩展 → 最终利用」的自动化攻击编排，支持条件分支与多路径执行。

### 查看可用链

```bash
# 列出所有可用的漏洞利用链
ruoyi-scan --chain-list
# 或
ruoyi-scan --chain list
```

输出示例：

```
可用漏洞利用链：
┌─────────────────────────────┬────────────────────────────┬─────────────────────┐
│ 链名称                      │ 描述                       │ 步骤数              │
├─────────────────────────────┼────────────────────────────┼─────────────────────┤
│ ruoyi_sql_to_rce            │ SQL 注入 → 文件写入 → RCE  │ 3                   │
│ ruoyi_nacos_to_dbcreds      │ Nacos 未授权 → DB 凭据泄露 │ 2                   │
│ ruoyi_defaultpw_to_webshell │ 默认口令 → Webshell 上传   │ 2                   │
└─────────────────────────────┴────────────────────────────┴─────────────────────┘
```

### 执行利用链

```bash
# 执行指定的利用链
ruoyi-scan --chain ruoyi_sql_to_rce -u http://target:8080/

# 执行链 + 生成报告
ruoyi-scan --chain ruoyi_nacos_to_dbcreds -u http://target:8080/ \
  --report ./reports --report-format all

# 执行链 + WAF 绕过
ruoyi-scan --chain ruoyi_defaultpw_to_webshell -u http://target:8080/ \
  --bypass-waf auto
```

### 3 条内置链说明

#### 1. ruoyi_sql_to_rce（SQL 注入 → 远程代码执行）

**攻击路径**：3 步

```
SQL 注入漏洞（如 druid 监控页未授权 / SQL 注入点）
    ↓
通过 SQL 注入写入 Webshell 到 Web 目录
    ↓
通过 Webshell 执行任意命令（RCE）
```

**适用版本**：RuoYi 4.2 / 4.7（v5 已修复该路径）

**前置条件**：
- 目标存在 SQL 注入漏洞
- 数据库用户具有 `FILE` 权限
- 已知 Web 绝对路径（或可通过其他漏洞获取）

**利用效果**：获取目标服务器命令执行权限

#### 2. ruoyi_nacos_to_dbcreds（Nacos 未授权 → 数据库凭据泄露）

**攻击路径**：2 步

```
Nacos 未授权访问（/nacos/v1/auth/users?pageNo=1&pageSize=1）
    ↓
读取 Nacos 配置文件，提取数据库账号密码
```

**适用版本**：所有使用 Nacos 的若依版本

**前置条件**：
- 目标暴露 Nacos 服务（默认 8848 端口）
- Nacos 未配置认证或使用默认密钥

**利用效果**：获取后端数据库连接凭据，可进一步连接数据库窃取/篡改数据

#### 3. ruoyi_defaultpw_to_webshell（默认口令 → Webshell 上传）

**攻击路径**：2 步

```
使用若依默认口令（admin/admin123）登录后台
    ↓
利用文件上传功能上传 Webshell
```

**适用版本**：RuoYi 4.2 / 4.7 / v5（未修改默认口令的系统）

**前置条件**：
- 目标未修改默认管理员口令
- 后台存在文件上传功能（如头像上传、附件管理）

**利用效果**：获取目标服务器 Webshell 权限

### 利用链 DAG 拓扑说明

每条利用链本质上是一个 DAG（有向无环图），节点为漏洞利用步骤，边为执行顺序与条件：

```
ruoyi_sql_to_rce 的 DAG 结构：

[SQL 注入检测] ──CONFIRMED──> [文件写入] ──CONFIRMED──> [RCE 验证]
       │                          │
       └──SAFE/UNKNOWN──> 终止     └──SAFE/UNKNOWN──> 终止
```

- **条件分支**：每步执行后根据三态判定决定是否继续
- **多路径**：部分链支持多路径，优先尝试成功率高的路径
- **回滚机制**：失败时自动清理中间产物（如已写入的临时文件）

> 安全声明：利用链默认仅做存在性验证与最小化利用（如写入 `echo test` 验证 RCE），不做实际破坏性操作。所有利用操作均记录在报告中，便于审计。

---

## 报告输出

Ruoyi-Scan 支持 7 种报告格式，覆盖交付、归档、合规、机器处理等不同场景，并支持中英文切换与增量对比。

### 7 种格式说明

| 格式 | 扩展名 | 用途 | 特点 |
|------|--------|------|------|
| HTML | `.html` | 交付客户、可视化展示 | 内嵌 SVG 图表，单文件可直接打开 |
| JSON | `.json` | 机器处理、二次开发 | 结构化数据，含完整漏洞信息 |
| CSV | `.csv` | Excel 分析、漏洞清单 | 表格形式，可导入 Excel/Security Hub |
| PDF | `.pdf` | 正式报告、归档 | 适合打印与正式交付（需 `report` 依赖） |
| Word | `.docx` | 客户编辑、协同修订 | 可二次编辑（需 `report` 依赖） |
| Excel | `.xlsx` | 漏洞跟踪表、整改清单 | 多 Sheet 分类展示（需 `report` 依赖） |
| SARIF | `.sarif` | CI/CD 集成、IDE 集成 | OASIS 标准，GitHub/GitLab 原生支持 |

### 生成报告

```bash
# 1. 生成单一格式报告
ruoyi-scan -p http://target:8080/ --report ./reports --report-format html
ruoyi-scan -p http://target:8080/ --report ./reports --report-format json
ruoyi-scan -p http://target:8080/ --report ./reports --report-format pdf
ruoyi-scan -p http://target:8080/ --report ./reports --report-format sarif

# 2. 生成全部格式报告（推荐）
ruoyi-scan -p http://target:8080/ --report ./reports --report-format all

# 3. 关闭结果去重（保留原始记录）
ruoyi-scan -p http://target:8080/ --report ./reports --no-dedup
```

### 报告内容结构

以 HTML 报告为例，包含以下部分：

1. **扫描概览**：目标、扫描时间、扫描模式、POC 总数、漏洞统计
2. **漏洞列表**：按严重度（Critical / High / Medium / Low / Info）排序
3. **漏洞详情**：
   - 漏洞名称、CVE 编号、CWE 分类
   - 严重度、CVSS 评分
   - 受影响版本、利用条件
   - 请求/响应证据（脱敏后）
   - 修复建议
   - 三态判定结果（CONFIRMED/SAFE/UNKNOWN）
4. **统计图表**（内嵌 SVG）：
   - 漏洞严重度分布饼图
   - 漏洞类型分布柱状图
   - CMS 版本分布
   - 扫描耗时分布
5. **附录**：
   - 完整 POC 执行清单
   - WAF 绕过统计（如启用）
   - 合规映射表（如启用 compliance 模板）

### --report-format all 生成全部

```bash
ruoyi-scan -p http://target:8080/ --report ./reports --report-format all
```

执行后在 `./reports/` 目录生成：

```
reports/
├── report_<target>_<timestamp>.html
├── report_<target>_<timestamp>.json
├── report_<target>_<timestamp>.csv
├── report_<target>_<timestamp>.pdf
├── report_<target>_<timestamp>.docx
├── report_<target>_<timestamp>.xlsx
└── report_<target>_<timestamp>.sarif
```

> 提示：生成 PDF / Word / Excel 需要安装 `report` 可选依赖：`pip install "ruoyi-scan[report]"`

### --diff 增量对比

将本次扫描结果与历史扫描报告对比，突出新增与已修复的漏洞，适合跟踪整改进度。

```bash
# 1. 第一次扫描，保存为基线
ruoyi-scan -p http://target:8080/ --report ./reports --report-format json --save-baseline

# 2. 整改后第二次扫描，与基线对比
ruoyi-scan -p http://target:8080/ --report ./reports --report-format json \
  --diff ./reports/report_target_20260701.json

# 3. 仅对比两个 JSON 报告（不执行扫描）
ruoyi-scan --diff-only old_report.json new_report.json
```

**对比报告内容**：

| 类别 | 说明 |
|------|------|
| 新增漏洞 | 本次扫描发现但基线中不存在的漏洞 |
| 已修复漏洞 | 基线中存在但本次扫描未发现的漏洞 |
| 持续存在 | 基线与本次扫描均存在的漏洞 |
| 状态变化 | 漏洞严重度或三态判定结果发生变化 |

对比结果会以独立章节附加在报告中，并生成 `diff_<old>_<new>.json` 供程序化处理。

---

## Web API 服务

通过 `--serve` 启动 FastAPI Web API 服务，支持 REST 接口、WebSocket 实时事件推送与 OpenAPI 交互文档，适合团队共享扫描能力或集成到现有安全平台。图形界面请使用桌面端。

### 启用前提

Web API 服务需要安装 `serve` 可选依赖：

```bash
pip install "ruoyi-scan[serve]"
```

### 启动服务

```bash
# 1. 基本启动（默认 127.0.0.1:8000，仅本机可访问）
ruoyi-scan --serve

# 2. 自定义监听地址与端口（对外提供服务需显式指定 0.0.0.0）
ruoyi-scan --serve --host 0.0.0.0 --port 9000

# 3. 启用 API Key 鉴权
ruoyi-scan --serve --api-key your-secret-key

# 4. 配置 CORS（允许前端跨域访问）
ruoyi-scan --serve --cors-origins "https://scanner.internal,https://admin.internal"

# 5. 自定义任务数据库路径
ruoyi-scan --serve --db-path ./data/tasks.db

# 6. Docker 启动
docker run --rm -p 8000:8000 ruoyi-scan \
  --serve --host 0.0.0.0 --port 8000 --api-key your-secret
```

启动后可访问：

| 路径 | 说明 |
|------|------|
| `http://localhost:8000/docs` | OpenAPI 3.0 交互式文档（Swagger UI） |
| `http://localhost:8000/redoc` | ReDoc 文档 |
| `http://localhost:8000/api/v1/...` | REST API 端点 |
| `ws://localhost:8000/ws/scan/{task_id}` | WebSocket 实时事件 |

### API Key 鉴权

启用 API Key 后，所有 API 请求需在 Header 中携带 `X-API-Key`：

```bash
# 启动带鉴权的服务
ruoyi-scan --serve --api-key your-secret-key

# 调用 API 时携带 Key
curl -H "X-API-Key: your-secret-key" http://localhost:8000/api/v1/tasks

# 也可通过环境变量配置
export RUOYI_SCAN_API_KEY=your-secret-key
ruoyi-scan --serve
```

未携带或携带错误 Key 的请求将返回 `401 Unauthorized`。

> **安全说明（第 2 周收口）**：
> - 密钥仅接受 `X-API-Key` 请求头传输，**禁止**通过 `?api_key=` URL 查询参数携带（会泄露到日志 / 浏览器历史 / Referer）。
> - 密钥比较使用常量时间比较（`hmac.compare_digest`），防时序侧信道攻击。

### WebSocket 实时事件

通过 WebSocket 实时接收扫描进度、漏洞发现等事件。端点路径为 `/ws/scan/{task_id}`。

启用 API Key 后，WebSocket 连接同样需要鉴权：浏览器无法为 WebSocket 设置自定义 Header，因此密钥通过
`Sec-WebSocket-Protocol` **子协议**传递（禁止 `?api_key=` URL 传输）。未启用 API Key 时仅允许本机访问。

```javascript
// JavaScript 示例（有 Key 模式：子协议数组第二项为密钥；无 Key 模式仅需第一个参数）
const ws = new WebSocket(
    "ws://localhost:8000/ws/scan/your-task-id",
    ["ruoyi-scan-api-key", "your-secret-key"],
);

ws.onmessage = (event) => {
  const data = JSON.parse(event.data);
  console.log("事件类型:", data.type);
  console.log("事件数据:", data.payload);
};

// 事件类型示例：
// { type: "scan_started",  payload: { task_id, target, mode } }
// { type: "fingerprint",   payload: { task_id, cms, version } }
// { type: "vuln_found",    payload: { task_id, vuln_id, severity, name } }
// { type: "scan_progress", payload: { task_id, progress, current_poc } }
// { type: "scan_finished", payload: { task_id, total_vulns, duration } }
```

**Python 客户端示例**：

```python
import websockets
import asyncio
import json

async def listen():
    # 有 Key 模式：subprotocols 第二项为密钥；无 Key 模式可省略
    uri = "ws://localhost:8000/ws/scan/your-task-id"
    async with websockets.connect(uri, subprotocols=["ruoyi-scan-api-key", "your-secret-key"]) as ws:
        async for message in ws:
            event = json.loads(message)
            print(f"[{event['type']}] {event['payload']}")

asyncio.run(listen())
```

### 图形界面

服务侧只提供 REST + WebSocket，**不内置浏览器控制台**：人机界面统一走桌面端（Tauri + React），服务侧自测与集成用 `/docs` 的 Swagger UI。

### 链接到 API 文档

> 详细的 API 端点说明、请求/响应示例、WebSocket 事件格式、错误码定义请参考 [API 使用指南](./api.md)。
>
> OpenAPI 3.0 规范可通过以下命令导出：
>
> ```bash
> python scripts/export_openapi.py
> # 输出至 docs/openapi.json
> ```

---

## MCP Server（外部 AI 助手接入）

把扫描器接给 Claude Desktop、Cursor 等外部 AI 助手：助手可以**读**扫描结论、
**生成**复扫计划；**发起扫描默认关闭**，必须显式开启并限定目标白名单。

MCP Server 只走**本机 stdio**，不监听任何网络端口。

### 安装

MCP 用官方 MCP Python SDK，作为**可选依赖**引入——核心依赖仍然只有 `requests`：

```bash
# 源码方式（推荐开发/自建场景）
pip install -e ".[mcp]"

# 或单独装
pip install "mcp>=1.23.3,<2"
```

> MCP SDK 要求 Python ≥ 3.10。本项目运行时仍支持 3.8/3.9，这两档用户请用上面的
> 源码方式单独安装，不要把 MCP 装进核心环境。

### 启动

```bash
# 只读模式（默认）：只有只读工具，助手读结论、生成复扫计划
python main.py --mcp

# 显式开启发起扫描，并把目标限制在白名单内
python main.py --mcp --mcp-allow-scan --mcp-allow-target http://127.0.0.1:8080/

# 用别的任务库（与 Web API 共用同一个 SQLite）
python main.py --mcp --db-path data/tasks.db
```

| 开关 | 作用 |
|------|------|
| `--mcp` | 启动 MCP Server（stdio 协议，不监听网络端口） |
| `--mcp-allow-scan` | 显式允许助手发起扫描（**默认关闭**） |
| `--mcp-allow-target` | 允许扫描的目标白名单（可多次指定；scheme + host + port 必须一致，路径按前缀匹配） |
| `--mcp-allow-cancel` | 显式允许助手取消扫描（**默认关闭**；与 `--mcp-allow-scan` 互相独立，仍受目标白名单限制） |

两种拒绝路径都会**明确拒绝且不产生任何扫描**：

- 未开启 `--mcp-allow-scan` → 拒绝原因 `scan_disabled`；
- 开启后目标不在 `--mcp-allow-target` 内 → 拒绝原因 `target_not_allowed`。

取消扫描另有一套**独立授权**（默认关闭，开启后才出现在工具清单里）：

- 未开启 `--mcp-allow-cancel` → 拒绝原因 `cancel_disabled`（持有发起扫描能力也不算数）；
- 开启后任务目标不在 `--mcp-allow-target` 内 → 拒绝原因 `cancel_target_not_allowed`；
- 任务不存在 → `task_not_found`；编排器不可用 → `cancel_unavailable`。

四种拒绝都**不改变任务状态**。

### Claude Desktop 配置

配置文件位置：

- Windows：`%APPDATA%\Claude\claude_desktop_config.json`
- macOS：`~/Library/Application Support/Claude/claude_desktop_config.json`
- Linux：`~/.config/Claude/claude_desktop_config.json`

只读模式（`<your-install-path>` 换成你本地 ruoyi-scan 仓库的实际路径）：

```json
{
  "mcpServers": {
    "ruoyi-scan": {
      "command": "python",
      "args": ["<your-install-path>/main.py", "--mcp"],
      "cwd": "<your-install-path>"
    }
  }
}
```

需要助手能发起扫描时（**请自行确认目标已获授权**；`<host>` / `<port>` 换成你获授权的目标地址）：

```json
{
  "mcpServers": {
    "ruoyi-scan": {
      "command": "python",
      "args": [
        "<your-install-path>/main.py",
        "--mcp",
        "--mcp-allow-scan",
        "--mcp-allow-target",
        "http://<host>:<port>/"
      ],
      "cwd": "<your-install-path>"
    }
  }
}
```

改完配置后重启 Claude Desktop，在对话里用「mcp」工具面板确认 `ruoyi-scan` 已连接。

### Cursor 配置

项目级 `.cursor/mcp.json`（或全局 `~/.cursor/mcp.json`）：

```json
{
  "mcpServers": {
    "ruoyi-scan": {
      "command": "python",
      "args": ["<your-install-path>/main.py", "--mcp"],
      "cwd": "<your-install-path>"
    }
  }
}
```

需要发起扫描时，把 `args` 换成：

```json
"args": [
  "<your-install-path>/main.py",
  "--mcp",
  "--mcp-allow-scan",
  "--mcp-allow-target",
  "http://<host>:<port>/"
]
```

### 工具清单

| 工具 | 类型 | 说明 |
|------|------|------|
| `list_plugins` | 只读 | 插件包、框架类别与插件元信息 |
| `get_capabilities` | 只读 | 非插件能力分级（已验证 / 实验性 / 仅代码） |
| `list_tasks` | 只读 | 扫描任务列表 |
| `list_reports` | 只读 | 可读报告列表（按任务索引，不接受任意路径） |
| `get_task` | 只读 | 单个任务的状态与覆盖度 |
| `get_results` | 只读 | 任务的结果明细（引擎落库的原始行） |
| `get_report` | 只读 | 报告结论（风险分布、覆盖度、按引擎顺序排列的命中摘要） |
| `get_ai_analysis` | 只读 | AI 侧车说明（AI 未启用时返回 `disabled`） |
| `plan_rescan` | 只读 | UNKNOWN 复扫计划（只出计划，不扫描、不落库） |
| `fingerprint` | 只读 | 在线指纹探测（CMS 识别与 WAF 探测，不写入任务表） |
| `probe` | 只读 | 目标可达性预检（不可达也如实返回 `ok=false`，不发起扫描） |
| `submit_scan` | **主动** | 发起扫描（**默认关闭**，见上文两个开关） |

### 边界（与项目既有原则一致）

- **判定权在引擎**：结论来自 `core/report.py`（去重、风险分布、覆盖度），复扫计划的
  顺序与插件集合来自 `lib/rescan_planner.py`。助手改不了判定，也没有任何工具能写入
  `status` / `severity` / 计划顺序。
- **不接收凭据**：参数里任何形似凭据的键（`api_key` / `token` / `password` / `cookie`
  …，含嵌套与大小写变体）一律拒绝，错误文案只回显**键名**，不回显值。
  凭据请在扫描器侧配置（`--auth-login` / 环境变量 / `~/.ruoyi-scan/`），不要经 MCP 传递。
- **不接受任意文件路径**：报告与结果只按 `task_id` 从存储层取，没有路径类参数。
- **错误不回显内部细节**：只给「错误码 + 一句人话」，不含绝对路径、堆栈或凭据值。
- **零配置等价**：不启用 MCP 时，CLI / Web API / 桌面端行为与门禁结果完全不变。
- **扫描的生命周期跟着 MCP Server 走**：经 `submit_scan` 提交的扫描跑在 MCP Server 进程内的
  后台线程里；客户端断开导致 Server 退出时，扫描随之终止。需要长跑或无人值守的任务，
  请继续用 CLI 或 Web API（`POST /api/scan`）。

MCP 协议的完整说明（工具 schema、错误码、握手过程）见 [API 文档](api.md)。


## 内置 Agent（枚依助手）

不依赖外部 Agent 工具，直接在扫描器里用自然语言操作：查现状、看结果、出复扫计划、
解释结论与修复建议。**发起扫描默认关闭**，必须显式开启并限定目标白名单，且每次发起前
都要输出授权提醒并由用户本人确认。

内置 Agent 与 MCP 共用同一层进程内工具（`lib/mcp_tools.py`），判定与排序仍由引擎 /
确定性规划器给出，AI 只做解释和建议。该能力在能力分级中登记为**实验性**，口径见
[非插件能力分级](capability-levels.md)。

### 前置条件：启用 AI

内置 Agent 需要 AI 已启用且已配置（AI 默认关闭）。启用方式与现有 AI 辅助能力一致：

```bash
python main.py --ai-setup
python main.py --ai-status
```

未启用或未配置时：内置 Agent 不加载任何 AI 模块、不发任何请求、不产生 AI 输出，
扫描器其余行为与零配置一致；桌面端「枚依助手」页显示**「未启用（可选）」**态。

### 命令行对话

```bash
# 只读模式（默认）：查任务 / 看结果 / 出复扫计划 / 解释与修复，不发起扫描
python main.py --agent

# 显式开启发起扫描，并把目标限制在白名单内（可多次指定）
python main.py --agent --agent-allow-scan --agent-allow-target http://127.0.0.1:8080/

# 启动 Web API 时同样可配置内置 Agent 的扫描闸门（与 MCP 的 --mcp-* 配置各自独立）
python main.py --serve --agent-allow-scan --agent-allow-target http://127.0.0.1:8080/
```

| 开关 | 作用 |
|------|------|
| `--agent` | 启动内置 Agent（枚依助手）命令行对话（进入后输入 `/exit` 退出，`/status` 查看状态） |
| `--agent-allow-scan` | 显式允许内置 Agent 发起扫描（**默认关闭**；与 `--mcp-allow-scan` 各自独立） |
| `--agent-allow-target` | 允许内置 Agent 发起扫描的目标白名单（可多次指定；scheme + host + port 必须一致，路径按前缀匹配；默认空） |
| `--agent-allow-cancel` | 显式允许内置 Agent 取消扫描（**默认关闭**；与 `--agent-allow-scan` 互相独立，仍受目标白名单限制） |

发起扫描的两种拒绝路径都会**明确拒绝且不产生任何扫描**，状态统一为主动停止
`status: "stopped"`（`degraded: false`）、`terminal: "rejected"`：

- 未开启 `--agent-allow-scan` → `error: "scan_disabled"`（扫描请求已被拒绝，不产生扫描）；
- 开启后目标不在 `--agent-allow-target` 内 → `error: "target_not_allowed"`（同样不产生扫描）。

内置 Agent 的扫描闸门配置与 MCP 的 `--mcp-allow-scan` / `--mcp-allow-target` **各管各的**：
Agent 面向本机用户，MCP 面向外部助手；两者共用同一层工具但开关互不影响。

取消扫描同理有**独立授权**（`--agent-allow-cancel` / `--mcp-allow-cancel`，默认关闭）：

- 取消只由**用户明示**发起（模型可见的工具集始终只读，提示词注入无法凭空取消任务）；
- 只作用于目标在白名单内的任务：未开启 → `cancel_disabled`；目标不在白名单 →
  `cancel_target_not_allowed`；任务不存在 → `task_not_found`；
- 持有发起扫描能力**不等于**持有取消能力，开启取消能力也**不等于**能取消白名单外的任务；
- 被拒绝时任务状态不变，状态为 `status: "stopped"`、`terminal: "rejected"`。

### 桌面端入口

桌面端左侧导航第一项为**「枚依助手」**（位于枚依角色卡下方，其余七项顺延为 2–8；
快捷键 `Alt 1`–`Alt 8` 与命令面板同步）。点击进入内置 Agent 对话页：

- AI 已启用且已配置：显示运行状态与对话区，可用自然语言查询并查看工具状态与证据引用；
  对话走流式接口 `POST /api/agent/chat/stream`（SSE），工具进度实时展示「正在调用哪个工具 /
  成功 / 失败」，只显示工具名与状态，不显示参数、凭据或证据原文；
- AI 未启用/未配置：页面显示**「未启用（可选）」**态并给出 `--ai-setup` 指引，
  不发起任何 AI 请求、不产生 AI 输出，可直接按提示完成配置后再使用；
- 页面右侧「运行状态」展示模型、发起扫描开关与目标白名单；发起扫描的开关与白名单由
  启动参数 `--agent-allow-scan` / `--agent-allow-target` 配置（桌面端不提供改写判定或
  绕过闸门的入口）。

### 授权提醒与发起扫描流程

系统提示词常驻授权提醒；用户提出扫描意图时先输出一次授权提醒（此时**不调用**
`submit_scan`）；每次真正调用 `submit_scan` 前再输出一次。提醒文案逐字固定为：

> ⚠️ 授权提醒：扫描只应针对你拥有或已获得书面授权的目标。对未获授权的系统发起扫描可能违反法律或违反他人权益，由此产生的一切后果由使用者自行承担；本工具不提供法律意见。确认继续前，请确认该目标属于你或你已获授权。

闸门顺序不可跳过：

**Agent 已启用 → 目标命中白名单 → 输出授权提醒 → 用户确认 → 调用 `submit_scan`**

任一条件不满足就如实说明并停止，不替代用户操作、不绕过：

- 用户在对话里说「帮我扫描 http://127.0.0.1:8080/」时：先输出授权提醒；若目标在白名单内，
  Agent 只生成待确认请求（返回确认令牌），**在用户本人确认前不会调用 `submit_scan`**；
- 待确认记录带参数 `schema`（绑定 `target` / `mode`）与尝试序号 `attempt`（同一会话同一
  目标+模式从 1 递增，提交成功后清零）：桌面端授权提醒条展示「待确认参数」与
  「确认尝试：第 N 次」，命令行确认提示带「（第 N 次尝试）」；
- 桌面端必须由用户点击授权提醒条上的**「我确认已获授权，继续扫描」**按钮提交确认；
  命令行对话中输入 `y` 确认（其他输入取消，取消后输出「已取消，未发起扫描。」）；
- 确认令牌由服务端生成、单次有效：过期 → `stopped` + `terminal: "expired"` +
  `confirmation_expired`；重放、令牌不匹配、会话不存在或确认时闸门失效 → `stopped` +
  `terminal: "rejected"` + `confirmation_rejected` / `scan_gate_denied`；用户取消 →
  `stopped` + `terminal: "cancelled"` + `confirmation_cancelled`；
- 用户确认后，Agent 再次输出同一版授权提醒，然后才调用 `submit_scan` 发起扫描并返回任务 ID。

状态区分：`stopped` 表示用户或系统**主动停止**（`degraded: false`，`terminal` 为
`rejected` / `cancelled` / `expired` 之一，`error` 给出具体原因码）；`fallback` 表示
**无证据降级**（`degraded: true`，`terminal: ""`，如模型失败、预算耗尽、未调用工具或
声明核验不一致）。两者不会混用，桌面端对 `stopped` 显示独立的「已停止（已拒绝/已取消/
已过期：…）」标记，不冒充降级。

多轮上下文：同一会话会记住最近一次工具结果对应的 `last_task_id` 与轻量摘要（状态与
计数等白名单字段，不含 URL、证据原文或凭据），用于解析「上一次那个扫描」「刚才那个报告」
这类指代；下轮会把该任务 ID 注入只读工具上下文并要求本轮重新调用工具核对，摘要不替代
证据、不落盘，服务重启后清空。

### 流式对话与修复展示

- 流式接口 `POST /api/agent/chat/stream` 与同步接口共用同一套护栏与闸门：所有只读回复（含
  寒暄、身份与规则问答）的完整回复先做声明核验再切分 `delta`（跨片伪造的「已为你提交扫描」
  不会漏检；不通过按 `fallback` / `claim_mismatch` 降级，不以 `delta` 下发），SSE 事件不含
  系统提示词、工具参数凭据或未包裹的不可信内容；旧同步接口 `POST /api/agent/chat` 保留兼容；
- 流式中断时：已收到部分回复（partial）则保留并标记降级，不编造后续结论；普通消息没有 partial
  时静默回落同步接口；确认请求（`confirm_token`）绝不自动重试同步，避免重复提交扫描；
- 修复建议与 diff 只读展示：内容取自引擎/插件结果行的 `fix` / `fix_detail` 语料，AI 只做
  解释、不自行编造修复代码或命令；`fix_detail` 以只读 `<pre>` 展示 diff（未命中脱敏的行保留
  换行与缩进，命中脱敏的行按脱敏结果输出、空白会被折叠；脱敏失败时不输出语料），页面不提供
  任何修改文件、执行命令或一键修复的按钮/接口，判定权仍在引擎。

### 工具面与边界

- 只读工具 11 个：`list_plugins` / `get_capabilities` / `list_tasks` / `list_reports` /
  `get_task` / `get_results` / `get_report` / `get_ai_analysis` / `plan_rescan` /
  `fingerprint` / `probe`，与 MCP 共用同一层 `lib/mcp_tools.py`；
- 主动工具 2 个：`submit_scan`（**默认关闭**，受 `--agent-allow-scan` 与白名单约束）与
  `cancel_scan`（**默认关闭**，需 `--agent-allow-cancel`；取消是破坏性动作，**不复用**发起扫描的
  授权，且只作用于目标命中白名单的任务）；
- 判定权在引擎，AI 只做解释和建议；UNKNOWN 不得说成安全，结论挂工具证据引用；
  工具失败如实说明，不编造结论；目标不明先追问；
- 修复语料只读（`fix` / `fix_detail` 来自引擎/插件既有语料，已脱敏与截断），提示词明确要求
  AI 不自行编造修复代码、命令或 diff，不修改文件、不执行命令、不提供一键修复（提示词版本
  `agent-v1.3.0`）；
- 工具参数递归拒绝凭据字段（只回显键名、不回显值）、不接受任意文件路径；不暴露插件管理、
  定时任务、AI 模式切换、插件工厂草稿晋升、任意文件/shell 或改写判定的入口；
- 会话、对话历史与最近任务上下文（`last_task_id` / 轻量摘要）只保存在内存，不落盘
  prompt / 回复原文；重启后会话清空。

完整接口约定（`GET /api/agent/status`、`POST /api/agent/chat`、`POST /api/agent/chat/stream`）见 [API 文档](api.md#内置-agent枚依助手-api)。


## 认证扫描

针对需要登录才能访问的目标，Ruoyi-Scan 提供 4 种认证注入方式，将认证信息自动附加到所有扫描请求中。

### --auth cookie/token/bearer

通过 `--auth` 参数直接指定认证信息，可多次指定以叠加多种认证：

```bash
# 1. Cookie 认证（最常用）
ruoyi-scan -p http://target:8080/ --auth "cookie: SESSIONID=abc123; JSESSIONID=xyz789"

# 2. Token 认证（如自定义 Header）
ruoyi-scan -p http://target:8080/ --auth "token: X-Token:my-token-value"

# 3. Bearer 认证（JWT 等）
ruoyi-scan -p http://target:8080/ --auth "bearer: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."

# 4. 组合多种认证
ruoyi-scan -p http://target:8080/ \
  --auth "cookie: SESSIONID=abc123" \
  --auth "bearer: eyJhbGciOi..."

# 5. 认证扫描 + 漏洞检测 + 报告
ruoyi-scan -p http://target:8080/ \
  --auth "cookie: SESSIONID=abc123" \
  --report ./reports --report-format all
```

**认证类型说明**：

| 类型 | 格式 | 注入位置 | 适用场景 |
|------|------|---------|---------|
| `cookie` | `cookie: name=value; name2=value2` | `Cookie` Header | 传统 Session 认证 |
| `token` | `token: Header-Name:token-value` | 自定义 Header | API Token 认证 |
| `bearer` | `bearer: <jwt-token>` | `Authorization: Bearer <token>` | JWT / OAuth 2.0 |

### --auth-file 文件加载

将认证信息保存到文件，适合复杂认证或多目标复用：

```bash
# 1. 创建认证文件 auth.txt
cat > auth.txt << 'EOF'
cookie: SESSIONID=abc123; JSESSIONID=xyz789
bearer: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
EOF

# 2. 从文件加载认证
ruoyi-scan -p http://target:8080/ --auth-file auth.txt

# 3. 批量扫描时复用认证
ruoyi-scan -f targets.txt -p --auth-file auth.txt --report ./reports
```

**文件格式**：每行一条认证信息，格式与 `--auth` 参数一致，`#` 开头为注释。

### --auth-login 自动登录

提供用户名密码，由扫描器自动完成登录流程并获取认证信息：

```bash
# 1. 自动登录（用户名:密码）
ruoyi-scan -p http://target:8080/ --auth-login "admin:admin123"

# 2. 自动登录 + 综合扫描
ruoyi-scan -u http://target:8080/ --auth-login "admin:Password123!"

# 3. 自动登录 + 验证码自动识别
ruoyi-scan -p http://target:8080/ --auth-login "admin:admin123"
# （扫描器自动检测验证码并调用 OCR）

# 4. 自动登录 + 报告
ruoyi-scan -p http://target:8080/ --auth-login "admin:admin123" \
  --report ./reports --report-format all
```

**自动登录流程**：

1. 探测登录入口（常见路径：`/login`、`/admin/login`、`/ruoyi/login`）
2. 识别登录表单字段（用户名、密码、验证码）
3. 如有验证码，自动 OCR 识别
4. 提交登录请求，提取返回的 Cookie / Token
5. 将认证信息附加到后续所有扫描请求

> 提示：自动登录功能会自动处理 CSRF Token、验证码等常见防护机制。如登录失败，会在日志中输出失败原因。

---

## 分布式扫描

针对万级以上的大规模批量扫描场景，Ruoyi-Scan 提供 Redis Master-Worker 分布式架构，支持多机协作扫描与全局限速。

### 启用前提

分布式扫描需要安装 `distributed` 可选依赖与 Redis 服务：

```bash
pip install "ruoyi-scan[distributed]"
# 或
pip install redis
```

### 三种模式

| 模式 | 角色 | 说明 | 适用场景 |
|------|------|------|---------|
| `standalone` | 单机 | 本机多线程分发，无 Redis 依赖 | 小规模扫描（<1000 目标） |
| `master` | 调度节点 | 将目标分发到队列，监控 Worker 状态 | 分布式调度 |
| `worker` | 执行节点 | 从队列领取任务执行扫描，结果回传 | 分布式执行 |

### Redis 配置

**1. 启动 Redis 服务**

```bash
# Docker 启动 Redis
docker run -d --name redis -p 6379:6379 redis:7

# 或使用 docker-compose
# 见项目 docker-compose.yml
```

**2. 配置 Redis 连接**

```bash
# 通过 CLI 参数
ruoyi-scan --distributed master --redis-url redis://localhost:6379/0

# 通过环境变量
export REDIS_URL=redis://localhost:6379/0
ruoyi-scan --distributed master

# 通过配置文件（config.yaml）
# distributed: master
# redis_url: redis://localhost:6379/0
```

**Redis 连接 URL 格式**：

```
redis://[:password@]host:port/db
redis://localhost:6379/0                    # 无密码
redis://:mypassword@localhost:6379/0        # 带密码
redis://user:mypassword@redis-host:6379/0   # ACL 用户
rediss://localhost:6379/0                   # TLS 加密
```

### Master 节点配置

```bash
# 1. 启动 Master，分发批量目标
ruoyi-scan --distributed master \
  --redis-url redis://localhost:6379/0 \
  -f targets.txt -p

# 2. 配置全局限速（所有 Worker 共享）
ruoyi-scan --distributed master \
  --redis-url redis://localhost:6379/0 \
  -f targets.txt -p \
  --distributed-rate 1000

# 3. 配置超时（默认 600 秒）
ruoyi-scan --distributed master \
  --redis-url redis://localhost:6379/0 \
  -f targets.txt -p \
  --distributed-timeout 3600
```

**Master 职责**：
- 将目标列表分发到 Redis 队列
- 监控 Worker 心跳与状态
- 汇总各 Worker 上报的结果
- 生成最终汇总报告

### Worker 节点配置

```bash
# 1. 启动 Worker（可启动多个）
ruoyi-scan --distributed worker \
  --redis-url redis://localhost:6379/0

# 2. 限制 Worker 最大任务数（执行完毕自动退出）
ruoyi-scan --distributed worker \
  --redis-url redis://localhost:6379/0 \
  --worker-max-tasks 100

# 3. Worker 也配置并发与限速
ruoyi-scan --distributed worker \
  --redis-url redis://localhost:6379/0 \
  --threads 10 --rate 20

# 4. 多机部署：在多台服务器上分别启动 Worker
# 服务器 A
ruoyi-scan --distributed worker --redis-url redis://redis-host:6379/0
# 服务器 B
ruoyi-scan --distributed worker --redis-url redis://redis-host:6379/0
```

**Worker 职责**：
- 从 Redis 队列领取目标
- 执行扫描任务
- 上报扫描结果到 Redis
- 定期发送心跳保活

### 全局限速

`--distributed-rate` 控制**所有 Worker 合计的任务启动速率**（每秒进入扫描的目标数），
用于防止一次性把上万目标全压给目标网络。单目标内部的请求节奏仍由 `--threads` / `--rate` 决定：

```bash
# 假设有 10 个 Worker，希望总计每秒只启动 20 个目标
# 每个 Worker 都传同一个值：令牌桶状态在 Redis 里共享，多传不会叠加
ruoyi-scan --distributed worker \
  --redis-url redis://localhost:6379/0 \
  --distributed-rate 20

# Master 只负责分发与聚合，不需要（也不会）给 Worker 下发速率
ruoyi-scan --distributed master \
  --redis-url redis://localhost:6379/0 \
  -f targets.txt -p
```

限速算法：基于 Redis 的分布式令牌桶（key 全局共享），Worker 领到任务后先取令牌再开扫。

### Standalone 模式（不需要 Redis）

`standalone` 不是「Redis 挂了自动降级」，而是显式选择的单机多线程分发：

```bash
# 显式指定 standalone（无 Redis 依赖）
ruoyi-scan --distributed standalone -f targets.txt -p

# master / worker 连不上 Redis 会直接报错并以非 0 退出，不会偷偷降级成单机
ruoyi-scan --distributed master --redis-url redis://unavailable:6379/0
# [!]无法连接 Redis: redis://unavailable:6379/0（退出码 1）
```

### 典型部署架构

```
                    ┌─────────────┐
                    │   Master    │
                    │  (调度节点)  │
                    └──────┬──────┘
                           │
                    ┌──────┴──────┐
                    │   Redis     │
                    │  (任务队列)  │
                    └──────┬──────┘
                           │
          ┌────────────────┼────────────────┐
          │                │                │
   ┌──────┴──────┐  ┌──────┴──────┐  ┌──────┴──────┐
   │   Worker 1  │  │   Worker 2  │  │   Worker N  │
   │ (执行节点)   │  │ (执行节点)   │  │ (执行节点)   │
   └─────────────┘  └─────────────┘  └─────────────┘
```

---

## CI/CD 集成

Ruoyi-Scan 提供原生 CI/CD 集成能力，支持根据漏洞严重度自动决定流水线成败，并一键生成主流 CI 平台的配置文件。

### --ci 模式 + 严重度阈值

`--ci` 模式下，扫描器根据漏洞严重度与阈值决定退出码，便于 CI 流水线判断：

```bash
# 1. CI 模式（默认阈值 high，发现高危及以上漏洞则失败）
ruoyi-scan -p http://target:8080/ --ci

# 2. 自定义阈值
ruoyi-scan -p http://target:8080/ --ci --severity-threshold high      # 高危及以上失败
ruoyi-scan -p http://target:8080/ --ci --severity-threshold medium    # 中危及以上失败
ruoyi-scan -p http://target:8080/ --ci --severity-threshold low       # 低危及以上失败

# 3. CI 模式 + SARIF 报告（GitHub/GitLab 原生展示）
ruoyi-scan -p http://target:8080/ --ci --report ./reports --report-format sarif

# 4. CI 模式 + quick 模板（快速扫描，适合每次提交触发）
ruoyi-scan -p http://target:8080/ --ci --template quick --report-format sarif
```

**退出码规则**：

| 退出码 | 含义 | CI 行为 |
|--------|------|---------|
| 0 | 未发现超阈值的漏洞 | 流水线通过 |
| 1 | 发现超阈值的漏洞 | 流水线失败 |
| 2 | 扫描过程发生错误 / 参数无效 | 流水线失败（需人工排查） |
| 3 | 目标不可达（预检失败，一个目标都没扫到） | 流水线失败（目标有问题） |
| 4 | 批量扫描时有目标未扫到（覆盖面不全） | 流水线失败（需确认漏扫目标） |

> **批量扫描注意**：`-f` 批量模式会扫完全部目标后再统一判定退出码，
> 不会因第一个目标命中漏洞就中断（早期版本存在此问题，会造成「假覆盖」——
> 报告只含部分目标却让人以为整批都扫过）。

**严重度等级**（从高到低）：

```
Critical > High > Medium > Low > Info
```

`--severity-threshold high` 表示：发现 High 或 Critical 级别漏洞时退出码为 1。

### --ci-init 生成 CI 配置

一键生成主流 CI 平台的配置文件：

```bash
# 1. 生成 GitHub Actions 配置
ruoyi-scan --ci-init github
# 生成 .github/workflows/ruoyi-scan.yml

# 2. 生成 GitLab CI 配置
ruoyi-scan --ci-init gitlab
# 生成 .gitlab-ci.yml

# 3. 生成 Jenkins Pipeline 配置
ruoyi-scan --ci-init jenkins
# 生成 Jenkinsfile
```

### 示例 GitHub Actions Workflow

以下是 `--ci-init github` 生成的典型 workflow，也可手动创建：

```yaml
# .github/workflows/ruoyi-scan.yml
name: Ruoyi-Scan Security Check

on:
  push:
    branches: [ main, develop ]
  pull_request:
    branches: [ main ]
  schedule:
    # 每天凌晨 2 点定时扫描
    - cron: '0 18 * * *'  # UTC 时间，对应北京时间 02:00

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout
        uses: actions/checkout@v4

      - name: Setup Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.11'

      - name: Install Ruoyi-Scan
        run: |
          git clone https://github.com/xiabai2008/Ruoyi-Scan.git
          cd Ruoyi-Scan
          pip install -e ".[report]"  # 含 PDF/Word/Excel 报告

      - name: Run Security Scan
        env:
          TARGET_URL: ${{ secrets.TARGET_URL }}
        run: |
          ruoyi-scan -p "$TARGET_URL" \
            --ci \
            --severity-threshold high \
            --template quick \
            --report ./reports \
            --report-format sarif,json

      - name: Upload SARIF Report
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ./reports/report.sarif

      - name: Upload Artifacts
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: security-reports
          path: ./reports/
          retention-days: 30
```

### 示例 GitLab CI 配置

```yaml
# .gitlab-ci.yml
stages:
  - security

ruoyi-scan:
  stage: security
  image: python:3.11
  script:
    - git clone https://github.com/xiabai2008/Ruoyi-Scan.git
    - cd Ruoyi-Scan && pip install -e .
    - ruoyi-scan -p "$TARGET_URL" --ci --severity-threshold high --template quick
  artifacts:
    when: always
    paths:
      - ./reports/
    expire_in: 30 days
  only:
    - main
    - schedules
```

### 示例 Jenkins Pipeline

```groovy
// Jenkinsfile
pipeline {
    agent any
    stages {
        stage('Security Scan') {
            steps {
                sh 'git clone https://github.com/xiabai2008/Ruoyi-Scan.git && cd Ruoyi-Scan && pip install -e .'
                sh '''
                    ruoyi-scan -p ${TARGET_URL} \
                      --ci \
                      --severity-threshold high \
                      --template quick \
                      --report ./reports \
                      --report-format all
                '''
            }
            post {
                always {
                    archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true
                }
            }
        }
    }
}
```

---

## 性能优化

Ruoyi-Scan 提供并发线程池、令牌桶限速与异步引擎，可针对不同规模目标灵活调优。

### --threads 并发

通过 ThreadPoolExecutor 实现多线程并发扫描，显著提升扫描速度：

```bash
# 1. 默认并发（5 线程）
ruoyi-scan -p http://target:8080/

# 2. 提高并发（10 线程，推荐生产环境）
ruoyi-scan -p http://target:8080/ --threads 10

# 3. 高并发（20 线程，注意目标承受能力）
ruoyi-scan -p http://target:8080/ --threads 20

# 4. 批量扫描高并发
ruoyi-scan -f targets.txt -p --threads 20

# 5. 调试模式（单线程，便于排查）
ruoyi-scan -p http://target:8080/ --threads 1 --debug
```

**并发调优建议**：

| 目标规模 | 推荐 threads | 说明 |
|---------|-------------|------|
| 单目标 | 5 ~ 10 | 避免对单目标压力过大 |
| 10 ~ 100 目标 | 10 ~ 20 | 平衡速度与稳定性 |
| 100 ~ 1000 目标 | 20 ~ 50 | 配合 `--rate` 限速 |
| 1000+ 目标 | 50 ~ 100 | 建议使用 `--async` 或分布式 |

### --rate 限速

基于令牌桶算法的精确限速，避免对目标造成 DoS：

```bash
# 1. 不限速（默认）
ruoyi-scan -p http://target:8080/ --rate 0

# 2. 限速 20 QPS（推荐生产环境）
ruoyi-scan -p http://target:8080/ --rate 20

# 3. 保守限速（10 QPS，适合敏感目标）
ruoyi-scan -p http://target:8080/ --rate 10

# 4. 并发 + 限速组合
ruoyi-scan -p http://target:8080/ --threads 20 --rate 50

# 5. 批量扫描 + 全局限速
ruoyi-scan -f targets.txt -p --threads 20 --rate 100
```

**令牌桶特性**：
- 锁外 sleep，无并发退化（高并发下性能不衰减）
- 支持突发流量（桶容量 = rate）
- 精确到毫秒级的速率控制

### --async 批量并发

线程池并发**仅对批量模式（-f）生效**，无额外依赖；单目标下会自动提示并按同步执行。

```bash
# 1. 自定义并发数
ruoyi-scan -f targets.txt -p --async --async-workers 50

# 2. 批量 + 限速
ruoyi-scan -f targets.txt -p --async --async-workers 100 --rate 500
```

> 单目标提速用 `--threads`；千级目标建议 `--distributed`（见下）。

### 性能优化组合推荐

根据目标规模选择最优组合：

```bash
# 1. 单目标快速扫描
ruoyi-scan -p http://target:8080/ --threads 10 --rate 20

# 2. 单目标深度扫描
ruoyi-scan -u http://target:8080/ --template deep --threads 20 --rate 50

# 3. 小批量扫描（<100 目标）
ruoyi-scan -f targets.txt -p --threads 20 --rate 100

# 4. 中批量扫描（100~1000 目标）
ruoyi-scan -f targets.txt -p --async --async-workers 50 --rate 200

# 5. 大批量扫描（1000+ 目标，分布式）
# Master 节点
ruoyi-scan --distributed master --redis-url redis://redis:6379/0 \
  -f targets.txt -p --distributed-rate 1000
# Worker 节点（多机部署）
ruoyi-scan --distributed worker --redis-url redis://redis:6379/0 \
  --async --async-workers 50

# 6. CI 流水线（快速 + SARIF）
ruoyi-scan -p http://target:8080/ --ci --template quick \
  --report-format sarif --threads 10 --rate 20
```

---

## 附录

### 相关文档

- [API 使用指南](./api.md) — Web API 端点、WebSocket 事件、错误码详解
- [项目首页](index.md) — 项目概览与快速开始
- [OpenAPI 3.0 规范](./openapi.json) — 通过 `python scripts/export_openapi.py` 生成

### 常见问题

**Q1：扫描时提示 `ModuleNotFoundError: No module named 'yaml'`**

A：未安装 `yaml` 可选依赖，执行 `pip install "ruoyi-scan[yaml]"` 或 `pip install pyyaml`。

**Q2：生成 PDF 报告失败**

A：未安装 `report` 可选依赖，执行 `pip install "ruoyi-scan[report]"`。

**Q3：分布式模式 Worker 无法连接 Master**

A：检查 Redis 连接 URL 是否正确、Redis 服务是否启动、防火墙是否放行 6379 端口。

**Q4：扫描被目标 WAF 拦截**

A：使用 `--bypass-waf auto` 启用 WAF 绕过，或降低并发与速率：`--threads 5 --rate 10`。

**Q5：CI 模式下扫描超时**

A：使用 `--template quick` 减少扫描范围，或增大 CI 任务超时时间。

**Q6：启动时提示「检测到顶层包名冲突」**

A：本项目以非 src-layout 方式分发，安装后 `site-packages` 下会出现 `core` / `common` / `lib` /
`cli` 等顶层包名。如果**你的项目里也有同名包**，且它排在 `sys.path` 前面（常见于在项目根目录
直接运行、或用 `python main.py` 启动的场景），扫描器内部的 `from core.http import join_url`
会导入到**你的**模块——轻则调用时报难以定位的 `TypeError`，重则静默调用到错误实现。

解决办法（推荐第一条）：

```bash
# 1. 用独立虚拟环境安装（最推荐）
python -m venv .venv
.venv/Scripts/pip install ruoyi-scan     # Windows
.venv/bin/pip install ruoyi-scan         # Linux / macOS

# 2. 确认当前工作目录（以及你运行脚本的目录）下没有 core/ common/ lib/ 等同名目录

# 3. 桌面端单文件版不受影响（引擎已内嵌，无命名空间暴露问题）
```

自查命令：`python -m lib.namespace_guard`，无冲突时返回「未检测到顶层包名冲突」并以退出码 0 结束；
有冲突时打印冲突详情并返回退出码 1。

### 技术支持

- 仓库：https://github.com/xiabai2008/Ruoyi-Scan
- 问题反馈：https://github.com/xiabai2008/Ruoyi-Scan/issues
- 许可：MIT License © 2026 XIABAI

---

> **安全声明**：本工具仅用于**授权范围内**的安全测试与学习研究。不得用于未授权目标。涉及利用的插件默认仅做存在性验证，不做实际破坏。使用本工具进行的所有操作由使用者自行承担法律责任。

---

## 参数速查（按功能分组）

> 完整参数说明请运行 `python main.py -h`。以下按功能分组列出全部参数。

### 核心扫描模式

| 参数 | 说明 |
|------|------|
| `-h` | 帮助信息 |
| `-u <url>` | 综合扫描（目录+漏洞+爆破） |
| `-m <url>` | 目录扫描 |
| `-p <url>` | 漏洞检测 |
| `-l <url>` | 登录爆破 |
| `-f <file>` | 批量扫描（从文件读取目标列表） |
| `--cms <ruoyi\|spring>` | 手动指定 CMS（跳过指纹识别） |
| `--pass-level <lvl>` | 口令字典级别 top100/top1000/full |
| `--template <name>` | 扫描模板（quick/deep/compliance/dengbao） |
| `--template-list` | 列出所有可用模板 |
| `--config <path>` | YAML 配置文件（CLI 参数优先级高于配置） |

### 网络与并发

| 参数 | 说明 |
|------|------|
| `--proxy <url>` | 代理地址（如 http://127.0.0.1:8080） |
| `--proxy-file <f>` | 代理池文件（每行一个代理 URL） |
| `--proxy-rotate <s>` | 代理轮换策略 round-robin/random/least-fail |
| `--threads <n>` | 并发线程数 |
| `--rate <n>` | 每秒请求数（0=不限速） |
| `--timeout <n>` | 请求超时秒数 |
| `--time-budget <s>` | 单目标扫描时间预算；超出后剩余插件记为 UNKNOWN（默认 0 = 不限制，慢站/限速目标建议 120–300） |
| `--debug` | 调试模式（请求日志输出到 stderr） |
| `--skip-preflight` | 跳过目标可达性预检（经代理等特殊链路时使用） |
| `--no-pause` | 扫描结束不等待回车（非 TTY / CI 环境自动跳过） |
| `--verify-tls` | 校验目标 TLS 证书（默认不校验，兼容内网自签名证书） |

### 信息收集（D14）

| 参数 | 说明 |
|------|------|
| `--crawl` | 启用主动爬虫 |
| `--crawl-depth <n>` | 爬虫最大深度（默认 2） |
| `--crawl-max-pages <n>` | 爬虫最大页面数（默认 50） |
| `--subdomain` | 启用子域名枚举 |
| `--js-extract` | 启用 JS 端点提取 |
| `--portscan` | 端口扫描 + 服务识别 |
| `--ports <p1,p2>` | 自定义端口列表（逗号分隔） |
| `--redis-port <n>` | Redis 未授权检测的目标端口（默认 6379；现场常用非默认端口） |
| `--base-path <prefix>` | 显式指定 API 前缀（如 `/portal`，可多次）。默认自动探测，自定义 context-path 探测不出时用它兜底 |
| `--passive` | 启动被动代理模式 |
| `--passive-host <addr>` | 代理监听地址（默认 127.0.0.1） |
| `--passive-port <n>` | 代理监听端口（默认 8080） |

### 报告与输出

| 参数 | 说明 |
|------|------|
| `--report <dir>` | 报告输出目录 |
| `--report-format <f>` | 报告格式 html/json/csv/pdf/docx/xlsx/sarif |
| `--no-dedup` | 关闭结果去重聚合 |
| `--diff <old.json>` | 与历史扫描报告对比 |
| `--diff-only <old> <new>` | 仅对比两个 JSON 报告 |
| `--save-baseline` | 保存本次扫描结果为基线 |
| `--report-template <path>` | docx 合规报告模板（占位符注入，G5） |
| `--remediation <baseline.json>` | 整改复测：与基线对比生成整改验证报告（G5） |
| `--no-cta` | 关闭扫描结尾的仓库引导提示 |

### WAF 绕过与利用链

| 参数 | 说明 |
|------|------|
| `--bypass-waf <auto\|on\|off>` | WAF 绕过策略（默认 auto） |
| `--adversarial-transport` | 启用对抗型传输层（Scrapling 指纹伪装 / 隐身浏览器，绕过 CF/JS 挑战；需 `[adversarial]` 可选依赖） |
| `--chain <name>` | 执行漏洞利用链 |
| `--chain-list` | 列出所有可用的漏洞利用链 |

### 组件版本与 nuclei 模板（D4/E2）

| 参数 | 说明 |
|------|------|
| `--components` | 组件版本检测（20 个 Java 组件 → CVE 比对） |
| `--nuclei <dir\|file>` | 加载 nuclei YAML 模板（可多次指定） |
| `--nuclei-tags <a,b>` | 仅加载含指定 tag 的模板 |
| `--nuclei-severity <s>` | 仅加载指定严重度模板（high/medium/low） |
| `--nuclei-exclude-tags <a,b>` | 排除含指定 tag 的模板 |
| `--nuclei-validate <path>` | 校验 nuclei 模板（不扫描） |

### 认证扫描（D26）

| 参数 | 说明 |
|------|------|
| `--auth <type=value>` | 认证注入（可多次指定） |
| `--auth-file <path>` | 从文件加载认证信息 |
| `--auth-login <user:pass>` | 自动登录获取认证 |

### Web API 服务（D9/D11）

| 参数 | 说明 |
|------|------|
| `--serve` | 启动 Web API 服务（FastAPI + WebSocket；交互文档 `/docs`） |
| `--host <addr>` | API 服务监听地址（默认 127.0.0.1，仅本机可访问） |
| `--port <n>` | API 服务监听端口（默认 8000） |
| `--api-key <key>` | API Key 鉴权 |
| `--cors-origins <o>` | 允许的 CORS 源（逗号分隔） |
| `--db-path <path>` | SQLite 任务持久化数据库路径 |
| `--schedule <cron>` | 定时扫描表达式（cron 5 段式或 `every:<秒>`） |
| `--schedule-target <url>` | 定时扫描目标 URL |

> 详细的 API 端点说明、请求/响应示例、WebSocket 事件格式请参考 [API 使用指南](api.md)。
> OpenAPI 3.0 规范可通过 `python scripts/export_openapi.py` 导出至 `docs/openapi.json`。

### OAST 带外验证（D30）

| 参数 | 说明 |
|------|------|
| `--oast` | 扫描时启用带外验证（Log4j JNDI / 盲 SSRF / 盲 XXE） |
| `--oast-host <addr>` | 写进 payload、目标可达的回调地址 |
| `--oast-bind <addr>` | 回调监听地址（默认同 `--oast-host`；远程目标常填 0.0.0.0） |
| `--oast-port <n>` | 回调 HTTP 端口（0=自动；`--oast-server` 默认 5555） |
| `--oast-tcp-port <n>` | Log4j JNDI 的 TCP 回调端口（0=自动；远程需固定并放行） |
| `--oast-timeout <s>` | 单次回调等待秒数（默认 8） |
| `--oast-server` | 只启动独立 OAST 服务器，不扫描 |

### Cloud 能力包（R8 / RuoYi-Cloud）

| 能力 | 触发方式 | 说明 |
|------|----------|------|
| Gateway 路由表泄露 | 自动 | 匿名读取 `/prod-api/actuator/gateway/routes`，解析路由/服务名；返回真实路由数组才 CONFIRMED |
| Nacos 控制台默认口令 | 自动 | 确认 Cloud 目标后探测同主机 `8080`（Nacos 3 控制台）/ `8848/nacos`（Nacos 2/3 API），`nacos/nacos` 登录成功才 CONFIRMED；端口未暴露写 UNKNOWN |
| job / gen 路由别名 | 自动 | 单机路径不存在时回退 Cloud 路径：`/monitor/job → /schedule/job`、`/tool/gen → /code/gen`，并支持 `/ruoyi-gen/gen` 服务发现别名；鉴权拒绝写 UNKNOWN(denied) |

> Nacos 探测属于宿主级资产：站点入口在 19108 时，控制台可能在同主机 8080/8848；报告会标注 host-level。

### 性能与成本归因

- **无登录页跳过 brute**：`-u` / `-l` 先做 3–5 个低成本登录页探测；明确无登录页时跳过
  `requires_login_page` 的爆破插件（Druid 返回 SAFE、默认口令返回 UNKNOWN(no_login_page)），
  不再对 API-only 目标喷 6×1000 字典。
- **插件级 requests/duration**：报告 JSON 的 `plugin_metrics` 与 WebSocket `plugin_metric` 事件
  逐插件给出实际请求数、耗时；便于定位“哪个插件最贵”。
- **爆破安全默认值**：`--pass-level` 默认 `top100`，完整字典需显式 `--pass-level full`；
  Druid 收到 429/账号锁定/验证码要求时立即停止并返回 `UNKNOWN(brute_blocked)`，不把"没跑完"判成 SAFE。
- **request_count**：主会话、recon、`anonymous()`、`isolated_auth_session` 共用计数器，
  报告请求数与网关/服务端日志一致；批量报告也使用真实请求数/耗时，不再用结果条数冒充。

### 业务逻辑检测（D31）

| 参数 | 说明 |
|------|------|
| `--logic-scan` | 业务逻辑漏洞检测（IDOR/越权/参数篡改/竞争条件） |
| `--logic-endpoints <file>` | 业务扫描端点列表文件 |
| `--logic-concurrency <n>` | 竞争条件检测并发数 |

### 认证后深度扫描（G1）

| 参数 | 说明 |
|------|------|
| `--auth-surface` | 登录态接口资产盘点 + 越权矩阵（需 `--auth-login user:pass` 高权凭证） |
| `--surface-account <user:pass>` | 低权账号（垂直越权对比，可多次指定，取第一个登录成功者） |
| `--surface-output <path>` | 资产清单 JSON 输出路径 |

### AI 能力（E7/E8/G3）

| 参数 | 说明 |
|------|------|
| `--ai <desc>` | AI 生成插件（LLM 优先，无 Key 降级规则模板） |
| `--ai-validate [path]` | 生成即验证（签名靶场三态；通过后只进隔离暂存区，入库须审核闸门） |
| `--ai-triage` | UNKNOWN 分流 v2（确定性映射 + 7 类标签 + 证据引用；未配置时规则回退） |
| `--ai-rescan-plan <report.json\|task_id>` | UNKNOWN 复扫规划：按预期收益排序生成 `rescan_plan.json`（只出计划不扫描；AI 仅补说明，未配置/失败回退规则计划） |
| `--ai-report [zh\|en]` | 事实包驱动的 AI 报告解读（引用/数字校验；未配置时模板回退） |
| `--ai-embed` / `--embed` | 生成独立增强版报告 `report.ai.html/pdf`（不覆盖基础报告） |
| `--ai-setup` | 一键配置 AI（TTY 向导 / `--preset ollama\|lmstudio\|vllm\|openai-compatible --non-interactive`） |
| `--ai-status` / `--ai-doctor` | 查看生效配置与来源（不联网） / 连通性诊断 |
| `--ai-disabled` / `--no-ai` | 强制关闭 AI（kill switch；`RUOYI_AI_DISABLED=1` 等效） |
| `--ai-provider-profile <local\|fast\|strong>` | 模型档位预设（默认 local） |
| `--ai-data-level <metadata\|redacted\|full>` | 发往模型的数据级别（默认 redacted；full 仅本地回环） |
| `--ai-budget-tokens N` / `--ai-max-calls N` / `--ai-timeout SEC` | 预算与超时硬限制 |
| `--ai-cache-dir DIR` / `--ai-audit-log PATH` | 响应缓存 / 审计 JSONL 路径 |
| `--ai-name <name>` | AI 插件名称（默认取描述） |
| `--ai-api-key <key>` | 兼容保留；推荐 `RUOYI_AI_API_KEY` 或 `--ai-setup` 写 0600 密钥文件 |
| `--ai-model <model>` | LLM 模型名（未配置时使用配置/预设默认） |
| `--ai-retries <n>` | AI 自验证最大重试轮数 |

> AI 是可选插头：不配置任何大模型、不传 AI 旗标时，扫描/报告/API/桌面与 v2.5.0 行为一致
> （零 AI 请求、无警告、不导入 AI 模块）。配置优先级：内置默认 < `~/.ruoyi-scan/ai.json`
> < 项目 `.ruoyi-scan/ai.json` < `RUOYI_AI_*` 环境变量 < CLI 旗标；`--ai-disabled` 永远最高。
> 显式请求但未配置/失败/超预算时静默回退规则或模板，不改变三态判定与退出码。

### CVE 同步（D32）

| 参数 | 说明 |
|------|------|
| `--cve-sync` | 同步 NVD / GHSA CVE 信息 |
| `--cve-id <CVE-ID>` | 查询单个 CVE 信息 |
| `--cve-offline <component>` | 按组件查询离线 CVE 库（内网模式） |
| `--nvd-api-key <key>` | NVD API Key（提高速率限制） |

### SIEM 集成（D33）

| 参数 | 说明 |
|------|------|
| `--siem-export <fmt>` | 导出 SIEM 格式（ecs/cef/leef/json） |
| `--siem-output <path>` | SIEM 导出路径 |
| `--siem-syslog <host:port>` | 发送到 Syslog 服务器 |
| `--siem-protocol <p>` | Syslog 协议 udp/tcp |

### 异步引擎（D34）

| 参数 | 说明 |
|------|------|
| `--async` | 批量模式并发（仅 `-f` 生效） |
| `--async-workers <n>` | 异步并发线程数（默认 10） |

### 分布式扫描（D36）

| 参数 | 说明 |
|------|------|
| `--distributed <mode>` | 分布式模式（master/worker/standalone） |
| `--redis-url <url>` | Redis 连接 URL |
| `--distributed-rate <n>` | 分布式全局限速（每秒请求数，0 不限速） |
| `--worker-max-tasks <n>` | Worker 最大任务数（0 不限） |
| `--distributed-timeout <n>` | 分布式超时秒数（默认 600） |

### 通知（D21）

| 参数 | 说明 |
|------|------|
| `--notify <type=target>` | 扫描完成通知（可多次指定） |

### 插件 SDK（D25）

| 参数 | 说明 |
|------|------|
| `--plugin-init <name>` | 生成插件模板 |
| `--plugin-path <dir>` | 加载第三方插件目录 |
| `--plugin-check <path>` | 验证插件文件完整性 |
| `--plugin-list` | 列出所有已加载插件 |
| `--framework <f>` | 插件所属框架（`--category` 为兼容别名） |

### 插件模板仓库（E5）

| 参数 | 说明 |
|------|------|
| `--plugin-export <dir>` | 导出插件源码与元信息到目录（模板仓库） |
| `--plugin-manifest <dir>` | 生成/校验 manifest.json（Ed25519 签名） |
| `--plugin-update [url]` | 从模板仓库更新插件（强制 Ed25519 验签，需 cryptography + 可信公钥） |

### 在线更新（F1）

| 参数 | 说明 |
|------|------|
| `--check-update` | 检查新版本，不修改当前安装 |
| `--self-update` | 检查并升级（pip 版走 pip；Windows 单文件 exe 自动替换并重启） |
| `--update-url <url>` | 覆盖更新清单地址（默认 GitHub Release latest/version.json） |

详见 [在线更新](updates.md)。

### CI/CD 集成（D28）

| 参数 | 说明 |
|------|------|
| `--ci` | CI 模式（严重度超阈值时退出码非 0） |
| `--severity-threshold <lvl>` | CI 失败阈值 low/medium/high（默认 high） |
| `--ci-init <platform>` | 生成 CI 配置（github/gitlab/jenkins） |

### 漏洞知识库（D29）

| 参数 | 说明 |
|------|------|
| `--wiki` | 生成漏洞知识库（HTML Wiki + JSON API） |
| `--wiki-output <path>` | 知识库输出路径 |
