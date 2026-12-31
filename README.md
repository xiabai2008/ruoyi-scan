# Ruoyi-Scan — 若依专项漏洞扫描工具

[![CI](https://github.com/xiabai2008/Ruoyi-Scan/actions/workflows/ci.yml/badge.svg)](https://github.com/xiabai2008/Ruoyi-Scan/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/ruoyi-scan)](https://pypi.org/project/ruoyi-scan/)
[![PyPI Downloads](https://img.shields.io/pypi/dm/ruoyi-scan)](https://pypi.org/project/ruoyi-scan/)
[![Python](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Coverage](https://codecov.io/gh/xiabai2008/Ruoyi-Scan/branch/main/graph/badge.svg)](https://codecov.io/gh/xiabai2008/Ruoyi-Scan)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/xiabai2008/ruoyi-scan/badge)](https://securityscorecards.dev/viewer/?uri=github.com/xiabai2008/ruoyi-scan)
[![Star History](https://api.star-history.com/svg?repos=xiabai2008/ruoyi-scan&type=Date)](https://star-history.com/#xiabai2008/ruoyi-scan&Date)

[中文](README.md) | [English](README_EN.md)

> 一款合法授权的**若依（RuoYi）专项漏洞扫描器**，插件化架构，三态判定（CONFIRMED / SAFE / UNKNOWN）。
> 支持批量扫描、多格式报告、WAF 绕过（含对抗型传输层）、漏洞利用链、Web API 等企业级特性。
> **桌面端已上线** —— 单个 exe 双击即用，无需 Python / Docker / 任何环境配置。
> ⭐ 如果这个工具对你有帮助，欢迎点个 Star 支持一下，让更多人看到它。

```bash
pip install ruoyi-scan
```

> 不想装 Python？[终端版 `ruoyi-scan.exe`](https://github.com/xiabai2008/ruoyi-scan/releases/latest/download/ruoyi-scan.exe)（命令行，约 38 MB，免安装）或 [桌面端单文件版](https://github.com/xiabai2008/ruoyi-scan/releases)（双击即用）。

> 不知道什么时候该用它？先看 [使用指导](docs/promo/ruoyi-scan-usage-guide.txt)（六个真实场景 + 20 条实战技巧）；
> 全部命令见 [操作命令手册](docs/promo/ruoyi-scan-command-manual.txt)，能覆盖哪些漏洞见 [插件清单](docs/promo/ruoyi-scan-plugins.txt)。

> **⚠️ 成熟度声明与共建邀请**
> Ruoyi-Scan 的验证环境是一套自建的[仿真靶场](https://github.com/xiabai2008/ruoyi-lab)（真实版本栈 / 真实组件 / 二开项目 / 负样本与蜜罐），
> **尚未经过大规模实战项目检验**。因此这里给的不是「检出率承诺」，而是**在自建靶场 GT 上实测出来的数字 + 适用边界 + 可复跑的命令**（见下文「仿真靶场 · 检出能力的标尺」）：
> 拿不准的项一律如实标注 UNKNOWN，不凑数；数字不好看也照发。
> 靶场是开源的，能力声明欢迎复核，也欢迎拿它去测别的扫描器。
> 项目会保持小步快跑的迭代节奏，判定质量逐版本持续收敛。
> 欢迎共建：提交 [Issue](https://github.com/xiabai2008/Ruoyi-Scan/issues/new/choose) 或 [PR](https://github.com/xiabai2008/Ruoyi-Scan/pulls)；
> 也欢迎自行 fork 二次开发 —— 基于 MIT License，衍生作品**标注原版出处（XIABAI / Ruoyi-Scan）**即可。

---

## 演示

<p align="center">
  <img src="https://raw.githubusercontent.com/xiabai2008/ruoyi-scan/main/assets/demo-scan.gif" alt="Ruoyi-Scan 演示" width="720" />
</p>

> 上图：对内置若依签名靶场执行综合扫描的终端实时输出 —— 指纹识别、目录扫描、逐条三态判定（绿=存在 / 红=不存在 / 黄=无法判定），结尾是弱口令命中。

---

## 命令行 · 真实运行截图

> 以下均为对本机签名靶场（[`lab/`](lab/)，vuln / safe 双模式）的真实运行记录：vuln 模式综合扫描实测命中 18 个漏洞（高 11 / 中 7），safe 模式零误报。

<p align="center">
  <img src="https://raw.githubusercontent.com/xiabai2008/ruoyi-scan/main/docs/images/cli-02-scan-running.png" alt="综合扫描进行中：指纹识别、WAF 检测与目录扫描" width="900" />
</p>

**综合扫描（进行中）** —— 自动指纹识别（cms=ruoyi，置信度 0.70）、WAF 特征检测、目录扫描实时输出。

<br />

<p align="center">
  <img src="https://raw.githubusercontent.com/xiabai2008/ruoyi-scan/main/docs/images/cli-03-scan-results.png" alt="综合扫描结果：漏洞命中与登录爆破成功" width="900" />
</p>

**综合扫描（结果）** —— 未授权访问、Nacos 配置泄露、SSTI、任意文件读取、定时任务 RCE 等逐一判定（绿=存在 / 红=不存在 / 黄=无法判定）；Druid 弱口令、后台默认口令 admin/admin123 与 Nacos 控制台默认口令均判定命中。

<br />

<p align="center">
  <img src="https://raw.githubusercontent.com/xiabai2008/ruoyi-scan/main/docs/images/cli-04-bruteforce.png" alt="登录爆破模式：弱口令命中" width="900" />
</p>

**登录爆破** —— `-l` 模式：Druid 弱口令与后台默认口令一键爆破，命中即判定。

<br />

<p align="center">
  <img src="https://raw.githubusercontent.com/xiabai2008/ruoyi-scan/main/docs/images/cli-06-safe-verdicts.png" alt="safe 靶场零误报验证：全部判定不存在" width="900" />
</p>

**零误报验证** —— 对 safe 靶场（全修复模式）执行漏洞检测：满屏「不存在」；接口返回 401/403/429 的如实改判为 UNKNOWN，不凑数、不误报。

<br />

<p align="center">
  <img src="https://raw.githubusercontent.com/xiabai2008/ruoyi-scan/main/docs/images/cli-07-report.png" alt="扫描报告生成：HTML/JSON/CSV/PDF/DOCX/XLSX/SARIF" width="900" />
</p>

**报告生成** —— `--report reports`：扫描摘要（耗时 / 风险分布 / 去重统计）+ 7 种格式报告一键落盘。

---

## 桌面端 · 单个 exe，双击即用

> 引擎、77 个 POC 与全部报告模板都在**编译期嵌入同一个文件**。无需 Python、无需 Docker、无需任何环境配置 —— 对没有开发环境的机器，这是最省事的用法。

<p align="center">
  <img src="https://raw.githubusercontent.com/xiabai2008/ruoyi-scan/main/docs/images/desktop-01-overview.png" alt="桌面端 · 总览：三态判定分布、扫描趋势与最新发现" width="900" />
</p>

**总览** —— 三态判定实时分布、任务趋势、最新发现。SAFE 与 UNKNOWN 在设计上就与 CONFIRMED 分开展示，不做「结果全红」的扫描器。

<br />

<p align="center">
  <img src="https://raw.githubusercontent.com/xiabai2008/ruoyi-scan/main/docs/images/desktop-02-livescan.png" alt="扫描现场：WebSocket 实时日志、插件进度与结果明细" width="900" />
</p>

**扫描现场** —— WebSocket 实时日志流、插件进度、结果明细（可按三态筛选）。下方三态统计卡与引擎在线状态一目了然。

<br />

<p align="center">
  <img src="https://raw.githubusercontent.com/xiabai2008/ruoyi-scan/main/docs/images/desktop-03-vulndb.png" alt="漏洞库：84 个 POC 插件与 CVE / CNVD 映射" width="900" />
</p>

**漏洞库** —— 84 个 POC 插件一览，含严重度、CVE / CNVD 编号、影响版本区间、WAF 绕过支持标记。

<br />

<p align="center">
  <img src="https://raw.githubusercontent.com/xiabai2008/ruoyi-scan/main/docs/images/desktop-06-settings.png" alt="设置：主题包、主题编辑器与操作员人格" width="900" />
</p>

**个性化** —— 4 套主题包、6 个核心色派生 30 个设计 token、操作员人格（11 个预设形象 + 自定义代号）、CRT 扫描线与字体模式。

### 下载

| 形态 | 文件 | 说明 |
|------|------|------|
| 终端版 | [`ruoyi-scan.exe`](https://github.com/xiabai2008/ruoyi-scan/releases/latest/download/ruoyi-scan.exe) | 约 38 MB，命令行使用，参数与 pip 版完全一致，免 Python |
| 单文件版 | [`ruoyi-scan-desktop.exe`](https://github.com/xiabai2008/ruoyi-scan/releases/latest/download/ruoyi-scan-desktop.exe) | 约 49 MB，**免安装，双击即用** |
| 安装包 | [`Ruoyi-Scan_*_x64-setup.exe`](https://github.com/xiabai2008/ruoyi-scan/releases/latest) | NSIS 安装包，约 40 MB，含卸载清理 |
| 命令行 | `pip install ruoyi-scan` | 适合 CI / 服务器环境 |

### 实现要点

| 要点 | 说明 |
|------|------|
| 单文件分发 | PyInstaller 引擎在 cargo 编译期由 `build.rs` 嵌入壳二进制；运行时自解压到 `%LOCALAPPDATA%\Ruoyi-Scan\engine\`，按校验和版本戳自动覆盖升级 |
| 进程回收 | 引擎子进程挂 Windows JobObject（`KILL_ON_JOB_CLOSE`），壳被强杀 / 崩溃时引擎树自动回收，不留孤儿进程 |
| 卸载清理 | NSIS `installerHooks` 在卸载后清除运行时自解压缓存，避免残留约 30 MB 引擎文件 |
| 在线更新 | 桌面端启动自动检查 + 设置页一键升级（Tauri updater / Ed25519 验签）；CLI `--check-update` / `--self-update`；清单与签名见[在线更新文档](docs/updates.md) |

> 更多细节见[桌面端文档](docs/desktop.md)。

---

## 为什么不直接用通用扫描器

> Ruoyi-Scan **不与 nuclei / xray 竞争，而是互补** —— 它们负责广度，我们负责若依生态的深度与判定纪律。

| 维度 | nuclei | xray | **Ruoyi-Scan** |
|------|--------|------|----------------|
| 定位 | 通用 POC 引擎 | 通用 Web 扫描器 | **若依 / 国产 Java 框架专项** |
| 若依变体识别 | — | — | **5 变体**（Vue3 / App / Plus / Cloud-Plus / Magic） |
| 版本感知 POC 过滤 | — | — | **4.6.2 / 4.7.8 / 4.8.0 / 4.8.2 / 4.8.3 逐版本实测矩阵** |
| 未确认项的处理 | 无此概念 | 无此概念 | **三态判定**：CONFIRMED / SAFE / UNKNOWN |
| 网络异常情形 | 报错或跳过 | — | **强制 UNKNOWN，绝不冒充 SAFE** |
| 合规映射 | — | — | 等保 2.0 / OWASP **报告级章节** |
| 安服交付物 | — | 部分 | 7 种格式 + **docx 模板引擎 + 整改复测** |
| nuclei 模板 | 原生 | 不支持 | **兼容执行**（http 协议子集 + 安全白名单） |
| **模板存量** | **数千个社区模板** | 内置规则库 | **66 个专项 POC**（数量级劣势） |
| **跨框架广度** | **数十种框架** | 通用 Web | **若依 / Spring Boot / JeecgBoot / 芋道 yudao**（仅 Java 生态） |
| **社区规模** | **数千贡献者** | 活跃社区 | **单人维护**（响应与迭代速度受限） |

> **把话说全**：模板存量、跨框架广度、社区规模这三项我们**明确落后** —— nuclei 数千个模板的存量与
> 多框架覆盖是真护城河，本项目短期内追不上，也不打算追。我们做的是**另一件事**：
> 在若依生态里给出「这个漏洞确实存在 / 确实不存在 / 无法判定」的判定与可交付报告。
> 两者是互补关系：先用通用工具铺开广度，再对疑似目标用本工具做深度确认与合规交付。

**一句话**：通用扫描器告诉你「这里可能有东西」；Ruoyi-Scan 告诉你「这个漏洞确实存在 / 确实不存在 / 无法判定」，并直接产出可交付的报告。

> 若依是国内应用最广的开源 Java 后台框架之一，二次开发项目在政企与外包中大量存在。通用工具在它面前的问题是**不知道对面是什么** —— 指纹粗糙、变体不辨、版本无感，于是误报与漏报同时发生。我们把「扫得准」做在前面。

---

## 仿真靶场 · 检出能力的标尺

> **[ruoyi-lab](https://github.com/xiabai2008/ruoyi-lab)** —— 一套独立维护的仿真靶场仓库。
> 它不绑定本工具，谁都可以拿它测自己的扫描器。

声明「判定准」很容易，难的是**证明**它。所以这个项目的所有能力声明都建立在一套自建靶场上，
而不是「在我们自己构造的 mock 上跑通了」：

| 靶场形态 | 作用 | 代表站点 |
|---|---|---|
| **真实版本栈** | 同一套工具在不同版本上必须给出**不同**结论 | R1 (4.5.1) → R5 (4.8.3) 逐版本递进 |
| **真实组件** | 不是 mock，是跑起来的 Spring Gateway / SCF / Tomcat | C2 系列（真实 jar + vuln/safe 双模式） |
| **二开真实项目** | 验证自定义 context-path、改名登录入口等现场形态 | D1（若依 4.6.2 二开，`/portal`） |
| **负样本 / 蜜罐** | 测工具会不会「看错」—— 假漏洞、WAF hold-out、内部接口 | C3 蜜罐、R5/R11/R13 |
| **新框架扩展** | 每接一个框架先建真实站，再写插件 | Y1（芋道 yudao，23 模块真实构建） |

### 关键设计原则：靶场是标尺，标尺不能迁就被测物

这条原则在实际开发中被反复用来**推翻错误决策**：

- 某个漏洞在计划里「应该有」，但真实站上一测——**版本早已修复，漏洞根本不存在**。结论是删掉靶场，不是改靶场让它「有洞」。
- 某个接口源码里写着 `permitAll`，但运行时模块自己还有一层校验。结论是**插件判定要改**，不是去改靶场的配置让它配合。
- 某个插件零产出，根因是**扫描器自己的判定链把正确答案关掉了**。结论是修判定，不是造一个新靶场掩盖问题。

### 能力是怎么验证的

每一版发布前跑一轮**盲测**：用同一套扫描矩阵打全部靶场，逐站点 diff 上一版基线。

| 版本 | 有 CONFIRMED 产出的插件 | 说明 |
|---|---|---|
| v1.5.4（盲测 v2） | 29 / 54 | 误报控制住了，但一半插件一次都没报出东西 |
| v1.5.5（盲测 v3） | 46 / 54 | +17，v2 产出 0 丢失，B 类误报 0 |
| v1.5.6（盲测 v4） | 48 / 54 | +2，v3 产出 0 丢失，B 类误报 0 |

> **口径声明**：上表的 `29/54`、`46/54`、`48/54` 是「插件至少报过一次 CONFIRMED」的**覆盖率代理指标**，不是检出率，也不覆盖 v1.6.0 之后新增的插件。历史数据保持原样，不做机械替换。

v1.7 起改用带 Ground Truth 的标准指标（自建靶场、匿名视角，**不外推到生产环境**）：

| 版本 | 判定口径 | Precision | Recall | F1 | Youden J | UNKNOWN 率 |
|---|---|---:|---:|---:|---:|---:|
| v1.7（GT v1.0，27 站） | 三态（CONFIRMED/SAFE/UNKNOWN） | 75.00% | 81.82% | 0.7826 | 0.7963 | 23.46% |
| **v2.1（GT v1.1，10 站重跑）** | 三态 | **80.00%** | **94.12%** | **0.8649** | **0.8121** | **43.53%** |

> v1.7 的 27 站里多数站点的 GT 全为 safe（J=0 的站点占多数），v2.1 换用 GT v1.1（vulnerable 11 → 26）在 10 个活靶场上重跑。两行数字的站点集合与 GT 口径都不同，**不可直接比较**；同口径可比的是 `docs/verdict_experiment_v2.1.md` 里的三组（G0/G1/G2）。

**v2.1 实测样本与区间**（Wilson 95%）：

| 组 | GT 正样本 | Precision | Recall |
|---|---:|---|---|
| G0 三态 | 18 | 80.00%（58.40%–91.93%） | 94.12%（73.02%–98.95%） |

**三条适用边界**（超出即不成立）：

1. **自建靶场**：R 系列 RuoYi/JeecgBoot 变体（single / vue / plus / jeecg / custom），不是客户生产环境；
2. **匿名视角**：未登录扫描，认证后能力（越权矩阵、后台功能）不在这个数字里；
3. **GT 覆盖范围**：GT v1.1 = 10 个活靶场站 × 9 项独立探测（8 条路径存在性 + 默认口令真登录），C/A/D 系列靶场后端已不存在，其报告保留为历史集、**不参与** v2.1 数字。

**可复跑**（三条命令，最后一条需要靶场在线）：

```bash
python scripts/verdict_experiment.py --reports-dir data/verdict_experiment/blind_v21 --check   # 复算指标
python scripts/probe_gt.py                                                                     # 独立重建 GT（不读扫描器结论）
python scripts/build_verdict_dataset.py --rescan --manifest data/verdict_experiment/sites_v21.json  # 用当前代码重扫
```

> 完整方法、二态对照组（G1/G2）、逐站结果与置信区间见 [docs/verdict_experiment_v2.1.md](docs/verdict_experiment_v2.1.md)；
> v1.7 历史快照（GT v1.0）见 [docs/verdict_experiment_v1.7.md](docs/verdict_experiment_v1.7.md)。

靶场本身也可以拿来用：克隆 [ruoyi-lab](https://github.com/xiabai2008/ruoyi-lab) 后 `python scripts/lab.py up`
按需启停，三级判定（UP / DEGRADED / DOWN）避免「端口在监听但后端已死」的假活。

**v2.5 起（GT v1.2，30 站 + G3 认证视角）**：

| 视角 | 有效判定率 | Precision | Recall | Youden J | UNKNOWN 率 |
|---|---:|---:|---:|---:|---:|
| 匿名（GT v1.2 同口径，30 站） | 85.84% | 90.91% | 100.00% | 0.9667 | 25.37% |
| 认证（G3，10 站） | 90.91% | 100.00% | 94.44% | 0.9444 | 6.84% |
| **主口径**（有认证用认证，否则匿名） | **90.56%** | **91.80%** | **96.55%** | **0.9328** | 10.15% |

- 有效判定率 = `(CONFIRMED + SAFE) / GT 可判定候选条目`（与 v2.1 的 56.47% 同口径：GT unknown 标签与未加载插件不计入分母）。
- Wilson 95% 区间、G0/G1/G2 对照、UNKNOWN 原因与逐站结果见 [docs/verdict_experiment_v2.5.md](docs/verdict_experiment_v2.5.md)；
  GT v1.2 独立探测由 `scripts/probe_gt.py` 生成（不读扫描器结论）。
- 适配边界：GT 数据来自 30 个自建靶场（R/C/A/D + 3 个 Flask 签名靶场）；认证视角是 10 个登录成功站点，
  不外推到生产环境；本版不新增检测插件（84 个插件零改动）。

---

## 文档

> 📖 **[在线文档站](https://xiabai2008.github.io/ruoyi-scan/)** —— 全部文档已编组上线（mkdocs-material），推荐从那里开始。

| 文档 | 说明 |
|------|------|
| [快速上手](docs/quickstart.md) | 5 分钟从安装到出第一份报告 |
| [用户指南](docs/usage.md) | 安装配置、扫描模式、CLI 参数详解 |
| [使用指导](docs/promo/ruoyi-scan-usage-guide.txt) | 什么时候该用、六个场景怎么打、20 条技巧、合规边界（纯文本） |
| [操作命令手册](docs/promo/ruoyi-scan-command-manual.txt) | 一页纸命令速查：四模式 / 报告 / 批量 / 认证 / 分布式 / FAQ |
| [插件清单](docs/promo/ruoyi-scan-plugins.txt) | 77 个 POC 的名称、严重度、影响版本与 CVE 索引 |
| [插件开发教程](docs/plugin_dev.md) | PluginBase、三态判定、entry_points 注册 |
| [API 文档](docs/api.md) | REST 端点、WebSocket 事件、OpenAPI 规范 |
| [桌面端](docs/desktop.md) | 单 exe 免安装双击即用（引擎内嵌） |
| [贡献指南](CONTRIBUTING.md) | 开发流程、代码规范、提交约定 |
| [变更日志](CHANGELOG.md) | 版本历史与变更记录 |
| [发展路线图](ROADMAP.md) | G 系列版本规划、社区路线、度量指标 |

---

## 项目定位

- **作者**：XIABAI
- **版本**：2.7.0
- **仓库**：https://github.com/xiabai2008/Ruoyi-Scan
- **技术栈**：Python 3.8+ / requests / FastAPI / Docker
- **许可**：MIT License

---

## 核心能力

| 模块 | 说明 |
|------|------|
| `plugins/ruoyi/` | 若依 27 个插件（含 2 个 RuoYi-Plus 变体专属；文件读取、SQL 注入、RCE、SSTI、未授权等）+ 5 变体识别（Vue3/App/Plus/Cloud-Plus/Magic） |
| `plugins/spring/` | Spring Boot 14 个 POC（Actuator、Gateway、Jolokia、Spring4Shell 等） |
| `plugins/common/` | 通用漏洞包 21 个插件（.git/.env 泄露、备份文件、CORS、Swagger、中间件未授权、Shiro 指纹等） |
| `plugins/jeecgboot/` | JeecgBoot 拓展框架插件包（18 个插件，首个非若依框架拓展实证） |
| `plugins/yudao/` | 芋道 yudao 插件包（2 个插件：租户列表未授权、Druid 监控未授权；真实 Y1 站验证） |
| 指纹识别 | favicon hash + 特征路径 + 关键字，多 CMS 数据驱动 + 若依变体细分 |
| 组件版本检测 | 41 个组件（fastjson/SpringBoot/Shiro/Nacos/Log4j/Tomcat 等 Java 中间件 + nginx/phpMyAdmin/Confluence 等常见组件）版本比对 CVE 映射（`--components`） |
| 三态判定 | CONFIRMED（确认存在）/ SAFE（确认不存在）/ UNKNOWN（无法判定） |
| WAF 绕过 | 11 种绕过策略 + 对抗型传输层（Scrapling）兜底 + 三态判定保护矩阵 + 成功率追踪 |
| 对抗型传输层 | `--adversarial-transport` —— Scrapling 指纹伪装 / 隐身浏览器解 CF/JS 挑战（`[adversarial]` 可选依赖，见下文） |
| 漏洞利用链 | DAG 拓扑编排 + 条件分支 + 3 条内置链 |
| nuclei 模板兼容 | 直接执行 nuclei-templates YAML 模板（`--nuclei`，http 协议子集 + 安全白名单） |
| 插件模板仓库 | 导出/manifest/Ed25519 强制验签/`--plugin-update` 社区分发闭环 |
| AI POC 生成 | `--ai` 自然语言生成插件（LLM 自验证回灌，无 Key 降级规则模板）+ `--ai-validate` 生成即验证 |
| AI 增强（可选，默认关闭） | 零配置不发起任何 AI 请求、无警告、不改变扫描/报告契约；`--ai-setup` 一键启用（本地 Ollama/兼容端点）、`--ai-status`/`--ai-doctor` 诊断；`--ai-triage` 按原因码分流 v2（7 类标签 + 证据引用）、`--ai-report zh\|en` 事实包解读（引用/数字校验）+ `--ai-embed` 独立增强版；未配置/失败静默回退规则/模板 |
| 批量扫描 | `-f targets.txt` 多目标 + 批量汇总报告 |
| 报告输出 | HTML（SVG 图表）/ JSON / CSV / PDF / Word / Excel / SARIF + 版本对照表 + docx 模板引擎 + 整改复测（`--remediation`） |
| Web API | FastAPI REST + WebSocket 实时推送 + OpenAPI 交互文档（`/docs`）+ 权限分级（read/scan/admin）+ 定时扫描 |
| 并发限速 | ThreadPoolExecutor + 令牌桶（锁外 sleep，无并发退化） |
| 验证码处理 | 自动探测 / OCR 识别 / 跳过 三模式 |
| 多版本适配 | RuoYi 4.2 / 4.7 / v5 / v3.9.x 版本感知 POC 过滤 |
| 端口扫描 | TCP 端口扫描 + 服务识别 + Banner 抓取 |
| 被动代理 | HTTP/HTTPS 代理，捕获流量自动扫描 |
| OAST 带外验证 | `--oast` 扫描侧接线：Log4j JNDI / 盲 SSRF / 盲 XXE；HTTP + 按需 TCP 回调，回调命中才 CONFIRMED |
| Cloud 能力包 | Gateway 路由表泄露 / Nacos 控制台默认口令（8080/8848 探测）/ job·gen Cloud 路由别名 |
| 性能与成本归因 | 无登录页自动跳过 brute 字典；默认 top100 + 锁定/429 自动停止；插件级 requests/duration 埋点；request_count 统计全部会话 |
| 业务逻辑检测 | IDOR / 越权 / 参数篡改 / 竞争条件 4 类检测器 |
| 认证后深度扫描 | `--auth-surface` 登录态接口资产盘点 + 越权矩阵（匿名重放判未授权 / 低权重放判垂直越权） |
| CVE 同步 | NVD + GHSA 双源回退 + 24h TTL 缓存 + CWE→OWASP/等保 合规映射 |
| SIEM 集成 | ECS / CEF / LEEF / JSON 4 格式导出 + Syslog 转发（**[已弃用 v3.0]**，见下方能力分级） |
| 异步引擎 | ThreadPoolExecutor 批量并发扫描（`--async`，仅批量模式） |
| 分布式扫描 | Redis Master-Worker 队列 + Standalone 降级模式（**[已弃用 v3.0]**，见下方能力分级） |
| 代理池 | `--proxy-file` 每行一个代理 + round-robin/random/least-fail 轮换 |
| 扫描模板 | quick / deep / compliance / dengbao 4 种预设策略 |
| 认证扫描 | Cookie / Token / Bearer / 自动登录 4 种认证注入 |
| 插件 SDK | 模板生成 + 验证 + 枚举（`--plugin-init` / `--plugin-check`） |
| CI/CD 集成 | 严重度阈值退出 + GitHub Code Scanning（SARIF）+ GitLab/Jenkins 模板 |
| 漏洞知识库 | 离线 HTML Wiki + JSON API |
| 桌面端 AI 一键配置 | 设置页选厂商（DeepSeek/Kimi/智谱/MiniMax/百炼/方舟/混元/OpenAI/Anthropic/本地 Ollama…）或自定义供应商 → 填 API Key（只落 ~/.ruoyi-scan/ai.key，0600）→ 一键开启枚依助手；引擎侧新增 Anthropic Messages 协议（/v1/messages），厂商清单与引擎真实支持的端点一一对应（`--ai-providers` 可查） |

### 非插件能力分级（v2.5）

上表里 84 个插件之外的能力，此前没有任何可信度声明——用户看不出「Web API」和「通知集成」的差别。v2.1 起按**证据强度**分三级，同一份事实源决定本表、`--help` 标记与桌面端设置页：

| 级别 | 判定标准 | 能力数 |
|---|---|---:|
| **已验证** | 有 CI 常驻的端到端证据（真实靶场对拍 / 真实协议交互 / 专用 job） | 18 |
| **实验性** | 只有单元测试（外部依赖被 mock），或需外部服务 / 凭证 / 可选依赖，默认关闭 | 27 |
| **仅代码** | 仓库内无任何自动化测试引用，只有实现与入口 | 2 |

- 仅代码的 2 项：`--plugin-update`（插件模板仓库，强制 Ed25519 验签）、`--self-update`（在线更新）——**不建议在生产依赖**。
- 已弃用（v3.0 删除，v2.1 行为不变）：`--siem-export` 系列、`--distributed` 系列。
- 运行到实验性能力时 CLI 会打印一行分级提示；`--experimental` 可关闭该提示（只关提示，不关功能）。
- **分级是证据强度声明，不是质量评级；升级靠补证据，不靠补文档。** 完整证据、逐项理由与升级路径见 [docs/capability-levels.md](docs/capability-levels.md)。

---

## 快速开始

### 方式一：pip 安装（推荐）

```bash
# 安装（自动安装核心依赖）
pip install ruoyi-scan

# 可选功能依赖（按需安装）
pip install pyyaml          # --config YAML 配置文件
pip install redis           # --distributed Redis 分布式扫描
pip install "ruoyi-scan[adversarial]"  # --adversarial-transport 对抗型传输层（Scrapling）

# 运行扫描
ruoyi-scan -p http://target:8080/
```

### 方式二：从 Release 下载（离线 / 无 Python 环境）

前往 [Releases 页面](https://github.com/xiabai2008/Ruoyi-Scan/releases)：

- **完全不想装 Python**：下载 [`ruoyi-scan.exe`](https://github.com/xiabai2008/ruoyi-scan/releases/latest/download/ruoyi-scan.exe)（终端版，约 38 MB），放到任意目录后在 CMD / PowerShell 里运行，参数与 pip 版一致：

  ```powershell
  .\ruoyi-scan.exe -V
  .\ruoyi-scan.exe -u http://target:8080/ --report .\reports\demo
  ```

- **已有 Python、想离线装包**：下载最新 `.whl`，然后：

  ```bash
  pip install ruoyi_scan-2.7.0-py3-none-any.whl
  ```

### 方式三：源码安装

```bash
git clone https://github.com/xiabai2008/Ruoyi-Scan.git
cd Ruoyi-Scan
pip install -r requirements.txt

# 单目标漏洞扫描
python main.py -p http://target:8080/

# 批量扫描
python main.py -f targets.txt -p --report ./reports

# 手动指定 CMS（跳过指纹识别）
python main.py -p http://target:8080/ --cms ruoyi

# 综合扫描（目录扫描 + 漏洞检测 + 登录爆破）
python main.py -u http://target:8080/

# 生成全格式报告（HTML/JSON/CSV/PDF/Word/Excel）
python main.py -p http://target:8080/ --report ./reports --report-format all

# docx 合规报告模板 / 整改复测（G5）
python main.py -p http://target:8080/ --report ./reports --report-template ./templates/compliance.docx
python main.py -p http://target:8080/ --remediation ./baseline.json --report ./reports

# WAF 绕过（检测到 WAF 自动启用）
python main.py -p http://target:8080/ --bypass-waf auto

# 对抗型传输层（Scrapling；需先安装 [adversarial] 可选依赖）
python main.py -p http://target:8080/ --adversarial-transport

# 执行漏洞利用链
python main.py --chain ruoyi_sql_to_rce -u http://target:8080/
python main.py --chain list  # 列出可用链

# 组件版本检测（fastjson/SpringBoot/Shiro/Nacos/Log4j → CVE 比对）
python main.py -p http://target:8080/ --components

# 执行 nuclei 模板（nuclei-templates 生态直接复用）
python main.py -p http://target:8080/ --nuclei examples/nuclei/
python main.py --nuclei-validate examples/nuclei/  # 模板校验（不扫描）

# AI 生成插件（LLM 自验证回灌；无 Key 时降级规则模板）
python main.py --ai "检测若依任意文件读取漏洞" --framework ruoyi

# 插件模板仓库（社区分发）
python main.py --plugin-export ./ruoyi-scan-templates
python main.py --plugin-manifest ./ruoyi-scan-templates  # 生成/校验 manifest（Ed25519 签名）
python main.py --plugin-update  # 从官方仓库更新插件

# Web API 服务（人机界面用桌面端；服务侧交互文档在 /docs）
python main.py --serve
# 访问 http://localhost:8000/docs (OpenAPI 文档)

# 端口扫描 + 漏洞检测
python main.py -p http://target:8080/ --portscan

# 被动代理模式
python main.py --passive --passive-port 8080

# Docker 部署（见下方「Docker 部署」章节）
# docker-compose up -d
```

### Docker 部署

Ruoyi-Scan 提供生产就绪的 Docker 镜像（多阶段构建、非 root 用户）。

**构建镜像**

```bash
docker build -t ruoyi-scan .
```

**扫描目标**

```bash
# 基本扫描
docker run --rm ruoyi-scan -p http://target/

# 扫描并保存报告到宿主机
docker run --rm -v $(pwd)/reports:/app/reports ruoyi-scan \
  -p http://target/ --report /app/reports
```

**Web API 服务**

```bash
# 启动 FastAPI Web API（端口 8000）
docker run --rm -p 8000:8000 ruoyi-scan --serve --host 0.0.0.0 --port 8000

# 带认证的 API
docker run --rm -p 8000:8000 -e RUOYI_SCAN_API_KEY=your-secret ruoyi-scan \
  --serve --host 0.0.0.0 --port 8000 --api-key your-secret
```

**Docker Compose 一键部署**

```bash
# 启动全部服务（扫描器 + API + 2 个签名靶场）
docker compose up -d

# 扫描内置靶场
docker compose run --rm scanner -p http://lab-ruoyi:8080/ --report /app/reports

# 启动监控栈（Prometheus + Grafana）
docker compose --profile monitor up -d
# Grafana: http://localhost:3000 (admin/admin)
# Prometheus: http://localhost:9090

# 清理
docker compose down
```

| 服务 | 端口 | 说明 |
|------|------|------|
| scanner | - | 扫描器 CLI（通过 `docker compose run` 调用） |
| api | 8000 | FastAPI Web API + WebSocket（交互文档 `/docs`） |
| lab-ruoyi | 8080 | 若依签名靶场（vuln 模式） |
| lab-spring | 8091 | Spring Boot 签名靶场（vuln 模式） |
| prometheus | 9090 | 指标采集（`--profile monitor`） |
| grafana | 3000 | 监控面板（`--profile monitor`） |

> 这里的两个靶场是 **CI 用的签名靶场**（返回约定特征，跑得快，适合回归门禁）。
> 完整的仿真靶场（真实版本栈 / 真实组件 / 二开项目 / 负样本与蜜罐）在独立仓库 [ruoyi-lab](https://github.com/xiabai2008/ruoyi-lab)，
> 用于盲测与能力度量，不随镜像分发。

### CLI 参数速查

> 完整参数说明请运行 `python main.py -h`。以下按功能分组列出全部参数。

#### 核心扫描模式

| 参数 | 说明 |
|------|------|
| `-h` | 帮助信息 |
| `-u <url>` | 综合扫描（目录+漏洞+爆破） |
| `-m <url>` | 目录扫描 |
| `-p <url>` | 漏洞检测 |
| `-l <url>` | 登录爆破 |
| `-f <file>` | 批量扫描（从文件读取目标列表） |
| `--cms <ruoyi\|spring>` | 手动指定 CMS（跳过指纹识别） |
| `--pass-level <lvl>` | 口令字典级别 top100/top1000/full（默认 top100；full 需显式开启） |
| `--template <name>` | 扫描模板（quick/deep/compliance/dengbao） |
| `--template-list` | 列出所有可用模板 |
| `--config <path>` | YAML 配置文件（CLI 参数优先级高于配置） |

#### 网络与并发

| 参数 | 说明 |
|------|------|
| `--proxy <url>` | 代理地址（如 http://127.0.0.1:8080） |
| `--proxy-file <f>` | 代理池文件（每行一个代理 URL） |
| `--proxy-rotate <s>` | 代理轮换策略 round-robin/random/least-fail |
| `--threads <n>` | 并发线程数 |
| `--rate <n>` | 每秒请求数（0=不限速） |
| `--timeout <n>` | 请求超时秒数 |
| `--debug` | 调试模式（请求日志输出到 stderr） |
| `--skip-preflight` | 跳过目标可达性预检（经代理等特殊链路时使用） |
| `--verify-tls` | 校验目标 TLS 证书（默认不校验，兼容内网自签名证书） |

#### 信息收集（D14）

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

#### 报告与输出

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
| `--report-schema <v1\|v2>` | 报告结构；v2（默认）含 coverage/evidence_v2，v1 只输出旧字段 |
| `--retry-unknown <report.json\|task_id>` | 只重跑 auto 类 UNKNOWN，输出 `coverage_diff.json`（不重跑需人工验证的项） |
| `--no-cta` | 关闭扫描结尾的仓库引导提示 |

#### WAF 绕过与利用链

| 参数 | 说明 |
|------|------|
| `--bypass-waf <auto\|on\|off>` | WAF 绕过策略（默认 auto） |
| `--adversarial-transport` | 启用对抗型传输层（Scrapling 指纹伪装 / 隐身浏览器，绕过 CF/JS 挑战；需 `[adversarial]` 可选依赖） |
| `--chain <name>` | 执行漏洞利用链 |
| `--chain-list` | 列出所有可用的漏洞利用链 |

#### 组件版本与 nuclei 模板（D4/E2）

| 参数 | 说明 |
|------|------|
| `--components` | 组件版本检测（40 个 Java / 若依系组件 → CVE 比对） |
| `--nuclei <dir\|file>` | 加载 nuclei YAML 模板（可多次指定） |
| `--nuclei-tags <a,b>` | 仅加载含指定 tag 的模板 |
| `--nuclei-severity <s>` | 仅加载指定严重度模板（high/medium/low） |
| `--nuclei-exclude-tags <a,b>` | 排除含指定 tag 的模板 |
| `--nuclei-validate <path>` | 校验 nuclei 模板（不扫描） |

#### 认证扫描（D26）

| 参数 | 说明 |
|------|------|
| `--auth <type=value>` | 认证注入（可多次指定） |
| `--auth-file <path>` | 从文件加载认证信息 |
| `--auth-login <user:pass>` | 自动登录获取认证 |
| `--surface-profile <path>` | 低权账号档案 JSON（按目标匹配账号）；显式 `--surface-account` 优先 |

> 认证来源优先级固定为 `--auth > --auth-file > --auth-login`；显式凭据不会触发自动口令登录。
> 认证后会话有心跳与重登；会话失效时依赖认证的插件会降级为 UNKNOWN（不判 SAFE）。
> 官方单文件桌面端 / CLI exe 已内置 ddddocr 默认模型（无需另装）；源码 / pip 安装若要自动识别验证码，
> 需执行 `pip install ddddocr`，或用 `--auth "cookie: ..."` 复用浏览器会话。

#### Web API 服务（D9/D11）

| 参数 | 说明 |
|------|------|
| `--serve` | 启动 Web API 服务（FastAPI + WebSocket；交互文档 `/docs`） |
| `--host <addr>` | API 服务监听地址（默认 127.0.0.1，仅本机可访问；对外监听需显式指定 0.0.0.0） |
| `--port <n>` | API 服务监听端口（默认 8000） |
| `--api-key <key>` | API Key 鉴权 |
| `--cors-origins <o>` | 允许的 CORS 源（逗号分隔） |
| `--db-path <path>` | SQLite 任务持久化数据库路径 |
| `--schedule <cron>` | 定时扫描表达式（cron 5 段式或 `every:<秒>`） |
| `--schedule-target <url>` | 定时扫描目标 URL |

> 详细的 API 端点说明、请求/响应示例、WebSocket 事件格式请参考 [API 使用指南](docs/api.md)。
> OpenAPI 3.0 规范可通过 `python scripts/export_openapi.py` 导出至 `docs/openapi.json`。

#### OAST 带外检测（D30）

| 参数 | 说明 |
|------|------|
| `--oast` | 扫描时启用带外验证（Log4j JNDI / 盲 SSRF / 盲 XXE）；回调命中才判 CONFIRMED |
| `--oast-host <addr>` | 写进 payload、目标可达的回调地址（远程目标填本机公网/内网 IP） |
| `--oast-bind <addr>` | 回调监听地址（默认同 `--oast-host`；远程目标常需 `0.0.0.0`） |
| `--oast-port <n>` | 回调 HTTP 端口（0/不填=自动；`--oast-server` 默认 5555） |
| `--oast-tcp-port <n>` | Log4j JNDI 的 TCP 回调端口（0=每次探测自动；远程目标需固定并放行） |
| `--oast-timeout <s>` | 单次带外回调等待秒数（默认 8） |
| `--oast-server` | 只启动独立 OAST 回调服务器，不扫描 |

#### 业务逻辑检测（D31）

| 参数 | 说明 |
|------|------|
| `--logic-scan` | 业务逻辑漏洞检测（IDOR/越权/参数篡改/竞争条件） |
| `--logic-endpoints <file>` | 业务扫描端点列表文件 |
| `--logic-concurrency <n>` | 竞争条件检测并发数 |

#### 认证后深度扫描（G1）

| 参数 | 说明 |
|------|------|
| `--auth-surface` | 登录态接口资产盘点 + 越权矩阵（需 `--auth-login user:pass` 高权凭证） |
| `--surface-account <user:pass>` | 低权账号（垂直越权对比，可多次指定，取第一个登录成功者） |
| `--surface-output <path>` | 资产清单 JSON 输出路径 |

#### AI 能力（E7/E8/G3）

| 参数 | 说明 |
|------|------|
| `--ai <desc>` | AI 生成插件（LLM 优先，无 Key 降级规则模板） |
| `--ai-validate [path]` | 生成即验证（签名靶场三态；通过后只进隔离暂存区，入库须审核闸门） |
| `--ai-triage` | UNKNOWN 分流 v2（确定性映射 + 7 类标签 + 证据引用；未配置时规则回退） |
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

#### CVE 同步（D32）

| 参数 | 说明 |
|------|------|
| `--cve-sync` | 同步 NVD / GHSA CVE 信息 |
| `--cve-id <CVE-ID>` | 查询单个 CVE 信息 |
| `--cve-offline <component>` | 按组件查询离线 CVE 库（内网模式） |
| `--nvd-api-key <key>` | NVD API Key（提高速率限制） |

#### SIEM 集成（D33）

| 参数 | 说明 |
|------|------|
| `--siem-export <fmt>` | 导出 SIEM 格式（ecs/cef/leef/json） |
| `--siem-output <path>` | SIEM 导出路径 |
| `--siem-syslog <host:port>` | 发送到 Syslog 服务器 |
| `--siem-protocol <p>` | Syslog 协议 udp/tcp |

#### 异步引擎（D34）

| 参数 | 说明 |
|------|------|
| `--async` | 批量模式并发（仅 `-f` 生效，单目标自动忽略并提示） |
| `--async-workers <n>` | 异步并发线程数（默认 10） |

#### 分布式扫描（D36）

| 参数 | 说明 |
|------|------|
| `--distributed <mode>` | 分布式模式（master/worker/standalone） |
| `--redis-url <url>` | Redis 连接 URL |
| `--distributed-rate <n>` | 分布式全局限速（每秒请求数，0 不限速） |
| `--worker-max-tasks <n>` | Worker 最大任务数（0 不限） |
| `--distributed-timeout <n>` | 分布式超时秒数（默认 600） |

#### 通知（D21）

| 参数 | 说明 |
|------|------|
| `--notify <type=target>` | 扫描完成通知（可多次指定） |

#### 插件 SDK（D25）

| 参数 | 说明 |
|------|------|
| `--plugin-init <name>` | 生成插件模板 |
| `--plugin-path <dir>` | 加载第三方插件目录 |
| `--plugin-check <path>` | 验证插件文件完整性 |
| `--plugin-list` | 列出所有已加载插件 |
| `--framework <f>` | 插件所属框架（`--category` 为兼容别名） |

#### 插件模板仓库（E5）

| 参数 | 说明 |
|------|------|
| `--plugin-export <dir>` | 导出插件源码与元信息到目录（模板仓库） |
| `--plugin-manifest <dir>` | 生成/校验 manifest.json（Ed25519 签名） |
| `--plugin-update [url]` | 从模板仓库更新插件（强制 Ed25519 验签，需 cryptography + 可信公钥） |

#### 在线更新（F1）

| 参数 | 说明 |
|------|------|
| `--check-update` | 检查新版本，不修改当前安装 |
| `--self-update` | 检查并升级（pip 版走 pip；Windows 单文件 exe 自动替换并重启） |
| `--update-url <url>` | 覆盖更新清单地址 |

#### CI/CD 集成（D28）

| 参数 | 说明 |
|------|------|
| `--ci` | CI 模式（严重度超阈值时退出码非 0） |
| `--severity-threshold <lvl>` | CI 失败阈值 low/medium/high（默认 high） |
| `--ci-init <platform>` | 生成 CI 配置（github/gitlab/jenkins） |

#### 漏洞知识库（D29）

| 参数 | 说明 |
|------|------|
| `--wiki` | 生成漏洞知识库（HTML Wiki + JSON API） |
| `--wiki-output <path>` | 知识库输出路径 |

---

## 扫描模式速览

核心命令只有两个：`-p`（单目标漏洞扫描）和 `-u`（综合扫描）。两者区别：

| 对比项 | `-p` 单目标漏洞扫描 | `-u` 综合扫描 |
|--------|----------------------|----------------|
| 执行内容 | 仅执行 `vuln` 类插件（RCE、文件读取、越权、信息泄露等漏洞判定） | 全流程依次执行：`recon` 信息收集（目录扫描、目录列表探测）→ `vuln` 漏洞检测 → `brute` 弱口令爆破（Druid、默认口令等） |
| 特点 | 速度快、请求量小，单点漏洞确认 | 完整风险评估，耗时较长 |
| 适合场景 | 已知目标，只想快速确认是否存在漏洞 | 需要对目标做一次全面评估 |

```bash
# 仅快速确认漏洞（单目标）
python main.py -p http://target:8080/

# 完整评估（目录 + 漏洞 + 爆破）
python main.py -u http://target:8080/
```

> 仍不清楚该选哪种？可参考 [issue #1 的讨论](https://github.com/xiabai2008/ruoyi-scan/issues/1)（两种模式的区别详解）。

---

## 目录结构

```
Ruoyi-Scan/
├── main.py                  # CLI 入口（651 行，纯参数解析+分发）
├── config/settings.py       # 全局配置
├── cli/                     # CLI 控制层
│   ├── dispatcher.py        # 模式分发（工具/服务/扫描三段）
│   ├── runner.py            # 扫描模式执行器（参数 → ScanRequest）
│   └── ...                  # preflight / serve_runner / chain_runner 等
├── core/                    # 核心引擎层
│   ├── orchestrator.py      # 扫描编排器（CLI 与 Web API 共用）
│   ├── engine.py            # 并发编排+令牌桶限速
│   ├── loader.py            # 插件动态发现
│   ├── fingerprint.py       # 指纹识别
│   ├── router.py            # 指纹→插件路由
│   ├── session.py           # 会话封装
│   ├── chain.py             # 漏洞利用链引擎
│   ├── report.py            # 报告渲染（HTML/JSON/CSV）
│   └── ...                  # 更多核心模块
├── common/                  # 共享基础层
│   ├── models.py            # 数据模型（三态判定）
│   ├── console.py           # 控制台编码处理
│   └── logger.py            # 日志配置
├── plugins/                 # 插件系统
│   ├── base.py              # PluginBase 抽象基类
│   ├── ruoyi/               # 若依 27 个插件（含 2 个 Plus 变体专属）
│   ├── spring/              # Spring 14 个 POC
│   ├── jeecgboot/           # JeecgBoot 20 个插件
│   ├── common/              # 通用 21 个插件
│   └── chain/               # 3 条利用链
├── lib/                     # 工具库（按能力分组）
├── api/                     # Web API（FastAPI + WebSocket）
├── data/                    # 字典文件
├── tests/                   # 202 个测试文件 / 2649 条用例
├── lab/                     # 内置签名靶场（CI 用）；完整仿真靶场见 ruoyi-lab 仓库
├── monitoring/              # Grafana + Prometheus
├── desktop/                 # Tauri 桌面端（React 前端 + Rust 壳 + 内嵌引擎）
├── scripts/                 # 构建 / 验收 / OpenAPI 导出脚本
├── .github/workflows/       # CI 配置
├── Dockerfile               # Docker 镜像
├── docker-compose.yml       # Docker 编排
├── LICENSE                  # MIT License
└── requirements.txt         # 依赖管理
```

---

## 测试

```bash
# 全量测试
python -m pytest tests/ -q

# 若依插件回归
python tests/regression_ruoyi.py

# Spring 插件回归
python tests/regression_spring.py
```

---

## v3.0 预告（破坏性变更，不在 2.x 范围）

2.1 是**纯增量**版本，运行时行为与 2.0 一致，不含任何破坏性变更。以下两项已确定在 v3.0 执行，提前说明以免升级被动：

| 变更 | 现在（2.1） | v3.0 |
|---|---|---|
| Python 下限 | `requires-python >= 3.8`；CI 只实测 3.11 / 3.12，3.8–3.10 从未被验证；mypy 分析目标已是 3.10 | 提到 **3.10**（先在 CI 矩阵加 3.10 实测全绿再定下限），并清理 3.8 / 3.9 兼容分支 |
| 实验性 + 已弃用能力 | `--siem-export` 系列、`--distributed` 系列保留，行为不变 | **删除**（依据见 docs/capability-levels.md） |

- Python 3.8 / 3.9 用户请停留在 **v2.0.x / v2.1.x**。
- 迁移说明将在 v3.0 发布时给出 `docs/MIGRATION_3.0.md`。
- 同一份预告在 `--help` 末尾与 `release-notes/v2.1.0.md` 里也有，三处一致由测试锁定（`tests/test_capability_levels.py::test_v3_notice_consistent`）。

---

## 贡献

欢迎贡献 POC 与改进：

- **报告 Bug / 请求 POC**：使用 [Issue 模板](https://github.com/xiabai2008/Ruoyi-Scan/issues/new/choose)（Bug / POC 请求 / 功能请求）
- **提交 POC**：`python main.py --plugin-init <name>` 生成骨架 → 实现 `verify()`（三态判定）→ `--plugin-check` 验证 → PR（模板含完整 checklist）
- **插件分发**：合入后自动进入 [ruoyi-scan-templates](https://github.com/xiabai2008/ruoyi-scan-templates) 官方仓库（Ed25519 签名）
- **开发指南**：[docs/plugin_dev.md](docs/plugin_dev.md) / [CONTRIBUTING.md](CONTRIBUTING.md)

> 贡献 POC 前请先在自建靶场（`lab/`）或授权目标上复现，确保判定特征真实可靠。

**自行二次开发**：欢迎 fork 后按自己的场景改造（加私有 POC、换判定规则、接入内部系统）。
本项目采用 MIT License，**唯一要求是衍生作品中标注原版出处**（XIABAI / Ruoyi-Scan，附仓库链接即可），
不需要额外申请授权，也不限制商用或闭源分发。改造后如果对社区有价值，欢迎回提 PR。

---

## 安全与合规

本工具仅用于**授权范围内**的安全测试与学习研究。不得用于未授权目标。涉及利用的插件默认仅做存在性验证，不做实际破坏。

对抗型传输层（Scrapling）为**可选依赖**（`[adversarial]`），默认不安装；启用后同样仅可用于授权测试。

**供应链验证**：Release 产物附带 SHA256 校验和，可独立验证；v1.4.3 起同时提供 SLSA 构建来源证明。

> v1.4.2 及更早版本**没有**来源证明——证明步骤在 v1.4.2 发布后 48 分钟才合入 `release.yml`。
> 对这些版本请只用校验和验证，`gh attestation verify` 会返回 not found。

```bash
# 校验和验证（所有版本）
sha256sum -c checksums.txt
# SLSA 构建来源验证（需 gh CLI，v1.4.3+ 产物）
gh attestation verify ruoyi_scan-<version>-py3-none-any.whl -R xiabai2008/ruoyi-scan
```

---

## License

MIT License © 2026 XIABAI
