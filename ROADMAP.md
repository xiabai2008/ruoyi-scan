# Ruoyi-Scan 发展路线图

> **定位**：守住「若依专项 + 三态判定」护城河，纵向做深检测能力，横向把方法论复制到
> 国产 Java 框架生态，以合规交付与 AI 闭环建立差异化——成为**国产 Java 管理框架专项扫描的事实标准**。
>
> 命名延续项目系列惯例（P → D → E → F → W → **G**）。本文档随版本演进滚动更新，
> 各阶段开工时拆解为带标签的 issue / milestone 跟踪。
>
> **当前版本**：v2.3.0（2026-12-06，P1 第三批：Spring Boot 4.x 基线 + 人工复核清单：Jeecg 字典 SQL 注入 POC + 撤回不可安全验证的部门越权 POC：离线 CVE 补 2025–2026 + 新鲜度门禁；桌面端体验缺陷修复：扫描模式选中态 / 弹窗主按钮 / 地址校验 / 更新提示 / 报告导出等 15 项；运行时行为与 v2.1.0 一致）。下表状态按实际发布节奏校准。

---

## 总览

| 阶段 | 主题 | 目标版本 | 时间窗 | 状态 |
|------|------|---------|--------|------|
| G1 | 检测深度：存量生态深耕 | v1.3 | 2026 Q3 | 已完成（v1.3.0） |
| G2 | 工程债清偿：为规模化铺路 | v1.3 - v1.4 | 2026 Q3 - 持续 | 进行中（mypy 硬门禁部分落地） |
| G3 | AI 闭环 v2：生成即验证 | v1.4 | 2026 Q3 | 已完成（v1.4.0 核心闭环） |
| G4 | 生态与社区：57 → 500 star | 持续 | — | 进行中 |
| G5 | 合规交付市场：安服差异化 | v1.5 | 2026 Q4 | 已完成（v1.5.0） |
| G6 | 框架扩展 + 判定纪律收口 | v1.6 | 2026 Q4 | 已完成（v1.6.0，芋道插件包 / `path_scope` 双探 / 框架注册门禁） |
| G7 | 三态可信度闭环 | v1.7 | 2026 Q4 | 已完成（v1.7.0 + v1.7.1，UNKNOWN 归因 / GT 指标 / 插件数 SSOT） |
| G8 | 架构断点：限速 / 攻击面 / 盲注 | v1.8 | 2026 Q4 | 已完成（v1.8.0，请求级限速 / 攻击面回流 / 时间盲注） |
| G9 | 可信发布：OAST / Cloud / 性能 / 全量靶场验证 | v2.0 | 2026 Q4 | 已完成（v2.0.0） |
| 愿景 | 国产 Java 框架专项扫描标准 | v3.0 | 2027 H2+ | 远期 |

---

## 三条底线（任何版本不破）

1. **三态判定纪律** — UNKNOWN 永不冒充 SAFE，网络异常绝不判 SAFE。这是区别于
   「结果全红」扫描器的信任根基，也是报告可信度的来源。
2. **存在性验证** — 只做漏洞存在性确认，不做破坏性利用；工具仅用于授权目标。
3. **不做通用扫描器** — 不与 nuclei / xray 正面竞争；深耕细分专项，并反哺 nuclei 生态。

---

## G1 · 检测深度（v1.3）

核心价值层，优先级最高。每个新检测面配套 lab 模式并纳入 nightly acceptance 基线。

| 方向 | 现状 | 目标 |
|------|------|------|
| 认证后深度扫描 | ~~插件以未授权检测为主~~ **已落地（`lib/auth_surface.py`，`--auth-surface`）**：登录态资产盘点 + 越权矩阵 + lab 认证区签名靶场；**爬虫/JS 端点提取已接入（`crawl_with_js_urls` + JSExtractor）** | 深化：水平越权（IDOR）与盘点联动、微服务 API 资产图谱 |
| 组件版本检测 | ~~5 个组件~~ **20 个组件（G1 已落地，`lib/component_detect.py`）** | 扩展至 30+ 并补 SnakeYAML 等库级组件；从报错页 / actuator / favicon 提取版本特征 |
| CVE 数据源 | ~~仅 NVD~~ **NVD + GHSA + CNVD（best-effort）+ 离线库四源（已落地，`lib/cve_sync.py`）** | CNNVD 源评估；离线库 CNVD 别名人工扩充 |
| 若依变体矩阵 | `core/ruoyi_versions.py` 覆盖 4.2 / 4.7 / v5 / 3.9 / Cloud 里程碑；指纹层已细分 Vue3 / App / Plus / Cloud-Plus / Magic | 补全各变体路由差异与 POC 过滤 |
| nuclei 兼容升级 | http 协议子集 + 安全白名单（`lib/nuclei_loader.py`）；**自建 RuoYi 模板包已落地（`contrib/nuclei-templates/`）** | 模板包扩充（组件指纹/变体识别）；上游提交仅限 CVE/CNVD 编号漏洞 |

**验收标准**：新增检测面均有签名靶场覆盖；nightly acceptance 基线文件更新；
版本矩阵文档 `docs/version-matrix.md` 同步。

---

## G2 · 工程债清偿（v1.3 - v1.4）

为规模化铺路，与 G1 并行不阻塞：

- ~~**mypy 债务**~~ **部分落地（G2）**：`common/`、`core/` 已按模块清零并转 CI 硬门禁
  （strict，`--no-warn-unused-ignores`），`lib/output.py`、`lib/soft404.py` 同步纳入；
  `lib/`、`api/` 其余模块仍 `ignore_errors`，继续按模块收紧
- ~~**CI Windows matrix**~~ **已落地（G2）**：unit 作业矩阵已含 `windows-latest`（pytest-timeout Windows 侧切 thread 方法）
- **Python 基线评估提升至 3.10**：3.8 已 EOL 两年，mypy 2.x 已弃支持；以 PyPI
  安装量数据决策，`pyproject.toml` classifiers 同步
- ~~**引擎统一**~~ **已收口（v1.8 清理）**：删除未接线的 aiohttp 异步 HTTP 客户端，只保留 ThreadPool 单轨（批量 `--async`），不再维护第二套 HTTP 栈
  兼容层，插件作者无感迁移
- **大规模批量基线**：基于现有 pytest-benchmark 建立 10k 目标吞吐 / 内存基线；
  批量报告聚合分页

---

## G3 · AI 闭环 v2（v1.4）

`lib/ai_generator.py`（生成）与 `lib/ai_report.py`（解读）是起点，下一步是**闭环与纪律**：

- ~~**生成即验证**~~ **已落地（`lib/ai_validate.py`，`--ai-validate`）**：AI 生成插件先在签名
  靶场跑三态——pass 入库 / fail（safe 误报红线）拒绝 / unverified 隔离待人工复核
- ~~**LLM 降噪 UNKNOWN**~~ **已落地（`lib/ai_triage.py`，`--ai-triage`）**：聚类分流固定标签
  （WAF/网络/验证码/人工复核），AI 不得输出三态，非法标签一律降级规则
- ~~**本地模型支持**~~ **已落地**：Ollama 等 OpenAI 兼容端点（自定义 base_url 无 Key 走 LLM）
- **攻击面优先级排序**：报告修复优先级升级为资产上下文感知（组件暴露面 × 业务入口）

---

## G4 · 生态与社区（持续）

目标：26 → 500 star，从「个人项目」到「有外部贡献者的社区项目」。

- ~~**文档站**~~ **已落地（G4）**：mkdocs-material + GitHub Pages 在线文档站
- ~~**借力上游生态**~~ **已调整策略（2026-09-15）**：上游 nuclei-templates 提交经实战检验
  不可行（PR #17192 因 duplicate/unvalidated 被关，详见 CHANGELOG Notes）——授权配置类模板
  不符合其收录标准。**转向自建模板包**（`contrib/nuclei-templates/`，vuln/safe 双模式验证 +
  CI 功能门 + 随 Release 分发），中文社区渠道（Awesome-POC）作为补充投放；
  仅未来出现 CVE/CNVD 编号漏洞时再考虑上游
- **POC 征集 + good first issue**：Ed25519 签名分发闭环（`--plugin-update`）已建好，
  缺的是让第一批外部贡献者进来的钩子；参与 Hacktoberfest 等活动
- ~~**信任建设**~~ **已落地（G4）**：OpenSSF Scorecard、SLSA provenance、SHA256 checksums
  与 Ed25519 插件签名分发
- **集成触点**：Burp 被动扫描联动（`core/proxy_server.py` 已有被动代理）、
  DefectDojo 导入、钉钉 / 企微 / 飞书通知（`lib/notifier.py` 已有骨架）

---

## G5 · 合规交付市场（v1.5）

商业价值最高、竞争最少的差异化方向——7 种报告格式 + 等保模板（`dengbao`）+
baseline diff 已升级为完整交付闭环：

- ~~**安服报告模板引擎**~~ **已落地（`lib/report_docx_template.py`，`--report-template`）**：docx 模板占位符注入
  （标量 + `{{vuln_table}}` 定点插表 + `{{vuln_details}}` 详述），安服公司套用自己的模板一键出交付物
- ~~**整改复测工作流**~~ **已落地（`lib/remediation.py`，`--remediation`）**：复测与基线对比出整改验证报告
  （CLOSED/OPEN/NEW + 完成率 + 结论，JSON + docx 交付物）
- ~~**等保 2.0 / 关基映射深化**~~ **已落地**：HTML 与 docx 报告新增「合规映射」报告级章节
  （等保条款命中表 + OWASP 类别命中表，`ReportBuilder.compliance_summary()` 聚合）

---

## v2.0 · 可信发布（2026-11-20）

- OAST 扫描侧接线（Log4j / 盲 SSRF / 盲 XXE）；
- Cloud 能力包（Gateway 路由泄露 / Nacos 控制台默认口令 / 路由别名）；
- 性能与成本归因（无登录页跳过 brute、插件级 requests/duration、真实 request_count）；
- 32 个真实靶场目标回归；R10/R11 负样本 0 误报；R11 请求 7,185 → 927；
- 指纹/WAF/SourceMap/context-path/部门树/上传/代码生成 SSTI 缺口收口。

## v3.0 愿景（2027 H2+）

定位从「若依专项」升级为「**国产 Java 管理框架专项扫描标准**」：

- 框架矩阵：若依系 + JeecgBoot（F5 已实证基建通用性）+ 芋道 yudao +
  SpringBlade + Pig / Guns
- 插件市场 2.0：评分 / 订阅 / 更新策略（Ed25519 签名分发之上）
- Open Core 边界设计：明确团队版功能哪些闭源，保持核心检测能力开源

---

## 明确不做的事

- ❌ 通用 Web 漏洞扫描器——打不过 nuclei，也没必要
- ❌ 破坏性利用、未授权目标的自动化攻击
- ❌ 自建大而全指纹库——借力 Wappalyzer / nuclei 生态，只维护若依系纵深指纹

---

## 度量仪表盘

| 指标 | 基线（2026-12） | 目标 |
|------|----------------|------|
| 检测插件数 | 79（ruoyi 25 / spring 14 / common 16 / jeecgboot 20 / yudao 2） | 100+ |
| 组件 CVE 覆盖 | 41 组件 / 76 条离线条目（NVD+GHSA+CNVD，含 2025–2026） | 50+ 组件 / 自动情报同步 |
| nightly 误报 / 漏报率 | acceptance 基线对拍 | 持续 ≤ 0（回归即阻断） |
| 外部贡献者数 | 0 | 5+ |
| GitHub star | ![GitHub stars](https://img.shields.io/github/stars/xiabai2008/ruoyi-scan) | 500 |
| 测试用例 | CLI 1798 / 桌面端 114 | 随功能同步增长，覆盖率按目录棘轮 |

---

## 落地机制

- 每阶段开工时拆解为 GitHub issue，打标签：`g1` … `g5` / `roadmap` /
  `good first issue`，按版本挂 milestone
- 单项完成的定义（DoD）：代码 + 测试 + 签名靶场覆盖（涉及检测面时）+ 文档 +
  CHANGELOG 记录
- 路线图本身接受社区提案：开 issue 讨论后修订本文档
