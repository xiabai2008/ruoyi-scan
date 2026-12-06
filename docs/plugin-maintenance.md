# 插件与离线 CVE 维护流程（P0）

> 目标：漏洞库不是「一次性写完」的静态清单。本文件定义**月度更新节奏**、数据可信口径与 CI 门禁，
> 避免出现「报告里有 CVE 编号、离线库查不到」「插件三年没复核却还在对外宣称覆盖」这类腐烂。

## 1. 当前基线（2026-12）

| 项 | 数值 | 说明 |
|---|---|---|
| 插件 | 67 个（ruoyi 24 / spring 14 / common 16 / jeecgboot 11 / yudao 2） | `--plugin-list` 同源 |
| 离线 CVE 库 | **62 条 / 36 个组件条目** | `data/cve_offline.json` |
| 组件映射表 | 41 个组件键 | `data/component_cve_map.json` |
| CVE 年份覆盖 | 2016–2026（其中 2025 年 2 条、2026 年 7 条） | 2026 条目含 RuoYi 4.8.3 / JeecgBoot 3.9.x / Nacos 3.x |
| 插件引用的 CVE/CNVD | 19 个编号，离线库覆盖率 100% | 由门禁强制 |
| 验证级别 | L3 10 / L2 34 / L1 26 / none 0 | `docs/verification-matrix.md` |

近期补齐的高价值条目（NVD/GHSA 核验）：

- RuoYi：CVE-2025-46174、CVE-2025-70986、CVE-2026-108825、CVE-2026-132286、CVE-2026-134925
- JeecgBoot：CVE-2022-22880、CVE-2023-1454、CVE-2026-9580、CVE-2026-9581、CVE-2026-144887
- Nacos 3.x：`QVD-2026-59388`（奇安信通告，**暂无 CVE 编号**；影响 3.0.0–3.2.3，修复 3.2.4+）
- Thymeleaf：CVE-2023-38286
- 2026 新增 POC 对应：CVE-2026-75479（JimuReport 报表目录未授权）、CVE-2026-144887（JeecgBoot 字典关联查询 SQL 注入）、
  `QVD-2026-59388`（Nacos 3.x 管理 API 鉴权绕过）
- 已撤回：CVE-2026-9580（JeecgBoot 登录部门越权）——真实端点 `PUT /sys/selectDepart` 有副作用，
  且 3.9.1/3.9.2 源码相同，无法做安全的只读差分；CVE 数据保留供人工复核

> 数据可信口径：只登记能在 NVD / GHSA / CVE.org / 厂商公告核验的编号、CVSS 与公布日期；
> 核验不了的条目 `source` 如实写 `CNVD` / `厂商通告`，并允许 `cvss=null`（严重度记 UNKNOWN）。
> **禁止为了「看起来覆盖多」而编造 CVE 编号、CVSS 或修复版本。**

## 2. 月度流程（建议每月第一个工作日）

### 2.1 收集

1. 跑一次在线同步，列出插件已引用 CVE 的元数据（网络可达时）：

   ```bash
   python main.py --cve-sync
   python main.py --cve-id CVE-2026-144887      # 单个编号核对
   python main.py --cve-offline nacos           # 查离线库里某组件的条目
   ```

2. 关注上游与情报源：RuoYi / RuoYi-Vue / RuoYi-Cloud / RuoYi-Vue-Plus 官方 release，
   JeecgBoot / JimuReport release，Nacos 安全公告，Spring Boot / Spring Security 公告，
   NVD / GHSA 新增条目，CNVD / 厂商（奇安信 QVD、阿里云 AVD 等）通告。

### 2.2 更新数据

1. 更新 `data/component_cve_map.json`：补 2025–2026 条目，条目字段：

   ```json
   {
     "range": ">=3.0.0,<=3.2.3",
     "cve": "CVE-2026-XXXXX",
     "fix": "3.2.4+",
     "cvss": 9.8,
     "published": "2026-09-01",
     "source": "NVD",
     "note": "一句话说明影响面（不要只写「存在漏洞」）"
   }
   ```

   - 没有公开 CVE 但厂商已通告的，`cve` 可填 QVD/XVE/CNVD 编号，`source` 写明来源，`note` 注明「无 CVE 编号」；
   - 无法核实的版本范围不要编，宁可先用 `range: "*"` 的提示条目并在 note 里写「待核验」。

2. 更新插件元数据（`plugins/**/*.py` 类属性）：
   - `cve`：只填核验过的编号；**禁止把未授权/配置类漏洞硬套一个 SQL 注入 CVE**；
   - `cve_published`：CVE 公布日期（`YYYY-MM-DD`），CNVD 无公开日期可留空；
   - `source`：`NVD` / `GHSA` / `CNVD` / `厂商通告`；
   - `affected_versions`：能确定就写区间；配置类/全版本适用可留空（门禁告警，不阻断）；
   - `last_verified`：本次人工复核日期（`YYYY-MM-DD`）；不填则门禁用文件最后一次 git 提交日期兜底。

3. 重建离线库并跑门禁：

   ```bash
   python scripts/build_offline_cve.py --merge
   python scripts/check_plugin_freshness.py
   python scripts/verification_matrix.py > docs/verification-matrix.md   # 插件 CVE/名称变化后
   python scripts/export_plugin_list.py                                   # 对外插件清单
   ```

### 2.3 验证与发布

1. 新增/修改 POC 必须过对应靶场：L1 签名靶场起步，高危优先补 L2 真实响应；改动判定逻辑需附 SAFE 反向用例。
2. 跑全量门禁：`pytest`、`ruff check/format`、`scripts/check_version.py`（发版时带 `--tag`）。
3. 漏洞库随下一个补丁版本发布（桌面端离线库是编译期嵌入的）；插件代码也可通过
   `--plugin-update`（Ed25519 签名分发）单独更新，但**离线 CVE 数据目前仍随应用版本发布**。
   后续方向：把 `data/cve_offline.json` 做成独立签名数据包，做到漏洞库更新不依赖客户端发版。

## 3. CI 门禁

`scripts/check_plugin_freshness.py` 已加入 `Ruoyi-Scan CI` 的 lint job：

- 失败项（阻断合并）：
  - 插件 `cve` 格式非法，或编号在离线库（含别名）中查不到；
  - `cve_published` / `last_verified` 日期非法，或 CVE 编号年份与公布年份差超过 2 年；
  - `affected_versions` 区间表达式非法；
  - 插件文件最后一次 git 提交超过 365 天（`--max-age-days`）；
  - 离线库 `updated` 超过 120 天，或最新 `published` 年份早于去年。
- 告警项（不阻断）：
  - 插件没有 `affected_versions`（需人工确认是否全版本适用）；
  - 插件文件超过 180 天未复核。

本地可先跑：

```bash
python scripts/check_plugin_freshness.py
python scripts/check_plugin_freshness.py --max-age-days 400
```

## 4. 插件 CVE 数据常见坑（已踩）

| 坑 | 例子 | 处理 |
|---|---|---|
| 把未授权漏洞套上 SQL 注入 CVE | JeecgBoot 字典/报表未授权曾标 `CVE-2023-1454`（实际是 jmreport/qurestSql SQL 注入） | 清空编号，`cve=""`，不要硬凑 |
| CVE 编号张冠李戴 | Jeecg `queryUserByDepId` SQLi 曾标 `CVE-2022-44153`（NVD 实为 Rapid SCADA XSS） | 改为 `CVE-2022-22880` 并标注 NVD 公布日期 |
| CNVD 编号跨漏洞复用 | `CNVD-2021-01931` 实为 RuoYi 任意文件下载，曾同时挂在 dataScope SQL 注入插件上 | 只保留在真正的文件下载插件，SQLi 插件留空 |
| 离线库只有组件映射 | 插件 CNVD 编号在报告里出现、`--cve-offline` 查不到 | 构建脚本会从插件元数据补齐并去重 |
| 只改 `updated` 不改数据 | 日期很新、最新 CVE 还停在两年前 | 门禁校验最新 `published` 年份 |

## 无法自动化的 CVE

需要写操作才能验证的漏洞请走人工复核清单：[manual-review-cves.md](manual-review-cves.md)。
