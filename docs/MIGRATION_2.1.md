# 2.0 → 2.1 迁移说明

> 适用版本：从 v2.0.x 升级到 **v2.1.0**。  
> **2.1 是纯增量版本，没有破坏性变更**：报告格式、REST API、CLI 参数与 2.0 兼容，可直接覆盖升级。

## 一、升级方式

### Python / CLI

```bash
pip install -U ruoyi-scan
ruoyi-scan -V        # 应输出 2.1.0
```

### 桌面端

- Windows：下载并覆盖安装 v2.1.0 安装包（或由应用内在线更新提示完成）；
- 历史报告继续可读；旧版本遗留的「报告已失效」任务可在报告中心使用「批量重建历史报告」
  （先预览、确认后才写盘），或运行 `python scripts/rebuild_reports.py`（默认 dry-run）。

### 回滚

```bash
pip install "ruoyi-scan==2.0.0"
```

桌面端可回退安装 2.0.0 安装包；2.0 读取 2.1 报告时忽略新增能力分级相关字段，不会崩溃。

---

## 二、行为说明（非破坏性）

### 1. 实验性能力会多一行提示

用到「实验性」能力（如通知集成、AI 降噪、SIEM 导出、分布式扫描）时，CLI 会打印一行
分级提示。它**只影响输出，不影响功能**；不需要时用 `--experimental` 关闭。

分级口径与依据见 [docs/capability-levels.md](capability-levels.md)。

### 2. 新增可选参数

| 入口 | 参数 | 用途 |
|---|---|---|
| CLI | `--experimental` | 关闭实验性能力提示（不关功能） |
| Web API / 桌面端 | `auth_login` / `auth_cookie` / `surface_account` / `time_budget` | UNKNOWN 条目「带条件重扫」所需的认证与预算字段；CLI 侧对应既有 `--auth-login` / `--auth` / `--surface-account` / `--time-budget` |

以上均有默认值，不传时行为与 2.0 一致。

### 3. 离线 CVE 库扩容

`--components` 的离线 CVE 库从 20 条 / 20 个组件扩到 **42 条 / 30 个有 CVE 条目的组件**
（映射表 37 个组件），并新增 11 条 OSV 可核验别名。同一目标的组件版本比对结果可能
**多出条目**——这是数据刷新，不是判定放宽。口径见 [docs/version-matrix.md](version-matrix.md) §9。

### 4. 依赖与安全

- 依赖清单无破坏性变化；
- issue #82（`glib 0.18.5` 中危）仍受上游阻塞：该 crate 只进 Linux 依赖链，官方桌面产物只有
  Windows x86_64，不包含它；状态与缓解见 `release-notes/v2.1.0.md`。

---

## 三、升级后建议验证

```bash
# 1. 版本
ruoyi-scan -V

# 2. 负样本目标应 0 CONFIRMED（未改变判定语义）
ruoyi-scan -u http://your-safe-target/ --no-pause --no-cta

# 3. 三态实验可复跑（干净 clone 也能过）
python scripts/verdict_experiment.py --check
```

---

## 四、v3.0 预告（破坏性变更，不在 2.1 生效）

| 变更 | 现在（2.1） | v3.0 |
|---|---|---|
| Python 下限 | `requires-python >= 3.8`（CI 实测 3.11 / 3.12） | 提到 **3.10**，清理 3.8 / 3.9 兼容分支 |
| 实验性 + 已弃用能力 | `--siem-export` 系列、`--distributed` 系列保留，行为不变 | **删除** |

- Python 3.8 / 3.9 用户请停留在 **v2.0.x / v2.1.x**；
- 依据与逐项理由见 [docs/capability-levels.md](capability-levels.md)；
- v3.0 发布时将提供 `docs/MIGRATION_3.0.md`。
