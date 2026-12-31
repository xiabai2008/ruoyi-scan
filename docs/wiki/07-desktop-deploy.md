# 07 · 桌面端、靶场与部署

> 覆盖四种运行形态：Tauri 桌面端、签名靶场、Docker/监控、CI 与测试。

---

## 一、桌面端（`desktop/`）

### 1. 技术栈

| 层 | 技术 | 位置 |
|----|------|------|
| 前端 | React 19 + TypeScript + Vite 7 + Tailwind CSS 4 | `desktop/src/` |
| 桌面壳 | Tauri 2（Rust） | `desktop/src-tauri/` |
| 引擎 | PyInstaller 单文件 `ruoyi-scan-engine.exe` | `desktop/engine/` |
| 测试 | Vitest + Testing Library | `desktop/tests/` |

### 2. 前端结构

```text
desktop/src/
├── App.tsx / main.tsx        # 应用入口与路由
├── tokens.ts / persona.ts    # 设计 token、操作员人格
├── views/
│   ├── Overview.tsx          # 总览：三态分布、趋势、最新发现
│   ├── LiveScan.tsx          # 扫描现场：实时日志、插件进度、结果明细
│   ├── VulnDb.tsx            # 漏洞库：63 个 POC、CVE/CNVD、版本区间
│   ├── Assets.tsx            # 资产/目标
│   ├── Reports.tsx           # 报告
│   ├── Schedules.tsx         # 定时任务
│   └── Settings.tsx          # 主题、人格、更新、AI 供应商配置
├── services/
│   ├── backend.ts            # 与内嵌引擎 API/WS 通信
│   ├── target.ts             # 目标管理
│   ├── export.ts             # 导出
│   ├── secureKey.ts          # 本机密钥文件（~/.ruoyi-scan/ai.key）读写（Tauri 命令）
│   └── updater.ts            # 在线更新
├── components/               # 通用组件
├── state/                    # 状态管理
└── styles/                   # 主题与全局样式
```

### 3. 单文件分发机制

`desktop/src-tauri/build.rs`：

1. 检查 `desktop/engine/dist/ruoyi-scan-engine.exe`；
2. 校验最小体积 `1_000_000` 字节，短拷贝/截断直接让构建失败；
3. 复制到 `OUT_DIR/embedded_engine.bin`；
4. `lib.rs` 用 `include_bytes!` 嵌入壳二进制。

运行时：

- 自解压到 `%LOCALAPPDATA%\Ruoyi-Scan\engine\`；
- 按校验和与版本戳自动覆盖升级；
- 引擎子进程挂 Windows JobObject（`KILL_ON_JOB_CLOSE`），壳被强杀/崩溃时回收引擎树；
- 开发模式未构建引擎时写入 0 字节占位，`lib.rs` 回退 Python sidecar。

### 桌面端启动时序

```mermaid
sequenceDiagram
    autonumber
    participant U as 用户
    participant SHELL as Tauri 壳
    participant FS as %LOCALAPPDATA%
    participant ENG as 内嵌引擎
    participant API as 本地 API

    U->>SHELL: 双击桌面端
    SHELL->>SHELL: include_bytes! 读取 embedded_engine.bin
    alt 嵌入引擎为空（开发模式）
        SHELL->>ENG: 启动 Python sidecar
    else 发布版
        SHELL->>FS: 校验版本/校验和并解压
        FS-->>SHELL: ruoyi-scan-engine.exe
        SHELL->>ENG: 创建子进程 + JobObject
    end
    ENG->>API: --serve 127.0.0.1:随机端口
    API-->>ENG: /api/system/health 就绪
    SHELL->>API: 建立 REST / WS 连接
    API-->>SHELL: 任务与事件流
    SHELL-->>U: 渲染 Overview / LiveScan
    U->>SHELL: 退出
    SHELL->>ENG: 关闭 JobObject（KILL_ON_JOB_CLOSE）
```

### 4. 构建与测试

```bash
cd desktop
npm install
npm run dev            # 前端开发
npm run tauri dev      # 桌面开发
npm run lint           # ESLint
npm run test           # Vitest
npm run build          # tsc --noEmit + vite build
npm run tauri build    # 生成 NSIS 安装包 / 单文件
```

打包前需先构建引擎：

```text
desktop/engine/build-engine.cmd
```

### 5. 更新与安装

- `tauri.conf.json` 配置 Tauri updater 端点与 Ed25519 公钥；
- GitHub Release 提供 `latest.json` 与签名；
- NSIS `installerHooks` 在卸载后清理运行时自解压缓存；
- 安装模式 `currentUser`，支持简中/英文。

---

## 二、签名靶场（`lab/`）

### 1. 定位

本地 Flask 靶场，用于**插件判定对拍**，不发起任何第三方请求。

| 项目 | 说明 |
|------|------|
| 技术栈 | Python Flask，无需 Java |
| 模式 | `vuln`（全漏洞）/ `safe`（全修复） |
| 端口 | `LAB_PORT`，默认 8080 |
| 作用 | vuln 漏报验证、safe 零误报验证 |

### 2. 启动

```bash
cd lab
pip install -r requirements.txt

LAB_MODE=vuln LAB_PORT=8080 python server.py
LAB_MODE=safe LAB_PORT=8081 python server.py
```

### 3. 对拍

```bash
python main.py -u http://127.0.0.1:8080     # 应尽量全 CONFIRMED
python main.py -u http://127.0.0.1:8081     # 应全 SAFE，零误报
```

其他目录：

| 目录 | 用途 |
|------|------|
| `lab/realistic/` | 拟真站点 |
| `lab/version_matrix/` | 版本矩阵站点 |
| `lab/real-spring/` | 真实 Spring 组件 |
| `lab/chaos/` | 慢站/限速/异常注入 |
| `lab/fp_lab/` | 指纹实验 |
| `lab/prod/` | 生产形态样例 |
| `lab/scrapling_poc/` | 对抗传输验证 |

验收脚本：`lab/run_acceptance.py`、`scripts/run_all_acceptance.py`、
`scripts/acceptance_vuln_positive.py` / `negative.py` / `acceptance_chaos_timing.py`。

> 完整仿真靶场（真实版本栈/真实组件/二开项目/负样本蜜罐）在独立仓库 `ruoyi-lab`，
> 不随本仓库镜像分发。

---

## 三、Docker 与监控

### 1. 镜像

`Dockerfile` 多阶段构建：

- builder：`python:3.11-slim` + venv + `requirements.txt`；
- runtime：复制 venv、非 root 用户 `scanner(UID/GID=1000)`；
- 暴露 8000；`ENTRYPOINT ["python","main.py"]`，默认 `CMD ["-h"]`；
- 构建期执行运行时导入冒烟（含 `lab.server`，供 `--ai-validate`）；
- 健康检查：`/api/system/health`。

### 2. Compose 服务

| 服务 | 端口 | 说明 |
|------|------|------|
| `scanner` | - | CLI，通过 `docker compose run --rm scanner ...` |
| `api` | `127.0.0.1:8000` | FastAPI + WebSocket |
| `lab-ruoyi` | `127.0.0.1:8080` | 若依签名靶场（vuln） |
| `lab-spring` | `127.0.0.1:8091` | Spring 签名靶场（vuln） |
| `prometheus` | `127.0.0.1:9090` | `--profile monitor` |
| `grafana` | `127.0.0.1:3000` | `--profile monitor`，必须提供 `GRAFANA_ADMIN_PASSWORD` |

所有宿主端口默认只绑回环，避免带洞靶场或未鉴权 API 暴露到局域网。

```bash
docker compose up -d api
docker compose run --rm scanner -p http://lab-ruoyi:8080/ --report /app/reports
docker compose --profile monitor up -d
docker compose down
```

```mermaid
flowchart TB
    subgraph Host["宿主机 / 服务器"]
        subgraph NetDefault["default 网络"]
            SCAN["scanner<br/>python main.py"]
            API["api<br/>FastAPI :8000"]
            LABR["lab-ruoyi :8080"]
            LABS["lab-spring :8091"]
        end
        subgraph NetMonitor["monitor 网络"]
            PROM["prometheus :9090"]
            GRAF["grafana :3000"]
        end
        VOL1[("reports/")]
        VOL2[("data/")]
    end

    USER["用户 / CI"] -->|"docker compose run"| SCAN
    USER -->|"REST / WS"| API
    SCAN --> LABR & LABS
    API --> LABR & LABS
    SCAN --> VOL1
    API --> VOL1
    API --> VOL2
    PROM -->|"抓取 /api/system/metrics"| API
    GRAF --> PROM
```

### 3. 监控

- `monitoring/prometheus.yml` 抓取 `/api/system/metrics`；
- `monitoring/grafana/datasources/prometheus.yml` 提供 Grafana 数据源配置；
- 指标含任务数、结果三态统计。

---

## 四、CI 与质量门禁

`.github/workflows/` 共 8 个：

| Workflow | 作用 |
|----------|------|
| `ci.yml` | lint（ruff）、类型检查（mypy）、pytest、依赖/版本/插件数量门禁 |
| `release.yml` | 构建 wheel、单文件 exe、校验和、SLSA 证明 |
| `desktop-release.yml` | 桌面端引擎 + Tauri 打包 + updater 清单 |
| `docs-site.yml` | mkdocs-material 构建并发布 GitHub Pages |
| `codeql.yml` | CodeQL 静态分析 |
| `security-scan.yml` | 安全扫描 |
| `scorecard.yml` | OpenSSF Scorecard |
| `nightly-acceptance.yml` | 夜间验收（靶场对拍） |

关键门禁脚本（`scripts/`）：

| 脚本 | 检查 |
|------|------|
| `check_deps.py` | `pyproject.toml` 与 `requirements-dev.txt` 精确锁版一致 |
| `check_version.py` | 版本号多处同步 |
| `check_plugin_count_ssot.py` | 插件数量单一事实源 |
| `check_framework_registration.py` | 新框架注册完整性 |
| `check_toolchain_pins.py` | 工具链版本与 CI 一致 |
| `run_mypy_strict.py` | `lib/` strict 棘轮清单 |
| `export_openapi.py` | 导出 `docs/openapi.json` |
| `verification_matrix.py` | 检出能力矩阵 |

---

## 五、测试

```bash
python -m pytest tests/ -q
python tests/regression_ruoyi.py
python tests/regression_spring.py
```

- `tests/conftest.py` 提供共享 fixture 与禁网护栏；
- 标记 `allow_network` 的用例默认跳过，需 `RUOYI_SCAN_TEST_ALLOW_NETWORK=1`；
- 关键测试域：编排器、引擎契约、会话隔离、指纹、WAF 绕过、报告、API/WS、
  三态降级、插件契约、路径作用域、限速、分布式。

---

## 六、发布与更新

### CLI / pip

1. `scripts/build_release.sh` 构建 wheel 与单文件 exe；
2. Release 附带 SHA256 校验和与 SLSA 来源证明；
3. `--check-update` / `--self-update` 走 `lib/updater.py`；
4. Windows 单文件 exe 支持自替换并重启。

### 桌面端

1. 构建 PyInstaller 引擎；
2. Tauri `build.rs` 嵌入；
3. 生成 NSIS 安装包与 updater 产物；
4. `latest.json` + 签名发布到 GitHub Release；
5. 客户端启动检查更新，设置页一键升级。

---

## 七、部署检查清单

- [ ] 目标在授权范围内，禁止对 FOFA/Shodan 批量资产扫描。
- [ ] API 对外监听时必须设置 `--api-key`，并只开放必要 scope。
- [ ] Docker 宿主端口保持回环绑定，除非有明确的反向代理与鉴权。
- [ ] 报告目录可写；冻结环境用 `RUOYI_SCAN_REPORT_DIR` 重定向。
- [ ] 可选依赖按需安装；缺失时应看到明确降级提示，而不是静默少功能。
- [ ] 生产部署前跑一遍 `safe` 靶场，确认零误报基线未退化。
