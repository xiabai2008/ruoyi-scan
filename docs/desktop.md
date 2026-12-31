# 桌面端（单 exe）

> **一个 exe 双击即用**：无需安装 Python、无需命令行。引擎（FastAPI + 84 POC + 字典 +
> 与报告模板）经 PyInstaller 冻结后在编译期整块嵌入壳程序，首次运行自动释放并拉起。

## 下载

从 [GitHub Releases](https://github.com/xiabai2008/Ruoyi-Scan/releases) 获取：

| 文件 | 适用场景 |
|------|---------|
| `ruoyi-scan-desktop.exe`（~54 MB） | **推荐**：单文件版，放到任意目录双击即可 |
| `ruoyi-scan.exe`（~39 MB） | 终端版：命令行使用，参数与 pip 版完全一致，免 Python（见[快速上手](quickstart.md)） |
| `Ruoyi-Scan_<version>_x64-setup.exe` | 可选：NSIS 安装包（开始菜单 / 桌面快捷方式，currentUser 免管理员） |
| `checksums-desktop.txt` | SHA256 校验（覆盖安装包 / 桌面端 / 终端版三个 exe） |

```powershell
# 校验（可选）
Get-FileHash .\ruoyi-scan-desktop.exe -Algorithm SHA256
```

## 使用

1. 双击 `Ruoyi-Scan.exe`（单文件版文件名以下载页为准）
2. 首次启动约 3~5 秒：引擎自释放到 `%LOCALAPPDATA%\Ruoyi-Scan\engine\` 并在
   `127.0.0.1:8123` 就绪
3. 窗口内操作：新建扫描 → 实时事件流 → 报告下载

!!! tip "引擎已内嵌，无需联网"
    所有检测能力（POC / 字典 / 报告模板）都在 exe 内，仅扫描目标需要网络。

## 进程与端口说明

桌面端 = **Tauri 壳（界面）+ 内嵌引擎（后端）**，单 exe 启动后表现为两个进程：

```
Ruoyi-Scan.exe                 ← WebView 壳（界面）
└─ ruoyi-scan-engine.exe       ← 自释放的 PyInstaller 引擎（127.0.0.1:8123）
```

- 引擎**仅监听 127.0.0.1**（本机回环），不对局域网开放；未设置 API Key 时仅允许
  本机访问
- 关闭窗口：壳正常退出并回收引擎
- 壳被任务管理器强杀：引擎通过 Windows JobObject（KILL_ON_JOB_CLOSE）**整树自动回收**，
  不会残留孤儿进程占用 8123

## 数据落盘位置

| 数据 | 路径 | 说明 |
|------|------|------|
| 引擎释放目录 | `%LOCALAPPDATA%\Ruoyi-Scan\engine\` | 版本戳控制，升级自动覆盖 |
| 扫描报告 | `%USERPROFILE%\Ruoyi-Scan\reports\` | 冻结环境自动重定向（安装目录可能只读） |
| 任务数据库 | `%USERPROFILE%\Ruoyi-Scan\tasks.db` | SQLite 任务持久化 |
| 界面偏好 | localStorage | 主题 / 人格 / 视觉签名 / Widgets（**不含任何 Key**） |
| AI 密钥文件 | `~/.ruoyi-scan/ai.key` | 桌面端写入，权限 0600；与引擎配置 `~/.ruoyi-scan/ai.json` 同目录 |

卸载（安装包版）或删除单文件版 exe 即完成卸载；`%USERPROFILE%\Ruoyi-Scan\` 下的
报告数据按需手动清理。

## 在线更新

桌面端从 v2.0 起支持在线升级：

- 启动后自动检查 GitHub Release 的 `latest.json`；
- 「设置 → 在线更新 / UPDATE」可手动检查、查看更新说明、下载安装；
- 安装包使用编译期内置的 Ed25519 公钥验签，篡改/未签名包会被拒绝；
- 安装完成后应用自动重启，引擎随新版壳重新释放。

CLI 终端版使用 `--check-update` / `--self-update`，详见[在线更新](updates.md)。

## 设置页：AI 供应商配置与一键开启枚依助手

v2.8 起，「设置 → AI 辅助（可选）」不再只给一条命令行，而是内置供应商配置面板：

- **供应商列表**直接选（DeepSeek / Kimi / 智谱 / Z.ai / MiniMax / 阿里云百炼 /
  火山方舟 / 腾讯混元 / OpenAI / Anthropic / 本地 Ollama / LM Studio），
  也可以选「创建自定义供应商」自己填 Base URL、API 格式与模型名；
- **API 格式**只有引擎真实实现的两种：OpenAI 兼容（`/chat/completions`）与
  Anthropic Messages（`/v1/messages`）；选厂商时自动带出该厂商对应的端点，
  切换厂商不会留下上一次的端点；
- **API Key** 是密码型输入框（可显示/隐藏），只写本机密钥文件
  `~/.ruoyi-scan/ai.key`（POSIX 0600 / Windows 收紧 ACL），
  **不经过 HTTP 请求体、不写 localStorage、不进日志/报告/提交**，用完即从表单清空；
- **一键开启枚依助手**：点一下即完成「写密钥文件 → 写非密配置 → 启用 → 连通性预检」，
  引擎每次请求现读配置，**不需要重启引擎**；
- **停用**：只关启用意图，保留配置，随时可再开；
- **清除已保存 Key**：二次确认后删除本机密钥文件（提示会删哪个文件）。

供应商清单的唯一事实源是仓库里的 `config/ai_providers.py`，桌面端通过
`GET /api/ai/providers` 取用，CLI 也能用同一份清单：
`python main.py --ai-providers`（列出清单）与
`python main.py --ai-setup --preset deepseek --non-interactive`（写入配置）。

> 开启枚依助手**不等于**允许它发起扫描：发起扫描仍需 `--agent-allow-scan`
> 显式开启且目标在 `--agent-allow-target` 白名单内，两项默认关闭，界面文案如实说明。

## 桌面端特性

- **人格系统**：11 预设操作员 + 自定义头像（`~/Ruoyi-Scan` 界面内选择）
- **主题**：4 套预设 + 自定义色板（6 色派生 30 token）
- **视觉签名**：CRT 扫描线 / 复古字体 / 像素字体（retro / pixel 模式）
- **桌面 Widgets**：CONFIRMED 计数 / 引擎状态 / 任务进度浮卡，可拖拽
- **结果详情**：结果表行可点击，查看证据、复现命令、修复建议、CVE/CVSS 与原始字段
- **定时任务**：独立管理页（cron / every），支持降级提示、连续失败自动暂停

## 行为说明

- **报告按任务保存**：`reports/{task_id}_report.{ext}`，不同任务不再共用 `report.*`。
  报告中心点击格式按钮会弹出原生保存对话框；HTML 支持应用内预览；历史任务若报告
  已被旧版本覆盖，可点“重建报告”从持久化结果重新生成。
- **停止是协作式**：点击“停止”后立即标记 CANCELLED，不再启动新插件；正在执行的
  单个插件会在自身 HTTP 超时内结束，随后线程释放，新任务可立即执行。
- **重启恢复**：引擎重启后，原来处于 pending/running 的任务标记为 INTERRUPTED；
  历史任务的事件与结果明细从 SQLite（事件表 + findings 表）恢复。
- **目标预检**：提交后先做 TCP/HTTP 可达性检查，不可达直接失败并显示原因，不再
  出现长时间 0/0；新建扫描弹窗也可手动点“连通性”先检查。

## Web API 依旧可用

引擎在本地 8123 端口提供完整 REST + WebSocket（与 CLI `--serve` 模式同一套 API），
桌面端界面就是它的第一个消费者。外部脚本可直接对接：

```python
import requests

r = requests.get("http://127.0.0.1:8123/api/plugins")
print(len(r.json()))  # 77
```

端点全表见 [API 文档](api.md)。

## 从源码构建桌面端

```bash
# 一键：引擎冻结 → 前端构建 → cargo 打包（引擎随编译嵌入）
cd desktop/engine && build-engine.cmd

# 产物
#   desktop/src-tauri/target/release/ruoyi-scan-desktop.exe      单文件版
#   desktop/src-tauri/target/release/bundle/nsis/*-setup.exe     安装包
```

构建链路：`PyInstaller (ruoyi-scan-engine.spec)` → `build.rs 复制到 OUT_DIR` →
`include_bytes! 嵌入` → `tauri build`。CI 由 `.github/workflows/desktop-release.yml`
在 push tag 时自动执行（含便携版 / 装机双冒烟）。

## 故障排查

| 现象 | 处理 |
|------|------|
| 双击无窗口 | 检查 `%LOCALAPPDATA%\Ruoyi-Scan\engine\` 是否有释放失败残留；删除该目录重试 |
| 8123 被占用 | 壳会提示"后端已在本机运行，跳过拉起"——正在跑的 CLI `--serve` 可直接复用 |
| WebView2 缺失 | Win10 早期版本需安装 [WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/)（Win10 21H2+/Win11 系统自带） |
| 杀软报毒 | PyInstaller onefile 的常见误报，可提交白名单或改用 NSIS 安装包 + checksums 校验 |
