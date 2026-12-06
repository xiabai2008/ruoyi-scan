# JeecgBoot 3.9.5 / v2.4.0 新只读 POC 验收靶场

> 仅监听 `127.0.0.1`，仅用于本机合法验证。不是真实产品，不对外提供服务。

## 用途

验证 Ruoyi-Scan v2.4.0 新增的 2025–2026 只读检测能力能否在**真实 HTTP 请求**下命中：

- Jeecg AI 应用/提示词/生成历史（`/airag/*`）
- Jeecg 用户组、部门角色/负责人、公告附件 ZIP
- `/sys/api` 凭据读取、AES key/iv 未授权
- 导出接口未授权
- RuoYi 注册功能前置条件（`POST /register`，不创建账号）

## 启动

```powershell
cd "C:\Users\HZR\Desktop\若依系统\lab_src\jeecg-v240"
$env:LAB_PORT="19400"
$env:LAB_MODE="vuln"   # 或 safe
D:\HZR_PROJECTS\ruoyi-scan\.venv\Scripts\python.exe server.py
```

健康检查：`http://127.0.0.1:19400/__lab/health`

## 扫描器对拍（ruoyi-scan 根目录）

```powershell
# vuln：Jeecg 只读能力
python main.py -u http://127.0.0.1:19400/ --cms jeecgboot -p `
  --surface-account low:lowpass `
  --report "C:\Users\HZR\Desktop\若依系统\lab_src\jeecg-v240\reports_vuln" `
  --report-format json --no-pause --no-cta --skip-preflight

# safe：零误报门禁
# 先把 LAB_MODE 改为 safe 重启 server，再跑同一命令到 reports_safe

# RuoYi 注册前置条件
python main.py -u http://127.0.0.1:19400/ --cms ruoyi -p `
  --report "C:\Users\HZR\Desktop\若依系统\lab_src\jeecg-v240\reports_ruoyi" `
  --report-format json --no-pause --no-cta --skip-preflight
```

## 已验证结果（2026-12-06）

- **vuln / Jeecg**：12 个 CONFIRMED（AI 应用、AI 提示词、AI 历史、用户组、公告附件、导出、部门负责人、部门角色、`/sys/api` 凭据、JimuReport 报表目录、字典 SQLi、部门用户列表）；
- **safe / Jeecg**：**0 CONFIRMED**；
- **vuln / RuoYi**：RuoYi 注册前置条件 + Nacos 3.x 鉴权绕过 CONFIRMED；
- **safe / RuoYi**：整体 **0 CONFIRMED**；
- 报告 evidence 中未出现 AES key、密码、prompt、shareToken、手机号、用户组/角色名称等敏感值（自动断言）。

## 边界

- 本靶场只复现“响应形态”，不代表真实 JeecgBoot 3.9.5 的全部行为；
- 需要低权账号的 POC 在未提供 `--surface-account` 时会 UNKNOWN，这是产品预期；
- 本靶场已覆盖 JimuReport 报表目录、Nacos 3.x 鉴权绕过、字典 SQLi、部门用户列表；更复杂的认证后链路仍由仓库 L1/L2 签名靶场覆盖。
