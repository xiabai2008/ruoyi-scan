# v2.4.0 新只读 POC 本地验收报告

- 日期：2026-12-06
- 靶场：`C:\Users\HZR\Desktop\若依系统\lab_src\jeecg-v240\server.py`（127.0.0.1:19400）
- 扫描器：`ruoyi-scan` main 分支，版本 2.3.0（开发候选，未发版）
- 模式：`LAB_MODE=vuln` / `safe`；分别以 `--cms jeecgboot` 与 `--cms ruoyi` 扫描

## 1. Vuln / Jeecg（`--cms jeecgboot -p --surface-account low:lowpass`）

报告：`reports_vuln/report.json`

**12 个 CONFIRMED**：

| 插件 | 严重度 | 证据摘要（脱敏） |
|---|---|---|
| JeecgBoot `/sys/api` 凭据读取越权 | high | 未登录 `/sys/getEncryptedString` 返回 key/iv 字段（值未输出） |
| JeecgBoot 字典关联查询 SQL 注入 | high | `keyValues` 注入触发 SQL 语法错误特征 |
| JimuReport 报表目录未授权枚举 | high | 匿名返回报表/模板列表（含分享令牌字段，值未展开） |
| JeecgBoot AI 应用定义越权 | medium | 返回 modelId/prompt/shareToken 字段（值未输出） |
| JeecgBoot AI 提示词模板越权 | medium | 返回 content/modelParam 字段（值未输出） |
| JeecgBoot AI 生成历史越权 | medium | 返回 1 条历史，字段 audioUrl/prompt（值未输出） |
| JeecgBoot 导出接口权限缺失 | medium | 未登录返回 xls 附件 |
| JeecgBoot 部门负责人信息越权 | medium | 1 条员工，姓名脱敏 |
| JeecgBoot 公告附件 ZIP 越权 | low | 未登录返回 ZIP，未保存/未解压 |
| JeecgBoot 用户组定义越权 | low | 返回字段名，值未输出 |
| JeecgBoot 部门用户列表越权 | low | 匿名返回用户列表，用户名脱敏 |
| JeecgBoot 部门角色列表越权 | low | 返回角色条数与字段名，角色名未输出 |

## 2. Vuln / RuoYi + Nacos（`--cms ruoyi -p`）

报告：`reports_ruoyi/report.json`

- `Nacos 3.x 管理 API 鉴权绕过`：**CONFIRMED**（`/v3/auth/user/list` 匿名返回分页 JSON）
- `RuoYi 注册功能开放（批量赋值前置条件）`：**CONFIRMED**
  （只提交空用户名/空密码，未创建账号；批量赋值仍需人工复核）

## 3. Safe / 双 CMS 零误报

报告：`reports_safe_jeecgboot/`、`reports_safe_ruoyi/`

| 扫描 | CONFIRMED | 摘要 |
|---|---:|---|
| `--cms jeecgboot` | **0** | 合计 0 个漏洞 |
| `--cms ruoyi` | **0** | 合计 0 个漏洞 |

需要登录的能力返回 UNKNOWN（登录失败/鉴权门），未误报。

## 4. 敏感信息断言

对 vuln 报告 evidence 自动断言以下字面量未出现：

AES key、密码密文、数据源密码、prompt、shareToken、audio URL、手机号、
员工姓名、用户组/角色名称。

结果：`secret_leaks = 0`（JimuReport 证据只记录报表数量与字段存在，不展开业务值）。

## 结论

v2.4.0 的核心新增只读能力在本地真实 HTTP 靶场上可被**完整扫描器**检出；
Jeecg 与 RuoYi 两种 CMS 路由的 safe 模式均为 **0 误报**；证据满足安全边界。
可以进入发版检查阶段。
