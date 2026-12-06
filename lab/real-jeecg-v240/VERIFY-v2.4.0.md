# v2.4.0 新只读 POC 本地验收报告

- 日期：2026-12-06
- 靶场：`C:\Users\HZR\Desktop\若依系统\lab_src\jeecg-v240\server.py`（127.0.0.1:19400）
- 扫描器：`ruoyi-scan` main 分支，版本 2.3.0（开发候选，未发版）
- 模式：`LAB_MODE=vuln` / `safe`，Jeecg 与 RuoYi 两套 `--cms` 各扫一次

## 1. Vuln / Jeecg（`--cms jeecgboot -p --surface-account low:lowpass`）

报告：`reports_vuln/report.json`

9 个 CONFIRMED：

| 插件 | 严重度 | 证据摘要（脱敏） |
|---|---|---|
| JeecgBoot /sys/api 凭据读取越权 | high | 未登录 `/sys/getEncryptedString` 返回 key/iv 字段（值未输出） |
| JeecgBoot AI 应用定义越权 | medium | 返回 modelId/prompt/shareToken 字段（值未输出） |
| JeecgBoot AI 提示词模板越权 | medium | 返回 content/modelParam 字段（值未输出） |
| JeecgBoot AI 生成历史越权 | medium | 返回 1 条历史，字段 audioUrl/prompt（值未输出） |
| JeecgBoot 导出接口权限缺失 | medium | 未登录返回 xls 附件 |
| JeecgBoot 部门负责人信息越权 | medium | 1 条员工，姓名脱敏 |
| JeecgBoot 公告附件 ZIP 越权 | low | 未登录返回 ZIP，未保存/未解压 |
| JeecgBoot 用户组定义越权 | low | 返回字段名，值未输出 |
| JeecgBoot 部门角色列表越权 | low | 返回角色条数与字段名，角色名未输出 |

未覆盖/UNKNOWN：JimuReport 报表目录、Nacos 3.x、字典关联 SQLi、部门用户列表（本靶场未复现这些端点，仍由仓库签名靶场覆盖）。

## 2. Safe / Jeecg

报告：`reports_safe/report.json`

- 扫描摘要：`合计 0 个漏洞`
- `CONFIRMED` 数量：**0**
- 需要登录的能力返回 `UNKNOWN`（登录失败/鉴权门），未误报。

## 3. Vuln / RuoYi 注册前置条件

报告：`reports_ruoyi/report.json`

- `RuoYi 注册功能开放（批量赋值前置条件）`：**CONFIRMED**
- 证据：注册接口进入验证码/字段校验（未提交合法密码，未创建账号）
- 定位：这是 CVE-2026-132286 的前置条件，不是批量赋值确认；批量赋值仍需隔离环境人工复核（见 `docs/manual-review-cves.md`）。

## 4. Safe / RuoYi

报告：`reports_ruoyi_safe/report.json`

- `RuoYi 注册功能开放`：**SAFE**（返回“未开启注册功能”）
- 整体 `CONFIRMED`：**0**

## 5. 敏感信息断言

对两份 vuln 报告的所有 evidence 做自动断言，以下字面量均未出现：

`AES key`、`AES-PASSWORD-CIPHER`、`DB-PASSWORD-LAB`、`LAB-PROMPT`、`LAB-PROMPT-CONTENT`、
`LAB-SHARE-TOKEN`、`LAB-GEN-PROMPT`、`secret.mp3`、手机号、员工/用户组/角色名称。

结果：**secret_leaks = 0**。

## 结论

v2.4.0 的核心新增只读能力在本地真实 HTTP 靶场上可被完整扫描器检出；safe 模式零误报；
证据满足“不泄露密钥/凭据/业务数据值”的安全边界。可以进入发版检查阶段。
