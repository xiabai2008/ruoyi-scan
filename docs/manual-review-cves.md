# 需人工复核的 CVE（不纳入只读自动 POC）

> 本页记录**必须产生写操作才能验证**的漏洞，以及本项目为什么不对其做自动探测。
> 扫描器的安全边界：只读探测，不创建用户、不修改角色/部门/配置、不落业务数据。
> 这些条目应在**隔离靶场或维护窗口**内人工验证，并提前准备回滚。

## 判定原则

| 条件 | 自动 POC | 本页人工复核 |
|------|----------|--------------|
| 只读 GET / 报错差分 / 时间盲注（SELECT） | ✅ | — |
| 需要创建用户、修改角色、写入配置、上传文件 | ❌ | ✅ |
| 需要登录且无低权账号 | 判 UNKNOWN | ✅（提供测试账号后人工） |
| 公开 CVE 但无可靠只读判定点 | ❌ | ✅ |

自动 POC 宁可返回 UNKNOWN，也不做写操作来“证明”漏洞；否则一次扫描就可能在生产环境留下账号或改坏权限。

---

## CVE-2026-108825：RuoYi `authDataScope` 角色权限提升

- **影响版本**：RuoYi ≤ 4.8.3（提交 `7995a83e…` 实测）
- **触发点**：`POST /system/role/authDataScope`，`SysRole` 绑定 `roleKey` 后写入 `sys_role`；
  `checkRoleAllowed` 只拦 `roleId == 1`，不校验 `roleKey` 里的 `admin` 保留字。
- **利用链**：低权用户（有 `system:role:edit`）把某可编辑角色的 `roleKey` 改成
  `common,admin` → 重新登录后 Shiro 角色集合含 `admin` → 访问仅 `@RequiresRoles("admin")`
  保护的 `/tool/gen/createTable` 等管理接口，最终可执行建表 SQL。
- **为什么不能自动探测**：要验证必须实际写入 `roleKey`，属于修改角色数据；即使随后还原，
  也可能命中生产审计/缓存/并发。扫描器不做。

### 人工复核步骤（仅在隔离环境）

1. **备份**：导出目标 `sys_role` 中准备测试的角色行（`role_id, role_key, data_scope`）。
2. 使用一个**专用测试角色**（非 `role_id=1`，且当前低权账号有编辑权限），记录原 `roleKey`。
3. 低权账号登录后发送（先确认该账号确有 `system:role:edit` 权限）：
   ```bash
   curl -X POST "http://target/system/role/authDataScope" \
     -H "Cookie: JSESSIONID=<低权会话>" \
     --data "roleId=<测试角色ID>&roleKey=common,admin&dataScope=1&deptIds="
   ```
4. 重新登录低权账号，检查自身拥有的 Shiro 角色/权限；或访问仅 admin 可用的
   `/tool/gen` 页面，确认是否出现管理入口。
5. **清理**：把测试角色 `role_key` 还原为原值，刷新缓存/重新登录复核。
6. 若命中：升级到官方修复版本（CVE 标注无固定版本，需跟踪厂商提交），并排查
   `sys_role.role_key` 是否含逗号拼接的 `admin`。

> 也可只做**静态复核**：检查 `SysRoleController.authDataScopeSave` 是否在
> `checkRoleAllowed` 中校验 `roleKey` 的保留字（不写数据）。

---

## CVE-2026-132286：RuoYi 注册端点批量赋值

- **影响版本**：RuoYi ≤ 4.8.3（提交 `7995a83e…` 实测；修复提交 `d7ad977c…`，改用 `RegisterBody`）
- **触发点**：`POST /register` 直接把请求参数绑定到 `SysUser`，未设置
  `setAllowedFields/setDisallowedFields`；`deptId/status/userId/createBy` 可被注入并落库。
- **前提**：后台已开启注册（`sys.account.registerUser=true`）。
- **为什么不能自动探测**：必须成功注册一个用户并检查数据库字段才能证明批量赋值；
  自动扫描会留下账号/数据。

### 人工复核步骤（仅在隔离环境）

1. 确认 `sys.account.registerUser` 已开启，并准备**唯一测试用户名**与回滚 SQL。
2. 通过注册接口提交额外字段（验证码按目标实际情况填写）：
   ```bash
   curl -X POST "http://target/register" \
     --data "username=scan_probe_<随机>&password=Test@12345&confirmPassword=Test@12345&validateCode=<验证码>&deptId=100&status=0&userId=999&createBy=admin"
   ```
3. 查询数据库确认 `dept_id/user_id/create_by` 是否等于注入值（正常注册应为默认/NULL）。
4. **清理**：删除测试账号；若字段被注入，记录证据并清理。
5. 修复：升级到包含 `RegisterBody` 白名单的版本；或在 `@InitBinder` 中限制可绑定字段。

> 静态复核：确认 `SysRegisterController.ajaxRegister` 参数是否为 `SysUser` 而非专用 DTO，
> 以及 `@InitBinder` 是否设置 `setAllowedFields`。

---

## CVE-2026-9580：JeecgBoot 登录部门越权（已从自动 POC 撤回）

- **影响版本**：JeecgBoot ≤ 3.9.1（CVE 标注 3.9.2 修复，但 3.9.1/3.9.2 的
  `LoginController.selectDepart` 源码相同，修复点需以厂商后续版本为准）。
- **触发点**：`PUT /sys/selectDepart`，请求体中的 `orgCode/loginTenantId` 未做归属校验，
  会持久化到 `sys_user`；结合 `userEdit` 可切换部门并提权。
- **为什么撤回**：该端点**修改当前用户部门**，且没有只读差分点；自动探测要么无效
  （永远 UNKNOWN），要么产生副作用。v2.2.1 起从插件注册表移除。

### 人工复核步骤（仅在隔离环境）

1. 记录测试账号当前的 `org_code / login_tenant_id`。
2. 低权账号登录，发送 `PUT /sys/selectDepart`，请求体带**另一个部门**的
   `orgCode`（以及对应 `loginTenantId`），验证返回的 `userInfo` 是否变化。
3. 查询 `sys_user` 对应账号，确认部门是否被改；**立即还原**原部门。
4. 若命中：升级 JeecgBoot 并在服务端校验 `orgCode/loginTenantId` 归属；限制
   `/sys/selectDepart` 仅允许可信流程调用。

> 本项仅做文档化人工复核；后续若找到无副作用的等价判定（例如服务端校验顺序差异），
> 再评估恢复自动 POC。

---

## 复核记录建议

| 字段 | 示例 |
|------|------|
| 目标 / 环境 | `lab-ruoyi-4.8.3`（隔离） |
| 账号与权限 | `test_low` / `system:role:edit` |
| 操作时间 | 2026-12-06 14:00 |
| 请求与响应 | 保存 curl + 响应（脱敏 Cookie/token） |
| 数据影响 | 修改了 `sys_role.role_key`，已还原 |
| 结论 | CONFIRMED / SAFE / 未测 |
