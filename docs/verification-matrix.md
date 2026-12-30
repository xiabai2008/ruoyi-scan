# 插件检出能力矩阵

> 由 `scripts/verification_matrix.py` 自动生成（证据来自 lab 文档与测试源码，非人工填写）。
> 级别定义：L3 真实软件双向验证 / L2 真实响应靶场（无 marker）/ L1 签名靶场 / none 无自动化验证。

**总计 87 个插件源码文件**（含 `plugins/chain/` 下 3 个链步骤类，`--plugin-list` 不计入）：L3 12 个，L2 34 个，L1 41 个，none 0 个

| 级别 | 插件 | CVE | 严重度 | 测试引用 | 已知误报 | 文件 |
|------|------|-----|--------|---------|---------|------|
| L1 | 备份文件泄露 | N/A | medium | 是 | — | `plugins/common/backup_scan.py` |
| L1 | 业务数据越权 | N/A | high | 是 | — | `plugins/common/business_data_scope.py` |
| L1 | CORS 跨域配置不当 | N/A | medium | 是 | — | `plugins/common/cors_misconfig.py` |
| L1 | 调试/测试端点暴露 | N/A | medium | 是 | — | `plugins/common/debug_endpoint.py` |
| L1 | 目录遍历探测 | N/A | low | 是 | — | `plugins/common/dir_listing.py` |
| L1 | 通用参数注入 | N/A | high | 是 | — | `plugins/common/generic_param_injection.py` |
| L1 | 自定义头鉴权绕过 | N/A | high | 是 | — | `plugins/common/header_auth_bypass.py` |
| L1 | MinIO 未授权访问 | N/A | medium | 是 | — | `plugins/common/minio_unauth.py` |
| L1 | RocketMQ Dashboard 未授权 | CVE-2023-33246 | medium | 是 | — | `plugins/common/rocketmq_unauth.py` |
| L1 | Shiro 框架指纹（rememberMe） | N/A | low | 是 | — | `plugins/common/shiro_rememberme.py` |
| L1 | 签名接口绕过 | N/A | high | 是 | — | `plugins/common/signed_api_bypass.py` |
| L1 | IDE/SCM 残留文件泄露 | N/A | medium | 是 | — | `plugins/common/source_leak.py` |
| L1 | 前端 SourceMap 源码泄露 | N/A | medium | 是 | — | `plugins/common/sourcemap_leak.py` |
| L1 | 爬取攻击面盘点 | N/A | low | 是 | — | `plugins/common/surface_sweep.py` |
| L1 | Swagger API 文档泄露 | N/A | medium | 是 | — | `plugins/common/swagger_leak.py` |
| L1 | HTTP 方法探测 | N/A | low | 是 | — | `plugins/common/trace_method.py` |
| L1 | JeecgAiragAppReadPlugin | CVE-2026-108878 | JeecgAiragAppReadPlugin | 是 | — | `plugins/jeecgboot/airag_app_read.py` |
| L1 | JeecgAiragHistoryReadPlugin | CVE-2026-108672 | JeecgAiragHistoryReadPlugin | 是 | — | `plugins/jeecgboot/airag_history_read.py` |
| L1 | JeecgAiragPromptReadPlugin | CVE-2026-108664 | JeecgAiragPromptReadPlugin | 是 | — | `plugins/jeecgboot/airag_prompt_read.py` |
| L1 | JeecgBoot 公告附件 ZIP 越权 | CVE-2026-108676 | low | 是 | — | `plugins/jeecgboot/announcement_file_read.py` |
| L1 | JeecgBoot 默认口令 | N/A | medium | 是 | — | `plugins/jeecgboot/default_password.py` |
| L1 | JeecgBoot 部门负责人信息越权 | CVE-2026-108635 | medium | 是 | — | `plugins/jeecgboot/depart_head_authz.py` |
| L1 | JeecgBoot 部门角色列表越权 | CVE-2025-15120 | low | 是 | — | `plugins/jeecgboot/depart_role_authz.py` |
| L1 | JeecgBoot 部门用户列表越权 | CVE-2025-10976 | low | 是 | — | `plugins/jeecgboot/depart_userlist_authz.py` |
| L1 | JeecgBoot 字典关联查询 SQL 注入 | CVE-2026-144887 | high | 是 | — | `plugins/jeecgboot/dict_linkrecord_sqli.py` |
| L1 | JeecgBoot 字典越权 | N/A | medium | 是 | — | `plugins/jeecgboot/dict_unauth.py` |
| L1 | JeecgBoot 导出接口权限缺失 | CVE-2025-10978 | medium | 是 | — | `plugins/jeecgboot/export_authz.py` |
| L1 | JimuReport 报表目录未授权枚举 | CVE-2026-75479 | high | 是 | — | `plugins/jeecgboot/jmreport_folder_unauth.py` |
| L1 | JeecgBoot 报表未授权 | N/A | medium | 是 | — | `plugins/jeecgboot/jmreport_list_unauth.py` |
| L1 | JeecgBoot /sys/api 凭据读取越权 | CVE-2026-108677 | high | 是 | — | `plugins/jeecgboot/sys_api_authz.py` |
| L1 | JeecgBoot 用户组定义越权 | N/A | low | 是 | — | `plugins/jeecgboot/ugroup_read.py` |
| L1 | Gateway 路由表泄露（RuoYi-Cloud） | N/A | medium | 是 | — | `plugins/ruoyi/cloud_gateway_routes.py` |
| L1 | 部门树越权访问 | CVE-2025-70986 | medium | 是 | — | `plugins/ruoyi/cve_2025_70986_select_dept_tree.py` |
| L1 | 目录扫描 | N/A | low | 是 | — | `plugins/ruoyi/directory_scan.py` |
| L1 | Nacos 3.x 管理 API 鉴权绕过 | QVD-2026-59388 | high | 是 | — | `plugins/ruoyi/nacos_v3_auth_bypass.py` |
| L1 | RuoYi-Plus 认证接口探测 | N/A | low | 是 | — | `plugins/ruoyi/plus_auth_login.py` |
| L1 | RuoYi 注册功能开放（批量赋值前置条件） | CVE-2026-132286 | low | 是 | — | `plugins/ruoyi/register_precondition.py` |
| L1 | RuoYi Swagger 未授权访问 | N/A | medium | 是 | — | `plugins/ruoyi/ruoyi_swagger_unauth.py` |
| L1 | Spring Boot Admin 未授权访问 | N/A | medium | 是 | — | `plugins/spring/spring_boot_admin.py` |
| L1 | Spring Data REST 信息泄露 | N/A | low | 是 | — | `plugins/spring/spring_data_rest.py` |
| L1 | 芋道租户列表未授权 | N/A | medium | 是 | — | `plugins/yudao/tenant_unauth.py` |
| L2 | 默认口令登录 | N/A | high | 是 | — | `plugins/chain/defaultpw_to_webshell_steps.py` |
| L2 | Nacos未授权访问 | N/A | high | 是 | — | `plugins/chain/nacos_to_dbcreds_steps.py` |
| L2 | SQL注入提取数据库名 | N/A | high | 是 | — | `plugins/chain/sql_to_rce_steps.py` |
| L2 | 盲 SSRF（带外确认） | N/A | high | 是 | — | `plugins/common/blind_ssrf.py` |
| L2 | 盲 XXE（带外确认） | N/A | high | 是 | — | `plugins/common/blind_xxe.py` |
| L2 | .env 配置文件泄露 | N/A | high | 是 | — | `plugins/common/env_leak.py` |
| L2 | .git 源码泄露 | N/A | high | 是 | — | `plugins/common/git_leak.py` |
| L2 | Redis 未授权访问 | N/A | high | 是 | — | `plugins/common/redis_unauth.py` |
| L2 | JeecgBoot 任意文件读取 | CNVD-2022-39817 | high | 是 | — | `plugins/jeecgboot/file_read_download.py` |
| L2 | JeecgBoot jmreport 文件上传 | CNVD-2021-27656 | high | 是 | — | `plugins/jeecgboot/file_upload_jmreport.py` |
| L2 | JeecgBoot 报表 SSTI | N/A | high | 是 | — | `plugins/jeecgboot/freemarker_ssti.py` |
| L2 | JeecgBoot jmreport SQL注入 | CNVD-2022-30348 | high | 是 | — | `plugins/jeecgboot/sql_inject_jmreport.py` |
| L2 | JeecgBoot queryUserByDepId SQL注入 | CVE-2022-22880 | high | 是 | — | `plugins/jeecgboot/sql_inject_query_user.py` |
| L2 | Nacos 控制台默认口令（RuoYi-Cloud） | N/A | high | 是 | — | `plugins/ruoyi/cloud_nacos_default_password.py` |
| L2 | 重置密码页数据权限绕过 | CVE-2025-46174 | high | 是 | — | `plugins/ruoyi/cve_2025_46174_resetpwd_scope.py` |
| L2 | 后台默认口令（admin/admin123） | N/A | high | 是 | — | `plugins/ruoyi/default_password.py` |
| L2 | Druid 弱口令爆破 | N/A | high | 是 | — | `plugins/ruoyi/druid_brute.py` |
| L2 | RuoYi-Plus 定时任务未授权 | N/A | high | 是 | — | `plugins/ruoyi/plus_job_unauth.py` |
| L2 | RuoYi-Cloud Nacos 配置泄露 | CVE-2021-29441 | high | 是 | — | `plugins/ruoyi/ruoyi_cloud_nacos.py` |
| L2 | RuoYi 代码生成模块 SSTI | N/A | high | 是 | — | `plugins/ruoyi/ruoyi_gen_rce.py` |
| L2 | 时间盲注（dept） | N/A | high | 是 | — | `plugins/ruoyi/sql_blind_time.py` |
| L2 | Spring Boot Actuator env 配置覆盖 RCE | N/A | high | 是 | — | `plugins/spring/actuator_env_rce.py` |
| L2 | Spring Boot Actuator 未授权访问 | N/A | medium | 是 | — | `plugins/spring/actuator_unauth.py` |
| L2 | CVE-2022-22963 Spring Cloud Function 远程代码执行 | CVE-2022-22963 | high | 是 | — | `plugins/spring/cloud_function_rce.py` |
| L2 | CVE-2022-22947 Spring Cloud Gateway 远程代码执行 | CVE-2022-22947 | high | 是 | — | `plugins/spring/gateway_rce.py` |
| L2 | Spring Boot Actuator H2 Console 未授权 JNDI RCE | N/A | high | 是 | — | `plugins/spring/h2_console_rce.py` |
| L2 | Spring Boot Actuator heapdump 敏感信息泄露 | N/A | medium | 是 | — | `plugins/spring/heapdump_leak.py` |
| L2 | Spring Boot Actuator Jolokia MLet 链远程代码执行 | N/A | high | 是 | — | `plugins/spring/jolokia_mlet_rce.py` |
| L2 | Spring Boot Actuator Jolokia 远程代码执行 | N/A | high | 是 | — | `plugins/spring/jolokia_rce.py` |
| L2 | Spring Boot Actuator /mappings 路由映射泄露 | N/A | medium | 是 | — | `plugins/spring/mappings_leak.py` |
| L2 | CVE-2022-22965 Spring4Shell 远程代码执行 | CVE-2022-22965 | high | 是 | — | `plugins/spring/spring4shell.py` |
| L2 | Spring Cloud Config 配置未授权读取 | N/A | high | 是 | — | `plugins/spring/spring_cloud_config.py` |
| L2 | Spring Boot Actuator /trace 请求历史泄露 | N/A | medium | 是 | — | `plugins/spring/trace_leak.py` |
| L2 | 芋道 Druid 监控未授权 | N/A | high | 是 | — | `plugins/yudao/druid_monitor_unauth.py` |
| L3 | 缓存监控片段模板表达式注入（SSTI 风险面） | CVE-2025-14856 | low | 是 | — | `plugins/ruoyi/cve_2025_14856_cache_ssti.py` |
| L3 | 角色分配页数据权限绕过（authRole） | CVE-2025-46175 | high | 是 | — | `plugins/ruoyi/cve_2025_46175_authrole_scope.py` |
| L3 | 任意文件读取 | CNVD-2021-01931 | high | 是 | — | `plugins/ruoyi/file_read.py` |
| L3 | 任意文件读取（路径穿越） | CNVD-2021-01931 | high | 是 | — | `plugins/ruoyi/file_read_path.py` |
| L3 | 任意文件上传 | N/A | high | 是 | — | `plugins/ruoyi/file_upload.py` |
| L3 | 定时任务调用目标未校验 | N/A | high | 是 | — | `plugins/ruoyi/job_invoke_target.py` |
| L3 | 定时任务 RCE（未授权访问） | N/A | high | 是 | — | `plugins/ruoyi/job_rce.py` |
| L3 | Nacos 未授权访问 | CVE-2021-29441 | medium | 是 | — | `plugins/ruoyi/nacos_unauth.py` |
| L3 | POST型报错注入（dept） | N/A | high | 是 | — | `plugins/ruoyi/sql_inject_dept.py` |
| L3 | POST型报错注入（role） | N/A | high | 是 | — | `plugins/ruoyi/sql_inject_role.py` |
| L3 | Thymeleaf/SpEL 模板注入 | CVE-2023-38286 | high | 是 | — | `plugins/ruoyi/thymeleaf_ssti.py` |
| L3 | 未授权访问（批量） | N/A | medium | 是 | — | `plugins/ruoyi/unauth_batch.py` |
