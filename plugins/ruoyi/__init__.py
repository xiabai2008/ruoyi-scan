# 若依插件包：plugin_list 声明本包插件类（保持执行顺序）
# Step 2（无损迁移）：path_scan → poc_scan(file_read / file_read_time[后改名 job_invoke_target] / sql_inject_role / sql_inject_dept) → web_login
# Step 5（专项补齐）：vuln 类追加 file_upload / job_rce / thymeleaf_ssti / unauth_batch；brute 类追加 default_password
# Step 8（阶段八扩充）：vuln 类追加 file_read_path（high）/ nacos_unauth（medium）
# plugin_list：插件注册表，扫描器按声明顺序逐条执行——新增插件须在此登记，排序即执行优先级
from plugins.ruoyi.cloud_gateway_routes import CloudGatewayRoutesPlugin
from plugins.ruoyi.cloud_nacos_default_password import CloudNacosDefaultPasswordPlugin
from plugins.ruoyi.cve_2025_14856_cache_ssti import Cve202514856CacheSstiPlugin
from plugins.ruoyi.cve_2025_46174_resetpwd_scope import Cve202546174ResetPwdScopePlugin
from plugins.ruoyi.cve_2025_46175_authrole_scope import Cve202546175AuthRoleScopePlugin
from plugins.ruoyi.cve_2025_70986_select_dept_tree import Cve202570986SelectDeptTreePlugin
from plugins.ruoyi.default_password import DefaultPasswordPlugin
from plugins.ruoyi.directory_scan import DirectoryScanPlugin
from plugins.ruoyi.druid_brute import DruidBrutePlugin
from plugins.ruoyi.file_read import FileReadPlugin
from plugins.ruoyi.file_read_path import RuoyiFileReadPathPlugin
from plugins.ruoyi.file_upload import FileUploadPlugin
from plugins.ruoyi.job_invoke_target import JobInvokeTargetPlugin
from plugins.ruoyi.job_rce import JobRcePlugin
from plugins.ruoyi.nacos_unauth import RuoyiNacosUnauthPlugin
from plugins.ruoyi.nacos_v3_auth_bypass import NacosV3AuthBypassPlugin
from plugins.ruoyi.plus_auth_login import PlusAuthLoginProbePlugin
from plugins.ruoyi.plus_job_unauth import PlusJobUnauthPlugin
from plugins.ruoyi.register_precondition import RuoyiRegisterPreconditionPlugin
from plugins.ruoyi.ruoyi_cloud_nacos import RuoyiCloudNacosPlugin
from plugins.ruoyi.ruoyi_gen_rce import RuoyiGenRcePlugin
from plugins.ruoyi.ruoyi_swagger_unauth import RuoyiSwaggerUnauthPlugin
from plugins.ruoyi.sql_blind_time import SqlBlindTimePlugin
from plugins.ruoyi.sql_inject_dept import SqlInjectDeptPlugin
from plugins.ruoyi.sql_inject_role import SqlInjectRolePlugin
from plugins.ruoyi.thymeleaf_ssti import ThymeleafSstiPlugin
from plugins.ruoyi.unauth_batch import UnauthBatchPlugin

plugin_list = [
    # recon：目录扫描（保持原 -u 综合扫描第一步）
    DirectoryScanPlugin,
    # Cloud 能力包：先探测 gateway 路由表，供后续 Nacos/别名使用
    CloudGatewayRoutesPlugin,
    # vuln：原有 4 POC（保持原 -p 漏洞检测顺序）
    FileReadPlugin,  # 任意文件读取
    JobInvokeTargetPlugin,  # 定时任务 invokeTarget 白名单缺失（high，<4.7）
    SqlInjectRolePlugin,  # POST 型报错注入（role）
    SqlInjectDeptPlugin,  # POST 型报错注入（dept）
    SqlBlindTimePlugin,  # 时间盲注（dept，需 --time-based 显式开启）
    # vuln：Step 5 新增专项 POC（按危险度从高到低排序）
    FileUploadPlugin,  # 任意文件上传
    JobRcePlugin,  # 定时任务 RCE 未授权访问
    ThymeleafSstiPlugin,  # Thymeleaf/SpEL 模板注入
    # vuln：Step 8 新增 POC（按危险度从高到低排序，high 在前）
    RuoyiFileReadPathPlugin,  # 文件下载路径穿越（high）
    UnauthBatchPlugin,  # 未授权访问批量检测（medium）
    RuoyiNacosUnauthPlugin,  # Nacos 未授权访问（medium）
    # brute：原有 Druid 爆破 + Step 5 新增默认口令
    DruidBrutePlugin,  # Druid 弱口令爆破
    DefaultPasswordPlugin,  # 后台默认口令 admin/admin123
    CloudNacosDefaultPasswordPlugin,  # Nacos 控制台默认口令 nacos/nacos（Cloud 端口探测）
    # P1-F 新增（阶段扩充 +3，按危险度从高到低：两个 high 在前）
    RuoyiCloudNacosPlugin,  # RuoYi-Cloud Nacos 配置泄露（high）
    RuoyiGenRcePlugin,  # 代码生成模块 SSTI（high）
    RuoyiSwaggerUnauthPlugin,  # Swagger 未授权 API 文档（medium）
    # 多版本矩阵实测新增（2026-09-17）：认证后越权类，需「持功能权限但数据范围受限」的低权账号
    Cve202546174ResetPwdScopePlugin,  # CVE-2025-46174 重置密码页数据权限绕过（high，影响 <=4.8.0）
    Cve202546175AuthRoleScopePlugin,  # CVE-2025-46175 角色分配页数据权限绕过（high，影响 <=4.8.0）
    Cve202570986SelectDeptTreePlugin,  # CVE-2025-70986 部门树越权访问（medium，影响 <=4.8.0）
    # F6：RuoYi-Plus 变体专项（variant='ruoyi-plus'，仅 Plus 变体目标执行）
    PlusAuthLoginProbePlugin,  # 认证服务探测（low）
    PlusJobUnauthPlugin,  # 定时任务未授权（high）
    RuoyiRegisterPreconditionPlugin,  # 注册功能前置条件（low，CVE-2026-132286）
    # P1：2026 新增（Nacos 3.x 管理 API 鉴权绕过，只读探测）
    NacosV3AuthBypassPlugin,  # QVD-2026-59388 未授权读用户/角色列表（high）
    Cve202514856CacheSstiPlugin,  # CVE-2025-14856 缓存监控片段模板表达式注入（SSTI 风险面）（low，影响 <=4.8.2）
]
