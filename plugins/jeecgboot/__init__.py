# JeecgBoot 插件包（F5：第一个拓展框架）
# 定位：证明基建通用性——指纹/路由/三态/报告零改动接入新框架
# 覆盖：未授权（jmreport 报表/sys/dict）、SQL 注入（queryUserByDepId/jmreport）、
#       任意文件读取（/common/download）、任意文件上传（/jmreport/upload）、
#       Freemarker SSTI（/jmreport/testConnection）、默认口令
from plugins.jeecgboot.airag_app_read import JeecgAiragAppReadPlugin
from plugins.jeecgboot.airag_history_read import JeecgAiragHistoryReadPlugin
from plugins.jeecgboot.airag_prompt_read import JeecgAiragPromptReadPlugin
from plugins.jeecgboot.announcement_file_read import JeecgAnnouncementFileReadPlugin
from plugins.jeecgboot.default_password import JeecgDefaultPasswordPlugin
from plugins.jeecgboot.depart_head_authz import JeecgDepartHeadAuthzPlugin
from plugins.jeecgboot.depart_role_authz import JeecgDepartRoleAuthzPlugin
from plugins.jeecgboot.depart_userlist_authz import JeecgDepartUserListAuthzPlugin
from plugins.jeecgboot.dict_linkrecord_sqli import JeecgDictLinkRecordSqliPlugin
from plugins.jeecgboot.dict_unauth import JeecgDictUnauthPlugin
from plugins.jeecgboot.export_authz import JeecgExportAuthzPlugin
from plugins.jeecgboot.file_read_download import JeecgFileReadDownloadPlugin
from plugins.jeecgboot.file_upload_jmreport import JeecgFileUploadJmreportPlugin
from plugins.jeecgboot.freemarker_ssti import JeecgFreemarkerSstiPlugin
from plugins.jeecgboot.jmreport_folder_unauth import JimuReportFolderUnauthPlugin
from plugins.jeecgboot.jmreport_list_unauth import JeecgJmreportListUnauthPlugin
from plugins.jeecgboot.sql_inject_jmreport import JeecgSqlInjectJmreportPlugin
from plugins.jeecgboot.sql_inject_query_user import JeecgSqlInjectQueryUserPlugin
from plugins.jeecgboot.sys_api_authz import JeecgSysApiAuthzPlugin
from plugins.jeecgboot.ugroup_read import JeecgUgroupReadPlugin

plugin_list = [
    # 高危优先
    JeecgFreemarkerSstiPlugin,  # Freemarker SSTI RCE（high）
    JeecgSqlInjectQueryUserPlugin,  # queryUserByDepId SQL 注入（high）
    JeecgSqlInjectJmreportPlugin,  # jmreport SQL 注入（high）
    JeecgFileUploadJmreportPlugin,  # jmreport 任意文件上传（high）
    JeecgFileReadDownloadPlugin,  # 任意文件读取（high）
    # P1：2026 CVE（只读探测优先）
    JimuReportFolderUnauthPlugin,  # CVE-2026-75479 报表目录未授权枚举（high）
    JeecgDictLinkRecordSqliPlugin,  # CVE-2026-144887 字典关联查询 SQL 注入（high）
    JeecgJmreportListUnauthPlugin,  # 报表未授权（medium）
    JeecgDictUnauthPlugin,  # 字典越权（medium）
    JeecgExportAuthzPlugin,  # 导出接口权限缺失（medium，CVE-2025-10978/10979）
    JeecgDepartUserListAuthzPlugin,  # 部门用户列表越权（low，CVE-2025-10976）
    JeecgSysApiAuthzPlugin,  # /sys/api 凭据读取越权（high，CVE-2026-108677 家族）
    JeecgAiragAppReadPlugin,  # AI 应用定义越权（medium，CVE-2026-108878）
    JeecgAiragPromptReadPlugin,  # AI 提示词模板越权（medium，CVE-2026-108664）
    JeecgAiragHistoryReadPlugin,  # AI 生成历史越权（medium，CVE-2026-108672）
    JeecgUgroupReadPlugin,  # 用户组定义越权（low）
    JeecgAnnouncementFileReadPlugin,  # 公告附件 ZIP 越权（low，CVE-2026-108676）
    JeecgDepartHeadAuthzPlugin,  # 部门负责人信息越权（medium，CVE-2026-108635）
    JeecgDepartRoleAuthzPlugin,  # 部门角色列表越权（low，CVE-2025-15120）
    JeecgDefaultPasswordPlugin,  # 默认口令（medium）
]
