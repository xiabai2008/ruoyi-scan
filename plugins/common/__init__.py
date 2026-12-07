# 通用 Web 漏洞检测插件包
# 不依赖 CMS 指纹识别，对任意 Web 站点生效，始终参与扫描
# 与 CMS 插件包并行执行，不受路由过滤
from plugins.common.backup_scan import BackupScanPlugin
from plugins.common.blind_ssrf import BlindSsrfPlugin
from plugins.common.blind_xxe import BlindXxePlugin
from plugins.common.business_data_scope import BusinessDataScopePlugin
from plugins.common.cors_misconfig import CorsMisconfigPlugin
from plugins.common.debug_endpoint import DebugEndpointPlugin
from plugins.common.dir_listing import DirListingPlugin
from plugins.common.env_leak import EnvLeakPlugin
from plugins.common.generic_param_injection import GenericParamInjectionPlugin
from plugins.common.git_leak import GitLeakPlugin
from plugins.common.header_auth_bypass import HeaderAuthBypassPlugin
from plugins.common.minio_unauth import MinioUnauthPlugin
from plugins.common.redis_unauth import RedisUnauthPlugin
from plugins.common.rocketmq_unauth import RocketmqUnauthPlugin
from plugins.common.shiro_rememberme import ShiroRemembermePlugin
from plugins.common.signed_api_bypass import SignedApiBypassPlugin
from plugins.common.source_leak import SourceLeakPlugin
from plugins.common.sourcemap_leak import SourceMapLeakPlugin
from plugins.common.surface_sweep import SurfaceSweepPlugin
from plugins.common.swagger_leak import SwaggerLeakPlugin
from plugins.common.trace_method import TraceMethodPlugin

plugin_list = [
    # 参数注入排在最前：WAF/限流目标下前面的插件会把分钟级请求额度打完，
    # 导致注入探测只拿到 429（N5 实测漏报）。先跑它可拿到干净窗口。
    GenericParamInjectionPlugin,  # 通用参数注入 SQLi/穿越（I1+I2）
    # vuln：高危通用漏洞
    GitLeakPlugin,  # .git 源码泄露探测
    EnvLeakPlugin,  # .env 配置文件泄露
    BackupScanPlugin,  # 备份文件扫描
    DebugEndpointPlugin,  # 调试/测试端点暴露（I4）
    BusinessDataScopePlugin,  # 业务数据越权（I11）
    HeaderAuthBypassPlugin,  # 自定义头鉴权绕过（I9）
    SignedApiBypassPlugin,  # 签名接口绕过（I10）
    SourceMapLeakPlugin,  # 前端 sourcemap 源码泄露
    RedisUnauthPlugin,  # Redis 未授权（F7 中间件）
    # vuln：中危通用漏洞
    CorsMisconfigPlugin,  # CORS 跨域配置检测
    SwaggerLeakPlugin,  # Swagger/OpenAPI 文档泄露
    SourceLeakPlugin,  # IDE/SCM 残留文件泄露
    MinioUnauthPlugin,  # MinIO 未授权（F7 中间件）
    RocketmqUnauthPlugin,  # RocketMQ Dashboard 未授权（F7 中间件）
    BlindSsrfPlugin,  # 盲 SSRF（需 --oast，回调确认）
    BlindXxePlugin,  # 盲 XXE（需 --oast，回调确认）
    ShiroRemembermePlugin,  # Shiro 框架指纹（rememberMe 特征；只到 SAFE/UNKNOWN，需人工验密钥）
    # recon：信息收集
    DirListingPlugin,  # 目录遍历探测
    TraceMethodPlugin,  # HTTP 方法探测（OPTIONS/TRACE）
    SurfaceSweepPlugin,  # 爬取攻击面盘点（D14 回流）
]
