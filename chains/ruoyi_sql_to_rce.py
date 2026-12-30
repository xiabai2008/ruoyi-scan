# 链 1：SQL注入 → 文件读取配置 → 定时任务 RCE
#
# 攻击链路：
#   1. SQL 注入（/system/role/list params[dataScope] 参数）提取数据库名
#   2. 任意文件读取（/common/download/resource）获取 application.yml 配置凭证
#   3. 定时任务 RCE（/monitor/job）验证接口未授权访问
#
# 失败策略：
#   - 步骤 1 失败 → abort（SQL 注入是链路起点，失败则整链无意义）
#   - 步骤 2 失败 → continue（配置读取失败不影响 RCE 验证）
#   - 步骤 3 失败 → continue（RCE 验证失败不影响前两步的已得信息）
from chains.engine import ChainDef, ChainStep
from plugins.chain.sql_to_rce_steps import ConfigReadPlugin, JobRCEVerifyPlugin, SQLInjectExtractPlugin

# 变量名 CHAIN 是 registry 的注册契约（链定义模块须导出同名变量），改名会破坏惰性加载
CHAIN = ChainDef(
    name="ruoyi_sql_to_rce",
    display_name="SQL注入 → 文件读取配置 → 定时任务 RCE",
    description="通过 SQL 注入提取数据库名，任意文件读取获取配置凭证，验证定时任务 RCE 接口未授权",
    severity="high",
    # 版本边界取链内关键步骤（步骤 1）的最严范围：params[dataScope] SQL 注入在 v4.6.0/v4.6.1 仍受影响，
    # 官方修复提交 e1cab589f2 的 clearDataScope 自 v4.6.2 起生效（实测 4.6.2 起 SAFE）；步骤 1
    # on_fail=abort 决定整链适用性，故上界与实测边界对齐为 <4.6.2。
    # 2026-12-30 实测：原步骤用 GET /system/role/list 的 dataScope 参数在 4.6.0/4.6.1 均返回
    # {"msg":"不支持' GET'请求","code":500}（判 SAFE），该形态不成立；现改为 POST
    # params[dataScope] 形态（与 sql_inject_role 一致），并在 4.6.0/4.6.1 实测 CONFIRMED、
    # 4.6.2/4.7.8 实测 SAFE。
    affected_versions=">=4.0,<4.6.2",
    meta={
        "chain_type": "sql_to_rce",
        "references": [
            "SQL注入 /system/role/list params[dataScope] 参数",
            "任意文件读取 /common/download/resource resource 参数",
            "定时任务 RCE /monitor/job invokeTarget 字段",
        ],
    },
    steps=[
        # 步骤 1：SQL 注入提取数据库名（链路起点，失败则 abort）
        ChainStep(
            id="sql_inject",
            plugin_cls=SQLInjectExtractPlugin,
            on_fail="abort",
            description="SQL 注入提取数据库名",
            # 输出约定：secret: 前缀 → 凭证类（脱敏存储）；extra: 前缀 → 附加事实
            outputs={
                "db_name": "extra:db_name",
            },
        ),
        # 步骤 2：配置文件读取（失败 continue，不影响 RCE 验证）
        ChainStep(
            id="config_read",
            plugin_cls=ConfigReadPlugin,
            depends_on=["sql_inject"],
            on_fail="continue",
            description="读取 application.yml 提取数据库和 Redis 密码",
            outputs={
                "db_password": "secret:db_password",
                "redis_password": "secret:redis_password",
            },
        ),
        # 步骤 3：定时任务 RCE 验证（失败 continue，不影响前两步已得信息）
        ChainStep(
            id="job_rce",
            plugin_cls=JobRCEVerifyPlugin,
            depends_on=["sql_inject"],
            on_fail="continue",
            # RCE 验证仅依赖 sql_inject（而非 config_read）：配置读取失败（continue）不阻塞该支线
            description="验证定时任务接口未授权访问和 RCE 风险",
            outputs={
                "job_endpoint": "extra:job_endpoint",
            },
        ),
    ],
)
