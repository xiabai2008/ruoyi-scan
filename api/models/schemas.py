# D9 API 请求/响应模型（Pydantic）
from typing import Any, List, Optional

from pydantic import BaseModel, Field, field_validator

from core.http import normalize_scan_target

# === 扫描任务模型 ===


class ScanCreateRequest(BaseModel):
    """提交扫描任务请求"""

    target: str = Field(..., description="目标 URL（如 http://example.com:8080/）")
    mode: str = Field("u", description="扫描模式：u=综合/m=目录/p=漏洞/l=爆破")
    cms: str = Field("", description="手动指定 CMS（ruoyi/spring，空=自动识别）")
    threads: int = Field(1, ge=1, le=50, description="并发线程数")
    rate: int = Field(0, ge=0, description="限速（每秒请求数，0=不限）")
    proxy: str = Field("", description="代理地址（如 http://127.0.0.1:8080）")
    timeout: int = Field(10, ge=1, le=120, description="请求超时秒数")
    report_format: str = Field("all", description="报告格式：html/json/csv/pdf/docx/xlsx，逗号分隔；all=全部")
    no_dedup: bool = Field(False, description="关闭结果去重聚合")
    pass_level: str = Field("top100", description="口令字典级别：top100/top1000/full（默认 top100，full 显式开启）")
    portscan: bool = Field(False, description="扫描前执行端口扫描")
    ports: str = Field("", description="自定义端口（逗号分隔，如 80,443,8080）")
    bypass_waf: str = Field("auto", description="WAF 绕过：auto=自动/on=强制/off=禁用")
    adversarial_transport: bool = Field(
        False, description="启用对抗型传输层（Scrapling 指纹/隐身浏览器）绕过 CF/JS 挑战，需安装 [adversarial]"
    )
    plugins: Optional[List[str]] = Field(None, description="指定插件名列表（空=全部）")
    oast: bool = Field(False, description="启用 OAST 带外验证（Log4j/盲 SSRF/盲 XXE）")
    oast_host: str = Field("127.0.0.1", description="目标可达的回调地址（远程扫描填本机可达 IP）")
    oast_bind: str = Field("", description="回调监听地址（默认同 oast_host；常填 0.0.0.0）")
    oast_port: int = Field(0, ge=0, le=65535, description="回调 HTTP 端口（0=自动分配）")
    oast_tcp_port: int = Field(0, ge=0, le=65535, description="Log4j JNDI TCP 回调端口（0=自动）")
    oast_timeout: float = Field(8.0, ge=1, le=120, description="单次带外回调等待秒数")
    # v2.1 A4（#123）：UNKNOWN 条目「带条件重扫」需要的三组条件。
    # 凭据只在内存与请求体里流转——不写 localStorage、不进报告、不进任务快照
    # （ScanTask.to_dict() 只暴露 target/mode/结果统计）。
    auth_login: str = Field("", description="高权账号 user:pass；服务端在扫描线程内登录，凭据不落盘")
    auth_cookie: str = Field("", description="Cookie 串 k=v; k2=v2（与 auth_login 二选一，Cookie 优先）")
    surface_account: Optional[List[str]] = Field(None, description="低权账号 user:pass（可多次），供越权类插件做对照")
    time_budget: float = Field(0.0, ge=0, le=7200, description="单目标时间预算秒（0=不限）")

    @field_validator("auth_login")
    @classmethod
    def _validate_auth_login(cls, v: str) -> str:
        """auth_login 必须是 user:pass；半截输入会让服务端登录必然失败，提前 422。"""
        value = (v or "").strip()
        if value and ":" not in value:
            raise ValueError("auth_login 需为 user:pass 形式")
        return value

    @field_validator("surface_account")
    @classmethod
    def _validate_surface_account(cls, v: Optional[List[str]]) -> Optional[List[str]]:
        """低权账号同样要求 user:pass，空串直接丢弃（避免把 "" 传到编排器）。"""
        if not v:
            return None
        cleaned = [item.strip() for item in v if item and ":" in item]
        return cleaned or None

    @field_validator("target")
    @classmethod
    def _validate_target(cls, v: str) -> str:
        """入口处拒绝畸形目标（缺协议自动补 http://）

        旧实现只校验非空，`abc` 会被当成合法目标建任务并跑出 UNKNOWN；
        这里与 CLI/前端共用 normalize_scan_target，非法目标直接 422。
        """
        return normalize_scan_target(v)


class ScanCreateResponse(BaseModel):
    """提交扫描任务响应"""

    task_id: str
    status: str = "pending"


# 字段与 orchestrator 写入 task_dict 的键名保持一致，是 DTO 与内部存储间的数据契约
class ScanTaskDTO(BaseModel):
    """扫描任务详情 DTO"""

    task_id: str
    status: str
    target: str
    mode: str = "u"
    started_at: float = 0
    finished_at: float = 0
    duration: float = 0
    request_count: int = 0
    plugin_metrics: List[dict] = Field(default_factory=list)
    result_count: int = 0
    confirmed_count: int = 0
    safe_count: int = 0
    unknown_count: int = 0
    error: str = ""
    fingerprint: Optional[dict] = None
    waf: Optional[dict] = None
    report_paths: List[str] = []
    # v2.5 WP-1：判定覆盖度（降级完成后写入；旧任务/旧库为 None）
    coverage: Optional[dict] = None


class ScanResultDTO(BaseModel):
    """扫描结果 DTO（与 common.models.ScanResult.to_dict() 对齐）

    旧 DTO 只保留 6 个字段，把证据之外的复现命令/修复详情/CVE 全丢了；
    结果详情抽屉与报告重建都依赖完整字段。
    """

    kind: str = ""
    name: str
    status: str
    severity: str = "low"
    severity_cn: str = ""
    url: str = ""
    evidence: str = ""
    extra: dict = {}
    fix: str = ""
    fix_detail: str = ""
    reproduce: str = ""
    cve: str = ""
    cvss_score: float = 0.0
    cvss_vector: str = ""
    compliance: dict = {}
    # v1.7 WP-1：UNKNOWN 结构化原因码（见 common.models.UnknownReason）
    unknown_reason: str = ""
    # v2.5 WP-2：结构化证据（Option[dict]；旧事件/旧库缺该键时保持 None）
    evidence_v2: Optional[dict] = None
    # v2.1 A4 / v2.5 手测补充：UNKNOWN 的下一步动作与 CLI 参数建议。
    # 旧 DTO 漏了这两个字段，桌面端「为什么是待定 / 带条件重扫」因此永远拿不到值。
    next_action: str = ""
    next_action_flag: str = ""


# === 报告模型 ===


class ReportMetadataDTO(BaseModel):
    """报告元数据"""

    task_id: str
    formats: List[str] = []
    paths: List[str] = []


# === 插件模型 ===


class PluginDTO(BaseModel):
    """插件元数据"""

    name: str = ""
    cms: str = ""
    category: str = ""
    severity: str = "low"
    description: str = ""
    cve: str = ""
    affected_versions: str = ""
    vuln_type: str = ""
    supports_waf_bypass: bool = False


# === 系统模型 ===


class HealthDTO(BaseModel):
    """健康检查响应"""

    status: str = "ok"
    version: str = ""
    uptime: float = 0


class VersionDTO(BaseModel):
    """版本信息"""

    version: str = ""
    author: str = ""
    github: str = ""
    python_version: str = ""


class FingerprintDTO(BaseModel):
    """指纹探测结果"""

    target: str
    cms: str = ""
    version: str = ""
    confidence: float = 0
    matched: List[str] = []
    waf: str = ""
    waf_display: str = ""


# === WebSocket 事件模型 ===


# 事件 type 由 core/orchestrator.py 的 _emit 与 core/engine.py 发出；新增事件请同步 docs/wiki/06-api-web.md
class WSEvent(BaseModel):
    """WebSocket 事件"""

    type: str
    data: Any = None
    task_id: str = ""
    timestamp: float = 0
