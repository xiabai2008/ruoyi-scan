# N1–N8 靶场审计（2026-12-07）P0 改良的回归用例
#
# 覆盖：
#   I3 备份/目录列表检测扩展：/backup/ 子目录 × 业务文件名
#   I4 调试/测试端点暴露：/test/debug 环境字段
#   I5 actuator 前缀自适应：/api/portal/actuator/env
#   I6 上传按维度定级：登录后 → 中危 + 名称区分
#   I7 越权拒绝空响应：treeData=[] 不得判 CONFIRMED
from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN
from lib.actuator_paths import actuator_prefixes, join_prefix
from plugins.common.backup_scan import BackupScanPlugin
from plugins.common.debug_endpoint import DebugEndpointPlugin

# ============================================================
# I5：actuator 前缀候选
# ============================================================


def test_actuator_prefixes_root_first():
    """候选列表首项必须是根路径：正常站点零额外请求"""
    prefixes = actuator_prefixes("http://127.0.0.1:19152")
    assert prefixes[0] == ""


def test_actuator_prefixes_include_gateway_prefixes():
    """必须覆盖网关常见前缀，否则 N2 那类部署永远探不到"""
    prefixes = actuator_prefixes("http://127.0.0.1:19152")
    for expected in ("/api/portal", "/api", "/portal", "/prod-api"):
        assert expected in prefixes, f"缺少前缀 {expected}"


def test_actuator_prefixes_derived_from_target_path():
    """-u http://host/portal/ 时应优先把 /portal 当后端根"""
    prefixes = actuator_prefixes("http://127.0.0.1:19152/portal/")
    assert prefixes[0] == "/portal"


def test_actuator_prefixes_no_duplicate():
    prefixes = actuator_prefixes("http://127.0.0.1:19152")
    assert len(prefixes) == len(set(prefixes))


def test_join_prefix_root():
    assert join_prefix("http://h", "", "/actuator/env") == "http://h/actuator/env"


def test_join_prefix_with_trailing_slash():
    assert join_prefix("http://h/", "/api/portal", "/actuator/env") == "http://h/api/portal/actuator/env"


# ============================================================
# I4：调试/测试端点
# ============================================================


class _Resp:
    def __init__(self, status=200, text="", ctype="application/json"):
        self.status_code = status
        self.text = text
        self.content = text.encode()
        self.headers = {"Content-Type": ctype}


class _Session:
    """按路径返回预置响应的假会话"""

    def __init__(self, mapping):
        self.mapping = mapping
        self.requested = []

    def get(self, url, **kwargs):
        self.requested.append(url)
        for suffix, resp in self.mapping.items():
            if url.endswith(suffix):
                return resp
        return _Resp(404, "")


DEBUG_BODY = (
    '{"app":"营收管理系统","endpoint":"/test/debug","activeProfiles":"druid,prod",'
    '"serverPort":"19258","osName":"Windows 8.1","javaVersion":"1.8.0_44",'
    '"javaHome":"D:\\\\jdk","userDir":"C:\\\\app"}'
)


def test_debug_endpoint_confirmed_on_env_fields():
    """N8-05 形态：/test/debug 返回运行环境字段 → CONFIRMED"""
    session = _Session({"/test/debug": _Resp(200, DEBUG_BODY)})
    result = DebugEndpointPlugin().verify("http://127.0.0.1:19158", session)
    assert result.status == STATUS_CONFIRMED
    assert "/test/debug" in result.url


def test_debug_evidence_has_no_field_values():
    """证据只列字段名，不得输出 javaHome/userDir 等真实值"""
    session = _Session({"/test/debug": _Resp(200, DEBUG_BODY)})
    result = DebugEndpointPlugin().verify("http://127.0.0.1:19158", session)
    for secret in ("Windows 8.1", "1.8.0_44", "D:\\\\jdk", "druid,prod"):
        assert secret not in result.evidence, f"证据泄露字段值：{secret}"


def test_debug_endpoint_safe_when_all_404():
    session = _Session({})
    result = DebugEndpointPlugin().verify("http://127.0.0.1:19158", session)
    assert result.status == STATUS_SAFE


def test_debug_endpoint_unknown_when_weak_fields_only():
    """只有 app/note 这类弱字段时不能判 CONFIRMED（避免正常业务 JSON 误报）"""
    session = _Session({"/debug": _Resp(200, '{"app":"x","note":"ok"}')})
    result = DebugEndpointPlugin().verify("http://127.0.0.1:19158", session)
    assert result.status == STATUS_SAFE


def test_debug_endpoint_safe_on_403():
    """403 = 明确拒绝，不是调试端点暴露"""
    session = _Session({p: _Resp(403, "forbidden") for p in ("/test/debug", "/debug", "/test")})
    result = DebugEndpointPlugin().verify("http://127.0.0.1:19158", session)
    assert result.status == STATUS_SAFE


# ============================================================
# I3：备份文件子目录扩展
# ============================================================


def test_backup_scan_probes_subdirectory_business_files():
    """N3/N7 形态：/backup/application.yml.bak、/legacy/backup/report_2021.csv 必须在候选里"""
    session = _Session({"/backup/application.yml.bak": _Resp(200, "# config\nspring:\n  datasource: x")})
    BackupScanPlugin().verify("http://127.0.0.1:19153", session)
    joined = "\n".join(session.requested)
    assert "/backup/application.yml.bak" in joined
    assert "/legacy/backup/report_2021.csv" in joined


def test_backup_scan_confirms_subdirectory_backup():
    """命中子目录备份 → CONFIRMED（旧实现只拼根目录，会漏成 SAFE）"""
    session = _Session({"/backup/application.yml.bak": _Resp(200, "# config\nspring:\n  datasource: x")})
    result = BackupScanPlugin().verify("http://127.0.0.1:19153", session)
    assert result.status == STATUS_CONFIRMED
    assert "application.yml.bak" in (result.extra or {}).get("paths", [""])[0] or any(
        "application.yml.bak" in p for p in (result.extra or {}).get("paths", [])
    )


def test_backup_scan_safe_when_nothing_found():
    session = _Session({})
    result = BackupScanPlugin().verify("http://127.0.0.1:19153", session)
    assert result.status == STATUS_SAFE


# ============================================================
# I6：上传按维度定级
# ============================================================


def test_upload_dimension_labels():
    """匿名 → high/原名；登录后 → medium/带「需登录」"""
    from plugins.ruoyi.file_upload import FileUploadPlugin

    plugin = FileUploadPlugin()
    anon_name, anon_sev = plugin._dimension_label("anonymous")
    auth_name, auth_sev = plugin._dimension_label("authenticated")
    assert anon_name == plugin.name
    assert anon_sev == plugin.severity == "high"
    assert auth_sev == "medium"
    assert "登录" in auth_name


# ============================================================
# I7：空列表不得判越权
# ============================================================


def test_json_has_items_helper():
    from plugins.ruoyi.cve_2025_70986_select_dept_tree import Cve202570986SelectDeptTreePlugin

    assert Cve202570986SelectDeptTreePlugin._json_has_items("[]") is False
    assert Cve202570986SelectDeptTreePlugin._json_has_items("{}") is False
    assert Cve202570986SelectDeptTreePlugin._json_has_items('[{"id":1,"name":"信息中心"}]') is True
    assert Cve202570986SelectDeptTreePlugin._json_has_items("not-json") is False


def test_empty_tree_returns_unknown():
    """N4/N6/N7/N8 误报根因：treeData=[] 曾被当作越权证据"""
    from plugins.ruoyi.cve_2025_70986_select_dept_tree import Cve202570986SelectDeptTreePlugin

    plugin = Cve202570986SelectDeptTreePlugin()
    bodies = {"treeData": "[]", "selectDeptTree": '{"msg":"No static resource"}'}
    result = plugin._empty_tree_unknown(bodies, "http://t/system/dept/treeData/0", "sales01", 200, [], None)
    assert result is not None
    assert result.status == STATUS_UNKNOWN
    assert "空列表" in result.evidence


def test_empty_tree_with_leak_is_not_downgraded():
    """真的泄露了部门记录时不能被空列表守卫吞掉（放行给后续判定）"""
    from plugins.ruoyi.cve_2025_70986_select_dept_tree import Cve202570986SelectDeptTreePlugin

    plugin = Cve202570986SelectDeptTreePlugin()
    bodies = {"treeData": "[]", "selectDeptTree": ""}
    leaked = [(1, "信息中心")]
    result = plugin._empty_tree_unknown(bodies, "http://t/", "sales01", 200, leaked, None)
    assert result is None


def test_non_empty_tree_is_not_downgraded():
    from plugins.ruoyi.cve_2025_70986_select_dept_tree import Cve202570986SelectDeptTreePlugin

    plugin = Cve202570986SelectDeptTreePlugin()
    bodies = {"treeData": '[{"id":1,"name":"信息中心"}]', "selectDeptTree": ""}
    result = plugin._empty_tree_unknown(bodies, "http://t/", "sales01", 200, [], None)
    assert result is None
