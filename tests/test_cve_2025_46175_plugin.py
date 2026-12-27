"""晋升演练：CVE-2025-46175 插件契约（仅在晋升副本中存在）。"""

from plugins.ruoyi.cve_2025_46175_authrole_scope import Cve202546175AuthRoleScopePlugin


def test_cve_2025_46175_metadata():
    inst = Cve202546175AuthRoleScopePlugin()
    assert inst.cve == "CVE-2025-46175"
    assert inst.severity == "high"
    assert inst.affected_versions == "<=4.8.0"
