"""CVE-2025-14856 缓存 SSTI 插件契约。"""

from plugins.ruoyi.cve_2025_14856_cache_ssti import Cve202514856CacheSstiPlugin


def test_cve_2025_14856_cache_ssti_metadata():
    inst = Cve202514856CacheSstiPlugin()
    assert inst.cve == "CVE-2025-14856"
    assert inst.severity == "low"
    assert inst.affected_versions == "<=4.8.2"
    assert inst.vuln_type == "ssti"
    assert "未验证到远程命令执行" in inst.description or "未验证" in inst.description
