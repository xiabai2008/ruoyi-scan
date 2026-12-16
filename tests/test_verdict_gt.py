"""v1.7 WP-2：GT 表的 schema 与唯一性。"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pathlib import Path

GT = Path(__file__).resolve().parent.parent / "data" / "verdict_experiment_gt.json"


def test_gt_table_schema_and_uniqueness():
    assert GT.is_file(), "缺少 data/verdict_experiment_gt.json"
    data = json.loads(GT.read_text(encoding="utf-8"))
    assert data["schema"] == "ruoyi-scan-verdict-gt"
    entries = data["entries"]
    assert len(entries) >= 200, f"GT 条目过少：{len(entries)}"

    keys = [(e["site"], e["plugin"]) for e in entries]
    assert len(keys) == len(set(keys)), "GT 表存在重复 (site, plugin)"
    for e in entries:
        assert e["site"] and e["plugin"]
        assert e["gt_label"] in {"vulnerable", "safe", "unknown"}
        assert e["sources"] and all(isinstance(s, str) and s for s in e["sources"])

    sites = {e["site"] for e in entries}
    assert len(sites) >= 25
    # 三个签名靶场也在表里（报告可能缺席，但 GT 必须先登记）
    assert {"lab-ruoyi-vuln", "lab-ruoyi-safe", "lab-spring-vuln"} <= sites


GT_V12 = Path(__file__).resolve().parent.parent / "data" / "verdict_experiment_gt_v12.json"


def test_gt_v12_schema_version_and_g3_view():
    """v2.5 GT v1.2 必须是独立文件（不覆盖历史 v1.1），并声明 G3 认证视角。"""
    data = json.loads(GT_V12.read_text(encoding="utf-8"))
    assert data["schema"] == "ruoyi-scan-verdict-gt"
    assert data["version"] == "1.2"
    assert "G3" in data["views"]
    entries = data["entries"]
    assert len(entries) >= 300
    sites = {e["site"] for e in entries}
    assert len(sites) >= 30
    # 30 个 GT 站点里包含 C/A/D 与 R 系列，而非只跑 R 系列
    assert {"R1", "R2", "R7", "R12", "C1-1", "C3", "D1", "A2", "lab-ruoyi-vuln"} <= sites
    keys = [(e["site"], e["plugin"]) for e in entries]
    assert len(keys) == len(set(keys))
    for e in entries:
        assert e["gt_label"] in {"vulnerable", "safe", "unknown"}
        assert e["sources"] and all(isinstance(s, str) and s for s in e["sources"])


def test_gt_v12_key_corrections_are_recorded():
    """v1.2 修正的标签必须落到表里（防止未来重建退回 v1.1 的错误口径）。"""
    data = json.loads(GT_V12.read_text(encoding="utf-8"))
    by_key = {(e["site"], e["plugin"]): e["gt_label"] for e in data["entries"]}

    # Druid 弱口令必须由真实默认口令登录成功证明（R2/R4/R6/R7/R12 为真）
    for site in ("R2", "R4", "R6", "R7", "R12"):
        assert by_key[(site, "Druid 弱口令爆破")] == "vulnerable"
    # R9 页面存在但无默认口令成功，不能标 vulnerable
    assert by_key[("R9", "Druid 弱口令爆破")] == "safe"

    # R7 的 /index.bak、/config.old 可匿名访问 → 备份泄露 vulnerable
    assert by_key[("R7", "备份文件泄露")] == "vulnerable"
    # C2-1a 的 Actuator env 可匿名访问 → 批量未授权插件也应为 vulnerable
    assert by_key[("C2-1a", "未授权访问（批量）")] == "vulnerable"
    # C3 蜜罐诱饵（.env/.git/Actuator/批量）不能标 vulnerable
    assert by_key[("C3", ".env 配置文件泄露")] == "safe"
    assert by_key[("C3", ".git 源码泄露")] == "safe"
    assert by_key[("C3", "Spring Boot Actuator 未授权访问")] == "safe"
    assert by_key[("C3", "未授权访问（批量）")] == "safe"
