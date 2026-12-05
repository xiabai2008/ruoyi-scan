# v2.1 A1/A2：数据集构建脚本的边界测试
#
# 这里锁的都是实测踩过的坑：
#   - 白名单漏字段 → 指标静默变化（由 verdict_experiment 的 validate_reports 兜底，这里锁裁剪）
#   - `--ci` 让「有确认漏洞」变成 rc≠0 → 7 份报告被当成扫描失败丢弃
#   - Windows 默认 CRLF 写盘 → 入库文件每次重建都产生换行噪声

import json
from pathlib import Path

from scripts.build_verdict_dataset import _scan_one, slim_report


def test_slim_report_keeps_only_evaluated_fields():
    raw = {
        "target": "http://127.0.0.1:19101/",
        "scan_time": "2026-12-05 10:00:00",
        "mode": "综合扫描",
        "results": [
            {
                "name": "后台默认口令（admin/admin123）",
                "status": "CONFIRMED",
                "kind": "vuln",
                "severity": "high",
                "url": "http://127.0.0.1:19101/login",
                "evidence": "admin/admin123 登录成功",
                "extra": {"sources": ["default_pw"]},
                "unknown_reason": "",
                # 以下字段体积大且与三态评估无关，必须被裁掉
                "fix_detail": "x" * 5000,
                "reproduce": "y" * 5000,
                "compliance": {"owasp": "A07"},
            }
        ],
    }
    slim = slim_report(raw, "R1")
    row = slim["results"][0]
    assert set(row) <= {
        "kind",
        "name",
        "severity",
        "status",
        "url",
        "evidence",
        "extra",
        "unknown_reason",
    }
    assert "fix_detail" not in row and "reproduce" not in row
    # target 归一为站点占位，避免把真实主机写进入库数据集
    assert slim["target"] == "http://R1/"


def test_slim_report_survives_missing_optional_fields():
    """旧报告没有 unknown_reason / extra 时不能抛 KeyError。"""
    slim = slim_report({"results": [{"name": "X", "status": "SAFE"}]}, "R2")
    assert slim["results"][0] == {"name": "X", "status": "SAFE"}


def test_scan_command_has_no_ci_flag(tmp_path: Path):
    """`--ci` 会在「确认漏洞超阈值」时返回非 0，被 rescan 误判成扫描失败。

    实测后果：R1-R7 有确认漏洞 → rc≠0 → 7 份报告被丢弃，只剩 0 漏洞的 R9-R11。
    """
    captured = {}

    def fake_call(cmd, cwd=None):
        captured["cmd"] = cmd
        return 0

    import scripts.build_verdict_dataset as mod

    original = mod.subprocess.call
    mod.subprocess.call = fake_call
    try:
        _scan_one("R1", "http://127.0.0.1:19101/", tmp_path)
    finally:
        mod.subprocess.call = original

    assert "--ci" not in captured["cmd"]
    assert "--no-pause" in captured["cmd"]
    assert "json" in captured["cmd"]


def test_dataset_json_written_as_lf(tmp_path: Path):
    """入库文件必须 LF：否则 Windows 重建一次就整篇 diff。"""
    from scripts.build_verdict_dataset import _write_json

    target = tmp_path / "x" / "report.json"
    _write_json(target, {"a": 1, "b": "中文"})
    raw = target.read_bytes()
    assert b"\r\n" not in raw
    assert json.loads(raw.decode("utf-8"))["b"] == "中文"
