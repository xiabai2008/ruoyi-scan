# v2.1 #114：批量重建历史报告的命令行入口测试
# 只测「哪些任务算失效」的判定与预览格式；真实写盘由 --apply 控制，不在单测里跑。
import importlib.util
import os
import sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

_SCRIPT = os.path.join(PROJECT_ROOT, "scripts", "rebuild_reports.py")
_spec = importlib.util.spec_from_file_location("rebuild_reports", _SCRIPT)
assert _spec and _spec.loader
rebuild_reports = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rebuild_reports)

TASKS = [
    {"task_id": "aaaa1111", "target": "http://a/", "mode": "u", "result_count": 32, "confirmed_count": 1},
    {"task_id": "bbbb2222", "target": "http://b/", "mode": "u", "result_count": 10, "confirmed_count": 0},
    {"task_id": "cccc3333", "target": "http://c/", "mode": "u", "result_count": 0, "confirmed_count": 0},
]
META = {
    "aaaa1111": {"formats": []},  # 报告失效 → 待重建
    "bbbb2222": {"formats": ["html", "json"]},  # 报告可归属 → 跳过
    "cccc3333": {"formats": []},  # 没有结果明细 → 无法重建，跳过
}


def test_collect_stale_only_missing_reports_with_results(monkeypatch):
    def fake_get(api, path, headers):
        if path == "/api/scan":
            return TASKS
        task_id = path.rsplit("/", 1)[-1]
        return META[task_id]

    monkeypatch.setattr(rebuild_reports, "_get", fake_get)
    stale = rebuild_reports.collect_stale("http://127.0.0.1:8123", {})
    assert [t["task_id"] for t in stale] == ["aaaa1111"]


def test_collect_stale_empty_when_all_reports_ok(monkeypatch):
    monkeypatch.setattr(
        rebuild_reports, "_get", lambda api, path, headers: TASKS if path == "/api/scan" else {"formats": ["html"]}
    )
    assert rebuild_reports.collect_stale("http://127.0.0.1:8123", {}) == []


def test_describe_is_human_readable():
    text = rebuild_reports.describe(TASKS[0])
    assert "aaaa1111" in text
    assert "http://a/" in text
    assert "32" in text


def test_apply_refuses_non_loopback_engine():
    old = sys.argv
    sys.argv = ["rebuild_reports.py", "--api", "http://10.0.0.5:8123", "--apply"]
    try:
        assert rebuild_reports.main() == 2
    finally:
        sys.argv = old


if __name__ == "__main__":
    import pytest

    raise SystemExit(pytest.main([__file__, "-q"]))
