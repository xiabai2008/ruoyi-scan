"""v2.5 WP-4：认证来源优先级、SessionHealth 接线与低权账号 profile 测试。"""

from __future__ import annotations

import json

from cli.runner import _build_scan_request
from core.lowpriv import accounts_for_target, load_account_profile, resolve_surface_accounts
from lib.auth_inject import AUTH_SOURCE_PRIORITY, merge_auth_configs
from main import build_parser


def test_auth_source_priority_constant():
    assert AUTH_SOURCE_PRIORITY == ("auth", "auth_file", "auth_login")


def test_merge_auth_configs_high_priority_wins_on_conflict():
    high = {"cookies": {"JSESSIONID": "explicit"}, "headers": {"Authorization": "Bearer explicit"}, "type": "bearer"}
    low = {
        "cookies": {"JSESSIONID": "file", "OTHER": "x"},
        "headers": {"Authorization": "Bearer file", "X-Extra": "1"},
        "type": "cookie",
    }
    merged = merge_auth_configs(high, low)
    assert merged["cookies"]["JSESSIONID"] == "explicit"
    assert merged["cookies"]["OTHER"] == "x"
    assert merged["headers"]["Authorization"] == "Bearer explicit"
    assert merged["headers"]["X-Extra"] == "1"
    assert merged["type"] == "bearer"
    # 入参不被修改
    assert high["cookies"] == {"JSESSIONID": "explicit"}
    assert low["cookies"]["JSESSIONID"] == "file"


def test_explicit_auth_skips_auto_login(monkeypatch):
    import lib.auth_inject as auth_inject

    def fail_login(*args, **kwargs):
        raise AssertionError("显式 --auth 已提供凭据时不应执行 --auth-login")

    monkeypatch.setattr(auth_inject, "auto_login", fail_login)
    args = build_parser().parse_args(
        [
            "-u",
            "http://target.test/",
            "--auth",
            "cookie=JSESSIONID=explicit",
            "--auth-login",
            "admin:admin123",
        ]
    )
    req = _build_scan_request("u", "http://target.test/", args)
    assert req.auth is not None
    assert req.auth["cookies"]["JSESSIONID"] == "explicit"
    assert req.auth_login == ""  # 未真正使用口令登录，不保留可重登凭据
    assert req.auth_status == "ok"


def test_auth_file_beats_login_and_skips_auto_login(monkeypatch, tmp_path):
    import lib.auth_inject as auth_inject

    monkeypatch.setattr(auth_inject, "auto_login", lambda *a, **k: (_ for _ in ()).throw(AssertionError("should skip")))
    auth_file = tmp_path / "auth.txt"
    auth_file.write_text("type: cookie\nJSESSIONID: from-file\n", encoding="utf-8")
    args = build_parser().parse_args(
        ["-u", "http://target.test/", "--auth-file", str(auth_file), "--auth-login", "admin:admin123"]
    )
    req = _build_scan_request("u", "http://target.test/", args)
    assert req.auth is not None
    assert req.auth["cookies"]["JSESSIONID"] == "from-file"
    assert req.auth_login == ""
    assert req.auth_status == "ok"


def test_login_only_records_relogin_credential(monkeypatch):
    import lib.auth_inject as auth_inject

    monkeypatch.setattr(
        auth_inject,
        "auto_login",
        lambda target, user, password, **k: {
            "cookies": {},
            "headers": {"Authorization": "Bearer jwt"},
            "type": "bearer",
        },
    )
    args = build_parser().parse_args(["-u", "http://target.test/", "--auth-login", "admin:admin123"])
    req = _build_scan_request("u", "http://target.test/", args)
    assert req.auth is not None
    assert req.auth["headers"]["Authorization"] == "Bearer jwt"
    assert req.auth_login == "admin:admin123"
    assert req.auth_status == "ok"


def test_auth_login_failure_status(monkeypatch):
    import lib.auth_inject as auth_inject

    monkeypatch.setattr(auth_inject, "auto_login", lambda *a, **k: {"cookies": {}, "headers": {}, "type": None})
    args = build_parser().parse_args(["-u", "http://target.test/", "--auth-login", "admin:wrong"])
    req = _build_scan_request("u", "http://target.test/", args)
    assert req.auth is None
    assert req.auth_status == "failed"


def test_surface_account_profile_resolution(tmp_path):
    profile = {
        "accounts": ["default:pass"],
        "targets": {"127.0.0.1:19101": ["site:pass"], "target.test": ["host:pass"]},
    }
    path = tmp_path / "surface.json"
    path.write_text(json.dumps(profile), encoding="utf-8")
    loaded = load_account_profile(str(path))
    assert accounts_for_target(loaded, "http://127.0.0.1:19101/") == ["site:pass"]
    assert accounts_for_target(loaded, "http://target.test:8080/") == ["host:pass"]
    assert accounts_for_target(loaded, "http://other.test/") == ["default:pass"]
    # 显式 --surface-account 优先，不读 profile
    assert resolve_surface_accounts(["explicit:pass"], str(path), "http://127.0.0.1:19101/") == ["explicit:pass"]
    assert resolve_surface_accounts(None, str(path), "http://other.test/") == ["default:pass"]
    assert resolve_surface_accounts(None, "", "http://other.test/") is None


def test_surface_profile_sets_request_accounts(tmp_path):
    path = tmp_path / "surface.json"
    path.write_text(json.dumps({"targets": {"target.test": ["low:pass"]}}), encoding="utf-8")
    args = build_parser().parse_args(["-u", "http://target.test/", "--surface-profile", str(path)])
    req = _build_scan_request("u", "http://target.test/", args)
    assert req.surface_account == ["low:pass"]
    assert args.surface_account == ["low:pass"]
