"""显式低权限账号解析（越权对照的唯一来源）。

设计约束：
- 不内置任何默认账号。账号只能来自 `--surface-account user:pass`（可多次）
  或 API 的 surface_account 字段。
- 未提供账号时，调用方必须把结果判为 UNKNOWN，不能判 SAFE。
- 凭据挂在每次扫描的 SessionManager 上（`session.surface_account`），
  不走进程级 settings，避免并发任务之间互相污染。
"""

import json
import os
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

Account = Tuple[str, str]


def parse_account(value: str) -> Optional[Account]:
    """解析 "user:pass"；格式不合法返回 None（不抛异常，避免单条脏配置中断扫描）。"""
    raw = str(value or "")
    user, sep, password = raw.partition(":")
    user = user.strip()
    if not sep or not user or not password:
        return None
    return user, password


def load_account_profile(path: str) -> Dict[str, Any]:
    """读取低权账号 profile JSON（v2.5 WP-4）。

    格式：
        {"accounts": ["user:pass", ...],            # 默认账号
         "targets": {"127.0.0.1:19101": ["u:p"]}}   # 按 URL/netloc/host 精确覆盖

    只读文件、不内置任何默认账号；文件不存在/格式非法抛 ValueError 由调用方提示。
    """
    file_path = str(path or "")
    if not file_path or not os.path.isfile(file_path):
        raise ValueError(f"profile 文件不存在: {path}")
    try:
        with open(file_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except json.JSONDecodeError as e:
        raise ValueError(f"profile JSON 解析失败: {path}: {e}") from e
    if not isinstance(data, dict):
        raise ValueError(f"profile 顶层必须是对象: {path}")
    return data


def _target_keys(target: str) -> List[str]:
    """生成 target 的匹配键（完整 URL → netloc → host，从精确到宽泛）。"""
    raw = str(target or "").strip()
    if not raw:
        return []
    parsed = urlsplit(raw if "://" in raw else "http://" + raw)
    keys: List[str] = [raw.rstrip("/").lower()]
    netloc = parsed.netloc.lower()
    host = (parsed.hostname or "").lower()
    if netloc and netloc not in keys:
        keys.append(netloc)
    if host and host not in keys:
        keys.append(host)
    return keys


def _as_account_list(value: Any) -> List[str]:
    if isinstance(value, str):
        return [value] if value.strip() else []
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value if str(item or "").strip()]
    return []


def accounts_for_target(profile: Dict[str, Any], target: str) -> List[str]:
    """按 URL > netloc > host > 默认 accounts 的顺序取低权账号列表。"""
    targets = profile.get("targets") or {}
    if isinstance(targets, dict):
        lowered = {str(k).strip().rstrip("/").lower(): v for k, v in targets.items()}
        for key in _target_keys(target):
            if key in lowered:
                accounts = _as_account_list(lowered[key])
                if accounts:
                    return accounts
    return _as_account_list(profile.get("accounts"))


def resolve_surface_accounts(
    explicit: Optional[Sequence[str]],
    profile_path: str,
    target: str,
) -> Optional[List[str]]:
    """解析低权账号：显式 --surface-account 优先；否则读 profile（默认不启用）。"""
    if explicit:
        return [str(item) for item in explicit]
    if not profile_path:
        return None
    profile = load_account_profile(profile_path)
    accounts = accounts_for_target(profile, target)
    return accounts or None


def resolve_surface_account(session: Any) -> Optional[Account]:
    """从当前扫描会话读取显式低权账号；没有则返回 None。

    只认 SessionManager 上的 surface_account，不读 settings/env——
    默认值一旦存在，就会在真实客户环境里变成一个静默生效的假账号。
    """
    raw = getattr(session, "surface_account", None)
    if isinstance(raw, (tuple, list)) and len(raw) == 2:
        user, password = str(raw[0] or ""), str(raw[1] or "")
        if user and password:
            return user, password
    return None
