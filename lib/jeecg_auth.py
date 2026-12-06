# -*- coding: utf-8 -*-
"""JeecgBoot 低权登录辅助（扫描器插件共用，不单独注册为插件）。"""

from __future__ import annotations

import json
from typing import Tuple

from core.http import join_url

PREFIXES = ("/jeecg-boot", "")


def login_token(session, target: str, username: str, password: str) -> Tuple[str, str]:
    """POST /sys/login 获取 X-Access-Token。

    Returns:
        (token, login_url)；失败返回 ("", "")。
    """
    payload = json.dumps(
        {"username": username, "password": password, "code": "", "checkKey": ""},
        ensure_ascii=False,
    )
    for prefix in PREFIXES:
        url = join_url(target, f"{prefix}/sys/login")
        try:
            resp = session.post(url, data=payload, headers={"Content-Type": "application/json"})
        except Exception:
            continue
        try:
            body = json.loads(getattr(resp, "text", "") or "")
        except (ValueError, TypeError):
            continue
        if not isinstance(body, dict):
            continue
        token = body.get("token")
        if not token and isinstance(body.get("result"), dict):
            token = body["result"].get("token")
        if isinstance(token, str) and token.strip():
            return token.strip(), url
    return "", ""
