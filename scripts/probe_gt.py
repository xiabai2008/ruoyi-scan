#!/usr/bin/env python
"""v2.1 A2：GT 独立探针（靶场 + 期望表模板）。

为什么不能拿扫描器输出当 GT
===========================
GT 是裁判。用被测工具的结论当裁判，等于自证——v1.7 的三态实验能说明问题，靠的
正是 GT 来自**独立探测**：只看真实响应，不看插件的 status。

本脚本对每个站点做两类探测，并把原始观测写成
`data/verdict_experiment/gt/<site>.json`（与 `artifacts/blind_v2/gt/*.json` 同构，
`scripts/verdict_experiment.py --build-gt` 直接消费）：

1. **路径存在性**：`.git/HEAD`、`.env`、`/druid/index.html`、`/actuator/env`、
   swagger、备份文件等。判据是「响应体是否真的是那个资源」，不是「状态码是不是 200」
   ——SPA 兜底会把任何路径都回 200（实测 R1 的 /captchaImage 也回 index.html）。
2. **默认口令**：用默认账号真的登录一次（验证码走 OCR）。登录成功 → 该站存在默认
   口令；被拒 → 不存在；拿不到验证码/连不上 → `auth_wall=true`，交给 gt_verdict
   判成「不可判定」，绝不写成「不存在」。

用法
====
    python scripts/probe_gt.py --dry-run                 # 只打印将探测的站点
    python scripts/probe_gt.py                           # 探测并写 data/verdict_experiment/gt/
    python scripts/probe_gt.py --sites R1,R2 --timeout 8

站点清单默认取盲测靶场 v4 的 R 系列（与 artifacts/blind_20261031/probe/sites.py 一致）。
跑之前必须先把靶场起来；站点不可达时脚本报错退出，不产出「全是 absent」的假 GT。
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

OUT_DIR = REPO / "data" / "verdict_experiment" / "gt"

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

# 盲测靶场 v4：site → (入口端口, API 前缀, 默认口令, 变体说明)
SITES: Dict[str, Dict[str, Any]] = {
    "R1": {"port": 19101, "api": "", "pass": "admin123", "variant": "single 4.5.1"},
    "R2": {"port": 19102, "api": "", "pass": "admin123", "variant": "single"},
    "R3": {"port": 19103, "api": "", "pass": "admin123", "variant": "single"},
    "R4": {"port": 19104, "api": "", "pass": "admin123", "variant": "single"},
    "R5": {"port": 19105, "api": "", "pass": "admin123", "variant": "single"},
    "R6": {"port": 19106, "api": "/prod-api", "pass": "admin123", "variant": "vue"},
    "R7": {"port": 19107, "api": "/prod-api", "pass": "admin123", "variant": "vue"},
    "R9": {"port": 19109, "api": "/prod-api", "pass": "admin123", "variant": "plus"},
    "R10": {"port": 19110, "api": "/jeecg-boot", "pass": "123456", "variant": "jeecg"},
    "R11": {"port": 19111, "api": "", "pass": None, "variant": "custom"},
}

# (GT 项 id, 路径, 判定用特征)：特征出现在响应体里才算「真的存在」，
# 避免 SPA 兜底 / 通用错误页被误判成泄露。
PATH_PROBES = [
    ("g_leh", "/.git/HEAD", r"^ref:\s+refs/"),
    ("g_lev", "/.env", r"(?i)(APP_|DB_|SECRET|PASSWORD)\s*="),
    ("g_druid", "/druid/index.html", r"(?i)druid"),
    ("g_actuator", "/actuator/env", r'"propertySources"|activeProfiles'),
    ("g_swagger", "/v3/api-docs", r'"openapi"|"swagger"'),
    ("g_swagger", "/swagger-ui/index.html", r"(?i)swagger"),
    # knife4j 的 /doc.html 属于「接口文档暴露」，用 j_doc 这个已有映射（→ Swagger 类插件）。
    # 曾误用 g_docs_sql（那是 docs.sql 备份文件泄露的 id），会把文档暴露记成备份泄露。
    ("j_doc", "/doc.html", r"(?i)knife4j|swagger"),
    ("g_lbak", "/backup.zip", r"PK\x03\x04"),
]

SPA_MARKERS = ('<div id="app"', "<div id=app", "window.g = ", "__webpack", "vite")


def _looks_like_spa(text: str) -> bool:
    head = text[:4000]
    return any(m in head for m in SPA_MARKERS)


def _probe_path_any(session, base: str, prefixes: List[str], path: str, pattern: str) -> Dict[str, Any]:
    """同一路径按多个前缀各试一次，任一处命中即「存在」。

    踩过的坑：vue 变体（R6/R7/R9）的 API 在 `/prod-api` 下，但 `.git/HEAD`、`.env`、
    `/backup.zip` 这些泄露在**站点根**。只按 API 前缀探测会把真实存在的 `.git`
    记成「不存在」，于是扫描器正确的 CONFIRMED 被算成误报——GT 错、结论跟着错。
    """
    attempts: List[Dict[str, Any]] = []
    for prefix in prefixes:
        item = _probe_path(session, base, prefix, path, pattern)
        item["id"] = ""
        item["probed"] = prefix + path
        attempts.append(item)
        if item.get("exists"):
            attempts[-1]["also_tried"] = [a["probed"] for a in attempts[:-1]]
            return attempts[-1]
    chosen = attempts[0] if attempts else {"status": 0, "exists": False}
    chosen["also_tried"] = [a["probed"] for a in attempts[1:]]
    return chosen


def _probe_path(session, base: str, prefix: str, path: str, pattern: str) -> Dict[str, Any]:
    url = base + prefix + path
    item: Dict[str, Any] = {"id": "", "path": path, "status": 0, "len": 0, "exists": False}
    try:
        resp = session.get(url, timeout=10, allow_redirects=False, verify=False)
    except Exception as exc:  # noqa: BLE001 - 探测失败本身就是要记录的观测
        item["error"] = str(exc)[:120]
        item["exists"] = False
        item["auth_wall"] = True  # 连不上 ≠ 不存在
        return item
    body = resp.text or ""
    item["status"] = resp.status_code
    item["len"] = len(resp.content or b"")
    item["ctype"] = (resp.headers.get("Content-Type") or "")[:48]
    matched = False
    if re.search(pattern, body if not pattern.startswith("PK") else body):
        matched = True
    if pattern.startswith("PK"):
        matched = (resp.content or b"")[:4] == b"PK\x03\x04"
    # 200 但正文是 SPA 外壳 → 该路径实际不存在（前端路由兜底）
    if resp.status_code == 200 and not matched and _looks_like_spa(body):
        item["spa_fallback"] = True
        item["exists"] = False
        return item
    item["exists"] = bool(matched and resp.status_code in (200, 301, 302, 403))
    return item


def _try_default_login(session, base: str, prefix: str, password: str, attempts: int = 6) -> Dict[str, Any]:
    """真登录一次。成功 / 被拒 / 测不了三种结果必须区分开。

    验证码 OCR 会失败（实测同一站点两次运行结果不同）。把「验证码错误」写成
    「不存在默认口令」是**错误事实**——那不是站点安全，是我们没测成。所以：
      - 命中「验证码错误 / 已失效」→ 重试
      - 命中「密码错误 / 用户名不存在」→ 明确的 exists=False
      - 重试耗尽 → auth_wall=True，交给 gt_verdict 判「不可判定」
    """
    result: Dict[str, Any] = {"id": "g_defaultpw", "path": prefix + "/login", "status": 0, "exists": False}
    captcha_failures = 0
    last_note = ""
    try:
        from core.captcha_solver import CaptchaSolver

        for _ in range(attempts):
            solver = CaptchaSolver(base + prefix, session)
            has, code = solver.solve()
            if not has:
                captcha_failures += 1
                last_note = "拿不到验证码"
                continue
            payload = {
                "username": "admin",
                "password": password,
                "rememberMe": "false",
                "validateCode": code or "",
            }
            resp = session.post(base + prefix + "/login", data=payload, timeout=15, allow_redirects=False, verify=False)
            body = resp.text or ""
            result["status"] = resp.status_code
            if "验证码" in body:
                captcha_failures += 1
                last_note = body[:100].replace("\n", " ")
                continue
            if "操作成功" in body or '"code":200' in body or resp.status_code in (301, 302):
                result["exists"] = True
                result["attempts"] = attempts
                return result
            # 到这里是「验证码对了但账号密码被拒」——这才是明确的「不存在默认口令」
            result["exists"] = False
            result["note"] = body[:120].replace("\n", " ")
            return result

        result.pop("exists", None)  # 测不了 ≠ 不存在
        result["auth_wall"] = True
        result["note"] = "验证码连续失败 %d 次：%s" % (captcha_failures, last_note)
        return result
    except Exception as exc:  # noqa: BLE001
        result.pop("exists", None)
        result["auth_wall"] = True
        result["note"] = "登录探测异常：%s" % str(exc)[:100]
        return result


def probe_site(site: str, cfg: Dict[str, Any], timeout: int = 10) -> Dict[str, Any]:
    import requests

    requests.packages.urllib3.disable_warnings()  # type: ignore[attr-defined]
    base = "http://127.0.0.1:%d" % cfg["port"]
    session = requests.Session()
    session.verify = False
    items: List[Dict[str, Any]] = []

    root = session.get(base + cfg["api"] + "/", timeout=timeout, verify=False)
    if root.status_code >= 500:
        raise SystemExit("[ERROR] %s 返回 %d：靶场后端没起来，先跑 03_start.bat" % (site, root.status_code))

    for gid, path, pattern in PATH_PROBES:
        prefixes = [cfg["api"], ""] if cfg.get("api") else [""]
        item = _probe_path_any(session, base, prefixes, path, pattern)
        item["id"] = gid
        items.append(item)

    if cfg.get("pass"):
        items.append(_try_default_login(session, base, cfg["api"], cfg["pass"]))

    return {
        "schema": "ruoyi-scan-verdict-gt-probe",
        "tag": site,
        "url": base + cfg["api"],
        "variant": cfg.get("variant", ""),
        "probe_version": "v2.1",
        "items": items,
    }


def main(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description="v2.1 GT 独立探针")
    parser.add_argument("--sites", default="", help="逗号分隔的站点（默认全部 R 系列）")
    parser.add_argument("--out", default=str(OUT_DIR), help="输出目录（默认 data/verdict_experiment/gt）")
    parser.add_argument("--timeout", type=int, default=10, help="单请求超时秒数")
    parser.add_argument("--dry-run", action="store_true", help="只打印计划")
    args = parser.parse_args(argv)

    wanted = [s.strip() for s in args.sites.split(",") if s.strip()] or list(SITES)
    unknown = [s for s in wanted if s not in SITES]
    if unknown:
        print("[ERROR] 未知站点：%s" % unknown, file=sys.stderr)
        return 1

    out = Path(args.out)
    failures = 0
    for site in wanted:
        if args.dry_run:
            print("[dry-run] %s → %s" % (site, (out / ("%s.json" % site)).as_posix()))
            continue
        try:
            record = probe_site(site, SITES[site], timeout=args.timeout)
        except SystemExit as exc:
            print(str(exc), file=sys.stderr)
            failures += 1
            continue
        except Exception as exc:  # noqa: BLE001
            print("[ERROR] %s 探测失败：%s" % (site, str(exc)[:160]), file=sys.stderr)
            failures += 1
            continue
        out.mkdir(parents=True, exist_ok=True)
        with open(out / ("%s.json" % site), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(record, ensure_ascii=False, indent=2) + "\n")
        found = [i["id"] for i in record["items"] if i.get("exists")]
        print("[OK] %s → %d 项探测，命中 %s" % (site, len(record["items"]), found or "无"))

    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
