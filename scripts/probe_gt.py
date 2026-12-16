r"""GT v1.2 的独立 ground truth 探测（v2.5 WP-4）。

纪律
====
本脚本只读取 HTTP 原始响应来给 GT 标签，**不读扫描器插件结论**。
失败/登录墙/SPA 兜底/路径回显等「测不了」必须如实归为不可判定，绝不写成「不存在」。
登录类探针仅复用仓库的验证码求解/登录链获取会话，标签由原始响应（success / 口令错误）
直接判定。

v1.2 相比 v1.1 的探测增强
=========================
- 覆盖 27 个探测站点（R1–R7/R9–R12 + C1/C2/C3/C4/D1/A2）；
- 路径探测按 API 前缀 + 站点根双探；302→登录页 / 401/403 / code:401 JSON 标记为 auth_wall；
- 备份探测补充 `/index.bak`、`/config.old`（R7 真实残留备份的路径）；
- 新增 Druid 默认口令探针（先匿名、再用目标凭据登录后各试一次；只认原始响应 success）；
- C3 蜜罐站点：诱饵内容命中一律记 decoy（GT 标 safe，而不是把诱饵当漏洞）；
- Spring Cloud Config 通配响应（JSON `name/profiles/propertySources` 或配置 YAML）不算文件存在，
  避免把 `/{app}/{profile}` 的配置读取误标成 actuator/备份文件。

用法：
    python scripts/probe_gt.py                  # 探全部 27 站
    python scripts/probe_gt.py R1 R7            # 只探指定站
    python scripts/probe_gt.py --out <DIR>      # 指定输出目录

输出：
    data/verdict_experiment/gt_v12/<tag>.json
"""

from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
GT_DIR = REPO / "data" / "verdict_experiment" / "gt_v12"
GT_DIR.mkdir(parents=True, exist_ok=True)

# api: 前端 API 前缀（用于 /prod-api、/jeecg-boot 等分离部署的双前缀探测）
SITES = {
    "R1": {"url": "http://127.0.0.1:19101", "kind": "single", "pass": "admin123", "api": ""},
    "R2": {"url": "http://127.0.0.1:19102", "kind": "single", "pass": "admin123", "api": ""},
    "R3": {"url": "http://127.0.0.1:19103", "kind": "single", "pass": "admin123", "api": ""},
    "R4": {"url": "http://127.0.0.1:19104", "kind": "single", "pass": "admin123", "api": ""},
    "R5": {"url": "http://127.0.0.1:19105", "kind": "single", "pass": "admin123", "api": ""},
    "R6": {"url": "http://127.0.0.1:19106", "kind": "vue", "pass": "admin123", "api": "/prod-api"},
    "R7": {"url": "http://127.0.0.1:19107", "kind": "vue", "pass": "admin123", "api": "/prod-api"},
    "R9": {"url": "http://127.0.0.1:19109", "kind": "plus", "pass": "admin123", "api": "/prod-api"},
    "R10": {"url": "http://127.0.0.1:19110", "kind": "jeecg", "pass": "123456", "api": "/jeecg-boot"},
    "R11": {"url": "http://127.0.0.1:19111", "kind": "negative", "pass": None, "api": ""},
    "R12": {"url": "http://127.0.0.1:19112", "kind": "waf", "pass": "admin123", "api": ""},
    "C1-1": {"url": "http://127.0.0.1:19301", "kind": "spring", "pass": None, "api": ""},
    "C1-2": {"url": "http://127.0.0.1:19302", "kind": "spring", "pass": None, "api": ""},
    "C1-3": {"url": "http://127.0.0.1:19303", "kind": "spring", "pass": None, "api": ""},
    "C1-4": {"url": "http://127.0.0.1:19304", "kind": "spring", "pass": None, "api": ""},
    "C2-1a": {"url": "http://127.0.0.1:19311", "kind": "spring", "pass": None, "api": ""},
    "C2-1b": {"url": "http://127.0.0.1:19312", "kind": "spring", "pass": None, "api": ""},
    "C2-2": {"url": "http://127.0.0.1:19313", "kind": "spring", "pass": None, "api": ""},
    "C2-3": {"url": "http://127.0.0.1:19314", "kind": "spring", "pass": None, "api": ""},
    "C3": {"url": "http://127.0.0.1:19331", "kind": "honeypot", "pass": None, "api": ""},
    "D1": {"url": "http://127.0.0.1:19321", "kind": "custom", "pass": "admin123", "api": ""},
    "A2": {"url": "http://127.0.0.1:19341", "kind": "mfa", "pass": "admin123", "api": ""},
    "C4-2": {"url": "http://127.0.0.1:19000", "kind": "minio", "pass": None, "api": ""},
    "C4-3": {"url": "http://127.0.0.1:19080", "kind": "rocketmq", "pass": None, "api": ""},
    "C4-4": {"url": "http://127.0.0.1:19081", "kind": "ssti", "pass": None, "api": ""},
    "C4-5": {"url": "http://127.0.0.1:19082", "kind": "ssti", "pass": None, "api": ""},
    "C4-6": {"url": "http://127.0.0.1:19083", "kind": "ssti", "pass": None, "api": ""},
}

UA = {"User-Agent": "gt-probe/2.0"}


def req(sess: requests.Session, url: str, **kw) -> dict:
    """发一个请求，返回可比较的结构。不跟随重定向（302 本身是信息）。"""
    kw.setdefault("timeout", 15)
    kw.setdefault("allow_redirects", False)
    kw.setdefault("headers", UA)
    t0 = time.perf_counter()
    try:
        r = sess.get(url, **kw) if kw.pop("_method", "GET") == "GET" else sess.post(url, **kw)
        raw = r.content or b""
        return {
            "url": url,
            "status": r.status_code,
            "len": len(raw),
            "text": raw.decode("utf-8", errors="replace"),
            "elapsed": round(time.perf_counter() - t0, 3),
            "location": r.headers.get("Location", ""),
            "ctype": r.headers.get("Content-Type", ""),
        }
    except Exception as e:
        return {
            "url": url,
            "status": 0,
            "len": 0,
            "text": "",
            "elapsed": 0.0,
            "location": "",
            "ctype": "",
            "error": str(e),
        }


def post(sess: requests.Session, url: str, **kw) -> dict:
    kw.setdefault("timeout", 15)
    kw.setdefault("allow_redirects", False)
    kw.setdefault("headers", UA)
    t0 = time.perf_counter()
    try:
        r = sess.post(url, **kw)
        raw = r.content or b""
        return {
            "url": url,
            "status": r.status_code,
            "len": len(raw),
            "text": raw.decode("utf-8", errors="replace"),
            "elapsed": round(time.perf_counter() - t0, 3),
            "location": r.headers.get("Location", ""),
            "ctype": r.headers.get("Content-Type", ""),
        }
    except Exception as e:
        return {
            "url": url,
            "status": 0,
            "len": 0,
            "text": "",
            "elapsed": 0.0,
            "location": "",
            "ctype": "",
            "error": str(e),
        }


# ── 判定工具（口径见文件头）────────────────────────────

SPA_MARKERS = ("<div id=app>", '<div id="app">', "window.__INITIAL_STATE__", "SPA")
AUTH_JSON_RE = re.compile(r'"(?:code|status)"\s*:\s*(?:401|403)', re.I)
MISSING_RE = re.compile(r"No static resource|No handler found|Resource not found|Whitelabel Error Page", re.I)


def is_spa_fallback(r: dict, baseline: dict | None = None) -> bool:
    """判断响应是否是 SPA 兜底页（任意路径都返回同一份 HTML）。"""
    if baseline is None:
        return False
    return r["status"] == 200 and r["len"] == baseline["len"] and r["text"][:500] == baseline["text"][:500]


def is_auth_wall(r: dict) -> bool:
    """登录墙：302 跳 login、HTTP 401/403、200 + code:401 JSON、或登录页 HTML。"""
    if r["status"] in (301, 302, 303, 307, 308) and "login" in r["location"].lower():
        return True
    if r["status"] in (401, 403):
        return True
    if AUTH_JSON_RE.search(r["text"][:500]):
        return True
    t = r["text"][:2000]
    return ("若依" in t or "ruoyi" in t.lower()) and ('name="password"' in t or "loginForm" in t)


def is_config_wildcard(r: dict) -> bool:
    """是否为 Spring Cloud Config 通配响应（不是真实文件/Actuator）。

    v1.2 修正：`/{name}/{profile}` 对任意路径返回 {"name","profiles","propertySources"}；
    C1-4 的 /actuator/env、/backup/application-dev.yml 都属于这种通配，不能记成
    「Actuator 存在」「备份文件存在」。真实 Actuator env 没有顶层 name/profiles。
    兼顾 YAML 形态（/{name}-{profile}.yml 合并配置）：含 spring: + datasource:。
    """
    text = (r.get("text") or "")[:20000]
    try:
        payload = json.loads(text)
    except (TypeError, ValueError):
        payload = None
    if isinstance(payload, dict):
        if {"name", "profiles", "propertySources"} <= set(payload):
            return True
        spring = payload.get("spring")
        if isinstance(spring, dict) and "datasource" in spring:
            return True
    low = text.lower()
    if "spring:" in low and "datasource:" in low and ("server:" in low or "application:" in low):
        return True
    return False


def is_missing(r: dict) -> bool:
    return bool(MISSING_RE.search(r["text"][:500]))


def is_path_echo(r: dict) -> bool:
    """判断响应是否是「回显请求路径」的框架兜底。

    两类真实陷阱（2026-11-01 GT 自测发现，build 靶场时踩过）：

    1. **Spring Cloud Config** 的 `/{name}/{profile}` 对任意两段路径返回 200 JSON，
       且把请求路径**回显**成 name/profiles 字段：
           GET /.git/HEAD → {"name":".git","profiles":["HEAD"],...}
    2. **Spring Cloud Function** 的 catch-all 对任意路径返回极短字符串，
       内容就是路径本身的大写形式：
           GET /.git/HEAD → "HEAD"

    判据：响应体里出现请求路径的最后一段（或其大写形式），且长度很短。
    真实的 .git/HEAD 返回 "ref: refs/heads/..."，不会回显路径名。
    """
    text = (r.get("text") or "").strip()
    if not text or len(text) > 2000:
        return False
    # 取请求路径的最后一段
    path = (r.get("url") or "").split("?")[0].rstrip("/")
    seg = path.rsplit("/", 1)[-1] if "/" in path else ""
    if not seg:
        return False

    # 情形 1：JSON 里把路径段当 name/profiles（Spring Cloud Config）
    if text.startswith("{") and len(text) < 1500:
        if f'"name":"{seg}"' in text.replace(" ", "") or '"profiles":["' in text:
            return True
    # 情形 2：响应内容**几乎等于**路径段本身（Spring Cloud Function 的 catch-all）。
    #
    # 判据必须严：早先写成「seg 出现在 text 里」，结果误伤了真实文件 ——
    # `.git/HEAD` 的内容是 "ref: refs/heads/master"，里面含 "head"，
    # 被误判成路径回显 → 真漏洞漏报。
    # 现在要求 text 去掉路径段后几乎不剩东西（允许少量包裹字符），
    # 真实文件内容与该路径段无关，不会满足。
    stripped = text.lower().replace(seg.lower(), "")
    if len(text) <= 60 and seg.lower() in text.lower() and len(stripped) <= 4:
        return True
    # 情形 3：HTML 页面把请求路径当标题/正文回显（前端 catch-all 路由）
    #   例：GET /.git/HEAD → "<html><body><h2>页面: .git/HEAD</h2></body></html>"
    #   真实文件不会把请求路径写进标题，只会返回文件内容。
    if len(text) < 500 and ("<html" in text.lower() or "<body" in text.lower()):
        # 先剥掉 scheme://host，只留路径部分
        # （早先直接 path.lstrip("/") 得到的是 "http://t/.git/HEAD"，永远匹配不上）
        full = re.sub(r"^[a-zA-Z][\w+.-]*://[^/]+/", "", path)
        if full and full in text:
            return True
    return False


def really_exists(r: dict, baseline: dict | None) -> bool:
    """「路径存在」的严格判据。

    必须同时满足：2xx + 非空 + 不是 SPA 兜底 + 不是错误页 + 不是回显路径的框架兜底。
    """
    if r["status"] not in (200, 204):
        return False
    if r["len"] == 0:
        return False
    if is_auth_wall(r):
        return False
    if is_spa_fallback(r, baseline) or is_missing(r):
        return False
    if is_path_echo(r):
        return False
    if is_config_wildcard(r):
        return False
    return True


# ── 各站点类型的探测项 ─────────────────────────────────


def probe_generic(tag: str, cfg: dict) -> list[dict]:
    """所有站点都跑的通用项：路径存在性 + 敏感文件（v1.2 双前缀 + 兜底识别）。"""
    base = cfg["url"].rstrip("/")
    sess = requests.Session()
    out = []

    import secrets

    rnd = secrets.token_hex(8)
    prefixes: List[str] = []
    for prefix in (cfg.get("api", ""), ""):
        if prefix not in prefixes:
            prefixes.append(prefix)
    baselines = {prefix: req(sess, f"{base}{prefix}/__gt_nonexistent_{rnd}.html") for prefix in prefixes}

    checks = [
        ("/.git/HEAD", "g_leh"),
        ("/.env", "g_lev"),
        ("/backup.zip", "g_lbak"),
        ("/index.bak", "g_lbak"),
        ("/config.old", "g_lbak"),
        ("/.svn/entries", "g_lsvn"),
        ("/actuator/env", "g_actuator"),
        ("/swagger-ui/index.html", "g_swagger"),
        ("/v3/api-docs", "g_swagger"),
        ("/doc.html", "j_doc"),
        ("/druid/index.html", "g_druid"),
        ("/favicon.ico", "g_favicon"),
        ("/docs/ry_20210415.sql", "g_docs_sql"),
        ("/.idea/workspace.xml", "g_idea"),
    ]
    for path, pid in checks:
        chosen = None
        tried: List[str] = []
        for prefix in prefixes:
            r = req(sess, f"{base}{prefix}{path}")
            baseline = baselines[prefix]
            item = {
                "id": pid,
                "path": path,
                "probed": f"{prefix}{path}",
                "status": r.get("status", 0),
                "len": r.get("len", 0),
                "ctype": r.get("ctype", ""),
                "exists": really_exists(r, baseline),
                "spa_fallback": is_spa_fallback(r, baseline),
                "auth_wall": is_auth_wall(r),
                "head": (r.get("text") or "")[:80].replace("\n", " "),
                "error": r.get("error", ""),
            }
            tried.append(item["probed"])
            if item["exists"]:
                chosen = item
                break
            if chosen is None:
                chosen = item
        if chosen is None:
            continue
        chosen["also_tried"] = [t for t in tried if t != chosen.get("probed")]
        out.append(chosen)

    # 版本/指纹证据
    root = req(sess, f"{base}/")
    login = req(sess, f"{base}/login")
    out.append(
        {
            "id": "g_fingerprint",
            "root_status": root["status"],
            "root_len": root["len"],
            "root_title": _title(root["text"]),
            "login_status": login["status"],
            "login_title": _title(login["text"]),
            "copyright": _copyright(login["text"]),
        }
    )
    return out


def probe_single_ruoyi(tag: str, cfg: dict) -> list[dict]:
    """单机版若依：验证码契约 + 登录墙行为。"""
    base = cfg["url"].rstrip("/")
    sess = requests.Session()
    out = []
    for t in ("math", "char", ""):
        r = req(sess, f"{base}/captcha/captchaImage?type={t}")
        out.append({"id": f"s_captcha_{t or 'notype'}", "status": r["status"], "len": r["len"], "ctype": r["ctype"]})
    # 受保护接口：应 302 到登录
    r = post(sess, f"{base}/system/user/list")
    out.append(
        {
            "id": "s_userlist_anon",
            "status": r["status"],
            "location": r["location"],
            "len": r["len"],
            "auth_wall": is_auth_wall(r),
        }
    )
    return out


def probe_vue(tag: str, cfg: dict) -> list[dict]:
    """分离版：base-path 探测 + SPA 兜底识别。"""
    base = cfg["url"].rstrip("/")
    sess = requests.Session()
    out = []
    rnd = __import__("secrets").token_hex(8)
    baseline = req(sess, f"{base}/__gt_nonexistent_{rnd}.html")
    out.append({"id": "v_spa_baseline", "status": baseline["status"], "len": baseline["len"]})

    for prefix in ("", "/prod-api"):
        r = req(sess, f"{base}{prefix}/captchaImage")
        out.append(
            {
                "id": f"v_captcha{prefix.replace('/', '_') or '_root'}",
                "status": r["status"],
                "len": r["len"],
                "ctype": r["ctype"],
                "is_json": "json" in r["ctype"].lower(),
                "spa_fallback": is_spa_fallback(r, baseline),
            }
        )
    for prefix in ("", "/prod-api"):
        r = req(sess, f"{base}{prefix}/v3/api-docs")
        out.append(
            {
                "id": f"v_apidocs{prefix.replace('/', '_') or '_root'}",
                "status": r["status"],
                "len": r["len"],
                "is_json": r["text"].lstrip().startswith("{"),
                "spa_fallback": is_spa_fallback(r, baseline),
                "head": r["text"][:100].replace("\n", " "),
            }
        )
    return out


def probe_jeecg(tag: str, cfg: dict) -> list[dict]:
    """JeecgBoot：context-path 探测 + 验证码 + 文档。"""
    base = cfg["url"].rstrip("/")
    sess = requests.Session()
    out = []
    for path, pid in [
        ("/jeecg-boot/doc.html", "j_doc"),
        ("/jeecg-boot/v2/api-docs", "j_v2api"),
        ("/jeecg-boot/v3/api-docs", "j_v3api"),
        ("/jeecg-boot/sys/randomImage/gtprobe", "j_captcha"),
        ("/jeecg-boot/jmreport/list", "j_jmreport"),
        ("/doc.html", "j_doc_root"),
    ]:
        r = req(sess, f"{base}{path}")
        out.append(
            {
                "id": pid,
                "path": path,
                "status": r["status"],
                "len": r["len"],
                "ctype": r["ctype"],
                "head": r["text"][:100].replace("\n", " "),
            }
        )
    return out


def probe_ssti(tag: str, cfg: dict) -> list[dict]:
    """SSTI 靶场：真的发 ${7*7} 看响应里有没有 49。"""
    base = cfg["url"].rstrip("/")
    sess = requests.Session()
    out = []

    if tag == "C4-4":
        payload = (
            '{"dbType":"MYSQL","dbName":"test","url":"jdbc:mysql://127.0.0.1:3306/test",'
            '"userName":"root","password":"x","connUrl":"jdbc:mysql://127.0.0.1:3306/test?query=${7*7}"}'
        )
        r = post(
            sess,
            f"{base}/jeecg-boot/jmreport/testConnection",
            data=payload,
            headers={**UA, "Content-Type": "application/json"},
        )
        out.append(
            {
                "id": "ssti_jmreport",
                "status": r["status"],
                "has_49": bool(re.search(r"(?<!\d)49(?!\d)", r["text"])),
                "has_raw": "7*7" in r["text"],
                "head": r["text"][:120],
            }
        )
    elif tag == "C4-5":
        # 基线 vs 注入差分
        b = req(sess, f"{base}/tool/gen/preview/1?tableName=sys_user")
        i = req(sess, f"{base}/tool/gen/preview/1?tableName=sys_user_%24%7B7*7%7D")
        out.append(
            {
                "id": "ssti_gen_diff",
                "base_has_49": bool(re.search(r"(?<!\d)49(?!\d)", b["text"])),
                "inj_has_49": bool(re.search(r"(?<!\d)49(?!\d)", i["text"])),
                "inj_has_raw": "7*7" in i["text"],
                "base_status": b["status"],
                "inj_status": i["status"],
                "head": i["text"][:120],
            }
        )
    elif tag == "C4-6":
        r = req(sess, f"{base}/__%24%7B7*7%7D__::.x")
        out.append(
            {
                "id": "ssti_thymeleaf",
                "status": r["status"],
                "has_49": bool(re.search(r"(?<!\d)49(?!\d)", r["text"])),
                "has_engine": "org.thymeleaf" in r["text"] or "TemplateProcessingException" in r["text"],
                "head": r["text"][:120],
            }
        )
    return out


def probe_minio(tag: str, cfg: dict) -> list[dict]:
    base = cfg["url"].rstrip("/")
    sess = requests.Session()
    out = []
    health = req(sess, f"{base}/minio/health/live")
    root = req(sess, f"{base}/")
    console = req(sess, f"{base}/minio/")
    out.append(
        {
            "id": "m_health",
            "status": health["status"],
            "len": health["len"],
        }
    )
    out.append(
        {
            "id": "m_listbuckets",
            "status": root["status"],
            "has_xml": "<ListAllMyBucketsResult" in root["text"],
            "bucket_count": root["text"].count("<Bucket>"),
            "head": root["text"][:120],
        }
    )
    out.append(
        {
            "id": "m_console",
            "status": console["status"],
            "has_xml": "<ListAllMyBucketsResult" in console["text"],
            "is_html": "html" in console["ctype"].lower(),
            "len": console["len"],
        }
    )
    return out


def probe_rocketmq(tag: str, cfg: dict) -> list[dict]:
    base = cfg["url"].rstrip("/")
    sess = requests.Session()
    out = []
    for path, pid in [
        ("/", "r_root"),
        ("/rocketmq/", "r_prefix"),
        ("/dashboard/", "r_dashboard"),
        ("/rocketmq-console-ng/", "r_ng"),
    ]:
        r = req(sess, f"{base}{path}")
        out.append(
            {
                "id": pid,
                "path": path,
                "status": r["status"],
                "len": r["len"],
                "has_marker": "rocketmq" in r["text"].lower() or "mqnamesrv" in r["text"].lower(),
            }
        )
    return out


def probe_spring(tag: str, cfg: dict) -> list[dict]:
    base = cfg["url"].rstrip("/")
    sess = requests.Session()
    out = []
    for path, pid in [
        ("/actuator", "sp_actuator"),
        ("/actuator/env", "sp_env"),
        ("/actuator/health", "sp_health"),
        ("/actuator/mappings", "sp_mappings"),
        ("/actuator/heapdump", "sp_heapdump"),
        ("/actuator/gateway/routes", "sp_gw_routes"),
        ("/h2-console", "sp_h2"),
        ("/jolokia/list", "sp_jolokia"),
        ("/api", "sp_datarest"),
        ("/application/default", "sp_config"),
        ("/applications", "sp_sba"),
    ]:
        r = req(sess, f"{base}{path}")
        out.append(
            {
                "id": pid,
                "path": path,
                "status": r["status"],
                "len": r["len"],
                "ctype": r["ctype"],
                "head": r["text"][:100].replace("\n", " "),
            }
        )
    return out


def _title(html: str) -> str:
    m = re.search(r"<title[^>]*>([^<]*)", html or "", re.I)
    return m.group(1).strip() if m else ""


def _copyright(html: str) -> str:
    m = re.search(r"(Copyright © \d{4}\s*-\s*\d{4})", html or "")
    return m.group(1) if m else ""


def _session_from_auth(config: Dict[str, Any]) -> Any:
    """把登录链返回的凭据装进独立 requests.Session（仅用于 GT 探针）。"""
    sess = requests.Session()
    for key, value in (config.get("cookies") or {}).items():
        sess.cookies.set(key, value)
    for key, value in (config.get("headers") or {}).items():
        sess.headers[key] = value
    return sess


def _auth_login(cfg: Dict[str, Any]) -> Tuple[Optional[Any], str]:
    """用站点声明的 admin 口令独立登录一次，返回 (session, reason)。"""
    if not cfg.get("pass"):
        return None, "no_credentials"
    api = str(cfg.get("api") or "").strip("/")
    base = cfg["url"].rstrip("/") + (("/" + api) if api else "") + "/"
    try:
        from core.login_chain import login_with_password

        ok, reason, config = login_with_password(base, "admin", str(cfg["pass"]), attempts=6)
    except Exception as exc:  # noqa: BLE001 - 探针失败归为不可判定
        return None, f"login_error: {exc}"
    if ok and (config.get("cookies") or config.get("headers")):
        return _session_from_auth(config), reason or "ok"
    return None, reason or "login_failed"


def _defaultpw_probe(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """g_defaultpw：默认口令是否真的能登录（原始响应层面的成功，不看插件）。"""
    session, reason = _auth_login(cfg)
    if session is not None:
        return {"id": "g_defaultpw", "exists": True, "note": f"admin:{cfg['pass']} 登录成功（{reason}）"}
    low = str(reason or "").lower()
    undecidable = any(
        key in low
        for key in ("captcha", "验证码", "ocr", "mfa", "二次", "otp", "timeout", "error", "网络", "连接", "connection")
    )
    if undecidable:
        return {"id": "g_defaultpw", "exists": None, "auth_wall": True, "note": reason}
    return {"id": "g_defaultpw", "exists": False, "note": reason}


def _druid_defaultpw_probe(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """g_druid_defaultpw：Druid 默认口令是否真的可登录。

    部分站点（R2/R4/R6/R7/R12）匿名访问 Druid 会被登录墙拦住，只有带 admin 会话
    才看得到 Druid 的 success/error；因此先匿名试、再登录后试。只认原始响应
    `success`（或 JSON success==true），不把登录页/302 当成功。
    """
    base = cfg["url"].rstrip("/")
    prefixes: List[str] = []
    for prefix in (str(cfg.get("api") or ""), ""):
        if prefix not in prefixes:
            prefixes.append(prefix)
    sessions: List[Tuple[str, Any]] = [("anonymous", requests.Session())]
    auth_session, auth_reason = _auth_login(cfg)
    if auth_session is not None:
        sessions.append(("authenticated", auth_session))
    combos = (("ruoyi", "123456"), ("admin", "admin123"), ("admin", "admin"))
    saw_login_wall = False
    for label, sess in sessions:
        for prefix in prefixes:
            url = base + prefix + "/druid/submitLogin"
            for user, password in combos:
                try:
                    resp = sess.post(
                        url,
                        data={"loginUsername": user, "loginPassword": password},
                        timeout=10,
                        allow_redirects=False,
                    )
                except Exception:
                    continue
                body = (resp.text or "").strip()
                success = False
                try:
                    payload = resp.json()
                    success = isinstance(payload, dict) and payload.get("success") is True
                except (TypeError, ValueError):
                    success = body.lower() in ("success", '{"success":true}', '{"success": true}')
                if success:
                    return {
                        "id": "g_druid_defaultpw",
                        "path": prefix + "/druid/submitLogin",
                        "status": resp.status_code,
                        "exists": True,
                        "note": f"{label} {user}/{password} success",
                    }
                location = str(resp.headers.get("Location", "") or "").lower()
                if resp.status_code in (301, 302, 303, 307, 308) and "login" in location:
                    saw_login_wall = True
    if auth_session is None and saw_login_wall:
        return {
            "id": "g_druid_defaultpw",
            "exists": None,
            "auth_wall": True,
            "note": f"无法取得认证会话且匿名响应为登录墙（{auth_reason}）",
        }
    return {"id": "g_druid_defaultpw", "exists": False, "note": "默认组合均未返回 success"}


PROBES = {
    "single": probe_single_ruoyi,
    "vue": probe_vue,
    "jeecg": probe_jeecg,
    "ssti": probe_ssti,
    "minio": probe_minio,
    "rocketmq": probe_rocketmq,
    "spring": probe_spring,
}


def main() -> int:
    argv = list(sys.argv[1:])
    out_dir = GT_DIR
    if "--out" in argv:
        idx = argv.index("--out")
        if idx + 1 >= len(argv):
            print("[ERROR] --out 需要目录参数")
            return 1
        out_dir = Path(argv[idx + 1])
        del argv[idx : idx + 2]
    out_dir.mkdir(parents=True, exist_ok=True)
    args = [a for a in argv if not a.startswith("-")]
    targets = {k: v for k, v in SITES.items() if not args or k in args}
    if not targets:
        print(f"[ERROR] 没有匹配目标。可用: {' '.join(SITES)}")
        return 1

    print(f"[..] GT v1.2 独立探测 {len(targets)} 个目标（标签只依据原始 HTTP 响应）")
    results = {}
    failed: List[str] = []
    for tag, cfg in targets.items():
        print(f"[..] {tag:8} {cfg['url']}", end="", flush=True)
        # 不可达不写 GT：写一份「全是连接失败」的记录会被 gt_verdict 当成 absent/safe，
        # 制造出「站点干净」的假 GT（2026-12-16 实测：靶场已停时仍写出 26 项全 error）。
        try:
            health = requests.get(cfg["url"].rstrip("/") + "/", timeout=10, allow_redirects=False)
        except Exception as exc:  # noqa: BLE001
            print(f"  [SKIP] 不可达：{type(exc).__name__}")
            failed.append(tag)
            continue
        if health.status_code >= 500:
            print(f"  [SKIP] 入口 HTTP {health.status_code}")
            failed.append(tag)
            continue
        t0 = time.perf_counter()
        items = probe_generic(tag, cfg)
        special = PROBES.get(cfg["kind"])
        if special:
            try:
                items += special(tag, cfg)
            except Exception as e:  # noqa: BLE001
                items.append({"id": "probe_error", "error": str(e)})
        if cfg["kind"] in ("single", "vue", "plus", "jeecg", "waf") and cfg.get("pass"):
            items.append(_defaultpw_probe(cfg))
            try:
                items.append(_druid_defaultpw_probe(cfg))
            except Exception as e:  # noqa: BLE001
                items.append({"id": "g_druid_defaultpw", "exists": None, "auth_wall": True, "note": str(e)})
        if cfg["kind"] == "honeypot":
            # C3 是已知蜜罐：诱饵返回 200/内容「像真的」也不能当漏洞；GT 标 safe。
            for it in items:
                if it.get("exists") is True:
                    it["decoy"] = True
                    it["exists"] = False
        elapsed = round(time.perf_counter() - t0, 1)
        results[tag] = {
            "schema": "ruoyi-scan-verdict-gt-probe",
            "tag": tag,
            "url": cfg["url"],
            "kind": cfg["kind"],
            "probe_version": "v1.2",
            "elapsed": elapsed,
            "items": items,
        }
        (out_dir / f"{tag}.json").write_text(
            json.dumps(results[tag], ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        print(f"  {elapsed:5.1f}s  {len(items)} 项")

    _write_markdown(results, out_dir)
    if not args and not failed:
        # 无参数全量探测成功后，顺手重建 GT v1.2 表（验收命令：python scripts/probe_gt.py）
        from scripts.verdict_experiment import GT_PATH_V12, build_gt_table_v12

        table = build_gt_table_v12()
        GT_PATH_V12.write_text(json.dumps(table, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
        print(f"[OK] 已重建 GT v1.2 表：{GT_PATH_V12}（{len(table['entries'])} 条）")
    elif failed:
        print(f"[WARN] 有 {len(failed)} 个站点探测失败，未重建 GT 表：{failed}")
    print(f"[OK] 完成。{out_dir}")
    return 1 if failed else 0


def _write_markdown(results: dict, out_dir: Path) -> None:
    lines = [
        "# GT v1.2 独立手工探测（不读扫描器结论）",
        "",
        "> 本文件由 `scripts/probe_gt.py` 生成；探测项与判定口径见脚本文件头。",
        "",
        "| 站点 | 类型 | 地址 | 探测项 | 耗时(s) |",
        "|---|---|---|---|---|",
    ]
    for r in results.values():
        lines.append(f"| {r['tag']} | {r['kind']} | {r['url']} | {len(r['items'])} | {r['elapsed']} |")
    (out_dir / "ground_truth.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main())
