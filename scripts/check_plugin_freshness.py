# 插件新鲜度 / 离线 CVE 覆盖门禁（P0 维护流程）
#
# 解决两个会随「时代变化」慢慢烂掉的问题：
#   1. 插件引用了 CVE/CNVD 编号，但离线 CVE 库（data/cve_offline.json）里查不到；
#   2. 插件长期没人复核、版本区间缺失或格式写错，扫描器却照旧对外宣称覆盖。
#
# 判定口径（不伪造数据）：
#   - 每个非空 cve 必须是可识别编号，且能在离线库（含别名）里查到；
#   - cve_published 若填写，必须是合法日期且与 CVE 编号年份大体一致；
#   - affected_versions 若填写，必须是合法区间表达式；
#   - 插件文件的最后一次 git 提交超过 --max-age-days（默认 365 天）→ 失败；
#     超过 --warn-age-days（默认 180 天）→ 警告。插件可用 last_verified 覆盖。
#   - 离线库 updated 超过 --offline-max-age-days（默认 120 天）→ 失败；
#     离线库最新 published 年份早于「当前年 - 1」→ 失败（防止只更新日期不更新数据）。
#
# 「没有 affected_versions」目前只告警不失败：配置类漏洞（默认口令/未授权/目录扫描）
# 本就全版本适用，强行编一个区间比留空更危险。新增插件请显式评估，不要把告警当豁免。
#
# 用法：
#   python scripts/check_plugin_freshness.py
#   python scripts/check_plugin_freshness.py --max-age-days 400

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

OFFLINE_PATH = PROJECT_ROOT / "data" / "cve_offline.json"

_PLACEHOLDERS = {"", "n/a", "na", "none", "null", "-", "—"}
_CVE_ID_RE = re.compile(r"^(CVE|CNVD|CNNVD|QVD|XVE)-\d{4}-\d{4,}$")
_RANGE_TOKEN_RE = re.compile(r"^\s*(>=|<=|>|<|=)?\s*\d+(?:\.\d+){0,2}\s*$")


def _force_utf8() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError):
            pass


def _load_plugins() -> list[Any]:
    from core.loader import discover_plugin_packages, load_plugins

    plugins: list[Any] = []
    seen: set[str] = set()
    for pkg in discover_plugin_packages():
        try:
            classes = load_plugins(pkg)
        except Exception as e:  # noqa: BLE001 - 门禁需要报告而不是中断
            print(f"[!] 插件包 {pkg} 加载失败：{e}")
            continue
        for cls in classes:
            name = getattr(cls, "__name__", "")
            if name in seen:
                continue
            seen.add(name)
            plugins.append(cls)
    return plugins


def _plugin_path(cls: Any) -> Path:
    mod = str(getattr(cls, "__module__", "") or "")
    rel = mod.replace(".", "/") + ".py"
    return PROJECT_ROOT / rel


def _git_last_date(path: Path) -> dt.date | None:
    rel = path.relative_to(PROJECT_ROOT).as_posix()
    try:
        out = subprocess.run(
            ["git", "log", "-1", "--format=%cs", "--", rel],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    text = (out.stdout or "").strip()
    if out.returncode != 0 or not text:
        return None
    try:
        return dt.date.fromisoformat(text)
    except ValueError:
        return None


def _parse_range_spec(spec: str) -> bool:
    # 空段（如 ">=3.0,,<4"、尾部逗号）视为非法：静默忽略会让写错的区间看起来「合法」
    parts = spec.split(",")
    if not parts or any(not p.strip() for p in parts):
        return False
    return all(bool(_RANGE_TOKEN_RE.match(p)) for p in parts)


def _load_offline() -> tuple[list[dict], set[str]]:
    doc = json.loads(OFFLINE_PATH.read_text(encoding="utf-8"))
    entries = doc.get("entries") or []
    ids: set[str] = set()
    for e in entries:
        eid = str(e.get("id", "")).strip().upper()
        if eid:
            ids.add(eid)
        for alias in e.get("aliases") or []:
            if str(alias).strip():
                ids.add(str(alias).strip().upper())
    return entries, ids


def check(
    *,
    max_age_days: int = 365,
    warn_age_days: int = 180,
    offline_max_age_days: int = 120,
    today: dt.date | None = None,
) -> tuple[list[str], list[str], dict[str, Any]]:
    """执行门禁检查，返回 (errors, warnings, summary)。"""
    today = today or dt.date.today()
    errors: list[str] = []
    warnings: list[str] = []

    entries, offline_ids = _load_offline()
    if not entries:
        errors.append("离线 CVE 库为空：data/cve_offline.json entries 为空")

    # ---- 离线库时效 ----
    doc = json.loads(OFFLINE_PATH.read_text(encoding="utf-8"))
    updated_text = str(doc.get("updated", "") or "")
    updated = None
    try:
        updated = dt.date.fromisoformat(updated_text)
    except ValueError:
        errors.append(f"离线库 updated 非法或缺失：{updated_text!r}")
    if updated is not None:
        age = (today - updated).days
        if age > offline_max_age_days:
            errors.append(f"离线 CVE 库已 {age} 天未更新（阈值 {offline_max_age_days} 天）：先跑一次月度同步")
    published_years = []
    for e in entries:
        value = str(e.get("published", "") or "").strip()
        if not value:
            continue
        try:
            published_years.append(dt.date.fromisoformat(value[:10]).year)
        except ValueError:
            errors.append(f"{e.get('id')} 的 published 不是合法日期：{value!r}")
    max_published_year = max(published_years) if published_years else 0
    if max_published_year < today.year - 1:
        errors.append(
            f"离线库最新 CVE 公布年份为 {max_published_year or '未知'}，落后于当前年份 {today.year}"
            "（要求至少覆盖到去年）；请补充近期 CVE 后重建"
        )

    # ---- 插件元数据 ----
    plugins = _load_plugins()
    no_range: list[str] = []
    stale_warn: list[str] = []
    stale_error: list[str] = []
    missing_cve: list[str] = []
    bad_meta: list[str] = []

    for cls in plugins:
        name = str(getattr(cls, "name", "") or cls.__name__)
        cve = str(getattr(cls, "cve", "") or "").strip()
        if cve.lower() not in _PLACEHOLDERS:
            if not _CVE_ID_RE.match(cve.upper()):
                bad_meta.append(f"{name}: cve 编号格式异常 {cve!r}")
            elif cve.upper() not in offline_ids:
                missing_cve.append(f"{name}: {cve} 不在离线库（重建 data/cve_offline.json）")

            published = str(getattr(cls, "cve_published", "") or "").strip()
            if published:
                try:
                    pub = dt.date.fromisoformat(published[:10])
                except ValueError:
                    bad_meta.append(f"{name}: cve_published 不是合法日期 {published!r}")
                    continue
                m = re.match(r"^(?:CVE|CNVD|CNNVD|QVD|XVE)-(\d{4})-", cve.upper())
                if m:
                    year = int(m.group(1))
                    # 允许跨年披露（CVE 编号年与首次公开年可差 1-2 年），再宽就是录错了
                    if not (year <= pub.year <= year + 2):
                        bad_meta.append(f"{name}: cve_published={published} 与编号年份 {year} 不匹配")

        spec = str(getattr(cls, "affected_versions", "") or "").strip()
        if spec:
            if not _parse_range_spec(spec):
                bad_meta.append(f"{name}: affected_versions 区间格式非法 {spec!r}")
        else:
            no_range.append(name)

        # 新鲜度：last_verified 优先，否则用文件最后 git 提交日期兜底
        path = _plugin_path(cls)
        last_verified = str(getattr(cls, "last_verified", "") or "").strip()
        checked = None
        source = ""
        if last_verified:
            try:
                checked = dt.date.fromisoformat(last_verified[:10])
                source = "last_verified"
            except ValueError:
                bad_meta.append(f"{name}: last_verified 不是合法日期 {last_verified!r}")
        if checked is None:
            checked = _git_last_date(path)
            source = "git"
        if checked is None:
            warnings.append(f"{name}: 无法判定复核时间（{path.relative_to(PROJECT_ROOT)} 无 git 记录）")
            continue
        age = (today - checked).days
        if age > max_age_days:
            stale_error.append(f"{name}: {age} 天未复核（{source} {checked}），阈值 {max_age_days}")
        elif age > warn_age_days:
            stale_warn.append(f"{name}: {age} 天未复核（{source} {checked}）")

    errors.extend(missing_cve)
    errors.extend(bad_meta)
    errors.extend(stale_error)
    warnings.extend(f"无 affected_versions（配置类请确认全版本适用）：{n}" for n in no_range)
    warnings.extend(stale_warn)

    summary = {
        "plugins": len(plugins),
        "offline_entries": len(entries),
        "offline_components": len({str(e.get("component", "")) for e in entries if e.get("component")}),
        "offline_updated": updated_text,
        "offline_max_published_year": max_published_year,
        "with_cve": sum(1 for c in plugins if str(getattr(c, "cve", "") or "").strip().lower() not in _PLACEHOLDERS),
        "with_version_range": sum(1 for c in plugins if str(getattr(c, "affected_versions", "") or "").strip()),
        "without_version_range": len(no_range),
        "stale_warn": len(stale_warn),
        "stale_error": len(stale_error),
        "missing_cve": len(missing_cve),
        "bad_meta": len(bad_meta),
    }
    return errors, warnings, summary


def main(argv: list[str] | None = None) -> int:
    _force_utf8()
    parser = argparse.ArgumentParser(description="插件新鲜度 / 离线 CVE 覆盖门禁")
    parser.add_argument("--max-age-days", type=int, default=365, help="超过该天数未复核即失败")
    parser.add_argument("--warn-age-days", type=int, default=180, help="超过该天数未复核仅告警")
    parser.add_argument("--offline-max-age-days", type=int, default=120, help="离线库超过该天数未更新即失败")
    parser.add_argument("--quiet-warnings", action="store_true", help="只打印计数，不逐条列告警")
    args = parser.parse_args(argv)

    errors, warnings, summary = check(
        max_age_days=args.max_age_days,
        warn_age_days=args.warn_age_days,
        offline_max_age_days=args.offline_max_age_days,
    )
    print("[*] 插件 / 离线 CVE 新鲜度检查")
    for key, value in summary.items():
        print(f"    {key:<26} {value}")
    if warnings:
        print(f"\n[!] 告警 {len(warnings)} 条（不阻断 CI）")
        if not args.quiet_warnings:
            for w in warnings[:12]:
                print("    - " + w)
            if len(warnings) > 12:
                print(f"    ... 另有 {len(warnings) - 12} 条（完整列表见 docs/plugin-maintenance.md 的维护口径）")
    if errors:
        print(f"\n[!] 失败 {len(errors)} 条", file=sys.stderr)
        for e in errors:
            print("    - " + e, file=sys.stderr)
        return 1
    print("\n[+] OK：插件引用的编号均可离线查询，离线库未过期")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
