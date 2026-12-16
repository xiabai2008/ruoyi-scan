#!/usr/bin/env python
"""v2.1 A1：三态实验数据集的精简入库与再生。

为什么要这个脚本
================
`scripts/verdict_experiment.py` 依赖匿名报告集，而报告集原先只在
`artifacts/` 里（被 `.gitignore:121` 排除），干净 clone 上无法复跑。
本脚本把报告裁剪成「只含三态判定所需字段」的最小集入库，并提供从靶场
重新扫一遍的再生路径。

两种模式
========
1. 精简入库（默认，完全离线，可验证）
   `python scripts/build_verdict_dataset.py --dry-run`
   `python scripts/build_verdict_dataset.py`

2. 从靶场再生（需要 lab 已启动，manifest 给出 site → url）
   `python scripts/build_verdict_dataset.py --rescan --manifest sites.json --dry-run`
   `python scripts/build_verdict_dataset.py --rescan --manifest sites.json`

manifest 格式（最小）：
    {"sites": [{"site": "A2", "url": "http://127.0.0.1:19341/"}]}

入库约定
========
- 目录：`data/verdict_experiment/blind_v4/<site>-anon/report.json`
  （不放在 `.../reports/` 下：`.gitignore:35` 的 `reports/` 会整棵子树排除）
- 站点/目标做匿名化：`target` 归一为 `http://<site>/`，不写真实主机
- 只保留 `verdict_experiment.py` 实际读取的字段，避免把响应体、修复建议、
  合规映射等大字段带进仓库
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List

REPO = Path(__file__).resolve().parent.parent

# Windows 的 stdout/stderr 默认走 ANSI 代码页（CI 实测 cp1252），本脚本输出中文
# 路径与提示，直接 print 会 UnicodeEncodeError（与 verdict_experiment.py 同款处理）。
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

DEFAULT_SOURCE = REPO / "artifacts" / "blind_v4"
# 注意：不要放在 `data/verdict_experiment/reports/` 下——`.gitignore:35` 的
# `reports/` 会匹配任意层级的同名目录，整棵子树被排除，加例外反而更难维护。
DEFAULT_OUT = REPO / "data" / "verdict_experiment" / "blind_v4"

# `scripts/verdict_experiment.py` 只读这些字段：name/status（load_statuses）、
# kind/name/severity/url/evidence/extra/unknown_reason（load_unknown_reasons）。
KEEP_RESULT_FIELDS = (
    "kind",
    "name",
    "severity",
    "status",
    "url",
    "evidence",
    "extra",
    "unknown_reason",
)


def _rel(path: Path) -> str:
    try:
        return path.resolve().relative_to(REPO).as_posix()
    except ValueError:
        return path.as_posix()


def _write_json(path: Path, data: Dict[str, Any]) -> None:
    """固定 LF 写盘：Windows 的默认 CRLF 会让入库文件在 git 里产生换行噪声。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def slim_report(raw: Dict[str, Any], site: str) -> Dict[str, Any]:
    """裁剪单份报告：字段白名单 + target 匿名化。

    v2.5 起保留顶层 coverage / meta：
      - coverage 让「有效判定率」可直接从入库数据集复算；
      - meta.auth_status 让 G3 认证视角能区分「真的登录成功（ok）」与失败报告。
    结果行仍只保留三态判定相关字段（体积可控、旧门禁白名单不变）。
    """
    results = []
    for row in raw.get("results", []):
        out = {k: row[k] for k in KEEP_RESULT_FIELDS if k in row}
        results.append(out)
    slim: Dict[str, Any] = {
        "schema": "ruoyi-scan-verdict-report-slim",
        "site": site,
        "target": "http://%s/" % site,
        "scan_time": raw.get("scan_time", ""),
        "mode": raw.get("mode", ""),
        "results": results,
    }
    coverage = raw.get("coverage")
    if isinstance(coverage, dict):
        slim["coverage"] = coverage
    meta = raw.get("meta")
    if isinstance(meta, dict) and meta:
        slim["meta"] = meta
    return slim


_VARIANT_SUFFIX = re.compile(
    r"^(?P<site>.+?)-(?:anon|auth|surface|exploit|basepath-.+|contextpath|backup|nacos-anon|plusjob)$"
)


def _site_of(path: Path) -> str:
    name = path.parent.name
    m = _VARIANT_SUFFIX.match(name)
    return m.group("site") if m else name


def build_from_reports(source: Path, out: Path, dry_run: bool) -> int:
    paths = sorted(source.glob("*/report.json"))
    if not paths:
        print("[ERROR] %s 下没有 */report.json" % _rel(source), file=sys.stderr)
        return 1
    total_before = total_after = 0
    written = 0
    for path in paths:
        site = _site_of(path)
        raw = json.loads(path.read_text(encoding="utf-8"))
        # G3 认证视角只收「真的登录成功」的报告：失败报告等同匿名，混入会污染认证指标
        if path.parent.name.endswith("-auth"):
            auth = (raw.get("meta") or {}).get("auth_status") or {}
            if auth.get("admin") != "ok":
                print("[skip] %s：认证状态不是 ok（%s）" % (_rel(path), auth.get("admin")))
                continue
        slim = slim_report(raw, site)
        text = json.dumps(slim, ensure_ascii=False, indent=2) + "\n"
        dst = out / path.parent.name / "report.json"
        total_before += path.stat().st_size
        total_after += len(text.encode("utf-8"))
        written += 1
        if dry_run:
            print("[dry-run] %s → %s" % (_rel(path), _rel(dst)))
            continue
        _write_json(dst, slim)
    print(
        "[%s] %d 份报告，%s：%.2f MB → %.2f MB"
        % (
            "dry-run" if dry_run else "OK",
            written,
            _rel(out),
            total_before / 1024 / 1024,
            total_after / 1024 / 1024,
        )
    )
    return 0


def _scan_one(site: str, url: str, tmp_dir: Path) -> int:
    """扫一个站点，只关心「报告有没有产出」。

    刻意不加 `--ci`：CI 模式在「确认漏洞数超阈值」时返回非 0，那是门禁结论，
    不是扫描失败。v2.1 首次 rescan 就踩了这个坑——R1-R7 有确认漏洞 → rc≠0 →
    7 份报告被当成失败丢弃，只有 0 漏洞的 R9-R11 留下来。
    """
    cmd: List[str] = [
        sys.executable,
        str(REPO / "main.py"),
        "-u",
        url,
        "--report",
        str(tmp_dir),
        "--report-format",
        "json",
        "--no-pause",
        "--no-cta",
    ]
    print("[scan] %s → %s" % (site, url))
    return subprocess.call(cmd, cwd=str(REPO))


def rescan(manifest: Path, out: Path, dry_run: bool) -> int:
    data = json.loads(manifest.read_text(encoding="utf-8"))
    sites = data.get("sites") or []
    if not sites:
        print("[ERROR] manifest 没有 sites", file=sys.stderr)
        return 1
    failures = 0
    for item in sites:
        site, url = item.get("site", ""), item.get("url", "")
        if not site or not url:
            print("[ERROR] manifest 条目缺 site/url：%r" % (item,), file=sys.stderr)
            failures += 1
            continue
        dst = out / ("%s-anon" % site) / "report.json"
        if dry_run:
            print("[dry-run] 扫描 %s（%s）→ %s" % (site, url, _rel(dst)))
            continue
        tmp_dir = REPO / "reports" / "_v21_rescan" / site
        code = _scan_one(site, url, tmp_dir)
        raw_path = tmp_dir / "report.json"
        if code != 0 or not raw_path.is_file():
            print("[ERROR] %s 扫描失败（exit=%d）或未产出 report.json" % (site, code), file=sys.stderr)
            failures += 1
            continue
        slim = slim_report(json.loads(raw_path.read_text(encoding="utf-8")), site)
        _write_json(dst, slim)
        print("[OK] %s → %s" % (site, _rel(dst)))
    return 1 if failures else 0


def main(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description="v2.1 三态实验数据集构建")
    parser.add_argument("--source", default=str(DEFAULT_SOURCE), help="已有匿名报告目录（默认 artifacts/blind_v4）")
    parser.add_argument("--out", default=str(DEFAULT_OUT), help="入库目录（默认 data/verdict_experiment/blind_v4）")
    parser.add_argument("--rescan", action="store_true", help="从靶场重扫再生（需 --manifest）")
    parser.add_argument("--manifest", default="", help="site → url 清单 JSON")
    parser.add_argument("--dry-run", action="store_true", help="只打印计划，不写文件")
    args = parser.parse_args(argv)

    out = Path(args.out)
    if args.rescan:
        if not args.manifest:
            print("[ERROR] --rescan 需要 --manifest", file=sys.stderr)
            return 1
        return rescan(Path(args.manifest), out, args.dry_run)
    return build_from_reports(Path(args.source), out, args.dry_run)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
