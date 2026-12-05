#!/usr/bin/env python3
"""批量重建历史失效报告（v2.1 #114）

背景
====
v1.5.3 之前所有任务共用 `reports/api/report.*`，后一次扫描会覆盖前一次，历史任务
无法追溯。API 已改为按 `{task_id}.{ext}` 命名，并提供 `POST /api/report/{id}/rebuild`
从持久化结果重建；旧任务的 `report_paths` 指向共享文件，被归属校验拒认，UI 显示
「历史报告已失效，可重建」。

本脚本是这套流程的命令行入口，强调两点：
  1. **默认 dry-run**：只列出将被重建的任务，不写磁盘；
  2. **逐个确认**：加 `--apply` 后每个任务都要回答 y/n（`--yes` 才批量放行）。

用法
====
    # 预演（默认，不写盘）
    python scripts/rebuild_reports.py

    # 真的重建，逐个确认
    python scripts/rebuild_reports.py --apply

    # 真的重建，不再逐个确认（CI/批量运维）
    python scripts/rebuild_reports.py --apply --yes

    # 指定引擎地址与 API Key
    python scripts/rebuild_reports.py --api http://127.0.0.1:8123 --api-key xxx --apply
"""

import argparse
import os
import sys
from typing import Any, Dict, List
from urllib.parse import urlparse

import requests

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def _headers(api_key: str) -> Dict[str, str]:
    key = api_key or os.environ.get("RUOYI_SCAN_API_KEY", "")
    return {"X-API-Key": key} if key else {}


def _get(api: str, path: str, headers: Dict[str, str]) -> Any:
    resp = requests.get(api.rstrip("/") + path, headers=headers, timeout=15)
    resp.raise_for_status()
    return resp.json()


def _post(api: str, path: str, headers: Dict[str, str]) -> Any:
    resp = requests.post(api.rstrip("/") + path, headers=headers, timeout=120)
    resp.raise_for_status()
    return resp.json()


def collect_stale(api: str, headers: Dict[str, str]) -> List[Dict[str, Any]]:
    """找出「有结果但没有可归属报告」的任务（dry-run 与 apply 共用同一判定）"""
    tasks = _get(api, "/api/scan", headers)
    stale: List[Dict[str, Any]] = []
    for task in tasks:
        task_id = str(task.get("task_id") or "")
        if not task_id or int(task.get("result_count") or 0) <= 0:
            continue
        meta = _get(api, "/api/report/" + task_id, headers)
        if meta.get("formats"):
            continue
        stale.append(task)
    return stale


def describe(task: Dict[str, Any]) -> str:
    return "#%s  %-28s  %-6s  结果 %d 条（CONFIRMED %d）" % (
        str(task.get("task_id", ""))[:8],
        str(task.get("target", ""))[:28],
        str(task.get("mode", "")),
        int(task.get("result_count") or 0),
        int(task.get("confirmed_count") or 0),
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="批量重建历史失效报告（默认 dry-run）")
    parser.add_argument("--api", default="http://127.0.0.1:8123", help="引擎 Web API 地址")
    parser.add_argument("--api-key", default="", help="API Key（也可用 RUOYI_SCAN_API_KEY）")
    parser.add_argument("--apply", action="store_true", help="真的写盘（默认只预演）")
    parser.add_argument("--yes", action="store_true", help="配合 --apply：不再逐个确认")
    parser.add_argument("--allow-remote", action="store_true", help="允许对非回环地址的引擎执行（会写远端磁盘）")
    args = parser.parse_args()

    host = (urlparse(args.api).hostname or "").lower()
    if args.apply and host not in LOOPBACK_HOSTS and not args.allow_remote:
        print("[!] 拒绝向非回环引擎写报告：%s（确认后加 --allow-remote）" % args.api, file=sys.stderr)
        return 2

    headers = _headers(args.api_key)
    try:
        stale = collect_stale(args.api, headers)
    except requests.RequestException as e:
        print("[!] 无法连接引擎 %s：%s" % (args.api, e), file=sys.stderr)
        print(
            "    先启动：desktop/engine/dist/ruoyi-scan-engine.exe --serve --host 127.0.0.1 --port 8123",
            file=sys.stderr,
        )
        return 2

    if not stale:
        print("[+] 没有需要重建的任务（全部报告可归属）")
        return 0

    print("[*] 待重建 %d 个任务：%s" % (len(stale), "（dry-run，仅预览，不写盘）" if not args.apply else ""))
    for i, task in enumerate(stale, start=1):
        print("  %2d. %s" % (i, describe(task)))

    if not args.apply:
        print("\n[*] 预演结束。确认后执行：python scripts/rebuild_reports.py --apply")
        return 0

    done: List[str] = []
    failed: List[str] = []
    try:
        for i, task in enumerate(stale, start=1):
            task_id = str(task.get("task_id") or "")
            if not args.yes:
                answer = input("  [%d/%d] 重建 %s ? [y/N/a=全部] " % (i, len(stale), str(task_id)[:8])).strip().lower()
                if answer == "a":
                    args.yes = True
                elif answer not in ("y", "yes"):
                    print("      跳过")
                    continue
            try:
                result = _post(args.api, "/api/report/%s/rebuild" % task_id, headers)
            except requests.RequestException as e:
                failed.append("#%s %s" % (task_id[:8], e))
                print("      失败：%s" % e)
                continue
            paths = result.get("paths") or []
            done.append(task_id)
            print("      完成：%d 个文件（%s）" % (len(paths), ", ".join(os.path.basename(p) for p in paths[:3])))
    except KeyboardInterrupt:
        print("\n[!] 已中断（已完成 %d 个）" % len(done))

    print("\n[*] 汇总：成功 %d / 失败 %d / 待处理 %d" % (len(done), len(failed), len(stale) - len(done) - len(failed)))
    for item in failed:
        print("  FAIL", item)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
