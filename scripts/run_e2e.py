#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CI 端到端验收脚本（跨平台，Windows/Linux 通用）

职责：
  1. 可选启动靶场（LAB_MODE / LAB_PORT 环境变量注入）
  2. 等待目标端口可达（超时前轮询）
  3. 调用 main.py 对目标扫描并生成报告
  4. 解析 report.json 做断言（CONFIRMED 下限 / 要求全部 CONFIRMED）
  5. finally 清理启动的靶场进程

被 GitHub Actions 各 job 复用（scripts/run_e2e.py），本地也能直接跑：
  python scripts/run_e2e.py --lab lab/server.py --lab-port 8080 \
      --target http://127.0.0.1:8080/ --scan-mode -p \
      --report-dir /tmp/e2e/ruoyi --name ruoyi-signature --require-all-confirmed

  # 真实靶场已由 Docker/service 起好，仅扫描+断言：
  python scripts/run_e2e.py --target http://127.0.0.1:8086/ \
      --scan-mode -p --report-dir /tmp/e2e/real-spring \
      --name real-spring --min-confirmed 11
"""

import argparse
import json
import os
import socket
import subprocess
import sys
import time
from urllib.parse import urlparse

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATUS_CONFIRMED = "CONFIRMED"
STATUS_SAFE = "SAFE"
STATUS_UNKNOWN = "UNKNOWN"


def package_plugin_names(packages):
    """把插件包名（如 plugins.spring）展开成插件显示名，用于「整包豁免」。

    为什么需要整包豁免：签名靶场只建模自己那套框架的签名。v2.1 起若依站也会
    顺带跑 plugins.spring（若依本身就是 Spring Boot），这些 Spring CVE 签名在
    若依靶场上当然是 SAFE——用 14 个名字的名单去豁免既难维护，也会掩盖将来新增
    插件时的遗漏；换成「这个包在本靶场不建模」才说清了原因。
    """
    if not packages:
        return []
    sys.path.insert(0, REPO_ROOT)
    from core.loader import load_plugins

    names = []
    for pkg in packages:
        try:
            names.extend(getattr(cls, "name", cls.__name__) for cls in load_plugins(pkg))
        except Exception as e:  # 包名写错时不要静默通过
            print(f"[warn] 无法加载插件包 {pkg}，整包豁免未生效：{e}")
    return names


def wait_port(host, port, timeout=30):
    """轮询 TCP 端口可达，超时返回 False"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=2):
                return True
        except OSError:
            time.sleep(0.5)
    return False


def start_lab(lab_module, lab_port, lab_mode):
    """后台启动靶场，注入 LAB_PORT / LAB_MODE 环境变量

    注意：子进程 stdout/stderr 重定向到日志文件而非 PIPE，
    否则 Flask 开发服务器写满 PIPE 缓冲区会死锁扫描进程。
    """
    env = dict(os.environ)
    env["LAB_PORT"] = str(lab_port)
    env["LAB_MODE"] = lab_mode
    log_path = os.path.join(REPO_ROOT, f"lab_{lab_port}.log")
    logf = open(log_path, "w", encoding="utf-8", errors="replace")
    proc = subprocess.Popen(
        [sys.executable, lab_module],
        env=env,
        cwd=REPO_ROOT,
        stdout=logf,
        stderr=subprocess.STDOUT,
    )
    print(f"[start_lab] {lab_module} pid={proc.pid} log={log_path}")
    return proc


def run_scan(target, mode, report_dir, timeout):
    """调用 main.py 扫描目标并输出报告到 report_dir

    Args:
        mode: 扫描模式字符 'u'/'p'/'m'/'l'（对应 main.py 的 -u/-p/-m/-l）
        timeout: 扫描超时秒数，超时 kill 子进程并抛 subprocess.TimeoutExpired
    """
    cmd = [sys.executable, "main.py", f"-{mode}", target, "--report", report_dir]
    print(f"[run_scan] {' '.join(cmd)}")
    # stdin=DEVNULL：避免 main.py 末尾 final_prompt() 的 input() 在 CI 非交互环境卡住
    subprocess.run(cmd, cwd=REPO_ROOT, check=True, stdin=subprocess.DEVNULL, timeout=timeout)


def check_report(json_path, name, min_confirmed, require_all, allow_safe_names=None):
    """解析 report.json 并断言，返回是否通过

    Args:
        json_path: report.json 路径
        name: 标签（日志显示）
        min_confirmed: CONFIRMED 数量下限
        require_all: 是否要求全部 CONFIRMED
        allow_safe_names: SAFE/UNKNOWN 豁免名单（插件名集合，如 F7 中间件插件——
            签名靶场未部署 Redis/MinIO/RocketMQ，属预期 SAFE）
    """
    allow_safe = set(allow_safe_names or [])
    with open(json_path, encoding="utf-8") as f:
        data = json.load(f)
    results = data.get("results", [])
    confirmed = sum(1 for r in results if r.get("status") == STATUS_CONFIRMED)
    safe = sum(1 for r in results if r.get("status") == STATUS_SAFE and r.get("name") not in allow_safe)
    unknown = sum(1 for r in results if r.get("status") == STATUS_UNKNOWN and r.get("name") not in allow_safe)
    print(f"[{name}] total={len(results)} CONFIRMED={confirmed} SAFE={safe} UNKNOWN={unknown}")

    ok = True
    if require_all and (safe or unknown):
        print(f"[{name}] FAIL: 要求全部 CONFIRMED，但存在 SAFE={safe} UNKNOWN={unknown}")
        ok = False
    if confirmed < min_confirmed:
        print(f"[{name}] FAIL: CONFIRMED={confirmed} < 期望下限 min-confirmed={min_confirmed}")
        ok = False
    if ok:
        print(f"[{name}] PASS")
    return ok


def main(argv=None):
    p = argparse.ArgumentParser(description="CI 端到端验收：启靶场→扫描→断言")
    p.add_argument("--lab", default=None, help="靶场启动脚本相对路径（如 lab/server.py）；不传则跳过启动（靶场已运行）")
    p.add_argument("--lab-port", type=int, default=8080, help="注入靶场的 LAB_PORT 环境变量")
    p.add_argument("--lab-mode", default="vuln", help="注入靶场的 LAB_MODE 环境变量")
    p.add_argument("--target", required=True, help="扫描目标 URL，如 http://127.0.0.1:8080/")
    p.add_argument(
        "--mode",
        "--scan-mode",
        dest="mode",
        choices=["u", "p", "m", "l"],
        default="p",
        help="扫描模式字符（对应 main.py 的 -u/-p/-m/-l；--scan-mode 为兼容别名）",
    )
    p.add_argument("--report-dir", required=True, help="报告输出目录（生成 report.json 等）")
    p.add_argument("--name", required=True, help="标签（日志/失败时显示）")
    p.add_argument(
        "--min-confirmed",
        type=int,
        default=None,
        help="CONFIRMED 数量下限（与 --require-all-confirmed 至少需提供一项，否则断言无意义）",
    )
    p.add_argument(
        "--require-all-confirmed",
        action="store_true",
        help="要求所有 result 均为 CONFIRMED（签名靶场 vuln 模式用此断言）",
    )
    p.add_argument(
        "--allow-safe",
        default=None,
        metavar="NAME1,NAME2",
        help="SAFE/UNKNOWN 豁免插件名（逗号分隔；如签名靶场未部署的中间件插件）",
    )
    p.add_argument(
        "--allow-safe-package",
        action="append",
        default=None,
        metavar="PKG",
        help="整包豁免（可多次；如 plugins.spring）。靶场不建模该框架的签名时用，"
        "比逐个列插件名更能说明原因",
    )
    p.add_argument("--timeout", type=int, default=30, help="等待端口可达的超时秒数")
    p.add_argument("--scan-timeout", type=int, default=1800, help="单次 main.py 扫描的超时秒数（默认 1800）")
    a = p.parse_args(argv)

    # 断言门禁二选一：默认全开会让任何 report.json 都 PASS（假绿），故启动即拒绝
    min_confirmed = a.min_confirmed or 0
    if min_confirmed <= 0 and not a.require_all_confirmed:
        p.error("断言缺失：请提供 --min-confirmed（>0）或 --require-all-confirmed，二者至少其一")

    proc = None
    try:
        if a.lab:
            proc = start_lab(a.lab, a.lab_port, a.lab_mode)

        parsed = urlparse(a.target)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if not wait_port(host, port, a.timeout):
            print(f"[{a.name}] FAIL: 端口 {host}:{port} 在 {a.timeout}s 内不可达")
            return 1

        run_scan(a.target, a.mode, a.report_dir, a.scan_timeout)

        json_path = os.path.join(a.report_dir, "report.json")
        if not os.path.isfile(json_path):
            print(f"[{a.name}] FAIL: 报告未生成 {json_path}")
            return 1

        allow_safe = [n.strip() for n in (a.allow_safe or "").split(",") if n.strip()]
        allow_safe.extend(package_plugin_names(a.allow_safe_package))
        ok = check_report(json_path, a.name, min_confirmed, a.require_all_confirmed, allow_safe_names=allow_safe)
        return 0 if ok else 1
    except subprocess.TimeoutExpired:
        print(f"[{a.name}] FAIL: 扫描超时（>{a.scan_timeout}s），main.py 已被终止")
        return 1
    except subprocess.CalledProcessError as e:
        print(f"[{a.name}] FAIL: 扫描进程异常退出 (returncode={e.returncode})")
        return 1
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                # SIGTERM 无效 → 强杀并回收，避免僵尸进程（原实现 kill 后不 wait）
                print(f"[{a.name}] 靶场进程 5s 未退出，强制 kill")
                proc.kill()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    print(f"[{a.name}] WARN: 靶场进程 kill 后仍未回收")
            except Exception as e:
                # 清理失败不应掩盖断言结果，但必须可见（原实现静默丢弃）
                print(f"[{a.name}] WARN: 靶场进程清理异常：{e}")


if __name__ == "__main__":
    sys.exit(main())
