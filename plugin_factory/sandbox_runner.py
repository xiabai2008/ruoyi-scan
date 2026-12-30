"""子进程沙箱运行器：在审计钩子生效后执行草稿插件 verify()。"""

from __future__ import annotations

import argparse
import importlib.util  # noqa: F401 - preloaded before hook
import io
import json
import os
import re  # noqa: F401 - preloaded before hook
import socket  # noqa: F401 - preloaded for boundary probe
import subprocess  # noqa: F401 - preloaded for boundary probe
import sys
import sysconfig
import time
import types

RESULT_SENTINEL = "FACTORY_RESULT_JSON:"


def _lib_prefixes():
    prefixes = []
    paths = sysconfig.get_paths()
    for key in ("stdlib", "platstdlib", "purelib", "platlib"):
        value = paths.get(key)
        if value:
            prefixes.append(os.path.normcase(os.path.realpath(value)))
    for value in (sys.base_prefix, sys.prefix, sys.exec_prefix):
        if value:
            prefixes.append(os.path.normcase(os.path.realpath(value)))
    return tuple(dict.fromkeys(prefixes))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--plugin", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--lab-host", required=True)
    parser.add_argument("--lab-port", type=int, required=True)
    parser.add_argument("--surface-account", default="")
    args = parser.parse_args()

    root = args.root
    if root not in sys.path:
        sys.path.insert(0, root)

    # 先加载受控仓库模块与常规依赖：之后插件代码再 import 命中 sys.modules，不触发 open。
    import common.models  # noqa: F401
    import config  # noqa: F401
    import core.http  # noqa: F401
    import core.login_chain  # noqa: F401
    import core.lowpriv  # noqa: F401
    import core.session  # noqa: F401
    import lib.colors  # noqa: F401
    import lib.output  # noqa: F401
    import plugins.base  # noqa: F401
    from core.session import SessionManager
    from plugins.base import PluginBase

    # 预热 json 编解码，避免钩子生效后首次 json.dumps 触发懒加载 open。
    json.loads(json.dumps({"warm": True}))

    plugin_path = args.plugin
    with open(plugin_path, encoding="utf-8") as fh:
        source = fh.read()
    code = compile(source, plugin_path, "exec")

    lib_prefixes = _lib_prefixes()
    root_real = os.path.normcase(os.path.realpath(root))
    trusted_code_prefixes = tuple(
        os.path.normcase(os.path.realpath(os.path.join(root_real, name)))
        for name in ("core", "common", "plugins", "lib", "config", "chains")
    )
    lab_port = int(args.lab_port)
    blocked = []
    write_mask = (
        getattr(os, "O_WRONLY", 0)
        | getattr(os, "O_RDWR", 0)
        | getattr(os, "O_CREAT", 0)
        | getattr(os, "O_APPEND", 0)
        | getattr(os, "O_TRUNC", 0)
    )

    def _deny(kind: str, detail: str) -> None:
        blocked.append(f"{kind}: {detail}"[:240])
        raise PermissionError(f"沙箱拒绝 {kind}")

    def _in_lib(path) -> bool:
        if isinstance(path, int):
            return True
        try:
            candidate = os.path.normcase(os.path.realpath(os.fspath(path)))
        except (TypeError, ValueError, OSError):
            return False
        all_prefixes = lib_prefixes + trusted_code_prefixes
        return any(candidate == prefix or candidate.startswith(prefix + os.sep) for prefix in all_prefixes)

    def _is_write(mode, flags) -> bool:
        if isinstance(mode, str) and mode:
            return any(ch in mode for ch in ("w", "a", "x", "+"))
        if isinstance(flags, int) and flags:
            return bool(flags & write_mask)
        return False

    def audit(event, event_args):
        if event == "open":
            path = event_args[0] if event_args else None
            mode = event_args[1] if len(event_args) > 1 else None
            flags = event_args[2] if len(event_args) > 2 else None
            if _is_write(mode, flags):
                _deny("file_write", str(path))
            if not _in_lib(path):
                _deny("file_read_outside_stdlib", str(path))
            return
        if event in {
            "os.remove",
            "os.unlink",
            "os.rename",
            "os.replace",
            "os.mkdir",
            "os.makedirs",
            "os.rmdir",
            "os.removedirs",
            "os.chmod",
            "os.chown",
            "os.symlink",
            "os.link",
            "os.truncate",
        }:
            _deny("os_mutation", event)
            return
        if event in {"os.listdir", "os.scandir"}:
            path = event_args[0] if event_args else "."
            if not _in_lib(path):
                _deny("dir_list_outside_stdlib", str(path))
            return
        if event in {"subprocess.Popen", "os.system", "os.exec", "os.spawn", "os.posix_spawn", "os.fork", "os.forkpty"}:
            _deny("process_exec", event)
            return
        if event == "socket.getaddrinfo":
            host = str(event_args[0]).lower() if event_args else ""
            if host not in ("127.0.0.1", "localhost", "::1"):
                _deny("network_dns", host)
            if len(event_args) > 1 and event_args[1] is not None:
                try:
                    if int(event_args[1]) != lab_port:
                        _deny("network_other_port", f"{host}:{event_args[1]}")
                except (TypeError, ValueError):
                    pass
            return
        if event == "socket.connect":
            addr = event_args[1] if len(event_args) > 1 else None
            host = str(addr[0]).lower() if isinstance(addr, tuple) and addr else ""
            port = addr[1] if isinstance(addr, tuple) and len(addr) > 1 else None
            if host not in ("127.0.0.1", "localhost", "::1") or port != lab_port:
                _deny("network_connect", f"{host}:{port}")
            return

    real_stdout = sys.stdout
    captured = io.StringIO()
    payload = {
        "status": "ERROR",
        "name": "",
        "url": "",
        "evidence": "",
        "unknown_reason": "",
        "error": "",
        "meta": {},
        "blocked_events": blocked,
    }
    session = None
    started = time.monotonic()
    try:
        sys.addaudithook(audit)
        sys.stdout = captured
        module = types.ModuleType("factory_draft_plugin")
        module.__file__ = plugin_path
        sys.modules["factory_draft_plugin"] = module
        exec(code, module.__dict__)
        classes = [
            obj
            for obj in vars(module).values()
            if isinstance(obj, type)
            and issubclass(obj, PluginBase)
            and obj is not PluginBase
            and getattr(obj, "__module__", "") == "factory_draft_plugin"
        ]
        if len(classes) != 1:
            raise RuntimeError(f"草稿必须定义且只定义一个 PluginBase 子类，实际 {len(classes)}")
        plugin_cls = classes[0]
        instance = plugin_cls()
        payload["meta"] = {
            key: getattr(instance, key, "")
            for key in (
                "name",
                "cve",
                "severity",
                "category",
                "affected_versions",
                "cvss_vector",
                "compliance",
                "vuln_type",
                "requires_auth",
                "anonymous_probe",
                "exists",
            )
            if key != "exists"
        }
        session = SessionManager(timeout=5)
        surface_account = (args.surface_account or "").strip()
        if surface_account and ":" in surface_account:
            user, _, password = surface_account.partition(":")
            session.surface_account = (user, password)
        result = instance.verify(args.target, session)
        payload.update(
            {
                "status": str(getattr(result, "status", "ERROR")),
                "name": str(getattr(result, "name", "") or ""),
                "url": str(getattr(result, "url", "") or ""),
                "evidence": str(getattr(result, "evidence", "") or ""),
                "unknown_reason": str(getattr(result, "unknown_reason", "") or ""),
                "error": "",
            }
        )
    except PermissionError as exc:
        payload["status"] = "ERROR"
        payload["error"] = f"沙箱拦截: {exc}"
    except Exception as exc:  # noqa: BLE001 - 草稿异常必须转为结构化结果
        payload["status"] = "ERROR"
        payload["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        sys.stdout = real_stdout
        if session is not None:
            try:
                session.close()
            except Exception:
                pass
        payload["duration_ms"] = int((time.monotonic() - started) * 1000)
        real_stdout.write(RESULT_SENTINEL + json.dumps(payload, ensure_ascii=False) + "\n")
        real_stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
