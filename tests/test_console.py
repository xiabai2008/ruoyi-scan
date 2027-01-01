# G2：控制台编码兜底测试（Windows ANSI 代码页可移植性）
import io
import os
import subprocess
import sys
from unittest import mock

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from common.console import force_utf8_stdin, force_utf8_stdio


def test_force_utf8_stdio_reconfigures():
    """TextIO 流被 reconfigure 为 utf-8 + replace（初始 cp1252 模拟英文 Windows）"""
    out = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    err = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
        force_utf8_stdio()
    assert out.encoding == "utf-8", out.encoding
    assert out.errors == "replace", out.errors
    assert err.encoding == "utf-8"


def test_force_utf8_stdio_tolerates_unreconfigurable():
    """无 reconfigure 属性的流（测试捕获管道/旧包装）静默跳过不抛异常"""

    class Legacy:
        pass

    legacy_out, legacy_err = Legacy(), Legacy()
    with mock.patch("sys.stdout", legacy_out), mock.patch("sys.stderr", legacy_err):
        force_utf8_stdio()  # 不应抛 AttributeError


def test_force_utf8_stdio_tolerates_closed_stream():
    """已关闭流抛 ValueError 时静默跳过"""

    class Closed(io.StringIO):
        def reconfigure(self, **kw):
            raise ValueError("I/O operation on closed file")

    with mock.patch("sys.stdout", Closed()), mock.patch("sys.stderr", io.StringIO()):
        force_utf8_stdio()  # 不应抛 ValueError


def test_force_utf8_stdio_none_stream():
    """stdout/stderr 为 None（pythonw 场景）不抛异常"""
    with mock.patch("sys.stdout", None), mock.patch("sys.stderr", None):
        force_utf8_stdio()


def test_force_utf8_stdin_decodes_utf8_pipe_bytes_cleanly():
    """模拟冻结包管道 stdin：初始 cp1252 + surrogateescape 会把「什」的 0x80 字节解成 surrogate"""
    raw = "你可以做什么\n".encode("utf-8")
    assert b"\x80" in raw  # 「什」的第三个字节就是 0x80
    sin = io.TextIOWrapper(io.BytesIO(raw), encoding="cp1252", errors="surrogateescape")
    with mock.patch("sys.stdin", sin):
        # 未重配置时确实读出 surrogate（证明测试夹具能反向复现）
        # 重配置后读到干净 UTF-8
        force_utf8_stdin()
        assert sin.encoding == "utf-8"
        assert sin.errors == "replace"
        text = sin.read()
    assert "你可以做什么" in text, text
    assert not any(0xD800 <= ord(ch) <= 0xDFFF for ch in text), repr(text)


def test_force_utf8_stdin_tolerates_unreconfigurable_and_none():
    class Legacy:
        pass

    with mock.patch("sys.stdin", Legacy()):
        force_utf8_stdin()
    with mock.patch("sys.stdin", None):
        force_utf8_stdin()


def test_gateway_cache_key_survives_surrogate_in_messages():
    """即使上游混入 surrogate 字符，缓存键哈希也不抛 UnicodeEncodeError"""
    from types import SimpleNamespace

    from lib.ai_gateway import AIGateway

    cfg = SimpleNamespace(data_level="redacted")
    gw = AIGateway.__new__(AIGateway)
    gw.cfg = cfg
    digest = gw._cache_key([{"role": "user", "content": "你可以\udc80什么"}], "v1", "m")
    assert isinstance(digest, str) and len(digest) == 64


def _isolated_env(tmp_path):
    """子进程环境：清掉 AI 配置（保证零配置等价）+ 固定 HOME + 模拟 cp1252 控制台"""
    env = {k: v for k, v in os.environ.items() if not k.startswith("RUOYI_AI_") and k != "RUOYI_SCAN_AI_CONFIG"}
    env.update({"HOME": str(tmp_path), "USERPROFILE": str(tmp_path), "PYTHONIOENCODING": "cp1252"})
    return env


def test_agent_cli_entry_survives_cp1252_console(tmp_path):
    """内置 Agent CLI 入口在 cp1252 控制台下打印中文不崩溃

    复现：Windows 上 stdout 是管道时默认取 ANSI 代码页（英文系统 cp1252），
    未重配置时 print 中文触发 UnicodeEncodeError，进程退出码 1。
    入口（run_agent_mode）强制 UTF-8 + errors=replace 后应正常退出。
    """
    script = (
        "import sys\n"
        "from types import SimpleNamespace\n"
        "from cli.agent_runner import run_agent_mode\n"
        "sys.exit(run_agent_mode(SimpleNamespace(db_path=r'%s')))\n" % (tmp_path / "agent.db").as_posix()
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=PROJECT_ROOT,
        env=_isolated_env(tmp_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    out = proc.stdout + proc.stderr
    assert "UnicodeEncodeError" not in out, out
    # AI 未启用 → 零配置等价：退出码 2（不是崩溃的 1）
    assert proc.returncode == 2, out
    assert "未启用（可选）" in proc.stdout, out


def test_api_app_entry_survives_cp1252_console(tmp_path):
    """Web API 应用入口在 cp1252 控制台下打印中文不崩溃

    create_app 是可被直接调用的入口（uvicorn --factory / 脚本 / 桌面端侧车），
    入口处固定 UTF-8 后，调用方随后的中文输出不再触发 UnicodeEncodeError。
    """
    script = (
        "from api.app import create_app\n"
        "app = create_app(db_path=r'%s')\n"
        "print('中文输出')\n" % (tmp_path / "api.db").as_posix()
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=PROJECT_ROOT,
        env=_isolated_env(tmp_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    out = proc.stdout + proc.stderr
    assert "UnicodeEncodeError" not in out, out
    assert proc.returncode == 0, out
    assert "中文输出" in proc.stdout, out


if __name__ == "__main__":
    import pytest

    pytest.main([__file__, "-v", "--tb=short"])
