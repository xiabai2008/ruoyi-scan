"""冻结 CLI ``ruoyi-scan.exe --agent`` 离线端到端冒烟（提示词 + 中文 UTF-8 管道）。

为什么需要这一步：
- v2.7.2 官方 CLI exe 与 PyPI wheel 都漏打 ``prompts/ai/*.md``，``--agent`` 必回 ``prompt_unavailable``；
- 只补提示词后，冻结包 stdin 未按 UTF-8 解码，中文里的 0x80 字节变成 surrogate 字符，
  网关缓存键编码抛 ``UnicodeEncodeError`` 被吞成 ``internal_error``。
两者在源码 checkout 里都不会复现，必须用**脱离源码 cwd、不设置 PYTHONUTF8/PYTHONIOENCODING**
的真实管道子进程来验。

用法（仓库根或任意目录均可）：
    python scripts/check_cli_agent_smoke.py --exe tools/cli_build/dist/ruoyi-scan.exe

全程只连接本地回环 ``tests.fake_llm_server.FakeLLMServer``，零外网请求、无需真实 API Key。
退出码：0 通过；失败时抛 SystemExit 非零退出。
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List, Optional

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from tests.fake_llm_server import FakeLLMServer  # noqa: E402

COMMON_FORBIDDEN_MARKERS = (
    "prompt_unavailable",
    "提示词加载失败",
    "internal_error",
)
OK_FORBIDDEN_MARKERS = COMMON_FORBIDDEN_MARKERS + (
    "AI 调用失败",
    "claim_mismatch",
    "已降级",
)
REPLY_MARKER = "查询完毕"


def _run_once(exe: Path, mode: str, expect_ok: bool) -> None:
    with FakeLLMServer(mode) as srv, tempfile.TemporaryDirectory(prefix="rs-cli-agent-smoke-") as tmp:
        home = Path(tmp) / "home"
        cwd = Path(tmp) / "cwd"
        home.mkdir(parents=True, exist_ok=True)
        cwd.mkdir(parents=True, exist_ok=True)

        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith("RUOYI_AI_") and k not in ("PYTHONUTF8", "PYTHONIOENCODING", "RUOYI_SCAN_AI_CONFIG")
        }
        env.update(
            {
                "USERPROFILE": str(home),
                "HOME": str(home),
                "RUOYI_AI_ENABLED": "1",
                "RUOYI_AI_BASE_URL": srv.base_url,
                "RUOYI_AI_MODEL": "smoke-model",
                "RUOYI_AI_API_KEY": "local-smoke-key",
                "RUOYI_AI_BUDGET_TOKENS": "200000",
                "RUOYI_AI_MAX_CALLS": "10",
            }
        )
        # 用 UTF-8 字节喂 stdin（不经过父进程 locale 编码），且子进程无 PYTHONUTF8：
        # 完全复刻真实用户在 Windows 终端/管道下的中文输入场景。
        payload = "你可以列出什么任务\n/exit\n".encode("utf-8")
        proc = subprocess.run(
            [
                str(exe),
                "--agent",
                "--db-path",
                str(Path(tmp) / "tasks.db"),
                "--no-cta",
                "--no-pause",
            ],
            input=payload,
            cwd=str(cwd),
            env=env,
            capture_output=True,
            timeout=120,
        )
        out = (proc.stdout + proc.stderr).decode("utf-8", errors="replace")
        # 打印尾部供 CI 日志排查（输出仅含本地假 Key 与假模型回复，不含真实凭据）
        print(out[-2500:], flush=True)

        if proc.returncode != 0:
            raise SystemExit(f"[FAIL] CLI --agent 退出码非 0：{proc.returncode}")
        forbidden = OK_FORBIDDEN_MARKERS if expect_ok else COMMON_FORBIDDEN_MARKERS
        for marker in forbidden:
            if marker in out:
                raise SystemExit(f"[FAIL] CLI --agent 输出命中失败标记 {marker!r}")
        if not srv.requests:
            raise SystemExit("[FAIL] 本地假模型未收到任何请求（Agent 未真正发起模型调用）")
        if expect_ok and REPLY_MARKER not in out:
            raise SystemExit(f"[FAIL] 未看到正常模型回复标记 {REPLY_MARKER!r}")
        if not expect_ok and "auth_error" not in out:
            raise SystemExit("[FAIL] auth_error 故障模式下未如实呈现鉴权失败信息")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="冻结 CLI --agent 提示词与中文管道离线冒烟")
    parser.add_argument("--exe", default=str(REPO / "tools" / "cli_build" / "dist" / "ruoyi-scan.exe"))
    args = parser.parse_args(argv)
    exe = Path(args.exe).resolve()
    if not exe.is_file():
        raise SystemExit(f"[FAIL] 找不到冻结可执行文件：{exe}")

    _run_once(exe, "agent", expect_ok=True)
    print("[OK] prompts + UTF-8 中文管道正常问答通过", flush=True)
    _run_once(exe, "auth_error", expect_ok=False)
    print("[OK] auth_error 故障如实降级、进程不崩溃通过", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
