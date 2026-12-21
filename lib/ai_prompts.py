"""版本化提示词加载与哈希（WP-A §6.1.3）。

提示词文件位于 prompts/ai/*.md，文件头用注释声明 version 与 purpose::

    <!--
    version: triage-v2.0.0
    purpose: triage
    -->

缓存键与审计记录 `prompt_version + prompt_sha256`，提示词变更视为行为变更。
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional

_PROMPTS_DIR = Path(__file__).resolve().parent.parent / "prompts" / "ai"
_HEADER_RE = re.compile(r"^\s*<!--(.*?)-->\s*", re.DOTALL)
_META_RE = re.compile(r"^\s*(version|purpose)\s*:\s*(.+?)\s*$", re.MULTILINE)


@dataclass
class PromptTemplate:
    name: str
    version: str
    purpose: str
    text: str
    sha256: str

    def render(self, **kwargs: object) -> str:
        """安全渲染：仅替换调用方显式提供的占位符，未提供时保留原文。"""
        out = self.text
        for key, value in kwargs.items():
            out = out.replace("{%s}" % key, str(value))
        return out


def parse_prompt_text(text: str, name: str = "") -> PromptTemplate:
    meta: Dict[str, str] = {}
    body = text
    match = _HEADER_RE.match(text)
    if match:
        for line in match.group(1).splitlines():
            m = _META_RE.match(line)
            if m:
                meta[m.group(1)] = m.group(2).strip()
        body = text[match.end() :]
    version = meta.get("version", "v0")
    purpose = meta.get("purpose", name or "unknown")
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
    return PromptTemplate(
        name=name or purpose,
        version=version,
        purpose=purpose,
        text=body.strip(),
        sha256=digest,
    )


def load_prompt(name: str, prompts_dir: Optional[Path] = None) -> PromptTemplate:
    base = prompts_dir or _PROMPTS_DIR
    path = base / (name if name.endswith(".md") else name + ".md")
    text = path.read_text(encoding="utf-8")
    return parse_prompt_text(text, name=path.stem)


def try_load_prompt(name: str, prompts_dir: Optional[Path] = None) -> Optional[PromptTemplate]:
    try:
        return load_prompt(name, prompts_dir=prompts_dir)
    except OSError:
        return None


def prompt_purpose(name: str) -> str:
    prompt = try_load_prompt(name)
    return prompt.purpose if prompt else ""


__all__ = ["PromptTemplate", "load_prompt", "parse_prompt_text", "prompt_purpose", "try_load_prompt"]
