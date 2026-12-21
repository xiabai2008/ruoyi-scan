"""WP-A 本地知识库：纯 Python BM25（零第三方依赖，离线可用）。

语料来源（§6.1.3）：
- 插件元数据（name/description/vuln_type/affected_versions/fix/cve）；
- docs/plugin_dev.md、docs/CONCEPTS.md、docs/version-matrix.md 关键段落；
- lib/matcher.py 的特征函数名与说明；
- data/cve_offline.json、data/component_cve_map.json；
- core/ruoyi_versions.py 的版本里程碑与变体信息。

设计约束：
- 只用标准库；按需懒加载 + 进程内缓存；任何语料读取失败都跳过而不是抛异常；
- 检索结果带来源标识（source/id/title），供 prompt few-shot 与审计追溯；
- 不把整套知识库塞进 prompt：调用方按 top_k 取少量片段。
"""

from __future__ import annotations

import ast
import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

REPO = Path(__file__).resolve().parents[1]

_CJK_RE = re.compile(r"[\u4e00-\u9fff]+")
_WORD_RE = re.compile(r"[a-z0-9_]+")
_SECTION_RE = re.compile(r"(?m)^(#{1,3})\s+(.+?)\s*$")
_MAX_CHUNK_CHARS = 1400


def tokenize(text: Any) -> List[str]:
    """中英混合轻量分词：英文/数字按词，中文按单字 + 二元组（无需 jieba）。"""
    raw = str(text or "").lower()
    tokens: List[str] = _WORD_RE.findall(raw)
    for seg in _CJK_RE.findall(raw):
        tokens.extend(seg)
        if len(seg) > 1:
            tokens.extend(seg[i : i + 2] for i in range(len(seg) - 1))
    return tokens


class BM25Index:
    """BM25Okapi 内存索引（k1=1.5, b=0.75），纯标准库实现。"""

    def __init__(self, k1: float = 1.5, b: float = 0.75) -> None:
        self.k1 = k1
        self.b = b
        self.docs: List[Dict[str, Any]] = []
        self._doc_tf: List[Counter[str]] = []
        self._doc_len: List[int] = []
        self._df: Counter[str] = Counter()
        self._avgdl = 0.0

    def add(self, doc_id: str, source: str, title: str, text: str, meta: Optional[Dict[str, Any]] = None) -> None:
        tokens = tokenize("%s\n%s\n%s" % (title, source, text))
        if not tokens:
            return
        tf = Counter(tokens)
        self.docs.append(
            {
                "id": str(doc_id),
                "source": str(source),
                "title": str(title),
                "text": str(text),
                "meta": dict(meta or {}),
            }
        )
        self._doc_tf.append(tf)
        self._doc_len.append(len(tokens))
        for token in tf:
            self._df[token] += 1

    def finalize(self) -> None:
        total = sum(self._doc_len)
        self._avgdl = (total / len(self._doc_len)) if self._doc_len else 0.0

    def __len__(self) -> int:
        return len(self.docs)

    def search(self, query: str, top_k: int = 5, source: Optional[str] = None) -> List[Dict[str, Any]]:
        if not self.docs:
            return []
        terms = [t for t in tokenize(query) if t]
        if not terms:
            return []
        n_docs = len(self.docs)
        scores: Dict[int, float] = {}
        for term in set(terms):
            df = self._df.get(term, 0)
            if df <= 0:
                continue
            idf = math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5))
            for idx, tf in enumerate(self._doc_tf):
                freq = tf.get(term, 0)
                if freq <= 0:
                    continue
                if source and self.docs[idx]["source"] != source:
                    continue
                dl = self._doc_len[idx] or 1
                denom = freq + self.k1 * (1.0 - self.b + self.b * dl / (self._avgdl or 1.0))
                scores[idx] = scores.get(idx, 0.0) + idf * (freq * (self.k1 + 1.0) / denom)
        ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))[: max(0, int(top_k))]
        out: List[Dict[str, Any]] = []
        for idx, score in ranked:
            item = dict(self.docs[idx])
            item["score"] = round(float(score), 4)
            out.append(item)
        return out


def _split_markdown_sections(text: str, source: str, path: Path) -> Iterable[Tuple[str, str, str]]:
    """按标题切分 Markdown，长段落再按字符上限切片。产出 (doc_id, title, chunk)。"""
    matches = list(_SECTION_RE.finditer(text))
    sections: List[Tuple[str, str]] = []
    if not matches:
        sections.append((path.name, text))
    else:
        if matches[0].start() > 0:
            intro = text[: matches[0].start()].strip()
            if intro:
                sections.append((path.name, intro))
        for i, match in enumerate(matches):
            end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
            title = match.group(2).strip()
            body = text[match.start() : end].strip()
            sections.append((title, body))
    for idx, (title, body) in enumerate(sections):
        if not body:
            continue
        chunks = (
            [body]
            if len(body) <= _MAX_CHUNK_CHARS
            else [body[i : i + _MAX_CHUNK_CHARS] for i in range(0, len(body), _MAX_CHUNK_CHARS)]
        )
        for cidx, chunk in enumerate(chunks):
            yield "%s:%s:%d:%d" % (source, path.name, idx, cidx), title, chunk


def _load_markdown_docs(index: BM25Index, errors: List[str]) -> None:
    targets = (
        ("docs", REPO / "docs" / "CONCEPTS.md"),
        ("plugin_dev", REPO / "docs" / "plugin_dev.md"),
        ("version_matrix", REPO / "docs" / "version-matrix.md"),
    )
    for source, path in targets:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append("%s: %s" % (path.name, type(exc).__name__))
            continue
        for doc_id, title, chunk in _split_markdown_sections(text, source, path):
            index.add(doc_id, source, title, chunk, meta={"path": str(path.relative_to(REPO))})


def _load_plugin_docs(index: BM25Index, errors: List[str]) -> None:
    try:
        from core import loader
    except Exception as exc:  # noqa: BLE001
        errors.append("loader: %s" % type(exc).__name__)
        return
    try:
        packages = list(loader.discover_plugin_packages())
    except Exception as exc:  # noqa: BLE001
        errors.append("discover_plugin_packages: %s" % type(exc).__name__)
        return
    for package in packages:
        try:
            classes = loader.load_plugins(package)
        except Exception as exc:  # noqa: BLE001
            errors.append("%s: %s" % (package, type(exc).__name__))
            continue
        for cls in classes:
            name = str(getattr(cls, "name", "") or cls.__name__)
            fields = {
                "package": package,
                "class": cls.__name__,
                "name": name,
                "category": getattr(cls, "category", ""),
                "severity": getattr(cls, "severity", ""),
                "cve": getattr(cls, "cve", ""),
                "vuln_type": getattr(cls, "vuln_type", ""),
                "affected_versions": getattr(cls, "affected_versions", ""),
                "description": getattr(cls, "description", ""),
                "fix": getattr(cls, "fix", ""),
                "requires_auth": bool(getattr(cls, "requires_auth", False)),
                "path_scope": getattr(cls, "path_scope", ""),
            }
            text = "\n".join("%s: %s" % (key, value) for key, value in fields.items() if value not in ("", None, False))
            index.add(
                "plugin:%s.%s" % (package, cls.__name__),
                "plugin",
                name,
                text,
                meta={"package": package, "class": cls.__name__, "cve": fields["cve"]},
            )


def _load_matcher_docs(index: BM25Index, errors: List[str]) -> None:
    path = REPO / "lib" / "matcher.py"
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, SyntaxError) as exc:
        errors.append("matcher: %s" % type(exc).__name__)
        return
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            doc = ast.get_docstring(node) or ""
            args = [a.arg for a in node.args.args]
            text = "函数 %s(%s)\n%s" % (node.name, ", ".join(args), doc)
            index.add("matcher:%s" % node.name, "matcher", node.name, text, meta={"line": node.lineno})


def _load_cve_docs(index: BM25Index, errors: List[str]) -> None:
    path = REPO / "data" / "cve_offline.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        errors.append("cve_offline: %s" % type(exc).__name__)
        data = {}
    entries = data.get("entries") if isinstance(data, dict) else None
    if isinstance(entries, list):
        for item in entries:
            if not isinstance(item, dict):
                continue
            cve_id = str(item.get("id", "") or "")
            if not cve_id:
                continue
            text = "组件 %s | CVSS %s | %s | 修复 %s | %s" % (
                item.get("component", ""),
                item.get("cvss", ""),
                item.get("severity", ""),
                item.get("fix", ""),
                item.get("description", ""),
            )
            index.add(
                "cve:%s" % cve_id,
                "cve",
                "%s %s" % (cve_id, item.get("component", "")),
                text,
                meta={"component": item.get("component", ""), "cvss": item.get("cvss", "")},
            )

    map_path = REPO / "data" / "component_cve_map.json"
    try:
        comp_map = json.loads(map_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        errors.append("component_cve_map: %s" % type(exc).__name__)
        return
    if isinstance(comp_map, dict):
        for component, rows in comp_map.items():
            if not isinstance(rows, list):
                continue
            parts = []
            for row in rows:
                if not isinstance(row, dict):
                    continue
                parts.append(
                    "范围 %s | %s | 修复 %s | CVSS %s | %s"
                    % (
                        row.get("range", ""),
                        row.get("cve", ""),
                        row.get("fix", ""),
                        row.get("cvss", ""),
                        row.get("note", ""),
                    )
                )
            if parts:
                index.add(
                    "component:%s" % component,
                    "component",
                    str(component),
                    "\n".join(parts),
                    meta={"component": str(component)},
                )


def _load_version_docs(index: BM25Index, errors: List[str]) -> None:
    try:
        from core import ruoyi_versions
    except Exception as exc:  # noqa: BLE001
        errors.append("ruoyi_versions: %s" % type(exc).__name__)
        return
    milestones = getattr(ruoyi_versions, "RUOYI_VERSION_MILESTONES", {})
    if isinstance(milestones, dict):
        for version, info in milestones.items():
            text = "若依版本 %s: %s" % (version, json.dumps(info, ensure_ascii=False, default=str))
            index.add("version:%s" % version, "version", "RuoYi %s" % version, text)
    variants = getattr(ruoyi_versions, "RUOYI_VARIANT_INFO", {})
    if isinstance(variants, dict):
        for name, info in variants.items():
            text = "若依变体 %s: %s" % (name, json.dumps(info, ensure_ascii=False, default=str))
            index.add("variant:%s" % name, "version", "variant %s" % name, text)


_CACHE: Dict[str, Any] = {"index": None, "errors": []}


def build_index() -> Tuple[BM25Index, List[str]]:
    """构建完整索引（不缓存）；供测试与重建使用。"""
    index = BM25Index()
    errors: List[str] = []
    _load_plugin_docs(index, errors)
    _load_markdown_docs(index, errors)
    _load_matcher_docs(index, errors)
    _load_cve_docs(index, errors)
    _load_version_docs(index, errors)
    index.finalize()
    return index, errors


def get_index(refresh: bool = False) -> BM25Index:
    """懒加载 + 进程内缓存。"""
    cached = _CACHE.get("index")
    if refresh or not isinstance(cached, BM25Index):
        built, errors = build_index()
        _CACHE["index"] = built
        _CACHE["errors"] = errors
        return built
    return cached


def last_build_errors() -> List[str]:
    get_index()
    return list(_CACHE.get("errors") or [])


def search(query: str, top_k: int = 5, source: Optional[str] = None, *, refresh: bool = False) -> List[Dict[str, Any]]:
    """检索本地语料，返回 [{id, source, title, text, score, meta}]。"""
    return get_index(refresh=refresh).search(query, top_k=top_k, source=source)


def format_snippets(entries: List[Dict[str, Any]], max_chars: int = 1200) -> str:
    """把检索结果格式化为带来源标识的 few-shot 片段（限制总长度）。"""
    parts: List[str] = []
    used = 0
    for item in entries:
        title = str(item.get("title", ""))
        text = " ".join(str(item.get("text", "")).split())
        if len(text) > 360:
            text = text[:360] + "…"
        block = "[%s:%s] %s :: %s" % (item.get("source", ""), item.get("id", ""), title, text)
        if used + len(block) > max_chars and parts:
            break
        parts.append(block)
        used += len(block)
    return "\n".join(parts)


def source_refs(entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """把检索结果压缩为可落审计的来源标识（id/source/title/score，不含正文）。"""
    refs: List[Dict[str, Any]] = []
    for item in entries or []:
        if not isinstance(item, dict):
            continue
        refs.append(
            {
                "id": str(item.get("id", "")),
                "source": str(item.get("source", "")),
                "title": str(item.get("title", "")),
                "score": round(float(item.get("score", 0) or 0), 4),
            }
        )
    return refs


def retrieve_for_triage(reason: str, plugin: str, top_k: int = 3) -> List[Dict[str, Any]]:
    query = "UNKNOWN 原因码 %s 插件 %s 分流 下一步动作" % (reason, plugin)
    return search(query, top_k=top_k, source="docs")


def retrieve_for_report(fact_pack: Dict[str, Any], top_k: int = 3) -> List[Dict[str, Any]]:
    names = []
    for item in fact_pack.get("confirmed", []) if isinstance(fact_pack.get("confirmed"), list) else []:
        if isinstance(item, dict):
            names.append(str(item.get("name", "")))
            names.append(str(item.get("cve", "")))
    reasons = fact_pack.get("unknown", {}).get("reasons", {}) if isinstance(fact_pack.get("unknown"), dict) else {}
    query = " ".join(names + [str(r) for r in reasons.keys()] + [str(fact_pack.get("target", ""))])
    if not query.strip():
        return []
    return search(query, top_k=top_k)


def retrieve_for_plugin_generation(description: str, top_k: int = 5) -> List[Dict[str, Any]]:
    return search(description, top_k=top_k)


__all__ = [
    "BM25Index",
    "build_index",
    "format_snippets",
    "get_index",
    "last_build_errors",
    "retrieve_for_plugin_generation",
    "retrieve_for_report",
    "retrieve_for_triage",
    "search",
    "source_refs",
    "tokenize",
]
