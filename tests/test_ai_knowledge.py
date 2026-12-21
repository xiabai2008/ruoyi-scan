# v2.6 WP-A：本地 BM25 知识库（纯标准库、离线、可解释来源）

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib import ai_knowledge


def test_tokenize_mixed_cjk_and_english():
    tokens = ai_knowledge.tokenize("SQL注入 CVE-2021-44228 任意文件读取")
    assert "sql" in tokens and "cve" in tokens
    assert "任意" in tokens and "文件" in tokens
    assert "读" in tokens


def test_bm25_index_ranks_relevant_doc_first():
    idx = ai_knowledge.BM25Index()
    idx.add("d1", "docs", "SQL 注入", "SQL 注入检测与参数化修复")
    idx.add("d2", "docs", "文件读取", "任意文件读取与路径穿越修复")
    idx.add("d3", "docs", "验证码", "验证码识别与登录流程")
    idx.finalize()
    hits = idx.search("任意文件读取", top_k=2)
    assert hits and hits[0]["id"] == "d2"
    assert hits[0]["score"] > 0
    assert idx.search("", top_k=3) == []
    assert idx.search("不存在的关键词zzz", top_k=3) == []


def test_knowledge_index_covers_all_sources():
    index = ai_knowledge.get_index(refresh=True)
    assert len(index) >= 100
    sources = {doc["source"] for doc in index.docs}
    for expected in ("plugin", "docs", "matcher", "cve", "component", "version"):
        assert expected in sources, expected


def test_knowledge_search_returns_sourced_hits():
    hits = ai_knowledge.search("任意文件读取 resource 下载", top_k=5)
    assert hits
    for hit in hits:
        assert {"id", "source", "title", "text", "score"} <= set(hit)
    assert any(hit["source"] == "plugin" for hit in hits)

    cve_hits = ai_knowledge.search("CVE-2021-44228 log4j", top_k=3)
    assert cve_hits and any("CVE-2021-44228" in hit["title"] for hit in cve_hits)

    matcher_hits = ai_knowledge.search("match_sql_error 报错注入特征", top_k=3)
    assert matcher_hits and any(hit["id"] == "matcher:match_sql_error" for hit in matcher_hits)


def test_format_snippets_has_source_ids_and_limit():
    hits = ai_knowledge.search("任意文件读取", top_k=3)
    text = ai_knowledge.format_snippets(hits, max_chars=200)
    assert "[plugin:" in text or "[docs:" in text
    assert len(text) <= 400


def test_source_refs_drop_text_and_keep_identifiers():
    hits = ai_knowledge.search("任意文件读取", top_k=3)
    refs = ai_knowledge.source_refs(hits)
    assert len(refs) == len(hits)
    for ref, hit in zip(refs, hits):
        assert set(ref) == {"id", "source", "title", "score"}
        assert ref["id"] == hit["id"] and ref["source"] == hit["source"]
        assert "text" not in ref
    assert ai_knowledge.source_refs([]) == []


def test_retrieve_helpers_and_errors_do_not_raise():
    fact_pack = {
        "target": "http://127.0.0.1:18080/",
        "confirmed": [{"name": "任意文件读取", "cve": ""}],
        "unknown": {"reasons": {"insufficient_evidence": 2}},
    }
    assert ai_knowledge.retrieve_for_report(fact_pack, top_k=2)
    assert ai_knowledge.retrieve_for_triage("insufficient_evidence", "任意文件读取", top_k=2)
    assert ai_knowledge.retrieve_for_plugin_generation("文件读取插件", top_k=2)
    assert ai_knowledge.retrieve_for_report({}, top_k=2) == []
    assert isinstance(ai_knowledge.last_build_errors(), list)
