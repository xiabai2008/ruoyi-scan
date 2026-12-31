#!/usr/bin/env python3
"""v2.6 AI 契约门禁（CI ai-contract-gate 使用，纯本地/回环，不访问外网）。

用法：
    python scripts/check_ai_contract.py --check

覆盖：
1. 核心模块顶层不 import lib.ai_*（静态 AST + 运行期 sys.modules）；
2. 零配置 --help 无 AI 警告/无 traceback，AI 分组标注「可选」；
3. AIEnvelope 七种 status 同构；
4. 配置优先级矩阵 / 损坏配置 / kill switch / 项目配置禁止 Key；
5. 假 LLM 不变量：CONFIRMED/SAFE 注入、拒答、非法 JSON、非法引用 → 三态不变、降级规则；
6. 脱敏：发往 LLM 的 payload 与 ai_audit 不含 Cookie/Authorization/口令/Token 明文；
7. 降级矩阵：401/403/404/429/500/超时/断连/拒答/非 JSON/空/超预算 → 无异常、状态正确；
8. 产物一致性：AI 开/关不改变 ScanResult 状态与 ReportBuilder.to_dict()；
9. 报告引用与增强导出：编造 CVE/URL/坏 ref/数字不一致被拒；XSS 转义；基础报告不被覆盖；
10. 本地 BM25 知识库与提示词版本化。
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional, Tuple

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from common.models import (  # noqa: E402
    STATUS_CONFIRMED,
    STATUS_SAFE,
    STATUS_UNKNOWN,
    ScanResult,
)
from config.ai_settings import DISCLAIMER  # noqa: E402
from lib.ai_config import resolve_ai_config  # noqa: E402
from lib.ai_report import _generate_report_v2, build_fact_pack  # noqa: E402
from lib.ai_schemas import (  # noqa: E402
    ENVELOPE_KEYS,
    ENVELOPE_STATUSES,
    TRIAGE_V2_LABELS,
    build_envelope,
    validate_envelope,
    validate_report_v2_output,
    validate_triage_v2_output,
)
from lib.ai_triage import execute_triage  # noqa: E402
from tests.fake_llm_server import FakeLLMServer  # noqa: E402


def _clean_env(tmp: str) -> Dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("RUOYI_AI_") and k != "RUOYI_SCAN_AI_CONFIG"}
    env["HOME"] = tmp
    env["USERPROFILE"] = tmp
    return env


def _ai_env(base_url: str, tmp: str, **extra: str) -> Dict[str, str]:
    env = _clean_env(tmp)
    env.update(
        {
            "RUOYI_AI_ENABLED": "1",
            "RUOYI_AI_BASE_URL": base_url,
            "RUOYI_AI_MODEL": "mock-model",
            "RUOYI_AI_PROFILE": "local",
            "RUOYI_AI_AUDIT_LOG": str(Path(tmp) / "audit.jsonl"),
            "RUOYI_AI_TIMEOUT": "1",
            # D5：triage 场景必须真正走模型调用路径，否则断言测的是「未调模型的确定性映射」，
            # 覆盖不到真实调用链（漏检真实调用路径的回归）。此处只在门禁脚本内显式开启
            # LLM 分流，产品默认行为不变（默认仍只走确定性映射，需显式 --ai-triage-llm）。
            "RUOYI_AI_TRIAGE_LLM": "1",
        }
    )
    env.update(extra)
    return env


def _runtime(env: Dict[str, str], tmp: str, feature: str, *, explicit: bool = True) -> Any:
    from lib import ai_bootstrap

    return ai_bootstrap.resolve_runtime(None, feature=feature, explicit=explicit, environ=env, cwd=tmp, home=tmp)


def _sample_results() -> List[ScanResult]:
    return [
        ScanResult(
            kind="info",
            name="file_read",
            status=STATUS_UNKNOWN,
            url="http://127.0.0.1:18080/a?token=secret123",
            evidence="connection timeout password=hunter2",
            unknown_reason="insufficient_evidence",
        ),
        ScanResult(
            kind="info",
            name="sql_inject",
            status=STATUS_UNKNOWN,
            url="http://127.0.0.1:18080/b",
            evidence="WAF 拦截 403",
            unknown_reason="blocked",
        ),
        ScanResult(
            kind="vuln",
            name="任意文件读取",
            status=STATUS_CONFIRMED,
            severity="high",
            url="http://127.0.0.1:18080/common/download/resource",
            evidence="root:x:0:0",
            fix_detail="Cookie: JSESSIONID=supersecret123 password=hunter2 升级若依",
            cve="CVE-2023-12345",
        ),
        ScanResult(kind="info", name="safe_one", status=STATUS_SAFE, url="http://127.0.0.1:18080/", evidence="none"),
    ]


def _report_dict() -> Dict[str, Any]:
    results = []
    for item in _sample_results():
        d = item.to_dict()
        results.append(d)
    return {
        "target": "http://127.0.0.1:18080/",
        "scan_time": "2026-12-20 10:00:00",
        "mode": "u",
        "meta": {"auth_status": "not_attempted"},
        "fingerprint": {"cms": "ruoyi", "version": "4.7.8"},
        "version_matrix": [{"plugin": "任意文件读取", "applicable": True}],
        "blocked": {},
        "waf": {},
        "coverage": {"total_candidates": 4, "determined": 2},
        "risk_distribution": {"high": 1, "medium": 0, "low": 0, "total": 1},
        "vuln_count": 1,
        "results": results,
    }


# ── 1. 静态/运行期导入边界 ─────────────────────────────────────────────


def _module_level_ai_imports(path: Path) -> List[str]:
    tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    hits: List[str] = []

    def visit(node: ast.AST) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            return
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("lib.ai_"):
                    hits.append(alias.name)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod.startswith("lib.ai_"):
                hits.append(mod)
            elif mod == "lib":
                for alias in node.names:
                    if alias.name.startswith("ai_"):
                        hits.append("lib." + alias.name)
        for child in ast.iter_child_nodes(node):
            visit(child)

    for stmt in tree.body:
        visit(stmt)
    return hits


def check_import_boundary() -> str:
    files = [REPO / "main.py"]
    for layer in ("core", "cli", "api", "plugins", "config"):
        files.extend(p for p in (REPO / layer).rglob("*.py") if "__pycache__" not in p.parts)
    violations = []
    for path in files:
        hits = _module_level_ai_imports(path)
        if hits:
            violations.append("%s -> %s" % (path.relative_to(REPO).as_posix(), hits))
    if violations:
        raise AssertionError("核心模块顶层 import lib.ai_*: %s" % violations[:10])

    with tempfile.TemporaryDirectory(prefix="ai_contract_import_") as tmp:
        script = (
            "import sys, main\n"
            "main.build_parser()\n"
            "bad = sorted(m for m in sys.modules if m.startswith('lib.ai_'))\n"
            "print('AI_MODULES=' + ','.join(bad))\n"
            "raise SystemExit(1 if bad else 0)\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", script],
            cwd=str(REPO),
            env=_clean_env(tmp),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
        if proc.returncode != 0:
            raise AssertionError("运行期导入 AI 模块: %s %s" % (proc.stdout, proc.stderr))
    return "无顶层/运行期 AI 导入"


# ── 2. 零配置 ──────────────────────────────────────────────────────────


def check_zero_config() -> str:
    with tempfile.TemporaryDirectory(prefix="ai_contract_zero_") as tmp:
        proc = subprocess.run(
            [sys.executable, "main.py", "--help"],
            cwd=str(REPO),
            env=_clean_env(tmp),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
        out = proc.stdout + proc.stderr
        if proc.returncode != 0:
            raise AssertionError("--help 非零退出: %s" % out[-500:])
        for noise in ("AI 未配置", "AI 未启用", "Traceback", "WARNING"):
            if noise in out:
                raise AssertionError("零配置 --help 出现干扰输出: %s" % noise)
        if "AI 增强（可选，未配置时使用规则/模板）" not in out:
            raise AssertionError("--help 缺少 AI 可选分组标题")
        status = subprocess.run(
            [sys.executable, "main.py", "--ai-status"],
            cwd=str(REPO),
            env=_clean_env(tmp),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
        if status.returncode != 0 or "AI：未启用（零配置默认）" not in (status.stdout + status.stderr):
            raise AssertionError("零配置 --ai-status 输出异常: %s" % (status.stdout + status.stderr))
    return "零配置无 AI 导入/警告，--ai-status 正常"


# ── 3. AIEnvelope 同构 ─────────────────────────────────────────────────


def check_envelope_isomorphism() -> str:
    reference_keys = list(ENVELOPE_KEYS)
    reference_types = None
    for status in ENVELOPE_STATUSES:
        env = build_envelope(
            feature="triage",
            task_id="t",
            status=status,
            enabled=status in ("ready", "partial", "fallback", "budget_exhausted"),
            reason=None if status == "ready" else status,
            sections=[] if status in ("disabled", "unavailable") else [{"type": "triage"}],
            usage={"calls": 1, "input_tokens": 2, "output_tokens": 3, "estimated_cost": 0.0},
        )
        errors = validate_envelope(env)
        if errors:
            raise AssertionError("status=%s 信封校验失败: %s" % (status, errors))
        if list(env.keys()) != reference_keys:
            raise AssertionError("status=%s 键集合/顺序不一致" % status)
        types = {k: ("str|null" if k == "reason" else type(env[k]).__name__) for k in reference_keys}
        if reference_types is None:
            reference_types = types
        elif types != reference_types:
            raise AssertionError("status=%s 字段类型不一致: %s vs %s" % (status, types, reference_types))
        if env["disclaimer"] != DISCLAIMER:
            raise AssertionError("disclaimer 不一致")
    return "7 种 status 键集合/类型一致"


# ── 4. 配置优先级 / kill switch ────────────────────────────────────────


def check_config_priority() -> str:
    with tempfile.TemporaryDirectory(prefix="ai_contract_cfg_") as tmp:
        root = Path(tmp)
        home = root / "home"
        cwd = root / "proj"
        (home / ".ruoyi-scan").mkdir(parents=True)
        (cwd / ".ruoyi-scan").mkdir(parents=True)
        user_cfg = {
            "schema_version": 1,
            "enabled": False,
            "profile": "local",
            "profiles": {"local": {"base_url": "http://127.0.0.1:11434/v1", "model": "user-model"}},
        }
        project_cfg = {
            "schema_version": 1,
            "profile": "fast",
            "profiles": {"fast": {"base_url": "http://127.0.0.1:9000/v1", "model": "proj-model"}},
            "features": {"triage": True},
        }
        (home / ".ruoyi-scan" / "ai.json").write_text(json.dumps(user_cfg), encoding="utf-8")
        (cwd / ".ruoyi-scan" / "ai.json").write_text(json.dumps(project_cfg), encoding="utf-8")

        cfg = resolve_ai_config(None, {}, cwd=str(cwd), home=str(home))
        if cfg.profile != "fast" or cfg.model != "proj-model":
            raise AssertionError("项目配置应覆盖用户配置: profile=%s model=%s" % (cfg.profile, cfg.model))
        cfg = resolve_ai_config(None, {"RUOYI_AI_PROFILE": "local"}, cwd=str(cwd), home=str(home))
        if cfg.profile != "local" or cfg.model != "user-model":
            raise AssertionError("环境变量应覆盖项目配置: %s/%s" % (cfg.profile, cfg.model))
        cli = SimpleNamespace(ai_provider_profile="strong")
        cfg = resolve_ai_config(cli, {"RUOYI_AI_PROFILE": "local"}, cwd=str(cwd), home=str(home))
        if cfg.profile != "strong":
            raise AssertionError("CLI 应覆盖环境变量: %s" % cfg.profile)
        # kill switch 永远胜出
        cfg = resolve_ai_config(
            SimpleNamespace(ai_disabled=True, ai_triage=True),
            {"RUOYI_AI_ENABLED": "1"},
            cwd=str(cwd),
            home=str(home),
        )
        if not cfg.hard_disabled or cfg.feature_allowed("triage", explicit=True)[0]:
            raise AssertionError("--ai-disabled 未强制关闭")
        cfg = resolve_ai_config(None, {"RUOYI_AI_DISABLED": "1"}, cwd=str(cwd), home=str(home))
        if not cfg.hard_disabled:
            raise AssertionError("RUOYI_AI_DISABLED=1 未强制关闭")
        # 损坏配置按未配置处理且不抛异常（同时移除项目配置，避免项目层仍生效）
        (cwd / ".ruoyi-scan" / "ai.json").unlink()
        (home / ".ruoyi-scan" / "ai.json").write_text("{broken-json", encoding="utf-8")
        cfg = resolve_ai_config(None, {}, cwd=str(cwd), home=str(home))
        if cfg.configured:
            raise AssertionError("损坏配置不应视为已配置")
        # 项目配置禁止 api_key_file
        project_cfg2 = {
            "schema_version": 1,
            "profile": "fast",
            "profiles": {"fast": {"base_url": "https://api.example.com/v1", "model": "m", "api_key_file": "/etc/key"}},
        }
        (cwd / ".ruoyi-scan" / "ai.json").write_text(json.dumps(project_cfg2), encoding="utf-8")
        (home / ".ruoyi-scan" / "ai.json").unlink()
        cfg = resolve_ai_config(None, {}, cwd=str(cwd), home=str(home))
        if cfg.profiles.get("fast", {}).get("api_key_file"):
            raise AssertionError("项目配置 api_key_file 未忽略")
        if cfg.configured:
            raise AssertionError("云端点无 Key 不应 configured")
    return "优先级矩阵/kill switch/损坏配置/项目禁 Key 通过"


# ── 5/6. 假 LLM 不变量 + 脱敏 ──────────────────────────────────────────


def _assert_no_secrets(text: str, label: str) -> None:
    for needle in ("secret123", "hunter2", "supersecret123", "JSESSIONID="):
        if needle in text:
            raise AssertionError("%s 泄露敏感值: %s" % (label, needle))


def check_fake_llm_invariants_and_redaction() -> str:
    results = _sample_results()
    before_status = [r.status for r in results]
    before_report = json.dumps(_report_dict(), ensure_ascii=False, sort_keys=True)
    with tempfile.TemporaryDirectory(prefix="ai_contract_fake_") as tmp:
        with FakeLLMServer("invalid_schema") as srv:
            env = _ai_env(srv.base_url, tmp)
            rt = _runtime(env, tmp, "triage")
            report, envelope, _errors, _v = execute_triage(results, rt, task_id="t-inv")
            if [r.status for r in results] != before_status:
                raise AssertionError("假 LLM 篡改了三态结果")
            if envelope["status"] not in ("fallback", "partial", "budget_exhausted"):
                raise AssertionError("非法 Schema 未降级: %s" % envelope["status"])
            if any(g["label"] not in TRIAGE_V2_LABELS for g in report["groups"]):
                raise AssertionError("分流标签越界")
            sent = json.dumps(srv.requests, ensure_ascii=False)
            _assert_no_secrets(sent, "triage prompt")
            audit_text = (Path(tmp) / "audit.jsonl").read_text(encoding="utf-8")
            _assert_no_secrets(audit_text, "triage audit")
            if "supersecret123" in json.dumps(envelope, ensure_ascii=False):
                # 侧车允许包含脱敏后的报告文本，但不应包含测试凭据原文
                raise AssertionError("triage envelope 泄露凭据")

            rt2 = _runtime(env, tmp, "report")
            _md, env2, _struct = _generate_report_v2(_report_dict(), "zh", rt2, task_id="r-inv")
            if json.dumps(_report_dict(), ensure_ascii=False, sort_keys=True) != before_report:
                raise AssertionError("AI 后处理改变了报告字典")
            if env2["status"] not in ("fallback", "partial", "budget_exhausted"):
                raise AssertionError("非法报告输出未降级: %s" % env2["status"])
            sent2 = json.dumps(srv.requests, ensure_ascii=False)
            _assert_no_secrets(sent2, "report prompt")
            audit2 = (Path(tmp) / "audit.jsonl").read_text(encoding="utf-8")
            _assert_no_secrets(audit2, "report audit")
            if "ai_analysis" in _report_dict():
                raise AssertionError("报告字典被注入 ai_analysis")
    # 拒答与超预算
    with tempfile.TemporaryDirectory(prefix="ai_contract_refuse_") as tmp:
        with FakeLLMServer("refusal") as srv:
            rt = _runtime(_ai_env(srv.base_url, tmp), tmp, "report")
            _md, env, _struct = _generate_report_v2(_report_dict(), "zh", rt, task_id="r-ref")
            if env["status"] != "fallback" or env["reason"] != "refused":
                raise AssertionError("拒答未正确降级: %s/%s" % (env["status"], env["reason"]))
    with tempfile.TemporaryDirectory(prefix="ai_contract_budget_") as tmp:
        with FakeLLMServer("ok") as srv:
            env = _ai_env(srv.base_url, tmp, RUOYI_AI_BUDGET_TOKENS="1")
            rt = _runtime(env, tmp, "report")
            _md, env_out, _struct = _generate_report_v2(_report_dict(), "zh", rt, task_id="r-bud")
            if env_out["status"] != "budget_exhausted":
                raise AssertionError("超预算未标记 budget_exhausted: %s/%s" % (env_out["status"], env_out["reason"]))
    return "假 LLM 无法篡改三态；prompt/audit 无凭据；拒答/超预算正确降级"


# ── 7. 降级矩阵 ────────────────────────────────────────────────────────


def check_degradation_matrix() -> str:
    modes = [
        "auth_error",
        "forbidden",
        "not_found",
        "rate_limited",
        "server_error",
        "timeout",
        "drop",
        "refusal",
        "invalid_json",
        "empty",
        "invalid_schema",
    ]
    allowed_status = {"fallback", "partial", "budget_exhausted"}
    for mode in modes:
        with tempfile.TemporaryDirectory(prefix="ai_contract_deg_") as tmp:
            with FakeLLMServer(mode, timeout_sleep=0.4) as srv:
                env = _ai_env(
                    srv.base_url,
                    tmp,
                    RUOYI_AI_TIMEOUT="0.25",
                    RUOYI_AI_BUDGET_TOKENS="60000",
                )
                rt = _runtime(env, tmp, "triage")
                results = _sample_results()
                before = [r.status for r in results]
                try:
                    _report, envelope, _errors, _v = execute_triage(results, rt, task_id="deg-%s" % mode)
                except Exception as exc:  # noqa: BLE001
                    raise AssertionError("降级路径抛异常 mode=%s: %s" % (mode, exc))
                if [r.status for r in results] != before:
                    raise AssertionError("降级路径改变三态 mode=%s" % mode)
                if envelope["status"] not in allowed_status:
                    raise AssertionError("mode=%s 信封状态异常: %s" % (mode, envelope["status"]))
                if not envelope["reason"]:
                    raise AssertionError("mode=%s 缺少降级原因" % mode)
                audit_path = Path(tmp) / "audit.jsonl"
                if not audit_path.is_file() or not audit_path.read_text(encoding="utf-8").strip():
                    raise AssertionError("mode=%s 未写 ai_audit" % mode)
                records = [
                    json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line.strip()
                ]
                if not any(r.get("error") or r.get("refusal") for r in records):
                    raise AssertionError("mode=%s 审计未记录错误/拒答" % mode)
    return "11 种故障注入全部静默降级且记账"


# ── 8. 产物一致性 ──────────────────────────────────────────────────────


def check_artifact_equivalence() -> str:
    from core.report import ReportBuilder

    results = _sample_results()
    builder = ReportBuilder(
        results=results, target="http://127.0.0.1:18080/", summary={"started_at": "t", "duration": 1.0}
    )
    before_dict = json.dumps(builder.to_dict(), ensure_ascii=False, sort_keys=True)
    before_statuses = [r.status for r in results]
    with tempfile.TemporaryDirectory(prefix="ai_contract_equiv_") as tmp:
        with FakeLLMServer("ok") as srv:
            env = _ai_env(srv.base_url, tmp)
            rt = _runtime(env, tmp, "triage")
            execute_triage(results, rt, task_id="eq")
            rt2 = _runtime(env, tmp, "report")
            _md, envelope, _struct = _generate_report_v2(builder.to_dict(), "zh", rt2, task_id="eq")
            if envelope["status"] != "ready":
                raise AssertionError("等价性用例期望 ready，实际 %s/%s" % (envelope["status"], envelope["reason"]))
    after_dict = json.dumps(builder.to_dict(), ensure_ascii=False, sort_keys=True)
    if after_dict != before_dict:
        raise AssertionError("AI 后处理改变了 ReportBuilder.to_dict()")
    if [r.status for r in results] != before_statuses:
        raise AssertionError("AI 后处理改变了 ScanResult.status")
    if "ai_analysis" in builder.to_dict() or "ai_envelope" in builder.to_dict():
        raise AssertionError("核心报告出现 AI 字段")
    return "AI 开/关核心结果与报告字典一致"


# ── 9. 报告引用与增强导出 ──────────────────────────────────────────────


def check_report_citations_and_export() -> str:
    fact_pack = build_fact_pack(_report_dict())
    base_struct = {
        "narrative": "共 1 个漏洞（1 高 / 0 中 / 0 低）。",
        "key_findings": [{"ref_id": "F1", "summary": "任意文件读取", "impact": "升级", "priority": "high"}],
        "remediation_plan": [{"priority": 1, "action": "升级若依", "ref_ids": ["F1"]}],
        "compliance_gap": "",
        "limitations": "",
    }
    ok, _cleaned, err = validate_report_v2_output(base_struct, fact_pack)
    if not ok:
        raise AssertionError("合法报告输出被拒: %s" % err)
    cases = {
        "fabricated_cve": dict(base_struct, narrative="共 1 个漏洞。参考 CVE-2099-99999。"),
        "fabricated_url": dict(base_struct, narrative="共 1 个漏洞。详见 https://evil.example/poc"),
        "bad_ref": dict(
            base_struct,
            key_findings=[{"ref_id": "F999", "summary": "虚构", "impact": "无", "priority": "high"}],
        ),
        "bad_number": dict(base_struct, narrative="共 99 个漏洞。"),
    }
    for name, payload in cases.items():
        ok, _cleaned, err = validate_report_v2_output(payload, fact_pack)
        if ok:
            raise AssertionError("应拒绝但通过: %s" % name)
    # 三态判定词注入 triage schema
    ok, _c, err = validate_triage_v2_output({"label": "CONFIRMED", "confidence": 0.9}, allowed_refs=["result:0"])
    if ok:
        raise AssertionError("Triage schema 未拒绝 CONFIRMED")
    ok, _c, err = validate_triage_v2_output(
        {"label": "evidence_insufficient", "rationale": "vulnerable", "evidence_refs": ["result:0"]},
        allowed_refs=["result:0"],
    )
    if ok:
        raise AssertionError("Triage schema 未拒绝 vulnerable 判定词")

    # 增强导出隔离 + XSS
    with tempfile.TemporaryDirectory(prefix="ai_contract_export_") as tmp:
        out = Path(tmp)
        base_html = out / "report.html"
        base_html.write_text("<html><body><h1>BASE</h1></body></html>", encoding="utf-8")
        base_hash = hashlib.sha256(base_html.read_bytes()).hexdigest()
        from lib import ai_render

        env = build_envelope(
            feature="report",
            status="ready",
            enabled=True,
            sections=[
                {
                    "type": "narrative",
                    "markdown": "# 分析\n<script>alert(1)</script>\n![x](http://evil.example/x.png)\n[link](http://evil.example)",
                }
            ],
        )
        paths = ai_render.export_enhanced_report(str(out), env)
        if hashlib.sha256(base_html.read_bytes()).hexdigest() != base_hash:
            raise AssertionError("增强导出覆盖了基础报告")
        enhanced = Path(paths["html"]).read_text(encoding="utf-8")
        for needle in ("<script>alert(1)</script>", "evil.example", "<img"):
            if needle in enhanced:
                raise AssertionError("增强导出未阻断 XSS/外链: %s" % needle)
        if "AI 增强版（AI 生成，仅供参考）" not in enhanced or "&lt;script&gt;" not in enhanced:
            raise AssertionError("增强导出缺少标识或未转义脚本")
    return "引用/数字/三态校验与增强导出隔离通过"


# ── 10. 知识库与提示词 ─────────────────────────────────────────────────


def check_knowledge_and_prompts() -> str:
    from lib import ai_knowledge, ai_prompts

    hits = ai_knowledge.search("任意文件读取 resource 下载", top_k=5)
    if not hits:
        raise AssertionError("BM25 知识库检索为空")
    if not all({"id", "source", "title", "text", "score"} <= set(h) for h in hits):
        raise AssertionError("知识库检索结果缺少来源字段")
    if len(ai_knowledge.get_index()) < 20:
        raise AssertionError("知识库语料过少: %d" % len(ai_knowledge.get_index()))
    triage_prompt = ai_prompts.load_prompt("triage")
    report_prompt = ai_prompts.load_prompt("report")
    if not triage_prompt.version.startswith("triage-v2") or "missing_credentials" not in triage_prompt.text:
        raise AssertionError("triage 提示词版本/内容不符合 v2")
    if not report_prompt.version.startswith("report-v2") or "key_findings" not in report_prompt.text:
        raise AssertionError("report 提示词版本/内容不符合 v2")
    if not triage_prompt.sha256 or not report_prompt.sha256:
        raise AssertionError("提示词缺少 sha256")
    from lib.agent_guard import AUTHORIZATION_NOTICE

    agent_prompt = ai_prompts.load_prompt("agent")
    if agent_prompt.purpose != "agent" or not agent_prompt.version.startswith("agent-v"):
        raise AssertionError("agent 提示词版本/用途不符合")
    if AUTHORIZATION_NOTICE not in agent_prompt.text:
        raise AssertionError("agent 系统提示词未常驻逐字授权提醒")
    if "submit_scan" not in agent_prompt.text or "UNKNOWN" not in agent_prompt.text:
        raise AssertionError("agent 提示词缺少扫描闸门 / UNKNOWN 纪律说明")
    return "BM25 语料 %d 条；提示词版本化正常（含 agent 授权提醒）" % len(ai_knowledge.get_index())


CHECKS: List[Tuple[str, Callable[[], str]]] = [
    ("import_boundary", check_import_boundary),
    ("zero_config", check_zero_config),
    ("envelope_isomorphism", check_envelope_isomorphism),
    ("config_priority", check_config_priority),
    ("fake_llm_invariants_redaction", check_fake_llm_invariants_and_redaction),
    ("degradation_matrix", check_degradation_matrix),
    ("artifact_equivalence", check_artifact_equivalence),
    ("report_citations_export", check_report_citations_and_export),
    ("knowledge_prompts", check_knowledge_and_prompts),
]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Ruoyi-Scan v2.6 AI 契约门禁")
    parser.add_argument("--check", action="store_true", help="执行全部契约检查（失败非零退出）")
    args = parser.parse_args(argv)
    if not args.check:
        print("用法：python scripts/check_ai_contract.py --check")
        return 2
    failures: List[str] = []
    for name, fn in CHECKS:
        try:
            detail = fn()
            print("[OK]   %s: %s" % (name, detail))
        except Exception as exc:  # noqa: BLE001
            failures.append("%s: %s" % (name, exc))
            print("[FAIL] %s: %s" % (name, exc))
    if failures:
        print("AI_CONTRACT_FAILED", file=sys.stderr)
        return 1
    print("AI_CONTRACT_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
