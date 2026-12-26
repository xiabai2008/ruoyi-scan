"""CLI 报告生成与后处理（从 run_mode 抽出，保持 CLI/API 分工清晰）。

层：控制层（cli）｜上游：runner.run_mode｜下游：core.report / lib.*
先读：docs/CONCEPTS.md#12-报告管线
"""

from __future__ import annotations

import datetime
import os
from argparse import Namespace
from typing import Any, Dict, List

from common.models import ScanResult, unknown_reason_label
from core.coverage import top_reasons
from core.report import ReportBuilder
from lib.colors import GREEN, RED, RESET, SEPARATOR, YELLOW


def run_cli_report(
    args: Namespace,
    req: Any,
    all_results: List[ScanResult],
    target_normalized: str,
    label: str,
    duration: float,
    detected_fingerprint: Dict[str, Any],
    orch: Any,
    surface_status: str,
    formats: Any,
) -> None:
    """生成 CLI 报告并执行全部后处理（模板/整改/降噪/基线/差异/通知/AI 解读）。"""
    started_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    report_label = label
    if req.template:
        from lib.scan_profiles import get_template

        template_obj = get_template(req.template)
        if template_obj and template_obj.report_label:
            report_label = template_obj.report_label
    # E3：版本对照矩阵（检测版本 vs 各插件适用性）
    # CLI 传 report_dir="" 由自己出报告，orchestrator 的矩阵分支被整体跳过——
    # 若不在此补算，报告的 version_matrix 恒为空、版本对照表不显示（2026-09-19 修复）。
    version_matrix = []
    try:
        fp_cms = req.cms or detected_fingerprint.get("cms", "")
        fp_version = detected_fingerprint.get("version", "")
        if fp_cms and fp_version:
            from common.models import FingerprintResult
            from core.loader import load_plugins
            from core.router import Router
            from core.ruoyi_versions import build_version_matrix

            fp_obj = FingerprintResult(
                cms=fp_cms,
                version=fp_version,
                confidence=detected_fingerprint.get("confidence", 0.0),
                matched=list(detected_fingerprint.get("matched", [])),
                variant=detected_fingerprint.get("variant", ""),
            )
            # 用未过滤候选集：矩阵要展示「哪些插件因版本被跳过」
            cands = Router().candidates(fp_obj) or load_plugins("plugins.ruoyi")
            version_matrix = build_version_matrix(fp_version, cands)
    except Exception:
        version_matrix = []  # 矩阵生成失败不影响报告主体

    summary = {
        "started_at": started_at,
        "duration": duration,
        "request_count": getattr(orch, "last_request_count", 0),
        "plugin_metrics": list(getattr(orch, "last_plugin_metrics", [])),
        "blocked": getattr(orch, "last_block_info", {}),
        "waf": getattr(orch, "last_waf_info", {}),
        "mode": report_label,
        "auth_status": {
            "admin": req.auth_status,
            "surface": surface_status,
        },
        "version_matrix": version_matrix,
        "fingerprint": {
            "cms": req.cms or detected_fingerprint.get("cms", ""),
            "version": detected_fingerprint.get("version", ""),
            "variant": detected_fingerprint.get("variant", ""),
            "confidence": 1.0 if req.cms else detected_fingerprint.get("confidence", 0.0),
            "matched": ["manual"] if req.cms else detected_fingerprint.get("matched", []),
        },
    }
    builder = ReportBuilder(
        results=all_results,
        target=target_normalized,
        summary=summary,
        dedup=not args.no_dedup,
        # v2.5 WP-1/2：覆盖度来自编排器同源收口；报告形状默认 v2（additive）
        coverage=getattr(orch, "last_coverage", None),
        report_schema=getattr(req, "report_schema", "v2"),
    )
    paths = builder.render_all(args.report, formats=formats)
    dist = builder.risk_distribution()
    print(SEPARATOR)
    print(
        f"{YELLOW}[*]扫描摘要：耗时 {duration:.2f}s "
        f"风险分布 高{dist['high']}/中{dist['medium']}/低{dist['low']} "
        f"合计 {dist['total']} 个漏洞{RESET}"
    )
    cov = getattr(orch, "last_coverage", None)
    if cov is not None:
        top_txt = "、".join(f"{unknown_reason_label(code)} {n}" for code, n in top_reasons(cov, 3)) or "无"
        print(
            f"{YELLOW}[*]判定覆盖：有效判定率 {cov.effective_rate * 100:.1f}%"
            f"（确定 {cov.determined}/{cov.total_candidates}，已执行 {cov.executed}）；"
            f"UNKNOWN 主要原因：{top_txt}{RESET}"
        )
    dr = builder.dedup_report()
    if dr and not args.no_dedup and dr.merged_groups > 0:
        print(
            f"{YELLOW}[*]去重统计：原始 {dr.original_count} 条 → 聚合后 {dr.aggregated_count} 条"
            f"（{dr.merged_groups} 组合并）{RESET}"
        )
    for p in paths:
        print(f"{GREEN}[*]报告已生成：{p}{RESET}")

    _run_report_postprocess(args, builder)


def _run_report_postprocess(args: Namespace, builder: ReportBuilder) -> None:
    """报告生成后的可选后处理（模板/整改/降噪/基线/差异/通知/AI 解读）。"""
    # G5：合规报告模板渲染（安服交付物定制）
    if getattr(args, "report_template", None):
        from lib.report_docx_template import render_docx_template

        tpl_out = os.path.join(args.report, "report_custom.docx")
        tpl_path = render_docx_template(args.report_template, builder, tpl_out)
        if tpl_path:
            print(f"{GREEN}[*]模板报告已生成：{tpl_path}{RESET}")

    # G5：整改复测工作流（--remediation 基线对比 → 整改验证报告）
    if getattr(args, "remediation", None):
        from lib.remediation import run_remediation

        rem_paths = run_remediation(args, builder)
        for rp in rem_paths:
            print(f"{GREEN}[*]整改验证报告已生成：{rp}{RESET}")

    # G3：UNKNOWN 分流 v2（默认确定性映射；--ai-triage-llm 显式开启 LLM 细分，三态纪律不受影响）
    if getattr(args, "ai_triage", False) or getattr(args, "ai_triage_llm", False):
        from lib.ai_bootstrap import load_ai_module

        triage_mod = load_ai_module("triage")
        if triage_mod is None:
            _emit_ai_unavailable_hint(args)
        else:
            triage_mod.run_ai_triage_mode(args, builder=builder)

    # D20：保存基线 / 差异对比
    if getattr(args, "save_baseline", False):
        from lib.diff_scan import save_baseline

        baseline_path = os.path.join(args.report, "baseline.json")
        save_baseline(builder.to_dict(), baseline_path)
        print(f"{GREEN}[*]基线已保存：{baseline_path}{RESET}")
    if getattr(args, "diff", None):
        from lib.diff_scan import diff_reports, load_report, render_diff_report

        try:
            old_report = load_report(args.diff)
            diff = diff_reports(old_report, builder.to_dict())
            print(f"{SEPARATOR}")
            print(f"{YELLOW}[*]差异对比结果（vs {args.diff}）{RESET}")
            print(f"    {GREEN}🆕 新增: {diff.total_new} 个{RESET}")
            print(f"    {GREEN}✅ 已修复: {diff.total_fixed} 个{RESET}")
            print(f"    {YELLOW}⚠️ 状态变化: {diff.total_changed} 个{RESET}")
            print(f"    {YELLOW}⏳ 未变: {diff.total_persisted} 个{RESET}")
            diff_paths = render_diff_report(diff, os.path.join(args.report, "diff"))
            for dp in diff_paths:
                print(f"{GREEN}[*]差异报告：{dp}{RESET}")
        except FileNotFoundError as e:
            print(f"{RED}[!]差异对比失败: {e}{RESET}")
        except Exception as e:
            print(f"{RED}[!]差异对比异常: {e}{RESET}")

    # D21：告警通知
    if getattr(args, "notify", None):
        from lib.notifier import parse_notify_arg, send_notifications

        notifications = parse_notify_arg(args.notify)
        if notifications:
            send_notifications(notifications, builder, verbose=True)

    # E8：AI 报告解读（--ai-report zh|en）—— v2.6 走统一网关/护栏/侧车
    if getattr(args, "ai_report", None):
        from lib import ai_bootstrap
        from lib.ai_bootstrap import load_ai_module

        report_mod = load_ai_module("report")
        if report_mod is None:
            _emit_ai_unavailable_hint(args)
        else:
            lang = args.ai_report
            if lang not in ("zh", "en"):
                lang = "zh"
            print(f"{YELLOW}[*]AI 漏洞分析生成中（%s）...{RESET}" % lang)
            runtime = ai_bootstrap.resolve_runtime(args, feature="report", explicit=True)
            envelope_holder: Dict[str, Any] = {}
            try:
                analysis_path = report_mod.run_ai_report_mode(
                    args.report,
                    builder.to_dict(),
                    lang=lang,
                    args=args,
                    runtime=runtime,
                    task_id=str(getattr(args, "_task_id", "") or ""),
                    envelope_out=envelope_holder,
                )
                if envelope_holder:
                    setattr(args, "_ai_last_envelope", envelope_holder)
            except Exception as e:
                # 兜底：AI 后处理异常绝不产生 traceback / 阻断扫描
                from common.logger import get_logger

                get_logger(__name__).debug("AI 报告解读异常，已忽略: %s", e)
                analysis_path = ""
            # v2.6.1 BUG-01：成功/降级提示必须依据信封 status，降级时不得打印绿色「已生成」
            _emit_report_ai_outcome(args, envelope_holder or None, analysis_path)

    # v2.6 WP-I：显式增强导出（独立文件 report.ai.html/pdf，永不覆盖基础报告）
    if getattr(args, "ai_embed", False):
        _export_ai_enhanced(args)

    # --ai-strict：仅 CI 显式开启时，AI 降级且无可用内容返回非零退出码
    _maybe_ai_strict_exit(args)


def _emit_ai_unavailable_hint(args: Namespace) -> None:
    if getattr(args, "_ai_hint_shown", False):
        return
    try:
        setattr(args, "_ai_hint_shown", True)
    except Exception:
        pass
    from config.ai_settings import NOT_CONFIGURED_HINT
    from lib.output import emit

    emit(NOT_CONFIGURED_HINT)


def _emit_report_ai_outcome(args: Namespace, envelope: Any, analysis_path: str) -> None:
    """按 AIEnvelope.status 输出分析结果提示（v2.6.1 BUG-01/02）。"""
    from lib.ai_feedback import emit_verbose_fallback

    status = str((envelope or {}).get("status") or "") if isinstance(envelope, dict) else ""
    reason = str((envelope or {}).get("reason") or "-") if isinstance(envelope, dict) else "-"
    if status == "ready":
        print(f"{GREEN}[*]AI 分析已生成：{analysis_path}{RESET}")
        return
    if not analysis_path:
        print(f"{YELLOW}[!]AI 分析未生成（status={status or 'unknown'}，reason={reason}），已回退规则/模板模式{RESET}")
    else:
        print(
            f"{YELLOW}[!]AI 分析不可用（status={status or 'unknown'}，reason={reason}），"
            f"已回退规则/模板模式：{analysis_path}{RESET}"
        )
    emit_verbose_fallback(args, envelope, feature="report")


def _export_ai_enhanced(args: Namespace) -> None:
    from pathlib import Path

    from lib import ai_bootstrap, ai_render
    from lib.ai_feedback import emit_verbose_fallback

    out_dir = getattr(args, "report", None)
    if not out_dir:
        return
    envelope = ai_render.read_sidecar(out_dir)
    if envelope is None:
        runtime = ai_bootstrap.resolve_runtime(args, feature="report", explicit=True)
        from lib.ai_feedback import emit_config_warnings

        emit_config_warnings(args, getattr(runtime, "config", None))
        envelope = ai_render.envelope_from_runtime(
            runtime,
            feature="report",
            task_id=str(getattr(args, "_task_id", "") or ""),
            prompt_version="report-v2.2.0",
        )
        ai_render.write_sidecar(out_dir, envelope)
    stem = "report"
    base_dir = Path(out_dir)
    if not (base_dir / "report.html").is_file():
        candidates = [p for p in base_dir.glob("*.html") if not p.name.endswith(".ai.html")]
        if len(candidates) == 1:
            stem = candidates[0].stem
    paths = ai_render.export_enhanced_report(out_dir, envelope, stem=stem)
    status = str(envelope.get("status") or "")
    reason = str(envelope.get("reason") or "-")
    for p in paths.values():
        if status == "ready":
            print(f"{GREEN}[*]AI 增强版报告已生成：{p}{RESET}")
        else:
            print(
                f"{YELLOW}[!]AI 不可用（status={status or 'unknown'}，reason={reason}），"
                f"增强版报告使用模板/规则内容：{p}{RESET}"
            )
    if status != "ready":
        emit_verbose_fallback(args, envelope, feature="report")


def _maybe_ai_strict_exit(args: Namespace) -> None:
    if not getattr(args, "ai_strict", False):
        return
    explicit = bool(
        getattr(args, "ai_triage", False)
        or getattr(args, "ai_triage_llm", False)
        or getattr(args, "ai_report", None)
        or getattr(args, "ai_embed", False)
        or getattr(args, "ai_rescan_plan", None)
        or getattr(args, "with_ai_plan", False)
        or getattr(args, "plan_step", None)
    )
    if not explicit:
        return
    envelope = getattr(args, "_ai_last_envelope", None)
    if not isinstance(envelope, dict):
        out_dir = getattr(args, "report", None)
        if out_dir:
            from lib import ai_render

            envelope = ai_render.read_sidecar(out_dir)
    if not isinstance(envelope, dict):
        return
    status = str(envelope.get("status", ""))
    if status in ("fallback", "unavailable", "budget_exhausted", "not_configured", "disabled"):
        import sys

        reason = envelope.get("reason") or "-"
        print(f"[!]--ai-strict：AI 请求降级（status={status}，reason={reason}），返回非零退出码")
        sys.exit(3)
