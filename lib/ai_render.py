"""WP-I 侧车与增强导出：AIEnvelope 写入 report.ai.json、独立表、独立增强报告。

核心原则（§13.4）：AI 只是旁路消费者——基础报告/核心 DTO 零改动；增强导出写到
`report.ai.html` / `report.ai.pdf`，永不覆盖基础报告。
"""

from __future__ import annotations

import html
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from config.ai_settings import DISCLAIMER
from lib.ai_config import atomic_write_json, atomic_write_text
from lib.ai_guard import render_markdown_html, sanitize_markdown
from lib.ai_schemas import build_envelope, normalize_usage

SIDECAR_FILENAME = "report.ai.json"
# 不同功能各写各的侧车，避免同时跑 triage + report 时后写者覆盖前者（按 feature 分文件）
TRIAGE_SIDECAR_FILENAME = "triage.ai.json"
RESCAN_PLAN_SIDECAR_FILENAME = "rescan_plan.ai.json"
SIDECAR_FILENAMES = {
    "report": SIDECAR_FILENAME,
    "triage": TRIAGE_SIDECAR_FILENAME,
    "rescan_plan": RESCAN_PLAN_SIDECAR_FILENAME,
}
_SAFE_FEATURE_RE = re.compile(r"[^A-Za-z0-9_-]+")


def sidecar_filename_for(envelope: Dict[str, Any]) -> str:
    """按信封 feature 决定侧车文件名；非 report 功能绝不写 report.ai.json（防同跑覆盖）。"""
    feature = str(envelope.get("feature", "") or "").strip().lower()
    if feature in SIDECAR_FILENAMES:
        return SIDECAR_FILENAMES[feature]
    if feature:
        safe = _SAFE_FEATURE_RE.sub("_", feature).strip("_") or "unnamed"
        return "%s.ai.json" % safe
    return SIDECAR_FILENAME


ENHANCED_BANNER = "AI 增强版（AI 生成，仅供参考）"


def envelope_from_runtime(
    runtime: Any,
    *,
    feature: str,
    task_id: str = "",
    prompt_version: str = "",
    status: Optional[str] = None,
    reason: Optional[str] = None,
    sections: Optional[List[Any]] = None,
    warnings: Optional[List[str]] = None,
    usage: Optional[Dict[str, Any]] = None,
    disclaimer: Optional[str] = None,
) -> Dict[str, Any]:
    """根据运行时状态构造信封；disabled/not_configured/unavailable 自动对齐 reason。"""
    cfg = getattr(runtime, "config", None)
    rt_status = getattr(runtime, "status", "disabled")
    rt_reason = getattr(runtime, "reason", None)
    final_status = status or rt_status
    final_reason = reason if reason is not None else rt_reason
    if final_status in ("disabled", "not_configured", "unavailable") and reason is None:
        final_reason = rt_reason
    return build_envelope(
        feature=feature,
        task_id=task_id,
        status=final_status,
        enabled=bool(getattr(runtime, "enabled", False)),
        reason=final_reason,
        provider=str(getattr(cfg, "provider", "") or ""),
        model=str(getattr(cfg, "model", "") or ""),
        profile=str(getattr(cfg, "profile", "") or ""),
        prompt_version=prompt_version,
        data_level=str(getattr(cfg, "data_level", "redacted") or "redacted"),
        usage=normalize_usage(usage),
        sections=sections or [],
        warnings=list(warnings or []) + list(getattr(cfg, "warnings", []) or []),
        disclaimer=disclaimer or DISCLAIMER,
    )


def write_sidecar(
    report_dir: str,
    envelope: Dict[str, Any],
    filename: Optional[str] = None,
) -> str:
    """把 AIEnvelope 写到报告目录（原子写，不触碰基础报告文件）。

    filename 缺省时按信封的 feature 选文件：report → report.ai.json、triage → triage.ai.json、
    rescan_plan → rescan_plan.ai.json；其他 feature 写 <feature>.ai.json，绝不回落覆盖 report.ai.json。
    """
    out_dir = Path(report_dir or ".")
    out_dir.mkdir(parents=True, exist_ok=True)
    target = filename or sidecar_filename_for(envelope)
    path = out_dir / target
    atomic_write_json(path, envelope)
    return str(path)


def read_sidecar(report_dir_or_file: str, filename: str = SIDECAR_FILENAME) -> Optional[Dict[str, Any]]:
    path = Path(report_dir_or_file)
    if path.is_dir():
        path = path / filename
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def save_envelope_storage(storage: Any, task_id: str, envelope: Dict[str, Any]) -> None:
    """尽力写入独立 ai_analyses 表（失败不影响主流程）。"""
    if storage is None or not task_id:
        return
    try:
        storage.save_ai_analysis(task_id, str(envelope.get("feature", "")), envelope)
    except Exception:  # noqa: BLE001
        pass


def _section_plain_text(section: Any) -> str:
    if not isinstance(section, dict):
        return str(section)
    for key in ("markdown", "text", "content"):
        value = section.get(key)
        if isinstance(value, str) and value.strip():
            return sanitize_markdown(value)
    body = {k: v for k, v in section.items() if k not in ("markdown", "text", "content")}
    return json.dumps(body, ensure_ascii=False, indent=2)


def _render_appendix_html(envelope: Dict[str, Any]) -> str:
    parts: List[str] = [
        '<section class="ai-enhanced-appendix" data-ai-generated="1">',
        "<h2>%s</h2>" % html.escape(ENHANCED_BANNER),
        '<p class="ai-disclaimer">%s</p>' % html.escape(str(envelope.get("disclaimer") or DISCLAIMER)),
        '<p class="ai-meta">feature=%s · model=%s · status=%s · prompt=%s</p>'
        % (
            html.escape(str(envelope.get("feature", ""))),
            html.escape(str(envelope.get("model", ""))),
            html.escape(str(envelope.get("status", ""))),
            html.escape(str(envelope.get("prompt_version", ""))),
        ),
    ]
    for section in envelope.get("sections") or []:
        sec_type = ""
        if isinstance(section, dict):
            sec_type = str(section.get("type", ""))
            raw_markdown = section.get("markdown")
            if isinstance(raw_markdown, str) and raw_markdown.strip():
                parts.append("<h3>%s</h3>" % html.escape(sec_type or "AI 分析"))
                parts.append('<div class="ai-markdown">%s</div>' % render_markdown_html(raw_markdown))
                continue
        parts.append("<h3>%s</h3>" % html.escape(sec_type or "AI 分析"))
        text = _section_plain_text(section)
        parts.append("<pre>%s</pre>" % html.escape(text, quote=True))
    parts.append("</section>")
    return "\n".join(parts)


def render_enhanced_html(base_html: str, envelope: Dict[str, Any]) -> str:
    """把基础报告 HTML 与 AI 附录拼成独立增强版 HTML 字符串（不写盘、不改基础报告）。"""
    banner = '<div class="ai-enhanced-banner" data-ai-generated="1">%s</div>' % html.escape(ENHANCED_BANNER)
    appendix = _render_appendix_html(envelope)
    if base_html:
        if "<body" in base_html.lower():
            idx = base_html.lower().find("<body")
            close = base_html.find(">", idx)
            if close != -1:
                result = base_html[: close + 1] + "\n" + banner + "\n" + base_html[close + 1 :]
            else:
                result = banner + "\n" + base_html
        else:
            result = banner + "\n" + base_html
        lower = result.lower()
        end_body = lower.rfind("</body>")
        if end_body != -1:
            result = result[:end_body] + "\n" + appendix + "\n" + result[end_body:]
        else:
            result = result + "\n" + appendix
        return result
    return (
        '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">'
        "<title>%s</title></head><body>\n%s\n%s\n</body></html>" % (html.escape(ENHANCED_BANNER), banner, appendix)
    )


def export_enhanced_html(report_dir: str, envelope: Dict[str, Any], *, stem: str = "report") -> str:
    """生成独立增强版 HTML（基础报告原样 + 末尾 AI 附录），不覆盖基础报告。"""
    out_dir = Path(report_dir or ".")
    out_dir.mkdir(parents=True, exist_ok=True)
    base_html_path = out_dir / ("%s.html" % stem)
    if base_html_path.is_file():
        try:
            base_html = base_html_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            base_html = ""
    else:
        base_html = ""
    result = render_enhanced_html(base_html, envelope)
    out_path = out_dir / ("%s.ai.html" % stem)
    atomic_write_text(out_path, result)
    return str(out_path)


def export_enhanced_pdf(report_dir: str, envelope: Dict[str, Any], *, stem: str = "report") -> Optional[str]:
    """生成独立增强版 PDF（可选依赖 reportlab；缺失时返回 None，不抛异常）。"""
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.cidfonts import UnicodeCIDFont
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
    except ImportError:
        return None
    try:
        out_dir = Path(report_dir or ".")
        out_dir.mkdir(parents=True, exist_ok=True)
        font_name = "STSong-Light"
        try:
            pdfmetrics.registerFont(UnicodeCIDFont(font_name))
        except Exception:  # noqa: BLE001
            font_name = "Helvetica"
        title_style = ParagraphStyle("AiTitle", fontName=font_name, fontSize=16, leading=22, spaceAfter=8)
        body_style = ParagraphStyle("AiBody", fontName=font_name, fontSize=10, leading=15, spaceAfter=6)
        doc = SimpleDocTemplate(
            str(out_dir / ("%s.ai.pdf" % stem)),
            pagesize=A4,
            leftMargin=16 * mm,
            rightMargin=16 * mm,
            topMargin=16 * mm,
            bottomMargin=16 * mm,
        )
        story: List[Any] = [
            Paragraph(html.escape(ENHANCED_BANNER), title_style),
            Paragraph(html.escape(str(envelope.get("disclaimer") or DISCLAIMER)), body_style),
            Paragraph(
                html.escape(
                    "feature=%s · model=%s · status=%s"
                    % (envelope.get("feature", ""), envelope.get("model", ""), envelope.get("status", ""))
                ),
                body_style,
            ),
            Spacer(1, 6),
        ]
        for section in envelope.get("sections") or []:
            text = _section_plain_text(section)
            sec_type = section.get("type", "") if isinstance(section, dict) else ""
            if sec_type:
                story.append(Paragraph(html.escape(str(sec_type)), title_style))
            safe = html.escape(text).replace("\n", "<br/>")
            story.append(Paragraph(safe, body_style))
        doc.build(story)
        return str(out_dir / ("%s.ai.pdf" % stem))
    except Exception:  # noqa: BLE001 - 可选增强导出失败不影响主流程
        return None


def export_enhanced_report(
    report_dir: str,
    envelope: Dict[str, Any],
    *,
    stem: str = "report",
    want_pdf: bool = True,
) -> Dict[str, str]:
    """显式增强导出：返回实际生成的文件映射（html / pdf）。"""
    result: Dict[str, str] = {}
    result["html"] = export_enhanced_html(report_dir, envelope, stem=stem)
    if want_pdf:
        pdf_path = export_enhanced_pdf(report_dir, envelope, stem=stem)
        if pdf_path:
            result["pdf"] = pdf_path
    return result


__all__ = [
    "ENHANCED_BANNER",
    "RESCAN_PLAN_SIDECAR_FILENAME",
    "SIDECAR_FILENAMES",
    "SIDECAR_FILENAME",
    "TRIAGE_SIDECAR_FILENAME",
    "sidecar_filename_for",
    "envelope_from_runtime",
    "export_enhanced_html",
    "export_enhanced_pdf",
    "export_enhanced_report",
    "read_sidecar",
    "render_enhanced_html",
    "save_envelope_storage",
    "write_sidecar",
]
