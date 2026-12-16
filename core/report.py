"""报告渲染：HTML / JSON / CSV + 按需加载 PDF/Word/Excel/SARIF。

层：能力层（core）｜上游：orchestrator/cli/api｜下游：report_* 格式器
先读：docs/CONCEPTS.md#12-报告管线
"""

# 报告渲染：HTML / JSON / CSV（标准库 json/csv/string 模板，无第三方依赖）
import csv
import datetime
import html as html_module
import io
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, cast

from common.logger import get_logger
from common.models import (
    SEVERITY_CN,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    STATUS_CONFIRMED,
    STATUS_SAFE,
    STATUS_UNKNOWN,
    ScanResult,
    unknown_reason_action,
    unknown_reason_label,
)
from common.paths import safe_filename, safe_join
from config import settings
from lib.attribution import ATTR_KEY, SCOPE_HOST, scope_of
from lib.star_cta import REPO_URL

logger = get_logger(__name__)


def _attribution_text(result: Any) -> str:
    """归属列的文本：宿主级写原因，站点级留空。

    留空而不是写「站点级」：绝大多数结果是站点级，满屏「站点级」等于没有信息量；
    空列在有异常项时反而更醒目。
    """
    if scope_of(result) != SCOPE_HOST:
        return ""
    info = (getattr(result, "extra", None) or {}).get(ATTR_KEY) or {}
    reason = info.get("reason", "") if isinstance(info, dict) else ""
    return f"宿主级：{reason}" if reason else "宿主级"


def _unknown_reason_text(result: Any) -> str:
    """「未判定原因」列文本：仅 UNKNOWN 且原因码非空时展示中文标签。"""
    if getattr(result, "status", "") != STATUS_UNKNOWN:
        return ""
    code = str(getattr(result, "unknown_reason", "") or "")
    if not code:
        return ""
    return unknown_reason_label(code)


def _normalize_auth_status(value: Any) -> Dict[str, str]:
    """把 auth_status 归一为 {"admin": ..., "surface": ...}。

    兼容旧报告/旧调用方的字符串形式：字符串视为 admin 状态，surface 记为未尝试。
    两类状态必须分开：主扫描（--auth-login）失败不等于 --auth-surface 失败，
    后者用自己的独立会话，可能成功并产出 CONFIRMED。

    F6-3：mfa_required 是独立状态（不是笼统 failed），旧数据里的 mfa/otp 也归一到这里，
    报告读者据此判断「需要人工完成二次验证」而不是「口令错误」。
    """

    def _one(v: Any) -> str:
        s = str(v or "not_attempted")
        return "mfa_required" if s in ("mfa", "otp", "mfa_required") else s

    if isinstance(value, dict):
        return {
            "admin": _one(value.get("admin", "not_attempted")),
            "surface": _one(value.get("surface", "not_attempted")),
        }
    if isinstance(value, str) and value:
        return {"admin": _one(value), "surface": "not_attempted"}
    return {"admin": "not_attempted", "surface": "not_attempted"}


class ReportBuilder:
    """扫描报告构建器：HTML（风险着色+修复建议）/ JSON（供 CI）/ CSV

    字段：漏洞名称、URL、危害等级（高/中/低）、证据、修复建议
    摘要：目标、耗时、请求数、风险分布、扫描时间
    """

    def __init__(
        self,
        results: Optional[List[ScanResult]] = None,
        target: str = "",
        summary: Optional[Dict[str, Any]] = None,
        dedup: bool = True,
        coverage: Optional[Any] = None,
        report_schema: str = "v2",
    ) -> None:
        self.results = results or []
        self.target = target
        # summary: {duration, request_count, started_at, ended_at, mode, fingerprint}
        self.summary = summary or {}
        # D8: 结果去重聚合（渲染前合并同指纹漏洞，可 --no-dedup 关闭）
        self.dedup_enabled = dedup
        # v2.5 WP-1：覆盖度（CoverageReport 或已序列化 dict；None=不输出该章节）
        self.coverage = coverage
        # v2.5 WP-2：报告形状 v1=省略 coverage/evidence_v2 新键；v2=additive 新形状
        self.report_schema = report_schema if report_schema in ("v1", "v2") else "v2"
        self._cached_effective: Optional[List[Any]] = None  # 缓存去重后结果
        self._cached_dedup_report: Optional[Any] = None  # 缓存去重统计

    def _effective_results(self) -> List[ScanResult]:
        """返回渲染用结果：dedup=True 时返回去重聚合后结果，否则返回原始结果

        去重层位于 ReportBuilder 渲染前（不破坏 ScanEngine 契约），
        AggregatedVuln 鸭子类型兼容 ScanResult，现有渲染方法零改动即可接受。
        """
        if not self.dedup_enabled:
            return self.results
        if self._cached_effective is None:
            from core.dedup import aggregate

            self._cached_effective, self._cached_dedup_report = aggregate(self.results)
        return cast(List[ScanResult], self._cached_effective)

    def dedup_report(self) -> Any:
        """返回去重统计报告（dedup 关闭时返回 None）"""
        if not self.dedup_enabled:
            return None
        if self._cached_dedup_report is None:
            self._effective_results()  # 触发计算
        return self._cached_dedup_report

    def add(self, result: ScanResult) -> None:
        self.results.append(result)
        # 新结果加入后必须失效去重缓存，否则后续 risk_distribution/to_html/to_dict/to_csv
        # 会继续使用旧的 _cached_effective/_cached_dedup_report，新结果被静默漏报
        self._cached_effective = None
        self._cached_dedup_report = None

    # 风险分布：仅统计 CONFIRMED 漏洞
    def risk_distribution(self) -> Dict[str, int]:
        """统计确认漏洞的严重度分布（UNKNOWN/SAFE 不计入）

        Returns:
            dict: {"high": n, "medium": n, "low": n, "total": n, "host_level": n}

        host_level 是 total 的**子集**（不是并列项）：这些 CONFIRMED 探的是目标主机的
        另一个端口，资产无法证明属于该站点。批量扫描时同一个宿主 Redis 会在每份站点
        报告里各报一次，读者据此就能分辨「这是站点的漏洞」还是「这台机器上还有别的
        服务」。total 口径保持不变，避免动摇既有报表与 CI 基线。
        """
        dist: Dict[str, int] = {"high": 0, "medium": 0, "low": 0, "total": 0, "host_level": 0}
        for r in self._effective_results():
            if r.status != STATUS_CONFIRMED:
                continue
            dist["total"] += 1
            # dist 的键名与严重度取值相同（high/medium/low），因此可直接用 r.severity 作下标
            if r.severity in dist:
                dist[r.severity] += 1
            if scope_of(r) == SCOPE_HOST:
                dist["host_level"] += 1
        return dist

    # 仅保留确认存在的漏洞条目（UNKNOWN/SAFE 不计入漏洞数，见开发方案 §三 Step 4）
    def confirmed_results(self) -> List[ScanResult]:
        """返回全部 CONFIRMED 结果（HTML/PDF/Word 等各格式的漏洞明细均取自这里）"""
        return [r for r in self._effective_results() if r.status == STATUS_CONFIRMED]

    def compliance_summary(self) -> Dict[str, List[Dict[str, Any]]]:
        """G5：合规映射聚合（等保 2.0 条款 / OWASP Top 10 两个维度）

        从 CONFIRMED 结果的 compliance 字段（{'等保2.0': '8.1.4', 'OWASP': 'A03:2021'}）
        聚合：哪个条款命中多少漏洞、涉及哪些漏洞名——报告级合规章节的数据源。

        Returns:
            {
                'dengbao': [{'clause': '8.1.4', 'count': 3, 'names': [...]}, ...]（按 count 降序）,
                'owasp':   [{'category': 'A01:2021', 'count': 2, 'names': [...]}, ...],
            }
        """
        dengbao: Dict[str, List[str]] = {}
        owasp: Dict[str, List[str]] = {}
        for r in self.confirmed_results():
            comp = getattr(r, "compliance", None) or {}
            name = r.name
            clause = comp.get("等保2.0", "")
            if clause:
                dengbao.setdefault(clause, []).append(name)
            category = comp.get("OWASP", "")
            if category:
                owasp.setdefault(category, []).append(name)

        def _sorted(mapping: Dict[str, List[str]], key_name: str) -> List[Dict[str, Any]]:
            return [
                {key_name: k, "count": len(v), "names": sorted(v)}
                for k, v in sorted(mapping.items(), key=lambda kv: (-len(kv[1]), kv[0]))
            ]

        return {"dengbao": _sorted(dengbao, "clause"), "owasp": _sorted(owasp, "category")}

    def render_compliance_html(self) -> str:
        """G5：合规章节 HTML（等保 2.0 条款表 + OWASP 类别表）"""
        summary = self.compliance_summary()
        if not summary["dengbao"] and not summary["owasp"]:
            return ""

        def _table(title: str, headers: Tuple[str, str, str], rows: List[Dict[str, Any]], label_key: str) -> str:
            if not rows:
                return ""
            body = "".join(
                f"<tr><td>{html_module.escape(str(item[label_key]))}</td>"
                f"<td>{item['count']}</td>"
                f"<td>{html_module.escape('、'.join(item['names']))}</td></tr>"
                for item in rows
            )
            return (
                f"<h3>{title}</h3>"
                f"<table><thead><tr><th>{headers[0]}</th><th>{headers[1]}</th><th>{headers[2]}</th></tr></thead>"
                f"<tbody>{body}</tbody></table>"
            )

        parts = [
            "<h2>合规映射（等保 2.0 / OWASP Top 10）</h2>",
            "<p>按已确认漏洞的合规标签聚合；条款以编号呈现，便于对照 GB/T 22239-2019 与 OWASP 官方定义核实。</p>",
            _table("等级保护 2.0 条款命中", ("条款", "漏洞数", "涉及漏洞"), summary["dengbao"], "clause"),
            _table("OWASP Top 10 类别命中", ("类别", "漏洞数", "涉及漏洞"), summary["owasp"], "category"),
        ]
        return "".join(parts)

    def sorted_results(self, confirmed_first: bool = True) -> List[ScanResult]:
        """排序结果：CONFIRMED 在前，同状态按危害度 high→medium→low→其他排序"""
        sev_order = {SEVERITY_HIGH: 0, SEVERITY_MEDIUM: 1, SEVERITY_LOW: 2}
        status_order = {STATUS_CONFIRMED: 0, STATUS_UNKNOWN: 1, STATUS_SAFE: 2}

        def key(r: ScanResult) -> Tuple[int, int, str]:
            s = status_order.get(r.status, 99)
            v = sev_order.get(r.severity, 99)
            # confirmed_first=False 时状态键恒为 0，等价于按危害度+名称排序
            return (s if confirmed_first else 0, v, r.name)

        return sorted(self._effective_results(), key=key)

    def _coverage_dict(self) -> Optional[Dict[str, Any]]:
        """覆盖度字典；v1 报告形状省略新字段（兼容严格 schema 的旧消费者）。"""
        if self.report_schema == "v1":
            return None
        cov = self.coverage
        if cov is None:
            return None
        if isinstance(cov, dict):
            return dict(cov)
        to_dict = getattr(cov, "to_dict", None)
        return cast(Dict[str, Any], to_dict()) if callable(to_dict) else None

    def _render_results_payload(self) -> List[Dict[str, Any]]:
        rows = [r.to_dict() for r in self._effective_results()]
        if self.report_schema == "v1":
            for row in rows:
                row.pop("evidence_v2", None)
        return rows

    def _evidence_cell_html(self, result: Any) -> str:
        """证据单元格：原文 + v2 结构化证据折叠区（v1 形状不渲染）。"""
        text = html_module.escape(str(getattr(result, "evidence", "") or ""))
        evidence_v2 = getattr(result, "evidence_v2", None)
        if self.report_schema == "v1" or evidence_v2 is None:
            return text
        if hasattr(evidence_v2, "to_dict"):
            data = evidence_v2.to_dict()
        elif isinstance(evidence_v2, dict):
            data = evidence_v2
        else:
            return text
        parts: List[str] = []
        for key in (
            "request_digest",
            "response_digest",
            "session_id",
            "attribution",
            "plugin_version",
            "target_base",
            "soft404_baseline",
        ):
            value = data.get(key)
            if value:
                parts.append(f"<div><b>{key}</b>: {html_module.escape(str(value))}</div>")
        features = data.get("matched_features") or []
        if features:
            parts.append(
                "<div><b>matched_features</b>: " + html_module.escape("; ".join(str(x) for x in features)) + "</div>"
            )
        exclusions = data.get("negative_exclusions") or []
        if exclusions:
            parts.append(
                "<div><b>negative_exclusions</b>: "
                + html_module.escape("; ".join(str(x) for x in exclusions))
                + "</div>"
            )
        if not parts:
            return text
        return text + '<details class="evidence-v2"><summary>证据详情 v2</summary>' + "".join(parts) + "</details>"

    def _render_coverage_html(self) -> str:
        """覆盖度章节（v2.5 WP-1）：有效判定率 + actionability + 原因码分布。"""
        cov = self._coverage_dict()
        if not cov:
            return ""
        total = int(cov.get("total_candidates", 0) or 0)
        determined = int(cov.get("determined", 0) or 0)
        executed = int(cov.get("executed", 0) or 0)
        rate = float(cov.get("effective_rate", 0.0) or 0.0)
        by_reason = cov.get("by_reason") or {}
        reason_rows = "".join(
            "<tr><td>%s</td><td>%s</td><td>%d</td></tr>"
            % (
                html_module.escape(unknown_reason_label(str(code))),
                html_module.escape(str(code)),
                int(count),
            )
            for code, count in sorted(by_reason.items(), key=lambda kv: (-int(kv[1]), str(kv[0])))
        )
        reason_table = (
            "<table><thead><tr><th>原因码</th><th>code</th><th>数量</th></tr></thead>"
            f"<tbody>{reason_rows}</tbody></table>"
            if reason_rows
            else ""
        )
        return (
            "<h2>判定覆盖度（有效判定率）</h2>"
            '<div class="summary">'
            f"<span><b>有效判定率：</b>{rate * 100:.1f}%（确定 {determined} / 候选 {total}）</span>"
            f"<span><b>已执行：</b>{executed}</span>"
            f"<span><b>可自动复扫 UNKNOWN：</b>{int(cov.get('actionable_unknown', 0) or 0)}</span>"
            f"<span><b>需人工复核：</b>{int(cov.get('manual_unknown', 0) or 0)}</span>"
            f"<span><b>不适用/正确行为：</b>{int(cov.get('not_applicable_unknown', 0) or 0)}</span>"
            f"<span><b>请求数：</b>{int(cov.get('request_count', 0) or 0)}</span>"
            "</div>" + reason_table
        )

    def to_dict(self) -> Dict[str, Any]:
        """整体报告字典（JSON 用）"""
        dist = self.risk_distribution()
        data: Dict[str, Any] = {
            "target": self.target,
            "scan_time": self.summary.get("started_at", ""),
            "duration_sec": round(self.summary.get("duration", 0), 2),
            "request_count": self.summary.get("request_count", 0),
            "plugin_metrics": self.summary.get("plugin_metrics", []),
            "mode": self.summary.get("mode", ""),
            # 认证状态按链路分开：admin（主扫描）/ surface（--auth-surface 独立会话）
            "meta": {
                "auth_status": _normalize_auth_status(self.summary.get("auth_status", "not_attempted")),
            },
            "fingerprint": self.summary.get("fingerprint", {}),
            # E3：版本对照矩阵（检测版本 vs 插件适用性，无版本识别时为空列表）
            "version_matrix": self.summary.get("version_matrix", []),
            # 全站拦截标记：消费者（CI/看板/交付报告）据此判断"未知"是否来自拦截
            "blocked": self.summary.get("blocked", {}),
            "waf": self.summary.get("waf", {}),
            "risk_distribution": dist,
            "vuln_count": dist["total"],
            # 宿主级确认项数（vuln_count 的子集，不是并列口径）：探的是目标主机的
            # 另一个端口，资产无法证明属于该站点。CI/看板据此把「站点漏洞数」
            # 与「主机暴露数」分开统计，避免批量扫描时同一宿主发现重复计入 N 次。
            "host_level_count": dist.get("host_level", 0),
            # v2.1 A4：UNKNOWN 归因分布 + 下一步动作分布。让「多少条测不了、分别缺什么」
            # 直接出现在报告摘要里，而不是让人去翻 567 条明细。
            "unknown_reasons": self.unknown_reason_distribution(),
            "unknown_next_actions": self.unknown_action_distribution(),
        }
        # v2.5 WP-1：覆盖度块（v1 形状省略）
        coverage = self._coverage_dict()
        if coverage is not None:
            data["coverage"] = coverage
        data["results"] = self._render_results_payload()
        return data

    def unknown_reason_distribution(self) -> Dict[str, int]:
        """UNKNOWN 结果按原因码计数（无 UNKNOWN 时为空 dict）。"""
        counts: Dict[str, int] = {}
        for r in self._effective_results():
            if r.status != STATUS_UNKNOWN:
                continue
            code = str(getattr(r, "unknown_reason", "") or "unclassified")
            counts[code] = counts.get(code, 0) + 1
        return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))

    def unknown_action_distribution(self) -> Dict[str, int]:
        """UNKNOWN 结果按「下一步动作」计数——报告读者据此决定补什么条件。"""
        counts: Dict[str, int] = {}
        for r in self._effective_results():
            if r.status != STATUS_UNKNOWN:
                continue
            action = unknown_reason_action(str(getattr(r, "unknown_reason", "") or "")).get("action", "")
            counts[action] = counts.get(action, 0) + 1
        return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))

    def to_json(self) -> str:
        """JSON 格式（供 CI 解析，UTF-8，缩进 2）"""
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2)

    def to_csv(self) -> str:
        """CSV 格式（漏洞名称/URL/危害等级/状态/CVE/CVSS/合规/证据/修复建议/修复详情/复现命令）"""
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "漏洞名称",
                "URL",
                "危害等级",
                "状态",
                "未判定原因",
                "CVE",
                "CVSS",
                "合规映射",
                "证据",
                "修复建议",
                "修复详情",
                "复现命令",
                "归属",
            ]
        )
        for r in self._effective_results():
            # 合规映射拼接为字符串
            compliance_str = ";".join(f"{k}:{v}" for k, v in r.compliance.items()) if r.compliance else ""
            writer.writerow(
                [
                    r.name,
                    r.url,
                    SEVERITY_CN.get(r.severity, r.severity),
                    r.status,
                    _unknown_reason_text(r),
                    r.cve or "",
                    # cvss_score<=0 视为未录入，留空避免输出 0.0 造成误导
                    f"{r.cvss_score:.1f}" if r.cvss_score > 0 else "",
                    compliance_str,
                    r.evidence,
                    r.fix,
                    getattr(r, "fix_detail", "") or "",
                    getattr(r, "reproduce", "") or "",
                    _attribution_text(r),
                ]
            )
        # v2.5 WP-1：CSV 末尾追加覆盖度汇总行（v1 形状省略）
        cov = self._coverage_dict()
        if cov is not None:
            top = sorted((cov.get("by_reason") or {}).items(), key=lambda kv: (-int(kv[1]), str(kv[0])))[:3]
            writer.writerow(
                [
                    "# 覆盖度汇总",
                    f"effective_rate={float(cov.get('effective_rate', 0.0) or 0.0):.4f}",
                    f"determined={int(cov.get('determined', 0) or 0)}/{int(cov.get('total_candidates', 0) or 0)}",
                    f"executed={int(cov.get('executed', 0) or 0)}",
                    f"actionable_unknown={int(cov.get('actionable_unknown', 0) or 0)}",
                    f"manual_unknown={int(cov.get('manual_unknown', 0) or 0)}",
                    f"not_applicable_unknown={int(cov.get('not_applicable_unknown', 0) or 0)}",
                    f"request_count={int(cov.get('request_count', 0) or 0)}",
                    "top_reasons=" + ",".join(f"{k}:{v}" for k, v in top),
                    "",
                    "",
                    "",
                    "",
                ]
            )
        return buf.getvalue()

    def _render_risk_donut_svg(self, dist: Dict[str, int]) -> str:
        """生成风险分布环形图 SVG（阶段六：纯 SVG，零外部依赖）

        三色弧（高=红/中=黄/低=绿）按占比拼接成环，中心显示总漏洞数。
        总数为 0 时仅显示灰色底环 + 0。颜色与表格 badge 保持一致。

        Args:
            dist: {'high': n, 'medium': n, 'low': n, 'total': n}
        Returns:
            SVG HTML 字符串（含外层 div 容器）
        """
        import math

        high = dist["high"]
        medium = dist["medium"]
        low = dist["low"]
        total = dist["total"]
        r = 80
        circumference = 2 * math.pi * r  # ≈ 502.65
        # 底环（灰色背景）
        base_circle = f'<circle cx="100" cy="100" r="{r}" fill="none" stroke="#e0e0e0" stroke-width="20"/>'
        if total == 0:
            arcs = base_circle
            center_num = "0"
            center_color = "#999"
        else:
            # 各段弧长（按占比）
            high_len = (high / total) * circumference
            medium_len = (medium / total) * circumference
            low_len = (low / total) * circumference
            # 三段弧：用 stroke-dasharray="弧长 间隙" 控制实线长度，
            # stroke-dashoffset 控制起点偏移（负值=向远离起点方向移动，让弧从上一段末尾开始）
            arcs = base_circle
            if high > 0:
                arcs += (
                    f'<circle cx="100" cy="100" r="{r}" fill="none" stroke="#d9534f" '
                    f'stroke-width="20" stroke-dasharray="{high_len:.2f} {circumference - high_len:.2f}" '
                    f'stroke-dashoffset="0"/>'
                )
            if medium > 0:
                arcs += (
                    f'<circle cx="100" cy="100" r="{r}" fill="none" stroke="#f0ad4e" '
                    f'stroke-width="20" stroke-dasharray="{medium_len:.2f} {circumference - medium_len:.2f}" '
                    f'stroke-dashoffset="{-high_len:.2f}"/>'
                )
            if low > 0:
                arcs += (
                    f'<circle cx="100" cy="100" r="{r}" fill="none" stroke="#5cb85c" '
                    f'stroke-width="20" stroke-dasharray="{low_len:.2f} {circumference - low_len:.2f}" '
                    f'stroke-dashoffset="{-high_len - medium_len:.2f}"/>'
                )
            center_num = str(total)
            center_color = "#333"
        return (
            '<div style="margin:15px 0">'
            '<svg viewBox="0 0 200 200" width="200" height="200" role="img" '
            'aria-label="风险分布环形图">'
            # 旋转 -90° 让弧从顶部 12 点方向开始绘制
            f'<g transform="rotate(-90 100 100)">{arcs}</g>'
            f'<text x="100" y="95" text-anchor="middle" dominant-baseline="central" '
            f'font-size="28" font-weight="bold" fill="{center_color}">{center_num}</text>'
            '<text x="100" y="120" text-anchor="middle" font-size="12" fill="#999">确认漏洞</text>'
            "</svg>"
            "</div>"
        )

    def to_html(self, confirmed_only: bool = False) -> str:
        """HTML 格式（风险着色 + 修复建议，标准库 string 模板，无 jinja2）

        Args:
            confirmed_only: True 时仅展示 CONFIRMED 行（SAFE/UNKNOWN 隐藏），默认展示全部
        """
        dist = self.risk_distribution()
        # 排序：CONFIRMED 优先，同安全度 high→medium→low
        sorted_list = self.sorted_results(confirmed_first=True)
        rows_html = []
        sev_color = {
            SEVERITY_HIGH: "#d9534f",
            SEVERITY_MEDIUM: "#f0ad4e",
            SEVERITY_LOW: "#5cb85c",
        }
        sev_cn = SEVERITY_CN
        for r in sorted_list:
            color = sev_color.get(r.severity, "#999")
            sev_text = sev_cn.get(r.severity, r.severity)
            status_cn = {"CONFIRMED": "确认存在", "SAFE": "不存在", "UNKNOWN": "未知"}.get(r.status, r.status)
            # CSS class 用于 show/hide 过滤
            row_class = "confirmed" if r.status == STATUS_CONFIRMED else "not-confirmed"
            # D7: WAF 绕过徽标（extra.waf_bypass 含 strategy_used 或 bypass_attempted）
            bypass_badge = ""
            extra = getattr(r, "extra", None) or {}
            waf_info = extra.get("waf_bypass") if isinstance(extra, dict) else None
            if waf_info:
                if waf_info.get("strategy_used"):
                    sid = html_module.escape(str(waf_info.get("strategy_used", "")))
                    sname = html_module.escape(str(waf_info.get("strategy_name", "")))
                    bypass_badge = f' <span class="bypass-badge" title="{sname}">WAF绕过:{sid}</span>'
                elif waf_info.get("bypass_attempted"):
                    bypass_badge = ' <span class="bypass-failed-badge">WAF绕过失败</span>'
            # D12：CVE/CVSS/合规列
            # 未录入的 CVE/CVSS 一律用 "—" 占位，保证各行单元格高度一致
            cve_text = html_module.escape(r.cve) if r.cve else "—"
            cvss_text = f"{r.cvss_score:.1f}" if r.cvss_score > 0 else "—"
            compliance_parts = []
            if r.compliance:
                for std, clause in r.compliance.items():
                    compliance_parts.append(f"{html_module.escape(std)}:{html_module.escape(clause)}")
            compliance_text = "<br>".join(compliance_parts) if compliance_parts else "—"
            # D18/D24：修复详情 + 复现命令（保留换行，转义 HTML）
            fix_detail_text = html_module.escape(getattr(r, "fix_detail", "") or "").replace("\n", "<br>") or "—"
            reproduce_text = html_module.escape(getattr(r, "reproduce", "") or "").replace("\n", "<br>") or "—"
            attr_text = html_module.escape(_attribution_text(r)) or "—"
            attr_cls = "attr-host" if scope_of(r) == SCOPE_HOST else "attr-site"
            reason_code = str(getattr(r, "unknown_reason", "") or "")
            reason_text = html_module.escape(_unknown_reason_text(r)) or "—"
            reason_title = html_module.escape(reason_code) if reason_code else ""
            rows_html.append(
                f'<tr class="{row_class}">'
                f'<td class="sev-{r.severity}"><span class="badge" style="background:{color}">{html_module.escape(sev_text)}</span></td>'
                f"<td>{html_module.escape(r.name)}</td>"
                f'<td class="url">{html_module.escape(r.url)}</td>'
                f'<td class="status">{html_module.escape(status_cn)}</td>'
                f'<td class="unknown-reason" title="{reason_title}">{reason_text}</td>'
                f'<td class="cve">{cve_text}</td>'
                f'<td class="cvss">{cvss_text}</td>'
                f'<td class="evidence">{self._evidence_cell_html(r)}{bypass_badge}</td>'
                f'<td class="fix">{html_module.escape(r.fix)}</td>'
                f'<td class="fix-detail">{fix_detail_text}</td>'
                f'<td class="reproduce">{reproduce_text}</td>'
                f'<td class="compliance">{compliance_text}</td>'
                f'<td class="{attr_cls}">{attr_text}</td>'
                "</tr>"
            )
        rows = "\n".join(rows_html) if rows_html else '<tr><td colspan="13" class="empty">无扫描结果</td></tr>'

        # 摘要区 + CMS 感知标题
        started = html_module.escape(str(self.summary.get("started_at", "")))
        duration = self.summary.get("duration", 0)
        req_count = self.summary.get("request_count", 0)
        fp = self.summary.get("fingerprint", {}) or {}
        fp_cms = html_module.escape(str(fp.get("cms", "")))
        fp_conf = fp.get("confidence", 0)
        mode = html_module.escape(str(self.summary.get("mode", "")))

        # 标题：多 CMS 感知（若识别到 CMS 则显示，否则默认 Ruoyi-Scan）
        cms_display = fp_cms.capitalize() if fp_cms else ""
        title_main = f"扫描报告 - {cms_display}" if cms_display else "Ruoyi-Scan 扫描报告"

        # 仅确认模式开关（CSS + checkbox）
        filter_html = ""
        any_non = any(r.status != STATUS_CONFIRMED for r in self._effective_results())
        if any_non and not confirmed_only:
            filter_html = (
                '<div style="margin:10px 0">'
                '<label style="cursor:pointer;font-size:13px;color:#555">'
                '<input type="checkbox" id="filter-confirmed" checked onchange="toggleFilter()">'
                " 仅显示确认存在的漏洞（隐藏 不存在/未知 行）"
                "</label></div>"
            )

        # 全站拦截横幅：报告里「N 项确认不存在」必须配一句"其实没测到"，
        # 否则读者（尤其是拿报告去交付的安服）会把拦截当成"系统很干净"
        blocked_html = ""
        block = (self.summary or {}).get("blocked") or {}
        if block.get("blocked"):
            blocked_html = (
                '<div style="background:#fdecea;border:1px solid #d9534f;color:#a94442;'
                'padding:10px 14px;border-radius:4px;margin:12px 0;font-size:13px">'
                f"<b>⚠ 目标疑似被全站拦截</b>：{html_module.escape(str(block.get('reason', '')))}"
                f"（probe HTTP {block.get('status', 0)} / root HTTP {block.get('root_status', 0)}）。"
                "本次 SAFE 结论已统一降级为 UNKNOWN——报告里出现大量「未知」不是工具故障，"
                "而是目标没有给出可判定的响应。</div>"
            )

        # 归属横幅：报告里出现宿主级确认项时，必须说清「这些不是本站点的漏洞」。
        # 否则批量扫描的读者会以为每个站点都有同一个 Redis 未授权（同一个宿主漏洞
        # 在 N 份报告里各报一次），交付物变成噪声。
        attribution_html = ""
        host_level = dist.get("host_level", 0)
        if host_level:
            attribution_html = (
                '<div style="background:#fef5e7;border:1px solid #b9770e;color:#8a5c0b;'
                'padding:10px 14px;border-radius:4px;margin:12px 0;font-size:13px">'
                f"<b>⚠ 归属提示：{host_level} 个确认项属宿主级资产</b><br>"
                "这些结果的探测地址是目标主机的**另一个端口**（中间件/独立服务），"
                "发现本身为真，但无法证明它们属于被扫的这个站点——同一台机器上的多份站点报告"
                "会重复出现同一批宿主发现。修复责任方是主机/中间件运维，不是本站点的应用团队。"
                "</div>"
            )

        # 认证状态横幅：按 admin（主扫描）/ surface（--auth-surface）两条链分别措辞。
        # 不能把「主扫描未认证」写成「所有需登录结论都降级」——surface 用自己的独立
        # 会话，可能已经成功并产出 CONFIRMED（R1-withlowpriv 就是这样），否则报告自相矛盾。
        auth = _normalize_auth_status((self.summary or {}).get("auth_status"))
        admin_status = auth["admin"]
        surface_status = auth["surface"]
        auth_msgs = []
        if admin_status == "failed":
            auth_msgs.append("主扫描（--auth-login）高权登录失败，主扫描中需要会话的插件结论已降级为 UNKNOWN。")
        elif admin_status == "mfa_required":
            auth_msgs.append(
                "主扫描（--auth-login）目标启用了二次验证（动态口令/OTP/MFA），无法自动登录；"
                "需人工登录后用 --auth cookie=... 复用会话。"
            )
        elif admin_status == "not_attempted":
            auth_msgs.append(
                "主扫描未提供认证凭据（--auth-login / --auth / --auth-file），主扫描中需要会话的插件结论为 UNKNOWN。"
            )
        if surface_status == "ok":
            if admin_status != "ok":
                auth_msgs.append(
                    "--auth-surface 使用独立会话成功完成，surface 结论（CONFIRMED）未降级，"
                    "不要与主扫描的 UNKNOWN 混为一谈。"
                )
        elif surface_status == "failed":
            auth_msgs.append("--auth-surface 高权登录失败，认证后深度扫描未执行。")
        # surface not_attempted = 未启用，不提示

        auth_html = ""
        if auth_msgs:
            auth_html = (
                '<div style="background:#fff8e1;border:1px solid #f0ad4e;color:#8a6d3b;'
                'padding:10px 14px;border-radius:4px;margin:12px 0;font-size:13px">'
                "<b>⚠ 认证状态（分链路）</b><br>" + "<br>".join(html_module.escape(m) for m in auth_msgs) + "</div>"
            )

        # 阶段六：风险分布环形图（纯 SVG，零外部依赖）
        donut_svg = self._render_risk_donut_svg(dist)

        # E3：版本对照矩阵（检测版本 vs 插件适用性）
        version_matrix = self.summary.get("version_matrix", []) or []
        version_html = ""
        if version_matrix:
            fp_version = html_module.escape(str((fp or {}).get("version", "")))
            rows_vm = []
            for item in version_matrix:
                ok = item.get("applicable", True)
                mark = "适用" if ok else "跳过"
                color = "#27ae60" if ok else "#d9534f"
                rows_vm.append(
                    f"<tr><td>{html_module.escape(str(item.get('name', '')))}</td>"
                    f"<td>{html_module.escape(str(item.get('category', '')))}</td>"
                    f"<td>{html_module.escape(str(item.get('affected_versions', '全版本')))}</td>"
                    f'<td style="color:{color}">{mark}</td></tr>'
                )
            version_html = (
                f"<h2>版本对照（检测版本：{fp_version or '未识别'}）</h2>"
                "<table><thead><tr><th>插件</th><th>类别</th><th>适用版本</th><th>结论</th></tr></thead>"
                f"<tbody>{''.join(rows_vm)}</tbody></table>"
            )

        # G5：合规映射章节（等保 2.0 / OWASP，报告级而非附表）
        compliance_html = self.render_compliance_html()

        return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<title>{title_main} - {html_module.escape(self.target)}</title>
<style>
  body {{ font-family: "Microsoft YaHei", Arial, sans-serif; margin: 20px; background: #f7f7f9; color: #333; }}
  h1 {{ color: #2c3e50; border-bottom: 2px solid #2c3e50; padding-bottom: 8px; }}
  h2 {{ color: #34495e; margin-top: 24px; }}
  .summary {{ background: #fff; padding: 12px 18px; border-radius: 4px; border: 1px solid #e0e0e0; margin-bottom: 16px; }}
  .summary span {{ display: inline-block; margin-right: 24px; }}
  .risk-box {{ display: inline-block; padding: 4px 12px; border-radius: 3px; color: #fff; margin-right: 8px; }}
  .risk-high {{ background: #d9534f; }}
  .risk-medium {{ background: #f0ad4e; }}
  .risk-low {{ background: #5cb85c; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; }}
  /* 11 列表格在窄屏会溢出：容器内横向滚动，避免「修复详情/复现命令」被裁掉 */
  .table-wrap {{ width: 100%; overflow-x: auto; }}
  th, td {{ border: 1px solid #ddd; padding: 8px 10px; text-align: left; font-size: 13px; }}
  th {{ background: #2c3e50; color: #fff; }}
  tr:nth-child(even) {{ background: #f9f9f9; }}
  td.status {{ white-space: nowrap; }}
  td.url {{ word-break: break-all; color: #2980b9; font-family: Consolas, monospace; }}
  td.evidence {{ font-family: Consolas, monospace; font-size: 12px; color: #c0392b; width: 240px; overflow-wrap: anywhere; }}
  td.fix {{ color: #27ae60; }}
  td.fix-detail {{ color: #27ae60; font-size: 12px; white-space: pre-wrap; width: 320px; overflow-wrap: anywhere; }}
  td.reproduce {{ font-family: Consolas, monospace; font-size: 11px; color: #2c3e50; background: #f8f9fa; white-space: pre-wrap; width: 260px; overflow-wrap: anywhere; }}
  td.cve {{ font-family: Consolas, monospace; font-size: 11px; color: #8e44ad; }}
  td.cvss {{ font-family: Consolas, monospace; font-size: 12px; font-weight: bold; text-align: center; }}
  td.compliance {{ font-size: 11px; color: #555; }}
  /* 归属列：宿主级资产（目标主机的其它端口）需要一眼可辨 */
  td.attr-host {{ font-size: 12px; color: #b9770e; background: #fef5e7; }}
  td.attr-site {{ color: #999; }}
  td.empty {{ text-align: center; color: #999; padding: 20px; }}
  .badge {{ color: #fff; padding: 2px 8px; border-radius: 3px; font-size: 12px; }}
  .bypass-badge {{ display: inline-block; background: #8e44ad; color: #fff; padding: 1px 6px; border-radius: 3px; font-size: 11px; margin-left: 4px; }}
  .bypass-failed-badge {{ display: inline-block; background: #7f8c8d; color: #fff; padding: 1px 6px; border-radius: 3px; font-size: 11px; margin-left: 4px; }}
  .footer {{ margin-top: 24px; color: #999; font-size: 12px; text-align: center; }}
  tr.not-confirmed {{ display: none; }}
  tr.not-confirmed.show {{ display: table-row; }}
</style>
<script>
function toggleFilter() {{
  var show = document.getElementById("filter-confirmed").checked;
  var rows = document.querySelectorAll("tr.not-confirmed");
  for (var i=0; i<rows.length; i++) {{
    rows[i].className = show ? "not-confirmed" : "not-confirmed show";
  }}
}}
</script>
</head>
<body>
<h1>{title_main}</h1>
<div class="summary">
  <span><b>目标：</b>{html_module.escape(self.target)}</span>
  <span><b>CMS：</b>{fp_cms or "未识别"}（置信度 {fp_conf:.2f}）</span>
  <span><b>扫描模式：</b>{mode}</span>
  <span><b>扫描时间：</b>{started}</span>
  <span><b>耗时：</b>{duration:.2f} 秒</span>
  <span><b>请求数：</b>{req_count}</span>
</div>
{blocked_html}
{attribution_html}
{auth_html}
<h2>风险分布（仅统计确认存在的漏洞）</h2>
<div>
  <span class="risk-box risk-high">高 {dist["high"]}</span>
  <span class="risk-box risk-medium">中 {dist["medium"]}</span>
  <span class="risk-box risk-low">低 {dist["low"]}</span>
  <span>合计：{dist["total"]} 个漏洞</span>
</div>
{donut_svg}
{filter_html}
{self._render_coverage_html()}{version_html}
{compliance_html}
<h2>详细结果</h2>
<div class="table-wrap">
<table>
  <thead>
    <tr>
      <th>危害等级</th><th>漏洞名称</th><th>URL</th><th>状态</th><th>未判定原因</th><th>CVE</th><th>CVSS</th><th>证据</th><th>修复建议</th><th>修复详情</th><th>复现命令</th><th>合规映射</th><th>归属</th>
    </tr>
  </thead>
  <tbody>
{rows}
  </tbody>
</table>
</div>
<div class="footer">由 Ruoyi-Scan 自动生成 · 仅用于授权范围内的安全测试 · 觉得有用？<a href="{REPO_URL}" target="_blank" rel="noopener">给个 Star ★</a></div>
</body>
</html>"""

    def render_all(self, out_dir: str, formats: Optional[Any] = None, stem: str = "report") -> List[str]:
        """渲染多格式到 out_dir，返回生成的文件路径列表

        formats: 默认 ['html','json','csv']；D8 起新增 'pdf','docx','xlsx'；'all'=全部 6 种
        stem: 文件名前缀（默认 report；批量模式传 "<target>_<timestamp>" 生成每目标独立报告）
        未安装可选依赖时自动降级（跳过 PDF/Word/Excel 并打印警告）。
        文件名：<stem>.json / <stem>.html / <stem>.csv / <stem>.pdf / ...
        """
        if not out_dir:
            out_dir = settings.REPORT_DIR
        # stem 可能来自目标 URL / 批量命名 / 外部调用方：先收敛为单段文件名，
        # 再用 safe_join 二次确认，避免 ../ 或绝对路径把报告写出 out_dir。
        stem = safe_filename(stem, default="report")
        out_dir = os.path.abspath(out_dir)
        os.makedirs(out_dir, exist_ok=True)

        if formats is None:
            formats = ["html", "json", "csv"]
        elif formats == "all":
            formats = ["html", "json", "csv", "pdf", "docx", "xlsx", "sarif"]

        paths = []
        if "json" in formats:
            json_path = safe_join(out_dir, f"{stem}.json")
            Path(json_path).write_text(self.to_json(), encoding="utf-8")
            paths.append(json_path)
        if "html" in formats:
            html_path = safe_join(out_dir, f"{stem}.html")
            Path(html_path).write_text(self.to_html(), encoding="utf-8")
            paths.append(html_path)
        if "csv" in formats:
            csv_path = safe_join(out_dir, f"{stem}.csv")
            # CSV 用 utf-8-sig 便于 Excel 正确显示中文；newline="" 避免 Windows 二次换行
            with Path(csv_path).open("w", encoding="utf-8-sig", newline="") as f:
                f.write(self.to_csv())
            paths.append(csv_path)
        # D8.2-D8.4: PDF/Word/Excel 惰性 import + 降级友好
        if "pdf" in formats:
            try:
                from core.report_pdf import render_pdf

                pdf_path = safe_join(out_dir, f"{stem}.pdf")
                render_pdf(self, pdf_path)
                paths.append(pdf_path)
            except ImportError:
                logger.warning("reportlab 未安装，跳过 PDF 报告（pip install reportlab）")
            except Exception as e:
                # 可选格式统一降级：渲染失败不应中断整个 render_all（与下方 SARIF 分支同语义）
                logger.warning("PDF 报告生成失败，已跳过: %s", e)
        if "docx" in formats:
            try:
                from core.report_docx import render_docx

                docx_path = safe_join(out_dir, f"{stem}.docx")
                render_docx(self, docx_path)
                paths.append(docx_path)
            except ImportError:
                logger.warning("python-docx 未安装，跳过 Word 报告（pip install python-docx）")
            except Exception as e:
                logger.warning("Word 报告生成失败，已跳过: %s", e)
        if "xlsx" in formats:
            try:
                from core.report_xlsx import render_xlsx

                xlsx_path = safe_join(out_dir, f"{stem}.xlsx")
                render_xlsx(self, xlsx_path)
                paths.append(xlsx_path)
            except ImportError:
                logger.warning("openpyxl 未安装，跳过 Excel 报告（pip install openpyxl）")
            except Exception as e:
                logger.warning("Excel 报告生成失败，已跳过: %s", e)
        # D22: SARIF 报告格式（GitHub Code Scanning）
        if "sarif" in formats:
            try:
                from core.report_sarif import render_sarif

                sarif_path = safe_join(out_dir, f"{stem}.sarif")
                render_sarif(self, sarif_path)
                paths.append(sarif_path)
            except Exception as e:
                logger.warning("SARIF 报告生成失败: %s", e)
        return paths


class BatchReport:
    """批量扫描汇总报告：聚合多个 ReportBuilder，输出 batch_report.html + batch_report.csv"""

    def __init__(self, builders: Optional[List[Any]] = None) -> None:
        self.builders = builders or []  # list of ReportBuilder

    def add(self, builder: Any) -> None:
        self.builders.append(builder)

    @property
    def total_targets(self) -> int:
        return len(self.builders)

    def total_confirmed(self) -> int:
        return sum(b.risk_distribution()["total"] for b in self.builders)

    def to_csv(self) -> str:
        """CSV：目标,CMS,高,中,低,合计,其中宿主级,请求数,耗时(秒)

        「其中宿主级」是合计的子集：这些确认项探的是目标主机的另一个端口，
        无法证明属于该站点。批量交付物里必须有这一列——否则同一个宿主 Redis
        会在每行「合计」里各算一次，读者以为每个站点都有该漏洞。
        """
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["目标", "CMS", "高", "中", "低", "合计", "其中宿主级", "请求数", "耗时秒"])
        for b in self.builders:
            dist = b.risk_distribution()
            fp = (b.summary or {}).get("fingerprint", {}) or {}
            writer.writerow(
                [
                    b.target,
                    fp.get("cms", "未识别"),
                    dist["high"],
                    dist["medium"],
                    dist["low"],
                    dist["total"],
                    dist.get("host_level", 0),
                    (b.summary or {}).get("request_count", 0),
                    round((b.summary or {}).get("duration", 0), 1),
                ]
            )
        return buf.getvalue()

    def _render_targets_bar_svg(self) -> str:
        """生成各目标确认漏洞数柱状图 SVG（阶段六：纯 SVG rect，堆叠三色）

        每个目标一根柱，从底部向上堆叠 高(红)/中(黄)/低(绿)，柱顶标注总数，
        底部标目标序号（与表格行对应）。零漏洞目标显示空位 + 序号。
        无目标时返回空字符串。
        """
        if not self.builders:
            return ""
        # 预计算各目标分布
        items = []
        for b in self.builders:
            d = b.risk_distribution()
            items.append((b.target, d["high"], d["medium"], d["low"], d["total"]))
        max_total = max((it[4] for it in items), default=1) or 1
        bar_width = 40
        gap = 20
        chart_h = 120  # SVG 内坐标高度（viewBox 高度 = chart_h + 20 留底部标签）
        bar_area_h = 100  # 柱子最大高度
        base_y = chart_h  # 底部基线（柱子从 base_y 向上生长）
        n = len(items)
        svg_w = n * (bar_width + gap) + gap
        bars = []
        for i, (_target, hi, me, lo, total) in enumerate(items):
            x = gap + i * (bar_width + gap)
            # 三段堆叠：从底部开始 高 → 中 → 低
            h_high = int((hi / max_total) * bar_area_h) if max_total > 0 else 0
            h_med = int((me / max_total) * bar_area_h) if max_total > 0 else 0
            h_low = int((lo / max_total) * bar_area_h) if max_total > 0 else 0
            y_high = base_y - h_high
            y_med = y_high - h_med
            y_low = y_med - h_low
            if h_high > 0:
                bars.append(f'<rect x="{x}" y="{y_high}" width="{bar_width}" height="{h_high}" fill="#d9534f"/>')
            if h_med > 0:
                bars.append(f'<rect x="{x}" y="{y_med}" width="{bar_width}" height="{h_med}" fill="#f0ad4e"/>')
            if h_low > 0:
                bars.append(f'<rect x="{x}" y="{y_low}" width="{bar_width}" height="{h_low}" fill="#5cb85c"/>')
            # 柱顶标注总数
            if total > 0:
                bars.append(
                    f'<text x="{x + bar_width // 2}" y="{y_low - 5}" text-anchor="middle" '
                    f'font-size="11" fill="#333">{total}</text>'
                )
            # 底部序号（与表格行对应）
            bars.append(
                f'<text x="{x + bar_width // 2}" y="{base_y + 15}" text-anchor="middle" '
                f'font-size="11" fill="#666">{i + 1}</text>'
            )
        bars_str = "\n      ".join(bars)
        view_h = chart_h + 20
        return (
            f'<svg viewBox="0 0 {svg_w} {view_h}" width="{svg_w}" height="{view_h}" '
            f'style="margin:10px 0" role="img" aria-label="各目标漏洞数柱状图">\n      '
            f"{bars_str}\n    </svg>"
        )

    def to_html(self) -> str:
        """HTML 批量汇总：概览表 + 各目标摘要"""
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        bar_svg = self._render_targets_bar_svg()
        rows = []
        total_high = total_medium = total_low = total_vuln = total_req = total_host = 0
        total_dur = 0.0
        for b in self.builders:
            dist = b.risk_distribution()
            fp = (b.summary or {}).get("fingerprint", {}) or {}
            cms = html_module.escape(str(fp.get("cms", "未识别")))
            dur = round((b.summary or {}).get("duration", 0), 1)
            req = (b.summary or {}).get("request_count", 0)
            host_level = dist.get("host_level", 0)
            total_high += dist["high"]
            total_medium += dist["medium"]
            total_low += dist["low"]
            total_vuln += dist["total"]
            total_host += host_level
            total_req += req
            total_dur += dur
            rows.append(
                f"<tr>"
                f'<td class="url">{html_module.escape(b.target)}</td>'
                f"<td>{cms}</td>"
                f"<td>{dist['high']}</td><td>{dist['medium']}</td><td>{dist['low']}</td>"
                f"<td><b>{dist['total']}</b></td>"
                f'<td class="attr-host">{host_level}</td>'
                f"<td>{req}</td><td>{dur}s</td>"
                "</tr>"
            )
        rows_html = "\n".join(rows) if rows else '<tr><td colspan="9" class="empty">无扫描目标</td></tr>'
        # 宿主级说明：批量报告最容易误导的地方是「合计」列把宿主漏洞算进每个站点。
        # 数字口径保持不变（漏洞确实存在），但必须点明这些项在多个站点间会重复出现。
        attribution_note = ""
        if total_host:
            attribution_note = (
                '<div style="background:#fef5e7;border:1px solid #b9770e;color:#8a5c0b;'
                'padding:10px 14px;border-radius:4px;margin:12px 0;font-size:13px">'
                f"<b>⚠ 归属说明：「其中宿主级」共 {total_host} 项（已计入合计，不是额外增加）</b><br>"
                "这些确认项探的是目标主机的另一个端口（中间件/独立服务），发现为真，但无法证明"
                "属于该站点。同一台主机上的多个站点会各自报出同一批宿主发现——按「主机」去重看待，"
                "不要按站点重复计数；修复责任方是主机/中间件运维。"
                "</div>"
            )
        return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<title>批量扫描汇总报告</title>
<style>
  body {{ font-family: "Microsoft YaHei", Arial, sans-serif; margin: 20px; background: #f7f7f9; color: #333; }}
  h1 {{ color: #2c3e50; border-bottom: 2px solid #2c3e50; padding-bottom: 8px; }}
  h2 {{ color: #34495e; margin-top: 24px; }}
  .summary {{ background: #fff; padding: 12px 18px; border-radius: 4px; border: 1px solid #e0e0e0; margin-bottom: 16px; }}
  .summary span {{ display: inline-block; margin-right: 24px; }}
  .risk-box {{ display: inline-block; padding: 4px 12px; border-radius: 3px; color: #fff; margin-right: 8px; }}
  .risk-high {{ background: #d9534f; }}
  .risk-medium {{ background: #f0ad4e; }}
  .risk-low {{ background: #5cb85c; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; }}
  th, td {{ border: 1px solid #ddd; padding: 8px 10px; text-align: left; font-size: 13px; }}
  th {{ background: #2c3e50; color: #fff; }}
  tr:nth-child(even) {{ background: #f9f9f9; }}
  td.url {{ word-break: break-all; color: #2980b9; font-family: Consolas, monospace; }}
  td.empty {{ text-align: center; color: #999; padding: 20px; }}
  .footer {{ margin-top: 24px; color: #999; font-size: 12px; text-align: center; }}
</style>
</head>
<body>
<h1>批量扫描汇总报告</h1>
<div class="summary">
  <span><b>扫描目标数：</b>{self.total_targets}</span>
  <span><b>总耗时：</b>{total_dur:.1f} 秒</span>
  <span><b>总请求数：</b>{total_req}</span>
  <span><b>生成时间：</b>{now}</span>
</div>
<h2>风险概览</h2>
<div>
  <span class="risk-box risk-high">高 {total_high}</span>
  <span class="risk-box risk-medium">中 {total_medium}</span>
  <span class="risk-box risk-low">低 {total_low}</span>
  <span>合计确认漏洞：{total_vuln}</span>
  <span style="color:#b9770e"><b>其中宿主级：{total_host}</b></span>
</div>
{attribution_note}
{bar_svg}
<h2>各目标详情</h2>
<table>
  <thead>
    <tr>
      <th>目标</th><th>CMS</th><th>高</th><th>中</th><th>低</th><th>合计漏洞</th><th>其中宿主级</th><th>请求数</th><th>耗时</th>
    </tr>
  </thead>
  <tbody>
{rows_html}
  </tbody>
</table>
<div class="footer">由 Ruoyi-Scan 批量扫描自动生成 · 仅用于授权范围内的安全测试 · 觉得有用？<a href="{REPO_URL}" target="_blank" rel="noopener">给个 Star ★</a></div>
</body>
</html>"""

    def render_all(self, out_dir: str) -> List[str]:
        """输出 batch_report.html + batch_report.csv"""
        if not out_dir:
            out_dir = settings.REPORT_DIR
        out_dir = os.path.abspath(out_dir)
        os.makedirs(out_dir, exist_ok=True)
        paths = []
        html_path = safe_join(out_dir, "batch_report.html")
        csv_path = safe_join(out_dir, "batch_report.csv")
        Path(html_path).write_text(self.to_html(), encoding="utf-8")
        with Path(csv_path).open("w", encoding="utf-8-sig", newline="") as f:
            f.write(self.to_csv())
        paths.extend([html_path, csv_path])
        return paths
