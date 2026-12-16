# D22：SARIF 2.1.0 报告格式
#
# SARIF（Static Analysis Results Interchange Format）是 OASIS 标准，
# 用于静态分析结果的交换。GitHub Code Scanning 原生支持 SARIF 格式上传。
#
# 用途：
#   1. 上传扫描结果到 GitHub Code Scanning
#   2. 与其他安全工具（SonarQube/DefectDojo）集成
#   3. CI/CD 流水线标准化安全报告
#
# 使用方式：
#   python main.py -u http://target/ --report reports/ --report-format sarif
#   # 生成 reports/report.sarif
#
# 上传到 GitHub：
#   gh code-scanning upload --sarif reports/report.sarif --repo owner/repo
#
# SARIF 2.1.0 规范：https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List

# SARIF 规范版本
SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/cs01/schemas/sarif-schema-2.1.0.json"

# GitHub Code Scanning 使用的 SARIF 规则
GITHUB_SECURITY_SEVERITY = {
    "high": "error",
    "medium": "warning",
    "low": "note",
}

# CVSS → GitHub Security Level 映射
# 表项必须按阈值降序排列：_cvss_to_level 从前向后取第一个满足的档位
CVSS_TO_LEVEL = [
    (9.0, "error"),  # Critical
    (7.0, "error"),  # High
    (4.0, "warning"),  # Medium
    (0.1, "note"),  # Low
    (0.0, "none"),
]


def _cvss_to_level(cvss_score: float) -> str:
    """CVSS 分数 → GitHub Security Level"""
    for threshold, level in CVSS_TO_LEVEL:
        if cvss_score >= threshold:
            return level
    return "none"


def _severity_to_level(severity: str) -> str:
    """严重度 → GitHub Security Level"""
    return GITHUB_SECURITY_SEVERITY.get(severity, "note")


def _evidence_v2_summary(result: Any) -> Any:
    """SARIF 只携带证据摘要（不改变 fingerprint 与既有 properties 语义）。"""
    ev = getattr(result, "evidence_v2", None)
    if ev is None:
        return None
    if hasattr(ev, "to_dict"):
        data = ev.to_dict()
    elif isinstance(ev, dict):
        data = ev
    else:
        return None
    return {
        "schema_version": data.get("schema_version", ""),
        "request_digest": data.get("request_digest", ""),
        "response_digest": data.get("response_digest", ""),
        "matched_features": list(data.get("matched_features") or []),
        "negative_exclusions": list(data.get("negative_exclusions") or []),
        "attribution": data.get("attribution", ""),
        "plugin_version": data.get("plugin_version", ""),
    }


def _build_rules(results: List[Any]) -> Dict[str, Dict[str, Any]]:
    """从扫描结果构建 SARIF rules 字典

    每个 POC 对应一条 rule，以 name 为 key
    """
    rules = {}
    for r in results:
        if r.status != "CONFIRMED":
            continue
        rule_id = r.name
        if rule_id in rules:
            continue

        # CVSS 分数
        cvss = getattr(r, "cvss_score", 0) or 0
        # 合规映射
        compliance = getattr(r, "compliance", {}) or {}
        compliance_str = "; ".join(f"{k}:{v}" for k, v in compliance.items()) if compliance else ""

        rules[rule_id] = {
            "id": rule_id,
            "name": rule_id,
            "shortDescription": {"text": r.name},
            "fullDescription": {"text": getattr(r, "evidence", "") or getattr(r, "name", "")},
            "help": {
                "text": (
                    f"修复建议: {getattr(r, 'fix', '')}\n"
                    f"修复详情: {getattr(r, 'fix_detail', '')}\n"
                    f"复现命令: {getattr(r, 'reproduce', '')}\n"
                    f"合规映射: {compliance_str}"
                )
            },
            "defaultConfiguration": {
                # cvss=0 视为未录入，回落按严重度映射（GITHUB_SECURITY_SEVERITY）
                "level": _cvss_to_level(cvss) if cvss > 0 else _severity_to_level(r.severity),
            },
            "properties": {
                "cve": getattr(r, "cve", "") or "",
                "cvss_score": cvss,
                "cvss_vector": getattr(r, "cvss_vector", "") or "",
                "severity": r.severity,
                "compliance": compliance_str,
                "tags": ["security", f"severity:{r.severity}"],
            },
        }
    return rules


def _build_results(results: List[Any], rules: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    """构建 SARIF results 数组"""
    # 规则 id → 下标映射：预先算一次，避免每个结果都 list(rules.keys()).index(...)
    # 导致 O(n^2) 的结果构建
    rule_index = {rule_id: idx for idx, rule_id in enumerate(rules)}
    sarif_results = []
    for r in results:
        if r.status != "CONFIRMED":
            continue

        rule_id = r.name
        cvss = getattr(r, "cvss_score", 0) or 0
        level = _cvss_to_level(cvss) if cvss > 0 else _severity_to_level(r.severity)

        # 提取 URL 的 region 信息
        url = r.url or ""
        # 构建结果条目
        result_entry = {
            "ruleId": rule_id,
            # ruleIndex 必须与 rules 数组中该 rule 的下标一致（SARIF 规范），未知 rule 时兜底 0
            "ruleIndex": rule_index.get(rule_id, 0),
            "level": level,
            "message": {
                "text": f"{r.name}: {getattr(r, 'evidence', '') or ''}",
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": url,
                        },
                    },
                }
            ],
            "partialFingerprints": {
                # 以 url 的 sha256 前 8 位生成稳定去重指纹（rule_id 前缀区分规则）。
                # 不用内置 hash()：它受 PYTHONHASHSEED 加盐影响，同输入每次运行都不同，
                # 会破坏 GitHub Code Scanning 基于 partialFingerprints 的跨运行去重。
                "primaryLocationLineHash": f"{rule_id}:{hashlib.sha256(url.encode('utf-8')).hexdigest()[:8]}",
            },
            "properties": {
                "severity": r.severity,
                "cve": getattr(r, "cve", "") or "",
                "cvss_score": cvss,
                "status": r.status,
                # v1.7 WP-1：SARIF 消费者可通过该字段做 UNKNOWN 归因统计
                "unknown_reason": getattr(r, "unknown_reason", "") or "",
            },
        }
        # v2.5 WP-2：结构化证据摘要（sha256 摘要，不含凭据；不改 partialFingerprints）
        evidence_summary = _evidence_v2_summary(r)
        if evidence_summary is not None:
            result_entry["properties"]["evidence_v2"] = evidence_summary

        # 修复建议写入 rule.help（见 _build_rules），不再塞进 result.fixes：
        # SARIF 2.1.0 规范中 fix 必须带 artifactChanges（源码替换），而我们的修复
        # 是给运维的建议文本、没有可应用到文件的 patch。旧实现只写 description，
        # 无法通过官方 schema（v2.5 平台校验门禁实测 18 条结果全被拒）。

        sarif_results.append(result_entry)

    return sarif_results


def to_sarif(report_builder: Any) -> str:
    """将 ReportBuilder 转为 SARIF 2.1.0 JSON 字符串

    Args:
        report_builder: ReportBuilder 实例
    Returns:
        SARIF JSON 字符串
    """
    # 复用报告构建器的去重结果，保证 SARIF 与 HTML/JSON 输出口径一致
    results = list(report_builder._effective_results())
    rules = _build_rules(results)
    sarif_results = _build_results(results, rules)

    # 工具信息
    tool_info = {
        "driver": {
            "name": "Ruoyi-Scan",
            "version": "2.0",
            "informationUri": "https://github.com/ruoyi-scan/ruoyi-scan",
            "rules": list(rules.values()),
        }
    }

    # 运行信息
    summary = report_builder.summary or {}
    run: Dict[str, Any] = {
        "tool": tool_info,
        "results": sarif_results,
        "invocations": [
            {
                "executionSuccessful": True,
                # 结束时间优先取 ended_at，缺失时退回 started_at（保持旧行为）
                "endTimeUtc": summary.get("ended_at") or summary.get("started_at", ""),
            }
        ],
        "properties": {
            "target": report_builder.target,
            "scan_time": summary.get("started_at", ""),
            "duration_sec": summary.get("duration", 0),
            "request_count": summary.get("request_count", 0),
            "mode": summary.get("mode", ""),
        },
    }
    # v2.5 WP-1：覆盖度引用（v1 报告形状时 _coverage_dict 返回 None，自动省略）
    coverage = report_builder._coverage_dict() if hasattr(report_builder, "_coverage_dict") else None
    if coverage is not None:
        run["properties"]["coverage"] = coverage

    sarif_doc = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [run],
    }

    return json.dumps(sarif_doc, ensure_ascii=False, indent=2)


def render_sarif(report_builder: Any, filepath: str) -> None:
    """渲染 SARIF 报告到文件

    Args:
        report_builder: ReportBuilder 实例
        filepath: 输出文件路径
    """
    sarif_content = to_sarif(report_builder)
    Path(filepath).write_text(sarif_content, encoding="utf-8")
