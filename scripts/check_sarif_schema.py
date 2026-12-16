#!/usr/bin/env python
"""v2.5 WP-2：SARIF 2.1.0 官方 schema 校验门禁。

为什么需要它
============
`report-sarif` 在 v2.4.0 是 experimental（只有单测、未对平台 schema 做过验证）。
本脚本用 OASIS 官方 SARIF 2.1.0 JSON Schema（随仓库分发于
`schemas/sarif-schema-2.1.0.json`）校验真实靶场扫描生成的 SARIF，并额外校验：

1. 每条结果的 `partialFingerprints.primaryLocationLineHash` 仍为
   `ruleId:sha256(url)[:8]`（v2.5 明确不改跨运行去重指纹）；
2. `properties.evidence_v2` 存在（WP-2 契约为 CONFIRMED 结果追加证据摘要）；
3. 文档顶层 `version` 为 2.1.0。

用法：
    python scripts/check_sarif_schema.py /tmp/e2e/ruoyi/report.sarif
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, List

REPO = Path(__file__).resolve().parent.parent
DEFAULT_SCHEMA = REPO / "schemas" / "sarif-schema-2.1.0.json"
FINGERPRINT_RE = re.compile(r"^.+:[0-9a-f]{8}$")


def validate_document(doc: Any, schema_path: Path = DEFAULT_SCHEMA) -> List[str]:
    """校验 SARIF 文档，返回问题列表（空列表=通过）。"""
    problems: List[str] = []
    if not isinstance(doc, dict):
        return ["SARIF 顶层不是 JSON 对象"]
    try:
        from jsonschema import Draft7Validator
    except ImportError:
        return ["缺少 jsonschema 依赖（pip install -r requirements-dev.txt）"]

    schema = json.loads(Path(schema_path).read_text(encoding="utf-8"))
    validator = Draft7Validator(schema)
    for err in sorted(validator.iter_errors(doc), key=lambda e: list(e.path)):
        path = "/".join(str(p) for p in err.path) or "<root>"
        problems.append(f"schema[{path}]: {err.message}")

    if doc.get("version") != "2.1.0":
        problems.append(f"version 必须为 2.1.0，实际 {doc.get('version')!r}")
    runs = doc.get("runs")
    if not isinstance(runs, list) or not runs:
        problems.append("runs 不能为空")
        return problems

    for run_index, run in enumerate(runs):
        if not isinstance(run, dict):
            continue
        results = run.get("results") or []
        for result_index, result in enumerate(results):
            if not isinstance(result, dict):
                continue
            where = f"runs[{run_index}].results[{result_index}]"
            rule_id = str(result.get("ruleId", "") or "")
            fingerprint = str((result.get("partialFingerprints") or {}).get("primaryLocationLineHash", "") or "")
            if not FINGERPRINT_RE.match(fingerprint):
                problems.append(f"{where} partialFingerprints.primaryLocationLineHash 形状非法: {fingerprint!r}")
            elif not fingerprint.startswith(rule_id + ":"):
                problems.append(f"{where} 指纹前缀与 ruleId 不一致: {fingerprint!r} vs {rule_id!r}")
            else:
                try:
                    uri = str(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
                except (KeyError, IndexError, TypeError):
                    problems.append(f"{where} 缺少 locations[0].physicalLocation.artifactLocation.uri")
                else:
                    expected = f"{rule_id}:{hashlib.sha256(uri.encode('utf-8')).hexdigest()[:8]}"
                    if fingerprint != expected:
                        problems.append(f"{where} 指纹与 v1.7 公式不一致: 期望 {expected!r}，实际 {fingerprint!r}")
            if "evidence_v2" not in (result.get("properties") or {}):
                problems.append(f"{where} 缺少 properties.evidence_v2")
    return problems


def main(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description="SARIF 2.1.0 官方 schema 校验门禁")
    parser.add_argument("sarif", nargs="*", help="待校验的 .sarif 文件（一个或多个）")
    parser.add_argument("--schema", default=str(DEFAULT_SCHEMA), help="SARIF schema 路径")
    args = parser.parse_args(argv)
    if not args.sarif:
        parser.error("至少提供一个 SARIF 文件")
    failed = False
    for raw in args.sarif:
        path = Path(raw)
        if not path.is_file():
            print(f"[FAIL] {path}: 文件不存在")
            failed = True
            continue
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except Exception as e:  # noqa: BLE001 - 坏 JSON 直接判失败
            print(f"[FAIL] {path}: 读取/解析失败: {e}")
            failed = True
            continue
        problems = validate_document(doc, Path(args.schema))
        if problems:
            failed = True
            print(f"[FAIL] {path}: {len(problems)} 个问题")
            for item in problems[:20]:
                print(f"  - {item}")
            if len(problems) > 20:
                print(f"  ... 其余 {len(problems) - 20} 条省略")
        else:
            count = sum(len(r.get("results") or []) for r in doc.get("runs") or [])
            print(f"[OK] {path}: SARIF 2.1.0 schema 通过，{count} 条结果")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
