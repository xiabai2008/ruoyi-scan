# G1：离线 CVE 库生成器（内网无外网场景兜底）
#
# 从两个来源生成 data/cve_offline.json（按 CVE/CNVD 编号索引的离线漏洞库）：
#   1. data/component_cve_map.json —— 组件版本→CVE 区间映射（组件检出用）；
#   2. plugins/* 的类属性 cve/cve_published/cvss_vector —— 保证插件引用的每个
#      CVE/CNVD 编号都能在离线库里查到，避免「报告里有编号、离线查不到」。
# 供 lib/cve_sync.lookup_offline 在 NVD/GHSA/CNVD 均不可达（内网渗透测试常态）时兜底查询。
#
# 用法：
#   python scripts/build_offline_cve.py                # 生成/更新离线库
#   python scripts/build_offline_cve.py --merge        # 保留已有 CNVD 别名等手工字段
#
# 别名来源（v2.1 #111）：
#   data/cve_aliases.json 保存**逐条核验过**的 CVE↔别名映射（当前来自 OSV API 的
#   GHSA/BIT 编号）。CNVD/CNNVD 站点对自动化请求返回 521 + JS 挑战、无权威批量
#   映射源，因此不自动编造；能核验多少写多少，覆盖率在 issue #111 里如实记录。
#
# 手工扩充：直接编辑 data/cve_offline.json 的 entries（--merge 时保留手工字段）。
import argparse
import json
import os
import sys
from typing import Dict, List, Optional

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMPONENT_MAP = os.path.join(PROJECT_ROOT, "data", "component_cve_map.json")
ALIASES_PATH = os.path.join(PROJECT_ROOT, "data", "cve_aliases.json")
OFFLINE_OUT = os.path.join(PROJECT_ROOT, "data", "cve_offline.json")


def severity_from_cvss(cvss: float) -> str:
    """CVSS → NVD 严重度词汇"""
    if cvss >= 9.0:
        return "CRITICAL"
    if cvss >= 7.0:
        return "HIGH"
    if cvss >= 4.0:
        return "MEDIUM"
    return "LOW"


def parse_cvss(value) -> Optional[float]:
    """宽松解析 CVSS 数值：缺失/None/非数字返回 None（未知）

    不能把未知静默当成 0.0——severity_from_cvss(0.0) 会得出 LOW，
    把「严重度未知」误报成「低危」。
    """
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def merge_cvss(a: Optional[float], b: Optional[float]) -> Optional[float]:
    """合并同一 CVE 多个版本段的 CVSS：取已知值的较大者；两者均未知返回 None"""
    if a is None:
        return b
    if b is None:
        return a
    return max(a, b)


def load_aliases() -> Dict[str, List[str]]:
    """加载人工核验过的 CVE 别名映射（缺失/格式错误时返回空表并告警）

    别名是「加分项」而不是构建前提：文件缺失不能让整个离线库生不出来，
    但格式错误必须显式告警——静默吞掉会让别名一夜之间全丢。
    """
    if not os.path.exists(ALIASES_PATH):
        return {}
    try:
        with open(ALIASES_PATH, encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, ValueError) as e:
        print(f"[!] 别名文件无法解析，按空表处理：{e}")
        return {}
    raw = doc.get("aliases") if isinstance(doc, dict) else None
    if not isinstance(raw, dict):
        print("[!] 别名文件缺少 aliases 对象，按空表处理")
        return {}
    aliases: Dict[str, List[str]] = {}
    for cve_id, values in raw.items():
        if not isinstance(cve_id, str) or not isinstance(values, list):
            print(f"[!] 别名条目格式非法，已跳过：{str(cve_id)[:40]}")
            continue
        cleaned = [str(v).strip() for v in values if str(v).strip()]
        if cleaned:
            aliases[cve_id] = cleaned
    return aliases


def build_plugin_entries() -> List[dict]:
    """把插件类声明的 CVE/CNVD 编号并入离线库。

    背景：插件报告里会展示 `cve` 编号，如果离线库只从组件映射生成，就会出现
    「报告写了 CVE、内网 --cve-offline 查不到」。这里以插件自身元数据为准补齐，
    编号与描述同源，不额外编造。
    """
    if PROJECT_ROOT not in sys.path:
        sys.path.insert(0, PROJECT_ROOT)
    try:
        from core.loader import discover_plugin_packages, load_plugins
        from plugins.base import cvss_score
    except Exception as e:  # pragma: no cover - 数据脚本依赖仓库完整
        print(f"[!] 插件元数据加载失败，跳过插件来源：{e}")
        return []

    placeholders = {"", "n/a", "na", "none", "null", "-", "—"}
    # 同一编号可能被多个插件引用（例如 CNVD 通用编号）：先收集，再合并描述
    by_id: Dict[str, List[dict]] = {}
    seen_classes = set()
    for pkg in discover_plugin_packages():
        try:
            classes = load_plugins(pkg)
        except Exception as e:
            print(f"[!] 插件包 {pkg} 加载失败，跳过：{e}")
            continue
        for cls in classes:
            cls_key = getattr(cls, "__name__", "")
            if cls_key in seen_classes:
                continue
            seen_classes.add(cls_key)
            cve = str(getattr(cls, "cve", "") or "").strip()
            if cve.lower() in placeholders:
                continue
            vector = str(getattr(cls, "cvss_vector", "") or "")
            score = cvss_score(vector) if vector else 0.0
            sev = str(getattr(cls, "severity", "") or "").lower()
            entry = {
                "id": cve,
                "aliases": [],
                "component": "plugin:" + pkg,
                "cvss": score if score > 0 else None,
                "fix": str(getattr(cls, "fix", "") or ""),
                "description": str(getattr(cls, "description", "") or ""),
                "published": str(getattr(cls, "cve_published", "") or ""),
                "source": "plugin-metadata",
                "severity": {"high": "HIGH", "medium": "MEDIUM", "low": "LOW"}.get(sev, "UNKNOWN"),
            }
            by_id.setdefault(cve, []).append(entry)

    entries = []
    for cve, items in by_id.items():
        base = dict(items[0])
        if len(items) > 1:
            names = []
            for it in items:
                desc = it["description"] or it["component"]
                if desc not in names:
                    names.append(desc)
            base["component"] = "multiple-plugins"
            base["description"] = "多个插件引用该编号：" + "；".join(names[:3]) + (" 等" if len(names) > 3 else "")
        entries.append(base)
    return entries


def build_entries() -> list:
    """从组件 CVE 映射表 + 插件元数据生成离线条目（range='*' 兜底提示项不生成 CVE 条目）"""
    with open(COMPONENT_MAP, encoding="utf-8") as f:
        cve_map = json.load(f)

    entries = []
    unknown_cvss = []
    for component, items in cve_map.items():
        for item in items:
            cve_id = item.get("cve", "")
            if not cve_id or item.get("range") == "*":
                continue  # 兜底提示项无 CVE 编号，离线库按编号索引不收录
            cvss = parse_cvss(item.get("cvss"))
            if cvss is None:
                unknown_cvss.append(f"{component}/{cve_id}")
            entries.append(
                {
                    "id": cve_id,
                    "aliases": [],  # CNVD/CNNVD 别名（人工/后续同步补充，不自动编造）
                    "component": component,
                    "cvss": cvss,  # None = 源数据缺失，落盘前统一折算为 UNKNOWN
                    "fix": item.get("fix", ""),
                    "description": item.get("note", ""),
                    "published": item.get("published", ""),
                    "source": item.get("source", ""),
                }
            )

    # 插件声明的编号：组件映射里没有的补进来；已有的以组件映射数据为准（更结构化）
    existing_ids = {e["id"] for e in entries}
    plugin_entries = build_plugin_entries()
    added = 0
    for e in plugin_entries:
        if e["id"] in existing_ids:
            continue
        entries.append(e)
        existing_ids.add(e["id"])
        added += 1
    if added:
        print(f"[+] 从插件元数据补充 {added} 条离线条目")

    # 同一 CVE 多版本段的条目合并（如 Tomcat Ghostcat 三个版本段 → 一条）
    merged = {}
    for e in entries:
        key = e["id"]
        if key in merged:
            merged[key]["description"] = merged[key]["description"] or e["description"]
            merged[key]["cvss"] = merge_cvss(merged[key]["cvss"], e["cvss"])
            if e["fix"]:
                # 按 " / " 分段比较，避免子串误吞（如 "2.0.64" 是 "1.2.83 / 2.0.64" 的子串）
                existing = [t for t in merged[key]["fix"].split(" / ") if t]
                if e["fix"] not in existing:
                    merged[key]["fix"] = " / ".join(existing + [e["fix"]])
        else:
            merged[key] = e
    for e in merged.values():
        if e["cvss"] is None:
            # 未知严重度显式标注 UNKNOWN；cvss 落盘为 0.0 仅为兼容下游 float() 解析。
            # 插件元数据自带 severity 时保留它（不能因为没算 CVSS 就把高危降成低危）。
            e["cvss"] = 0.0
            if not e.get("severity"):
                e["severity"] = "UNKNOWN"
        else:
            e["severity"] = severity_from_cvss(e["cvss"])

    # 别名：只填人工核验过的映射；别名文件里存在但映射表已无的 CVE 要显式告警
    aliases = load_aliases()
    for e in merged.values():
        if e["id"] in aliases:
            e["aliases"] = list(aliases[e["id"]])
    stale = sorted(set(aliases) - set(merged))
    if stale:
        preview = ", ".join(stale[:5]) + (" ..." if len(stale) > 5 else "")
        print(f"[!] 别名文件中有 {len(stale)} 个 CVE 不在组件映射表内（别名未生效）：{preview}")
    if unknown_cvss:
        preview = ", ".join(unknown_cvss[:5]) + (" ..." if len(unknown_cvss) > 5 else "")
        print(f"[!] {len(unknown_cvss)} 条源数据缺少/非法 cvss，severity 记为 UNKNOWN：{preview}")
    return sorted(merged.values(), key=lambda x: (-x["cvss"], x["id"]))


def main() -> int:
    parser = argparse.ArgumentParser(description="生成离线 CVE 库 data/cve_offline.json")
    parser.add_argument("--merge", action="store_true", help="保留已有条目的手工字段（如 CNVD 别名）")
    args = parser.parse_args()

    entries = build_entries()

    # --merge：保留旧库中同 id 条目的 aliases（手工补充字段不丢失）
    if args.merge and os.path.exists(OFFLINE_OUT):
        with open(OFFLINE_OUT, encoding="utf-8") as f:
            old = json.load(f)
        # 手工文件可能被改坏：缺 id 的条目用 get 跳过并告警，而不是 KeyError 中断整个构建
        old_by_id = {}
        for e in old.get("entries", []):
            oid = e.get("id")
            if not oid:
                print(f"[!] 旧库存在缺少 id 的条目，已忽略：{str(e)[:80]}")
                continue
            old_by_id[oid] = e
        matched = set()
        for e in entries:
            prev = old_by_id.get(e["id"])
            if not prev:
                continue
            matched.add(e["id"])
            prev_aliases = prev.get("aliases") or []
            if prev_aliases:
                # 与别名文件取并集：旧库里可能有人工追加、文件里没有的别名，不丢
                merged_aliases = list(dict.fromkeys(list(e.get("aliases") or []) + list(prev_aliases)))
                e["aliases"] = merged_aliases
        # 映射表已不含的旧条目（人工增补）显式保留——文件头承诺手工数据不因 --merge 丢失
        unmatched = [e for oid, e in old_by_id.items() if oid not in matched]
        if unmatched:
            print(f"[+] 保留 {len(unmatched)} 条映射表已不含的旧条目（人工数据）")
            entries.extend(unmatched)
        entries = sorted(entries, key=lambda x: (-(parse_cvss(x.get("cvss")) or 0.0), str(x.get("id", ""))))

    doc = {
        "schema": "ruoyi-scan-offline-cve",
        "updated": __import__("datetime").date.today().isoformat(),
        "source": "auto-generated from data/component_cve_map.json by scripts/build_offline_cve.py",
        "entries": entries,
    }
    with open(OFFLINE_OUT, "w", encoding="utf-8", newline="\n") as f:
        json.dump(doc, f, ensure_ascii=False, indent=2)
        f.write("\n")
    print(f"[+]离线 CVE 库已生成: {OFFLINE_OUT}（{len(entries)} 条）")
    components = sorted({str(e.get("component", "")) for e in entries if e.get("component")})
    with_alias = sum(1 for e in entries if e.get("aliases"))
    print(f"[+]覆盖组件 {len(components)} 个；含别名条目 {with_alias} 条（别名来源见 data/cve_aliases.json）")
    return 0


if __name__ == "__main__":
    sys.path.insert(0, PROJECT_ROOT)
    sys.exit(main())
