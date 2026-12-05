/**
 * 视图层共用的展示辅助：模式文案、目标缩写、时间/耗时、结果排序。
 * 只放纯函数，页面与弹窗都从这里取，避免同一个口径写两遍。
 */
import type { ScanMode, ScanResultItem, ScanTask, Verdict } from "../services/backend";

export const MODE_INFO: Record<ScanMode, { name: string; desc: string }> = {
  u: { name: "综合扫描", desc: "指纹 + 目录 + 漏洞 + 爆破，全流程" },
  m: { name: "目录扫描", desc: "只扫敏感路径与文件泄露" },
  p: { name: "漏洞检测", desc: "只跑 POC 插件，不爆破" },
  l: { name: "登录爆破", desc: "后台与中间件口令爆破" },
};

export const MODE_KEYS: ScanMode[] = ["u", "m", "p", "l"];

export function modeName(mode: string): string {
  return MODE_INFO[mode as ScanMode]?.name ?? String(mode || "—");
}

/** 去掉协议与结尾斜杠：表格、标签里的目标都这么显示 */
export function shortTarget(url: string): string {
  return (url || "").replace(/^https?:\/\//, "").replace(/\/+$/, "");
}

export function hostOf(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return shortTarget(url);
  }
}

const p2 = (n: number) => String(n).padStart(2, "0");

/** 耗时：不到一小时只给 mm:ss */
export function fmtDur(sec: number): string {
  const s = Math.max(0, Math.floor(sec || 0));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  return h > 0 ? h + ":" + p2(m) + ":" + p2(r) : p2(m) + ":" + p2(r);
}

/** Unix 秒 → MM-DD HH:mm */
export function fmtDateTime(ts?: number): string {
  if (!ts) return "—";
  const d = new Date(ts * 1000);
  return p2(d.getMonth() + 1) + "-" + p2(d.getDate()) + " " + p2(d.getHours()) + ":" + p2(d.getMinutes());
}

/** Unix 秒 → MM-DD */
export function fmtDay(ts: number): string {
  const d = new Date(ts * 1000);
  return p2(d.getMonth() + 1) + "-" + p2(d.getDate());
}

/** 本地自然日键（YYYY-MM-DD），周柱与「今日任务」共用 */
export function dayKey(ts: number): string {
  const d = new Date(ts * 1000);
  return d.getFullYear() + "-" + p2(d.getMonth() + 1) + "-" + p2(d.getDate());
}

export function verdictOf(s: string): Verdict {
  return s === "CONFIRMED" || s === "SAFE" || s === "UNKNOWN" ? s : "UNKNOWN";
}

const SEV_RANK: Record<string, number> = { critical: 0, high: 0, medium: 1, low: 2 };
const VERDICT_RANK: Record<string, number> = { CONFIRMED: 0, UNKNOWN: 1, SAFE: 2 };

export function sevRank(s: string): number {
  return SEV_RANK[String(s || "").toLowerCase()] ?? 3;
}

/** 结果排序：命中 > 待定 > 安全；同级里严重度高的在前 */
export function sortFindings(items: ScanResultItem[]): ScanResultItem[] {
  return [...items].sort(
    (a, b) =>
      (VERDICT_RANK[a.status] ?? 3) - (VERDICT_RANK[b.status] ?? 3) ||
      sevRank(a.severity) - sevRank(b.severity) ||
      (a.name || "").localeCompare(b.name || ""),
  );
}

/** 任务指纹的一行摘要：未识别时不硬凑版本号 */
export function fingerprintText(t: ScanTask): string {
  const f = t.fingerprint;
  if (!f || !f.cms) return "";
  return (f.cms + " " + (f.variant || f.version || "")).trim();
}

/** 任务上的 WAF 字段是后端原样字典，优先取可读名 */
export function wafText(w: Record<string, unknown> | null | undefined): string {
  if (!w || typeof w !== "object") return "";
  const v = w.display ?? w.waf ?? w.name;
  return typeof v === "string" ? v : "";
}

const STATUS_ZH: Record<string, string> = {
  pending: "排队中",
  running: "扫描中",
  done: "已完成",
  failed: "失败",
  cancelled: "已取消",
  interrupted: "已中断",
};

/** 任务状态的中文名（与 StatusPill 同一套口径） */
export function statusZh(s: string): string {
  return STATUS_ZH[s] ?? String(s || "—");
}

export const isRunning = (t: ScanTask) => t.status === "running" || t.status === "pending";
export const isTerminal = (t: ScanTask) =>
  t.status === "done" || t.status === "failed" || t.status === "cancelled" || t.status === "interrupted";
