/**
 * useScanConsole — 把后端结构化 WS 事件合成为 LiveScan 所需的终端流。
 * 服务端无“日志”类事件（见 core/orchestrator.py），所有行由前端按事件类型渲染：
 *   result        → 三态彩色行（CONFIRMED/SAFE/UNKNOWN）
 *   fingerprint   → 指纹行
 *   waf/plugins_loaded/category_start/progress/report/complete/error → info/route 行
 */
import { useEffect, useMemo, useRef, useState } from "react";
import {
  api, fmtClock, openTaskSocket,
  type BackendSev, type ScanResultItem, type ScanTask, type TaskStatus, type Verdict, type WsEvent, type WsState,
} from "../services/backend";

export type LogLevel = "info" | "route" | "confirmed" | "safe" | "unknown" | "error" | "meiyi";
export interface LogLine { id: number; time: string; level: LogLevel; text: string }

interface ConsoleState {
  lines: LogLine[];
  status: TaskStatus;
  fingerprint: string;
  waf: string;
  progress: { done: number; total: number; percent: number };
  tally: Record<Verdict, number>;
  resultCount: number;
  /** 结果明细（判定结果列表直接渲染它；REST 兜底时整体替换） */
  results: ScanResultItem[];
  wsState: WsState;
  taskDone: boolean;
  /** 任务耗时（秒）：WS complete 事件先于任务列表轮询到达时用它，避免完成瞬间显示 00:00:00 */
  duration: number;
  error: string;
  connectedAt: number;
}

/** 终端行缓冲上限：slice 保留 MAX-1 行 + 新增 1 行 = 恰好 MAX_LOG_LINES 行 */
const MAX_LOG_LINES = 200;
/** 结果明细上限：单任务插件再多也只保留最近 500 条，列表渲染与内存都封顶 */
const MAX_RESULTS = 500;

const empty: ConsoleState = {
  lines: [], status: "pending", fingerprint: "", waf: "",
  progress: { done: 0, total: 0, percent: 0 },
  tally: { CONFIRMED: 0, SAFE: 0, UNKNOWN: 0 },
  resultCount: 0, results: [], wsState: "connecting", taskDone: false,
  duration: 0, error: "", connectedAt: 0,
};

/** WS result 事件的 data 就是 ScanResult.to_dict()：只挑 UI 需要的字段，类型不明的值不硬塞 */
function resultOf(d: Record<string, unknown>, v: Verdict): ScanResultItem {
  const str = (k: string) => (typeof d[k] === "string" ? (d[k] as string) : undefined);
  const item: ScanResultItem = {
    name: str("name") ?? "",
    status: v,
    severity: String(d.severity || "low").toLowerCase() as BackendSev,
    url: str("url") ?? "",
    evidence: str("evidence") ?? "",
    extra: d.extra && typeof d.extra === "object" ? (d.extra as Record<string, unknown>) : {},
  };
  const sevCn = str("severity_cn");
  if (sevCn) item.severity_cn = sevCn;
  const fix = str("fix");
  if (fix) item.fix = fix;
  const fixDetail = str("fix_detail");
  if (fixDetail) item.fix_detail = fixDetail;
  const reproduce = str("reproduce");
  if (reproduce) item.reproduce = reproduce;
  const cve = str("cve");
  if (cve) item.cve = cve;
  const vector = str("cvss_vector");
  if (vector) item.cvss_vector = vector;
  const kind = str("kind");
  if (kind) item.kind = kind;
  if (typeof d.cvss_score === "number") item.cvss_score = d.cvss_score;
  if (d.compliance && typeof d.compliance === "object") item.compliance = d.compliance as Record<string, string>;
  return item;
}

function verdictOf(s: string): Verdict {
  return s === "CONFIRMED" || s === "SAFE" || s === "UNKNOWN" ? s : "UNKNOWN";
}

/** 终态判定：与后端 TaskStatus 一致（done / failed / cancelled / interrupted） */
function isTerminalStatus(s: string): boolean {
  return s === "done" || s === "failed" || s === "cancelled" || s === "interrupted";
}

/**
 * 结果身份键：历史任务的 WS 补播与 REST 兜底会把同一批发现送两遍，
 * 不去重则判定统计与结果列表都会翻倍。
 * 只取两侧共有的字段，并做与 resultOf 一致的归一化（verdict 归三态、严重度小写）。
 */
function resultKey(it: Pick<ScanResultItem, "name" | "url" | "status" | "severity" | "evidence">): string {
  return JSON.stringify([
    it.name ?? "",
    it.url ?? "",
    verdictOf(String(it.status)),
    String(it.severity ?? "").toLowerCase(),
    it.evidence ?? "",
  ]);
}

/** 从 task 补一条离线快照行（WS 断开/任务已终态时仍可显示概况） */
export function useScanConsole(task: ScanTask | null, key: string) {
  const taskId = task?.task_id ?? null;
  const [st, setSt] = useState<ConsoleState>(empty);
  const lastPctRef = useRef(-1);
  const tick = useRef(0);
  /** 已计入统计的结果身份键：WS 补播与 REST 兜底重叠时靠它去重 */
  const seenRef = useRef<Set<string>>(new Set());
  /** 选中时任务是否仍在跑：历史回放不触发告警音效与完成提示 */
  const liveRef = useRef(false);
  // 列表轮询会替换 task 引用，而 WS 回调在异步消息里执行；
  // 用 ref 让 handler 始终读到最新快照，避免闭包捕获过期 task（见 complete 分支的 target）
  const taskRef = useRef<ScanTask | null>(task);
  useEffect(() => {
    taskRef.current = task;
  }, [task]);

  useEffect(() => {
    if (!taskId) return;
    const snapshot = taskRef.current;
    if (!snapshot) return;
    const push = (level: LogLevel, text: string, ts?: number) => {
      const time = ts ? fmtClock(ts) : fmtClock(Date.now() / 1000);
      setSt((prev) => ({
        ...prev,
        lines: [...prev.lines.slice(-(MAX_LOG_LINES - 1)), { id: ++tick.current, time, level, text }],
      }));
    };

    // 初始化：任务快照（非空 task 一定在线，先重置）
    tick.current = 0;
    lastPctRef.current = -1;
    seenRef.current = new Set();
    liveRef.current = !isTerminalStatus(snapshot.status);
    setSt((prev) => ({
      ...empty,
      status: snapshot.status,
      fingerprint: snapshot.fingerprint?.cms ? `${snapshot.fingerprint.cms} ${snapshot.fingerprint.variant || snapshot.fingerprint.version || ""}`.trim() : "",
      progress: { done: 0, total: 0, percent: 0 },
      wsState: "connecting",
      // 选中时已是终态：直接走 REST 兜底，WS 不可用也能拿到结果明细
      taskDone: isTerminalStatus(snapshot.status),
      duration: Number(snapshot.duration) || 0,
    }));
    push("info", `task ${snapshot.task_id} · ${snapshot.mode} mode · target ${snapshot.target}`);

    const onEvent = (e: WsEvent) => {
      const d = (e.data || {}) as Record<string, unknown>;
      switch (e.type) {
        case "status": {
          const s = String(d.status);
          push("info", `status: ${s}`, e.timestamp);
          setSt((prev) => ({ ...prev, status: s as TaskStatus }));
          if (s === "done" || s === "failed" || s === "cancelled" || s === "interrupted") {
            setSt((prev) => ({ ...prev, taskDone: true, duration: Number(d.duration) || prev.duration }));
          }
          break;
        }
        case "preflight": {
          const ok = d.ok === true;
          if (ok) {
            push("info", `preflight: ${d.stage || "tcp"} OK`, e.timestamp);
          } else {
            push(
              "error",
              `preflight: 目标不可达（${String(d.stage || "tcp").toUpperCase()}）${d.reason ? " · " + d.reason : ""}`,
              e.timestamp,
            );
          }
          break;
        }
        case "fingerprint": {
          const cms = String(d.cms ?? "").trim();
          const detail = String(d.variant ?? d.version ?? "").trim();
          setSt((prev) => ({
            ...prev,
            fingerprint: `${cms} ${detail}`.trim(),
          }));
          // cms 为空时旧文案渲染成 "fingerprint: detected (confidence 0)"，
          // 没有主体、语义反了；未识别就明确说未识别。
          push(
            "info",
            cms
              ? `fingerprint: ${cms}${detail ? " " + detail : ""} · confidence ${d.confidence ?? 0}`
              : `fingerprint: 未识别（confidence ${d.confidence ?? 0}）`,
            e.timestamp,
          );
          break;
        }
        case "waf":
          setSt((prev) => ({ ...prev, waf: String(d.display || d.waf || "") }));
          push("info", `waf: ${d.display || d.waf || "none"}${d.bypass_hint ? " · " + d.bypass_hint : ""}`, e.timestamp);
          break;
        case "waf_bypass":
          push("route", `waf_bypass: ${d.payload || d.bypass || d.detail || "applied"}`, e.timestamp);
          break;
        case "portscan":
          push("route", `portscan: ${d.host || d.target || ""} · ${Array.isArray(d.open_ports) ? d.open_ports.join(",") : (d.ports ?? d.summary ?? "done")}`, e.timestamp);
          break;
        case "recon_start":
          push("info", `recon: probing ${d.target || ""}`, e.timestamp);
          break;
        case "recon":
          push("info", `recon: ${d.summary || d.detail || JSON.stringify(d).slice(0, 120)}`, e.timestamp);
          break;
        case "recon_error":
          push("error", `recon_error: ${d.error || "unknown"}`, e.timestamp);
          break;
        case "component":
          push("info", `component: ${d.name || d.component || "?"}${d.version ? " " + d.version : ""}`, e.timestamp);
          break;
        case "template":
          push("info", `template: ${d.name || d.template || "?"} loaded`, e.timestamp);
          break;
        case "auth":
          push("route", `auth: ${d.summary || d.detail || "credential probe"}`, e.timestamp);
          break;
        case "plugin_fallback":
          push(
            "info",
            `plugin_fallback: ${d.plugin || "auto"} → ${d.reason || "回退默认插件包"}`,
            e.timestamp,
          );
          break;
        case "nuclei_error":
          push("error", `nuclei_error: ${d.error || "engine unavailable"}`, e.timestamp);
          break;
        case "plugins_loaded":
          push("route", `plugins_loaded: ${d.total_count} total (common ${d.common_count ?? "-"})`, e.timestamp);
          break;
        case "category_start":
          push("route", `category_start: ${d.category} · ${d.count} plugins`, e.timestamp);
          break;
        case "result": {
          const v = verdictOf(String(d.status));
          const sev = String(d.severity || "low").toUpperCase();
          push(v === "CONFIRMED" ? "confirmed" : v === "SAFE" ? "safe" : "unknown",
            `${v.padEnd(9)}  [${sev}] ${d.name}  ${d.url ? "· " + d.url : ""}`, e.timestamp);
          const item = resultOf(d, v);
          const key = resultKey(item);
          // 终端行照常落（补播的日志流要完整），统计与列表按身份去重
          const dup = seenRef.current.has(key);
          if (!dup) {
            seenRef.current.add(key);
            setSt((prev) => ({
              ...prev,
              tally: { ...prev.tally, [v]: prev.tally[v] + 1 },
              resultCount: prev.resultCount + 1,
              results: [...prev.results.slice(-(MAX_RESULTS - 1)), item],
            }));
          }
          // 人格钩子按需加载：命中 / 待定各触发一次告警（音效 + 看板心情）
          // 重复送达与历史回放都不算新发现，不再弹
          if (!dup && liveRef.current && v !== "SAFE") {
            void import("./personaHooks")
              .then((m) => (v === "CONFIRMED" ? m.fireConfirmAlert(String(d.name || "")) : m.fireUnknownAlert(String(d.name || ""))))
              .catch(() => { /* chunk 加载失败静默降级 */ });
          }
          break;
        }
        case "progress": {
          const done = Number(d.done ?? 0);
          const total = Number(d.total ?? 0);
          const percent = Number(d.percent ?? 0);
          setSt((prev) => ({ ...prev, progress: { done, total, percent } }));
          const bucket = Math.floor(percent / 5);
          if (bucket !== lastPctRef.current) {
            lastPctRef.current = bucket;
            push("route", `progress: ${done}/${total} plugins · ${percent}%`, e.timestamp);
          }
          break;
        }
        case "report": {
          const paths = Array.isArray(d.paths) ? (d.paths as string[]) : [];
          push("info", `report: ${paths.join(", ") || "generated"}`, e.timestamp);
          break;
        }
        case "complete":
          push("meiyi", `complete: ${d.result_count} findings · ${d.confirmed_count} confirmed · duration ${(Number(d.duration) || 0).toFixed(1)}s`, e.timestamp);
          // complete 带权威 duration：任务列表轮询有 2.5s 延迟，旧实现只认列表里的
          // duration=0，导致刚完成的瞬间「已用时」跳成 00:00:00。
          setSt((prev) => ({ ...prev, taskDone: true, duration: Number(d.duration) || prev.duration }));
          // 历史回放的 complete 不是「刚跑完」，不弹完成提示
          if (liveRef.current) {
            void import("./personaHooks").then((m) =>
              m.fireScanDone({
                target: taskRef.current?.target ?? "",
                total: Number(d.result_count) || 0,
                confirmed: Number(d.confirmed_count) || 0,
                duration: Number(d.duration) || 0,
              }),
            ).catch(() => { /* chunk 加载失败静默降级 */ });
          }
          break;
        case "error": {
          const msg = String(d.error || "");
          push("error", `error: ${msg}`, e.timestamp);
          setSt((prev) => ({ ...prev, error: msg, taskDone: true }));
          break;
        }
        case "connection_closed":
          break;
        case "ping":
          break;
        default: {
          // 未知事件类型也落一行，保证终端流不吞事件
          const brief = JSON.stringify(d);
          push("info", `${e.type}: ${brief === "{}" ? "" : brief.slice(0, 120)}`, e.timestamp);
          break;
        }
      }
    };

    const onTerminal = () => setSt((prev) => ({ ...prev, taskDone: true }));
    const close = openTaskSocket(taskId, onEvent, (s) => setSt((prev) => ({ ...prev, wsState: s })), onTerminal);
    return close;
  }, [taskId, key]);

  // WS 在任务终态后会立刻关闭 → 用 REST 兜底补全最终 tally（避免用户只开列表就看到空统计）
  useEffect(() => {
    if (!taskId || !st.taskDone) return;
    let alive = true;
    api.taskResults(taskId).then((r) => {
      if (!alive) return;
      const tally = { CONFIRMED: 0, SAFE: 0, UNKNOWN: 0 };
      const seen = new Set<string>();
      for (const it of r) {
        tally[verdictOf(it.status)] += 1;
        seen.add(resultKey(it));
      }
      // 以落库为准：此后补播/重复送达的 result 事件按身份去重，不再叠加
      seenRef.current = seen;
      setSt((prev) => ({ ...prev, tally, resultCount: r.length, results: r.slice(-MAX_RESULTS) }));
    }).catch(() => { /* 后端离线忽略 */ });
    return () => { alive = false; };
  }, [taskId, st.taskDone]);

  return useMemo(() => ({ ...st, hasLines: st.lines.length > 0 }), [st]);
}
