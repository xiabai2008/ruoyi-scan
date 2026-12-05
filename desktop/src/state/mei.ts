/**
 * 枚依状态机 —— 心情是唯一真源：立绘、台词、看板底色都从它派生，不各写一份。
 *
 * 两层：
 *  - 基线（baseline）：由引擎连接与任务列表推出 —— 离线 / 扫描中 / 待命；
 *  - 瞬时（flash）：命中、待定、完成这类事件把心情顶上去，几秒后自动回落到基线。
 * 离线优先级最高：引擎一断线，瞬时心情立刻清掉。
 */
import { useSyncExternalStore } from "react";

export type Mood = "idle" | "scanning" | "confirmed" | "unknown" | "done" | "offline";

export const MOODS: Record<Mood, { bg: string; fg: string; st: string; lines: string[] }> = {
  idle: { bg: "var(--yellow)", fg: "#15151C", st: "待命", lines: ["今天想先扫哪儿？把目标交给我。", "POC 已就位，随时可以开工。", "没有任务在跑，我先歇会儿。"] },
  scanning: { bg: "var(--blue)", fg: "#FFFFFF", st: "扫描中", lines: ["指纹对上了，正在逐个验证。", "别急，证据要一条条落实。", "正在比对响应特征……"] },
  confirmed: { bg: "var(--pink)", fg: "#15151C", st: "命中", lines: ["抓到了！这条有实锤。", "命中确认，证据已存档。"] },
  unknown: { bg: "#FFB45E", fg: "#15151C", st: "待定", lines: ["这条证据不够，先记为待定。", "没回显，不代表安全。"] },
  done: { bg: "var(--green)", fg: "#15151C", st: "完成", lines: ["收工！报告已经备好。", "全部跑完，要看看报告吗？"] },
  offline: { bg: "var(--surface-3)", fg: "var(--text)", st: "离线", lines: ["引擎断线了，我联系不上它。", "引擎没响应，先检查后端服务。"] },
};

export interface MeiState {
  mood: Mood;
  /** 气泡台词；空串表示用该心情的默认台词 */
  line: string;
  /** mood / line 每变一次就自增：立绘与气泡用它做 key，重新触发入场动画 */
  key: number;
}

let baseline: Mood = "idle";
let baselineLine = "";
let flash: { mood: Mood; line: string; until: number } | null = null;
let timer: ReturnType<typeof setTimeout> | null = null;
let seq = 0;
let snapshot: MeiState = { mood: "idle", line: "", key: 0 };
const listeners = new Set<() => void>();

function emit() {
  const f = flash && Date.now() < flash.until ? flash : null;
  const mood = f ? f.mood : baseline;
  const line = f ? f.line : baselineLine;
  // 内容没变就不换快照：否则每次任务轮询都会让看板重放进场动画
  if (mood === snapshot.mood && line === snapshot.line) return;
  snapshot = { mood, line, key: ++seq };
  for (const fn of listeners) fn();
}

/** 设定基线心情（引擎连接 / 任务列表变化时调用） */
export function setBaseline(mood: Mood, line = "") {
  baseline = mood;
  baselineLine = line;
  // 离线优先：引擎一断线，命中 / 完成这类瞬时心情立刻作废
  if (mood === "offline") flash = null;
  emit();
}

/** 事件把心情顶上去，holdMs 后回落（命中 6s / 待定 5s / 完成 9s） */
export function flashMood(mood: Mood, line = "", holdMs = 6000) {
  const text = line || MOODS[mood].lines[Math.floor(Math.random() * MOODS[mood].lines.length)];
  flash = { mood, line: text, until: Date.now() + holdMs };
  if (timer) clearTimeout(timer);
  timer = setTimeout(() => {
    flash = null;
    emit();
  }, holdMs);
  emit();
}

function subscribe(fn: () => void) {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
}

function getSnapshot(): MeiState {
  return snapshot;
}

export function useMei(): MeiState {
  return useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
}

/** 气泡实际台词：事件没给台词就用该心情的第一句 */
export function meiLine(m: MeiState): string {
  return m.line || MOODS[m.mood].lines[0];
}
