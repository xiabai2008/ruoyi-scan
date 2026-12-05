/**
 * 桌面 Widgets —— 可拖拽迷你浮窗层（全局 fixed 覆盖）。
 * 三张卡：CONFIRMED 发现数 / 引擎状态 / 当前任务进度。样式走 pop.css 的 .widget。
 * 位置持久化 rs.widgets.pos（像素坐标）；拖拽用 pointer 事件，窗口边缘内 clamp。
 */
import { useEffect, useMemo, useRef, useState } from "react";
import { useApp } from "./AppCtx";

export type WidgetId = "findings" | "engine" | "progress";

export interface WidgetPrefs {
  findings: boolean;
  engine: boolean;
  progress: boolean;
}

const KEY = "rs.widgets";
const POS_KEY = "rs.widgets.pos";

export const DEFAULT_WIDGETS: WidgetPrefs = { findings: false, engine: false, progress: false };

export function loadWidgetPrefs(): WidgetPrefs {
  try {
    const raw = localStorage.getItem(KEY);
    if (!raw) return { ...DEFAULT_WIDGETS };
    const o = JSON.parse(raw) as Partial<WidgetPrefs>;
    return { findings: !!o.findings, engine: !!o.engine, progress: !!o.progress };
  } catch {
    return { ...DEFAULT_WIDGETS };
  }
}

export function saveWidgetPrefs(p: WidgetPrefs) {
  try {
    localStorage.setItem(KEY, JSON.stringify(p));
  } catch {
    /* ignore */
  }
}

type PosMap = Partial<Record<WidgetId, { x: number; y: number }>>;

const WIDGET_IDS: WidgetId[] = ["findings", "engine", "progress"];

/** 校验持久化坐标的形状并重新 clamp，防止脏数据/缩窗后把卡片放到屏幕外 */
function sanitizePos(raw: unknown): { x: number; y: number } | null {
  if (!raw || typeof raw !== "object") return null;
  const { x, y } = raw as { x?: unknown; y?: unknown };
  if (typeof x !== "number" || typeof y !== "number" || !Number.isFinite(x) || !Number.isFinite(y)) return null;
  return clampPos(x, y);
}

function loadPos(): PosMap {
  try {
    const raw = JSON.parse(localStorage.getItem(POS_KEY) || "{}") as Record<string, unknown>;
    const out: PosMap = {};
    for (const id of WIDGET_IDS) {
      const p = sanitizePos(raw[id]);
      if (p) out[id] = p;
    }
    return out;
  } catch {
    return {};
  }
}

function savePos(p: PosMap) {
  try {
    localStorage.setItem(POS_KEY, JSON.stringify(p));
  } catch {
    /* ignore */
  }
}

const CARD_W = 156;
const CARD_H = 88;
const MARGIN = 16;

function clampPos(x: number, y: number): { x: number; y: number } {
  const w = window.innerWidth;
  const h = window.innerHeight;
  return {
    x: Math.max(MARGIN, Math.min(w - CARD_W - MARGIN, x)),
    y: Math.max(MARGIN, Math.min(h - CARD_H - MARGIN, y)),
  };
}

function defaultPos(id: WidgetId): { x: number; y: number } {
  // 右上角纵向排列
  const idx = id === "findings" ? 0 : id === "engine" ? 1 : 2;
  return clampPos(window.innerWidth - CARD_W - 24, MARGIN + 56 + idx * (CARD_H + 12));
}

const hostOf = (u: string) => u.replace(/^https?:\/\//, "").replace(/\/+$/, "");

/* ---------- 三张卡的内容 ---------- */

function FindingsCard() {
  const { tasks } = useApp();
  const confirmed = useMemo(() => tasks.reduce((s, t) => s + (t.confirmed_count || 0), 0), [tasks]);
  return (
    <>
      <em>CONFIRMED</em>
      <b>{confirmed}</b>
      <small>
        <i className={confirmed > 0 ? "sq c" : "sq s"} />
        {tasks.length} 个任务累计
      </small>
    </>
  );
}

function EngineCard() {
  const { online, engine, tasks } = useApp();
  const running = tasks.filter((t) => t.status === "running" || t.status === "pending").length;
  return (
    <>
      <em>ENGINE</em>
      <b>{!online ? "离线" : running > 0 ? running + " 运行" : "空闲"}</b>
      <small>
        <i className={online ? "sq s" : "sq c"} />
        {engine ? "v" + engine.version : "未连接"}
      </small>
    </>
  );
}

function ProgressCard() {
  const { tasks } = useApp();
  const active = tasks.find((t) => t.status === "running") ?? null;
  // 进度真值在 WS 事件流里，Widgets 层拿不到逐插件进度，所以只反映「有没有任务在跑」，
  // 不画百分比：给用户看进度的浮窗，展示伪值比不显示更糟。
  return (
    <>
      <em>RUNNING</em>
      <b>{active ? "扫描中" : "—"}</b>
      <small title={active?.target}>{active ? hostOf(active.target) : "没有任务在跑"}</small>
    </>
  );
}

const CARD_META: Record<WidgetId, { label: string; node: () => React.ReactNode }> = {
  findings: { label: "发现数", node: FindingsCard },
  engine: { label: "引擎状态", node: EngineCard },
  progress: { label: "任务进度", node: ProgressCard },
};

/* ---------- 可拖拽卡片 ---------- */

function DraggableCard({ id, pos, onMove }: { id: WidgetId; pos: { x: number; y: number }; onMove: (id: WidgetId, x: number, y: number) => void }) {
  const drag = useRef<{ dx: number; dy: number } | null>(null);
  const [dragging, setDragging] = useState(false);

  const onPointerDown = (e: React.PointerEvent) => {
    // 捕获到卡片容器而非子元素：子节点在拖拽中被替换时捕获不会丢失
    e.currentTarget.setPointerCapture(e.pointerId);
    drag.current = { dx: e.clientX - pos.x, dy: e.clientY - pos.y };
    setDragging(true);
  };
  const onPointerMove = (e: React.PointerEvent) => {
    if (!drag.current) return;
    const p = clampPos(e.clientX - drag.current.dx, e.clientY - drag.current.dy);
    onMove(id, p.x, p.y);
  };
  // pointerup / pointercancel / 捕获丢失都走同一收尾，避免手势被取消后卡在 dragging 状态
  const endDrag = () => {
    drag.current = null;
    setDragging(false);
  };

  const Node = CARD_META[id].node;
  return (
    <div
      className="widget"
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={endDrag}
      onPointerCancel={endDrag}
      onLostPointerCapture={endDrag}
      style={{
        left: pos.x,
        top: pos.y,
        width: CARD_W,
        height: CARD_H,
        opacity: dragging ? 0.85 : 1,
        cursor: dragging ? "grabbing" : "grab",
      }}
    >
      <Node />
    </div>
  );
}

/** 全局 Widgets 层：挂在 Shell 内，prefs 全 false 时渲染 null */
export function WidgetsLayer({ prefs }: { prefs: WidgetPrefs }) {
  const { view } = useApp();
  const [pos, setPos] = useState<PosMap>(() => loadPos());
  const [enabled, setEnabled] = useState<WidgetId[]>(() =>
    (Object.keys(prefs) as WidgetId[]).filter((k) => prefs[k]),
  );

  useEffect(() => {
    const next = (Object.keys(prefs) as WidgetId[]).filter((k) => prefs[k]);
    setEnabled((prev) => {
      const same = prev.length === next.length && next.every((id) => prev.includes(id));
      return same ? prev : next;
    });
  }, [prefs]);

  // 窗口尺寸变化后重新 clamp 已保存坐标，避免卡片残留在可视区外
  useEffect(() => {
    const onResize = () => {
      setPos((prev) => {
        const next: PosMap = {};
        for (const id of WIDGET_IDS) {
          const p = prev[id];
          if (p) next[id] = clampPos(p.x, p.y);
        }
        return next;
      });
    };
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  const onMove = (id: WidgetId, x: number, y: number) => {
    setPos((prev) => {
      const next = { ...prev, [id]: { x, y } };
      savePos(next);
      return next;
    });
  };

  if (enabled.length === 0) return null;
  // v21-10 挂件避让：设置页是唯一「满屏控件」的页面，浮窗会盖住开关（实测 CRT 开关
  // 被 RUNNING 卡片挡住，点不到）。这里按视图让位——不改用户保存的坐标，回到其他
  // 页面即恢复原位，避免「避让一次就把用户摆好的位置改掉」。
  if (view === "settings") return null;
  return (
    <>
      {enabled.map((id) => (
        <DraggableCard key={id} id={id} pos={pos[id] ?? defaultPos(id)} onMove={onMove} />
      ))}
    </>
  );
}
