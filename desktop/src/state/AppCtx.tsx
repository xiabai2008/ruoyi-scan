/**
 * 全局应用状态：后端连接 / 版本 / 任务列表轮询 / 视图导航 / 新建扫描流程。
 * 主题切换原本在 App.tsx，一并收编到这里，保证跨页面共享（LiveScan 停止后回列表等）。
 */
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api, getApiBase, subscribeApiBase, type EngineInfo, type ScanMode, type ScanSubmitPayload, type ScanTask } from "../services/backend";
import type { ThemeName } from "../tokens";
import type { ViewId } from "../data/mock";
const POLL_MS = 2500;

/** 新建扫描预置：VulnDb“用筛选结果扫描”把选中的插件带进弹窗 */
export interface ScanDialogPreset {
  plugins?: string[];
  mode?: ScanMode;
  /** 预填目标（资产页 / 定时任务页「用同样参数扫一次」） */
  target?: string;
  /* v2.1 A4：待定项「带条件重扫」用的预填（见 services/nextAction.ts） */
  /** 需要用户填高权账号（口令绝不预填，只提示） */
  needAuthLogin?: boolean;
  /** 需要用户填低权账号 */
  needSurfaceAccount?: boolean;
  /** 需要手工配置 OAST 回调（弹窗暂无该输入，只提示） */
  needOast?: boolean;
  /** 时间预算（秒），0/undefined = 不限 */
  timeBudget?: number;
  /** 请求超时（秒） */
  timeout?: number;
  bypassWaf?: "auto" | "on" | "off";
  /** 为什么带这些条件（来自 UNKNOWN 的建议参数原文） */
  reason?: string;
}

interface AppCtx {
  /* 主题与导航 */
  theme: ThemeName;
  setTheme: (t: ThemeName) => void;
  /** 自定义主题内容版本号：theme 恒为 custom 但调色板变了时靠它触发重绘 */
  customRev: number;
  view: ViewId;
  setView: (v: ViewId) => void;

  /* 后端连接 */
  online: boolean;
  apiBase: string;
  engine: EngineInfo | null;
  lastError: string;
  /** 重新拉取 health + version；返回这次探测是否连上（设置页保存地址后据此提示） */
  refreshHealth: () => Promise<boolean>;

  /* 任务 */
  tasks: ScanTask[];
  refreshing: boolean;
  refreshTasks: () => Promise<void>;
  /** 已从任务栏关闭的任务 id（只在前端隐藏，不删后端记录；持久化到 localStorage） */
  dismissed: Set<string>;
  /** 关闭任务栏标签：无法删除后端记录，做隐藏处理 */
  dismissTask: (id: string) => void;

  /* 命令面板 */
  cmdOpen: boolean;
  setCmdOpen: (v: boolean | ((open: boolean) => boolean)) => void;

  /* 新建扫描 */
  dialogOpen: boolean;
  /** 弹窗预置（插件子集/模式）；关闭后清空 */
  dialogPreset: ScanDialogPreset | null;
  openDialog: (preset?: ScanDialogPreset) => void;
  closeDialog: () => void;
  submitting: boolean;
  submitScan: (p: ScanSubmitPayload) => Promise<string>;

  /* 当前聚焦任务（LiveScan 展示） */
  selectedTaskId: string | null;
  selectTask: (id: string | null) => void;
}

const Ctx = createContext<AppCtx | null>(null);

export function AppProvider({ children }: { children: ReactNode }) {
  const [theme, setThemeState] = useState<ThemeName>(() => {
    try {
      const saved = localStorage.getItem("rs.theme") as ThemeName | null;
      if (saved === "darkneon" || saved === "bluewhite" || saved === "creampop" || saved === "mintfresh" || saved === "custom") return saved;
    } catch {
      /* ignore */
    }
    return "bluewhite";
  });
  const [view, setView] = useState<ViewId>("overview");
  const [online, setOnline] = useState(false);
  const [engine, setEngine] = useState<EngineInfo | null>(null);
  const [lastError, setLastError] = useState("");
  const [tasks, setTasks] = useState<ScanTask[]>([]);
  const [refreshing, setRefreshing] = useState(false);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [dialogPreset, setDialogPreset] = useState<ScanDialogPreset | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [selectedTaskId, setSelectedTaskId] = useState<string | null>(null);
  // 任务栏里被用户关掉的标签。后端没有删除任务的接口，这里做前端隐藏，
  // 并持久化到 localStorage，避免刷新后「关掉的任务又冒出来」。
  const [dismissed, setDismissed] = useState<Set<string>>(() => {
    try {
      const raw = localStorage.getItem("ruoyi-scan.dismissedTasks");
      const arr = raw ? (JSON.parse(raw) as string[]) : [];
      return new Set(Array.isArray(arr) ? arr : []);
    } catch {
      return new Set();
    }
  });
  // 不能用 useMemo(..., []) 冻结：用户改服务地址后 setApiBase() 只改模块变量，
  // 冻结的快照会让界面永远显示旧地址（真实请求已走新地址，显示却不变）。
  // 用 state + 订阅，setApiBase 时同步刷新。
  const [apiBase, setApiBaseState] = useState<string>(getApiBase);
  const healthTimer = useRef<ReturnType<typeof setInterval> | null>(null);
  // 健康检查序号：4s 轮询可能重叠，过期响应直接丢弃，避免乱序结果互相覆盖
  const healthSeq = useRef(0);

  const refreshHealth = useCallback(async (): Promise<boolean> => {
    const seq = ++healthSeq.current;
    try {
      // health 与 version 一起取，避免 health 成功而 version 失败时 online 状态自相矛盾
      const [h, v] = await Promise.all([api.health(), api.version()]);
      if (seq !== healthSeq.current) return false;
      setOnline(h.status === "ok");
      setEngine(v);
      setLastError("");
      return h.status === "ok";
    } catch (e) {
      if (seq !== healthSeq.current) return false;
      setOnline(false);
      setLastError(e instanceof Error ? e.message : String(e));
      return false;
    }
  }, []);

  // 服务地址变更时刷新展示。真实请求读的是模块变量，UI 走的是这个 state，
  // 不订阅就会出现「请求已用新地址、界面还写旧地址」。
  useEffect(() => subscribeApiBase(setApiBaseState), []);

  // 任务列表序号：与 refreshHealth 同理，超出轮询间隔的慢响应会把新列表
  // 覆盖回旧快照（表现为「停止」后徽标又跳回 RUNNING）。
  const tasksSeq = useRef(0);

  const refreshTasks = useCallback(async () => {
    const seq = ++tasksSeq.current;
    setRefreshing(true);
    try {
      const list = await api.listTasks();
      if (seq !== tasksSeq.current) return; // 已有更新的请求发出，丢弃本次结果
      // 新任务在前
      const next = [...list].sort((a, b) => b.started_at - a.started_at);
      // 内容没变就不换引用：Reports / Overview 的 effect 依赖 tasks，
      // 每 2.5s 造一个新数组会让它们把所有任务的报告元数据重拉一遍
      // （N 个任务 = N 请求 / 2.5s 的请求风暴）。
      setTasks((prev) => {
        if (prev.length === next.length) {
          const same = prev.every((p, i) => {
            const n = next[i];
            return p.task_id === n.task_id && p.status === n.status
              && p.result_count === n.result_count && p.finished_at === n.finished_at;
          });
          if (same) return prev;
        }
        return next;
      });
    } catch {
      /* 后端离线时保留旧列表 */
    } finally {
      if (seq === tasksSeq.current) setRefreshing(false);
    }
  }, []);

  // 健康检查：立即一次 + 4s 周期
  useEffect(() => {
    refreshHealth();
    healthTimer.current = setInterval(refreshHealth, 4000);
    return () => {
      if (healthTimer.current) clearInterval(healthTimer.current);
    };
  }, [refreshHealth]);

  // 在线后轮询任务列表；离线时停止
  useEffect(() => {
    if (!online) return;
    refreshTasks();
    const t = setInterval(refreshTasks, POLL_MS);
    return () => clearInterval(t);
  }, [online, refreshTasks]);

  // 自定义主题版本号：theme 仍是 "custom" 但调色板内容变了时，光靠 theme
  // 变化无法触发 applyTheme（值没变 React 会 bail out），表现为「应用自定义
  // 主题/导入 JSON 后界面一个像素都不变」。自增这个计数强制重跑。
  const [customRev, setCustomRev] = useState(0);

  const setTheme = useCallback((t: ThemeName) => {
    setThemeState(t);
    // 目标就是 custom 时，无论之前是不是 custom，都要重放一次调色板
    if (t === "custom") setCustomRev((n) => n + 1);
    try {
      localStorage.setItem("rs.theme", t);
    } catch {
      /* ignore */
    }
  }, []);

  const submitScan = useCallback(async (p: ScanSubmitPayload): Promise<string> => {
    setSubmitting(true);
    try {
      const r = await api.submitScan(p);
      setDialogOpen(false);
      setDialogPreset(null);
      setSelectedTaskId(r.task_id);
      setView("livescan");
      await refreshTasks();
      return r.task_id;
    } finally {
      setSubmitting(false);
    }
  }, [refreshTasks]);

  const dismissTask = useCallback((id: string) => {
    setDismissed((prev) => {
      const next = new Set(prev).add(id);
      try {
        localStorage.setItem("ruoyi-scan.dismissedTasks", JSON.stringify([...next]));
      } catch {
        /* 隐私模式下 localStorage 可能不可写，忽略 */
      }
      return next;
    });
    // 关掉的正好是当前聚焦任务时，把选中态让出来（调用方会回落到 tasks[0]）
    setSelectedTaskId((cur) => (cur === id ? null : cur));
  }, []);

  const value: AppCtx = {
    theme, setTheme, customRev, view, setView,
    online, apiBase, engine, lastError, refreshHealth,
    tasks, refreshing, refreshTasks, dismissed, dismissTask,
    cmdOpen, setCmdOpen,
    dialogOpen,
    dialogPreset,
    openDialog: (preset?: ScanDialogPreset) => {
      setDialogPreset(preset ?? null);
      setDialogOpen(true);
    },
    closeDialog: () => {
      setDialogOpen(false);
      setDialogPreset(null);
    },
    submitting, submitScan,
    selectedTaskId, selectTask: (id: string | null) => setSelectedTaskId(id),
  };

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}
export function useApp(): AppCtx {
  const ctx = useContext(Ctx);
  if (!ctx) throw new Error("useApp 必须在 AppProvider 内使用");
  return ctx;
}
