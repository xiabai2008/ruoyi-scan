import { useEffect, useState } from "react";
import { Sidebar } from "./components/Sidebar";
import { NewScanDialog } from "./components/NewScanDialog";
import { CommandPalette } from "./components/CommandPalette";
import { Toasts } from "./components/Toasts";
import { Icon } from "./components/icons";
import { Assistant } from "./views/Assistant";
import { Overview } from "./views/Overview";
import { LiveScan } from "./views/LiveScan";
import { VulnDb } from "./views/VulnDb";
import { Assets } from "./views/Assets";
import { Reports } from "./views/Reports";
import { Schedules } from "./views/Schedules";
import { Settings } from "./views/Settings";
import { NAV } from "./data/mock";
import { applyTheme } from "./tokens";
import { checkForUpdate, isTauriRuntime, type UpdateInfo } from "./services/updater";
import { AppProvider, useApp } from "./state/AppCtx";
import { PersonaProvider } from "./state/PersonaCtx";
import { setBaseline } from "./state/mei";
import { applyVisual, getVisual, useVisualBoot } from "./state/visual";
import { WidgetsLayer, loadWidgetPrefs, type WidgetPrefs } from "./state/widgets";

/** rs.widgets 反序列化收敛：脏数据/缺字段一律视为 false，避免盲断言把非法形状带进 UI */
function sanitizeWidgetPrefs(raw: unknown): WidgetPrefs {
  const o = (raw && typeof raw === "object" ? raw : {}) as Partial<Record<keyof WidgetPrefs, unknown>>;
  return { findings: !!o.findings, engine: !!o.engine, progress: !!o.progress };
}

/** 主体直接铺满 Tauri 窗口：墨色书脊侧栏 + 可滚动的页面区 + 浮层 */
function Shell() {
  const { theme, setTheme, customRev, view, setView, dialogOpen, openDialog, online, tasks, setCmdOpen, cmdOpen } = useApp();
  useVisualBoot();
  // customRev 参与依赖：theme 已是 "custom" 时再改调色板，theme 值没变
  // （React 会 bail out），只有计数变化能让这里重新 applyTheme。
  // 缺少它会导致「应用自定义主题 / 导入 JSON 后界面毫无变化」。
  // applyVisual 跟着重跑：强调色分日 / 夜两套，主题换了明暗要重新落值。
  useEffect(() => {
    applyTheme(theme);
    applyVisual(getVisual());
  }, [theme, customRev]);

  // 枚依基线心情：离线 > 有任务在跑 > 待命。命中 / 待定 / 完成这类瞬时心情由事件顶着。
  useEffect(() => {
    if (!online) {
      setBaseline("offline");
      return;
    }
    setBaseline(tasks.some((t) => t.status === "running" || t.status === "pending") ? "scanning" : "idle");
  }, [online, tasks]);

  // 全局快捷键：Ctrl K 命令面板、Ctrl N 新建扫描、Alt 1–8 切换页面。
  // Esc 与 Ctrl Enter 交给浮层自己（焦点陷阱 / 弹窗容器），避免两处重复处理。
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      // 新建扫描弹窗优先：它打开时其余全局快捷键整体让位
      if (dialogOpen) return;
      const mod = e.ctrlKey || e.metaKey;
      const k = e.key.toLowerCase();
      // Ctrl K 负责开关命令面板：面板已开时再按一次应当收起（toggle），
      // 不能和「浮层打开时其余快捷键让位」混在一起，否则面板只能用 Esc 关。
      if (mod && k === "k") {
        e.preventDefault();
        setCmdOpen((open) => !open);
        return;
      }
      // 命令面板打开时其余快捷键让位：Alt 1–8 会在面板底下换页，
      // Ctrl+N 又会在面板上再叠一个弹窗。
      if (cmdOpen) return;
      if (mod) {
        if (k === "n") {
          e.preventDefault();
          openDialog();
        }
        return;
      }
      if (e.altKey && /^[1-8]$/.test(e.key)) {
        e.preventDefault();
        setView(NAV[Number(e.key) - 1].id);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [setCmdOpen, openDialog, dialogOpen, cmdOpen, setView]);

  // Widgets 偏好做成 state：Settings 里开关 → 立即驱动 WidgetsLayer 重渲染
  const [widgetPrefs, setWidgetPrefs] = useState<WidgetPrefs>(() => loadWidgetPrefs());
  const [updateAvailable, setUpdateAvailable] = useState<UpdateInfo | null>(null);

  // 桌面端启动后静默检查一次新版本；有更新时用右下角浮条提示，点击进入设置页。
  // 浏览器/vitest 下 isTauriRuntime=false，不触发任何 Tauri 调用。
  useEffect(() => {
    if (!isTauriRuntime()) return;
    let alive = true;
    const timer = window.setTimeout(() => {
      checkForUpdate()
        .then((info) => { if (alive && info) setUpdateAvailable(info); })
        .catch((err) => console.warn("[app] 在线更新检查失败，已忽略", err));
    }, 2500);
    return () => { alive = false; window.clearTimeout(timer); };
  }, []);
  useEffect(() => {
    let last = localStorage.getItem("rs.widgets") || "";
    const onStorage = (e: StorageEvent) => {
      if (e.key === "rs.widgets" && e.newValue) {
        last = e.newValue;
        try {
          setWidgetPrefs(sanitizeWidgetPrefs(JSON.parse(e.newValue)));
        } catch (err) {
          console.warn("[app] rs.widgets 存储事件数据无法解析，已忽略", err);
        }
      }
    };
    window.addEventListener("storage", onStorage);
    // 同页签不走 storage 事件 —— 用轻轮询兜底（500ms，先比对原始字符串，未变化直接跳过）
    const t = setInterval(() => {
      const raw = localStorage.getItem("rs.widgets") || "";
      if (raw === last) return;
      last = raw;
      try {
        setWidgetPrefs(sanitizeWidgetPrefs(JSON.parse(raw || "{}")));
      } catch (err) {
        console.warn("[app] rs.widgets 轮询数据无法解析，已忽略", err);
      }
    }, 500);
    return () => {
      window.removeEventListener("storage", onStorage);
      clearInterval(t);
    };
  }, []);

  return (
    <>
      <div className="app">
        <Sidebar />
        <main className="main">
          {/* key={view}：换页时整块重挂，页面元素的入场动画才会重播 */}
          <div className="view" key={view} tabIndex={-1}>
            {view === "assistant" && <Assistant />}
            {view === "overview" && <Overview />}
            {view === "livescan" && <LiveScan />}
            {view === "vulndb" && <VulnDb />}
            {view === "assets" && <Assets />}
            {view === "reports" && <Reports />}
            {view === "schedules" && <Schedules />}
            {view === "settings" && <Settings />}
          </div>
        </main>
      </div>

      <NewScanDialog />
      <CommandPalette />
      <Toasts />
      <WidgetsLayer prefs={widgetPrefs} />

      {updateAvailable ? (
        <div className="upd" role="status" aria-live="polite">
          <Icon n="download" s={18} />
          <span className="upd-tx">
            <b>发现新版本 v{updateAvailable.version}</b>
            <small>到设置页安装，或关闭本次提示</small>
          </span>
          <span className="upd-acts">
            <button
              type="button"
              className="upd-go"
              onClick={() => { setUpdateAvailable(null); setView("settings"); }}
            >
              去安装
            </button>
            <button
              type="button"
              className="upd-x"
              aria-label="关闭更新提示"
              title="关闭"
              onClick={() => setUpdateAvailable(null)}
            >
              <Icon n="x" s={14} />
            </button>
          </span>
        </div>
      ) : null}
    </>
  );
}

export default function App() {
  return (
    <AppProvider>
      <PersonaProvider>
        <Shell />
      </PersonaProvider>
    </AppProvider>
  );
}
