/**
 * 设置：外观 / 主题与强调色 / 操作员 / 引擎与更新 / 快捷键 / 关于。
 * 保留原有全部能力：四套主题 + 自定义主题（导入导出）、强调色、视觉签名、桌面挂件、
 * 操作员人格、在线更新、Prometheus 指标、后端地址、指纹探测。
 */
import { useEffect, useState, type ReactNode } from "react";
import { Icon, type IconName } from "../components/icons";
import { AiSettingsCard } from "../components/AiSettingsCard";
import { CmdButton, OptRow, PageHead, Panel } from "../components/pop";
import {
  ACCENTS, CUSTOM_DRAFT_FIELDS, THEME_META, THEME_ORDER, THEMES,
  deriveCustomTheme, hasCustomTheme, isDarkTheme, loadCustomTheme, normalizeHex, saveCustomTheme,
  type AccentKey, type CustomThemeDraft, type Theme, type ThemeName, type TokenKey,
} from "../tokens";
import { OPERATORS, hasSticker } from "../persona";
import { assetFor } from "../assets/avatars";
import { usePersona, presetConfig } from "../state/PersonaCtx";
import { useApp } from "../state/AppCtx";
import { playThemeTick } from "../state/personalize";
import { getVisual, setVisual, subscribeVisual, type FontMode, type VisualPrefs } from "../state/visual";
import { loadWidgetPrefs, saveWidgetPrefs, type WidgetPrefs } from "../state/widgets";
import { api, DEFAULT_API_BASE, fetchMetrics, setApiBase, type MetricsSnapshot } from "../services/backend";
import { openExternalUrl, saveTextFile } from "../services/export";
import { checkForUpdate, installPendingUpdate, isTauriRuntime, type UpdateInfo } from "../services/updater";
import { toast } from "../state/toast";
import oflText from "../assets/fonts/OFL.txt?raw";
import {
  CAPABILITIES,
  CAPABILITY_COUNTS,
  CAPABILITY_LEVEL_LABEL,
  CAPABILITY_LEVEL_RULE,
  type CapabilityLevel,
} from "../data/capabilities";

type TabId = "look" | "theme" | "mei" | "engine" | "ai" | "keys" | "about";

const TABS: { id: TabId; label: string; icon: IconName }[] = [
  { id: "look", label: "外观", icon: "sun" },
  { id: "theme", label: "主题与强调色", icon: "bolt" },
  { id: "mei", label: "操作员 · 枚依", icon: "eye" },
  { id: "engine", label: "引擎与更新", icon: "scan" },
  { id: "ai", label: "AI 辅助（可选）", icon: "bolt" },
  { id: "keys", label: "快捷键", icon: "cmd" },
  { id: "about", label: "关于", icon: "info" },
];

/** 四套预设主题（THEME_ORDER 的类型含 custom，索引 THEMES / THEME_META 前先收窄） */
const PRESET_IDS = THEME_ORDER as Exclude<ThemeName, "custom">[];

const SHORTCUTS: [string, string][] = [
  ["Ctrl K", "命令面板：跳转页面、搜索插件与任务"],
  ["Ctrl N", "新建扫描"],
  ["Ctrl Enter", "在新建扫描弹窗里提交"],
  ["Esc", "关闭弹窗、抽屉或命令面板"],
  ["Alt 1 – 7", "直接切换到对应页面"],
  ["Enter", "激活聚焦的表格行"],
];

const FONT_MODES: { id: FontMode; label: string; hint: string }[] = [
  { id: "mono", label: "等宽", hint: "JetBrains Mono · 默认" },
  { id: "retro", label: "复古终端", hint: "VT323 · CRT 味" },
  { id: "pixel", label: "像素街机", hint: "Silkscreen · Y2K" },
];

const WIDGET_META: { k: keyof WidgetPrefs; label: string; hint: string }[] = [
  { k: "findings", label: "发现数", hint: "CONFIRMED 总数 + 任务量" },
  { k: "engine", label: "引擎状态", hint: "在线 / 离线 + 运行数" },
  { k: "progress", label: "任务进度", hint: "当前 running 任务" },
];

/** 从任意完整主题回填 6 个可控色：主题编辑器初值必须与当前主题一致 */
const draftFromTheme = (t: Theme): CustomThemeDraft => ({
  bgPage: t.bgPage,
  accentPrimary: t.accentPrimary,
  accentPink: t.accentPink,
  semRed: t.semRed,
  semGreen: t.semGreen,
  semAmber: t.semAmber,
});

function themeTokens(theme: ThemeName): Theme {
  if (theme === "custom") return loadCustomTheme() ?? THEMES.bluewhite;
  return THEMES[theme];
}

const fmtUptime = (sec: number) => {
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return h > 0 ? h + "h " + m + "m" : m + "m " + Math.floor(sec % 60) + "s";
};

export function Settings() {
  const { theme, setTheme, engine, online, apiBase, refreshHealth, lastError, setCmdOpen } = useApp();
  const { operator, setOperator, resetOperator, chooseCustomAvatar } = usePersona();
  const [tab, setTab] = useState<TabId>("look");
  const [visual, setVisualState] = useState<VisualPrefs>(() => getVisual());
  const [widgets, setWidgetsState] = useState<WidgetPrefs>(() => loadWidgetPrefs());
  const [draft, setDraft] = useState<CustomThemeDraft>(() => draftFromTheme(themeTokens(theme)));
  const [customHint, setCustomHint] = useState("");
  const [callsignDraft, setCallsignDraft] = useState(operator.callsign);
  const [greetDraft, setGreetDraft] = useState(operator.greet);
  const [baseInput, setBaseInput] = useState(apiBase);
  const [metrics, setMetrics] = useState<MetricsSnapshot | null>(null);
  const [fpTarget, setFpTarget] = useState("");
  const [fpResult, setFpResult] = useState("");
  const [fpBusy, setFpBusy] = useState(false);
  const [fpErr, setFpErr] = useState("");
  const [pluginCount, setPluginCount] = useState<number | null>(null);

  /* 在线更新（Tauri updater） */
  const [updateInfo, setUpdateInfo] = useState<UpdateInfo | null>(null);
  const [updateBusy, setUpdateBusy] = useState(false);
  const [updateMsg, setUpdateMsg] = useState("");
  const [updateErr, setUpdateErr] = useState("");
  const [updateProgress, setUpdateProgress] = useState<number | null>(null);
  const tauriRuntime = isTauriRuntime();
  const dark = isDarkTheme(theme);
  const customReady = hasCustomTheme();
  const derived = deriveCustomTheme(draft);

  useEffect(() => subscribeVisual(setVisualState), []);

  // 当前主题变化时回填编辑器：旧实现始终显示浅色默认值，切到暗夜霓虹后仍显示 #F2F7FD，
  // 点“应用自定义主题”会把界面切回浅色（测评 P2-14）。
  useEffect(() => {
    setDraft(draftFromTheme(themeTokens(theme)));
  }, [theme]);

  useEffect(() => {
    setCallsignDraft(operator.callsign);
    setGreetDraft(operator.greet);
  }, [operator.id, operator.callsign, operator.greet]);

  // Prometheus 指标（在线时拉取）
  useEffect(() => {
    if (!online) {
      setMetrics(null);
      setPluginCount(null);
      return;
    }
    let alive = true;
    const load = () => fetchMetrics().then((m) => { if (alive) setMetrics(m); }).catch(() => { /* ignore */ });
    void load();
    const t = setInterval(load, 5000);
    api.listPlugins().then((p) => { if (alive) setPluginCount(p.length); }).catch(() => { /* ignore */ });
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, [online]);

  const runUpdateCheck = async (auto = false) => {
    if (!tauriRuntime || updateBusy) return;
    setUpdateBusy(true);
    setUpdateErr("");
    setUpdateProgress(null);
    setUpdateMsg(auto ? "正在后台检查更新…" : "正在检查更新…");
    try {
      const found = await checkForUpdate();
      setUpdateInfo(found);
      setUpdateMsg(found ? "发现新版本 v" + found.version : "当前已是最新版本");
    } catch (err) {
      setUpdateInfo(null);
      setUpdateProgress(null);
      if (auto) {
        // 后台检查失败也要留痕：否则和「已是最新版本」一样安静，用户会被误导
        setUpdateMsg("自动检查更新失败（网络不可用？），可手动重试");
      } else {
        setUpdateMsg("");
        setUpdateErr(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setUpdateBusy(false);
    }
  };

  const runUpdateInstall = async () => {
    if (!updateInfo || updateBusy) return;
    setUpdateBusy(true);
    setUpdateErr("");
    setUpdateMsg("正在下载更新…");
    setUpdateProgress(0);
    try {
      await installPendingUpdate((percent) => {
        setUpdateProgress(percent);
        setUpdateMsg(percent === null ? "正在下载更新…" : "正在下载更新… " + percent + "%");
      });
      setUpdateMsg("更新已安装，正在重启…");
    } catch (err) {
      setUpdateErr(err instanceof Error ? err.message : String(err));
      setUpdateMsg("");
      setUpdateProgress(null);
    } finally {
      setUpdateBusy(false);
    }
  };

  useEffect(() => {
    if (!tauriRuntime) return;
    const timer = window.setTimeout(() => { void runUpdateCheck(true); }, 1800);
    return () => window.clearTimeout(timer);
    // runUpdateCheck 依赖 state，但自动检查只应在挂载后触发一次
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tauriRuntime]);

  const applyBase = async () => {
    const v = baseInput.trim().replace(/\/+$/, "");
    if (!v) {
      toast("后端地址不能为空", "请填写 http://host:port");
      return;
    }
    let parsed: URL;
    try {
      parsed = new URL(v);
    } catch {
      toast("地址格式无效", "需以 http:// 或 https:// 开头");
      return;
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      toast("地址格式无效", "仅支持 http / https");
      return;
    }
    const normalized = parsed.toString().replace(/\/+$/, "");
    setBaseInput(normalized);
    setApiBase(normalized);
    const ok = await refreshHealth();
    // 只有探测成功才说「已保存并连接」：旧实现无条件弹成功，
    // 填错地址后全站离线还告诉用户保存成功。
    toast(ok ? "后端地址已保存" : "地址已保存，但连接失败", ok ? normalized : "请确认引擎已启动或地址可达");
  };

  const resetBase = async () => {
    const v = DEFAULT_API_BASE;
    setBaseInput(v);
    setApiBase(v);
    const ok = await refreshHealth();
    toast(ok ? "已恢复默认地址" : "已恢复默认地址，但连接失败", ok ? v : "请确认引擎已启动");
  };

  const probeFingerprint = async () => {
    const t = fpTarget.trim();
    if (!t) return;
    // 入口守卫：按钮的 disabled 只挡鼠标点击，回车走的是 onKeyDown 这条路。
    if (fpBusy || !online) return;
    setFpBusy(true);
    setFpErr("");
    setFpResult("");
    try {
      const r = await api.fingerprint(t);
      const parts = [
        r.cms ? "CMS " + r.cms + (r.version ? " " + r.version : "") + " (置信度 " + r.confidence + ")" : "CMS 未识别",
        r.waf_display || r.waf ? "WAF " + (r.waf_display || r.waf) : "WAF 未检出",
        r.matched?.length ? "特征: " + r.matched.join(", ") : "",
      ].filter(Boolean);
      setFpResult(parts.join(" · "));
    } catch (e) {
      setFpErr(e instanceof Error ? e.message : String(e));
    } finally {
      setFpBusy(false);
    }
  };

  const applyCustom = () => {
    if (!derived) return;
    saveCustomTheme(derived);
    setTheme("custom");
    playThemeTick();
    toast("主题已应用", "自定义配色");
  };

  const exportTheme = async () => {
    const t = loadCustomTheme() ?? derived;
    if (!t) return;
    try {
      // Tauri 2 的 WebView 对 <a download> 不弹保存框也不落盘（2026-12-16 手测发现），
      // 统一走原生保存命令；浏览器/开发环境仍回退 Blob 下载。
      const path = await saveTextFile("ruoyi-scan-theme.json", JSON.stringify(t, null, 2));
      if (path) toast("主题已导出", path);
    } catch (e) {
      toast("主题导出失败", e instanceof Error ? e.message : String(e));
    }
  };

  const importTheme = () => {
    const input = document.createElement("input");
    input.type = "file";
    input.accept = ".json,application/json";
    input.onchange = () => {
      const file = input.files?.[0];
      if (!file) return;
      file.text().then((txt) => {
        try {
          const parsed = JSON.parse(txt) as Record<string, unknown>;
          // 按完整 token 集逐项校验（loadCustomTheme 缺任何一项都会整体失效），避免半截主题被"导入成功"
          const out: Theme = { ...THEMES.bluewhite };
          const missing: string[] = [];
          for (const k of Object.keys(THEMES.bluewhite) as TokenKey[]) {
            const hex = normalizeHex(typeof parsed[k] === "string" ? (parsed[k] as string) : "");
            if (!hex) missing.push(k);
            else out[k] = hex;
          }
          if (missing.length > 0) {
            setCustomHint("主题文件不完整（缺 " + missing.length + " 项，需全部 30 个 token），导入失败");
            return;
          }
          saveCustomTheme(out);
          setDraft(draftFromTheme(out));
          setTheme("custom");
          playThemeTick();
          setCustomHint("主题已导入并启用");
        } catch {
          setCustomHint("JSON 解析失败，导入未生效");
        }
      });
    };
    input.click();
  };

  const patchWidget = (k: keyof WidgetPrefs, v: boolean) => {
    const next = { ...widgets, [k]: v };
    setWidgetsState(next);
    saveWidgetPrefs(next);
  };

  const pickTheme = (id: ThemeName) => {
    setTheme(id);
    playThemeTick();
    toast("主题", id === "custom" ? "自定义" : THEME_META[id].label);
  };

  return (
    <>
      <PageHead
        eyebrow="SETTINGS · 设置"
        title={<>设置<mark>中心</mark></>}
        sub={"外观、主题、操作员、引擎连接与快捷键 · 引擎 " + (engine ? "v" + engine.version : "—") + " · " + (online ? "在线" : "离线") + " · " + apiBase}
      >
        <CmdButton onClick={() => setCmdOpen(true)} />
      </PageHead>

      <div className="set">
        <nav className="set-nav" aria-label="设置分组">
          {TABS.map((t) => (
            <button key={t.id} type="button" aria-current={tab === t.id} onClick={() => setTab(t.id)}>
              <Icon n={t.icon} s={16} />
              <span>{t.label}</span>
            </button>
          ))}
        </nav>

        <div className="stack">
          {tab === "look" ? (
            <>
              <Panel title="外观" en="LOOK">
                <div className="opt">
                  <div>
                    <b>界面主题</b>
                    <span>描边波普（日间）或墨色霓虹（夜间）</span>
                  </div>
                  <div className="seg" role="group" aria-label="界面主题">
                    <button
                      type="button"
                      onClick={() => {
                        if (theme === "bluewhite") return;
                        pickTheme("bluewhite");
                      }}
                      aria-pressed={theme === "bluewhite"}
                    >
                      日间
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        if (theme === "darkneon") return;
                        pickTheme("darkneon");
                      }}
                      aria-pressed={theme === "darkneon"}
                    >
                      夜间
                    </button>
                  </div>
                </div>
                <OptRow
                  label="界面动效"
                  desc="关闭后所有过渡与弹跳立即完成"
                  on={visual.motion}
                  onChange={(v) => setVisual({ motion: v })}
                />
                <OptRow
                  label="CRT 扫描线"
                  desc="叠加一层复古扫描线，怀念旧版仪表盘"
                  on={visual.crt}
                  onChange={(v) => setVisual({ crt: v })}
                />
                <OptRow
                  label="操作员音效"
                  desc="命中、待定、完成时播放提示音"
                  on={operator.sound}
                  onChange={(v) => setOperator({ ...operator, sound: v })}
                />
                <div className="opt">
                  <div>
                    <b>数据字体</b>
                    <span>等宽 JetBrains Mono / 复古终端 VT323 / 像素街机 Silkscreen</span>
                  </div>
                  <div className="seg" role="group" aria-label="数据字体">
                    {FONT_MODES.map((m) => (
                      <button
                        key={m.id}
                        type="button"
                        aria-pressed={visual.fontMode === m.id}
                        title={m.hint}
                        onClick={() => setVisual({ fontMode: m.id })}
                      >
                        {m.label}
                      </button>
                    ))}
                  </div>
                </div>
              </Panel>
              <Panel title="桌面挂件" en="WIDGETS">
                {WIDGET_META.map((w) => (
                  <OptRow
                    key={w.k}
                    label={w.label}
                    desc={w.hint}
                    on={widgets[w.k]}
                    onChange={(v) => patchWidget(w.k, v)}
                  />
                ))}
                <p className="hint mt">
                  开启后浮窗显示在窗口右上角，按住拖到任意位置；位置自动记忆，随窗口边缘自动回弹。
                </p>
              </Panel>
            </>
          ) : null}

          {tab === "theme" ? (
            <>
              <Panel title="主题包" en="THEME">
                <div className="themes" role="radiogroup" aria-label="主题">
                  {PRESET_IDS.map((id) => (
                    <button
                      key={id}
                      type="button"
                      className="theme-card"
                      role="radio"
                      aria-checked={theme === id}
                      data-theme={isDarkTheme(id) ? "night" : "day"}
                      onClick={() => pickTheme(id)}
                    >
                      <div className="sw">
                        {THEME_META[id].swatch.map((c, i) => (
                          <i key={i} style={{ background: c }} />
                        ))}
                      </div>
                      <b>{THEME_META[id].label}</b>
                      <span>{THEME_META[id].en}</span>
                    </button>
                  ))}
                  <button
                    type="button"
                    className="theme-card"
                    role="radio"
                    aria-checked={theme === "custom"}
                    data-theme={dark ? "night" : "day"}
                    disabled={!customReady}
                    title={customReady ? "切换到自定义主题" : "先用下方编辑器生成一套配色"}
                    onClick={() => customReady && pickTheme("custom")}
                  >
                    <div className="sw">
                      {(() => {
                        const ct = loadCustomTheme();
                        const list = ct ? [ct.bgPage, ct.accentPrimary, ct.accentPink] : ["var(--surface-3)", "var(--surface-3)", "var(--surface-3)"];
                        return list.map((c, i) => <i key={i} style={{ background: c }} />);
                      })()}
                    </div>
                    <b>自定义</b>
                    <span>{theme === "custom" ? "使用中" : customReady ? "一键切换" : "未生成"}</span>
                  </button>
                </div>
                <h3 className="sub-h">强调色</h3>
                <div className="accents" role="radiogroup" aria-label="强调色">
                  <button
                    type="button"
                    className="accent"
                    role="radio"
                    aria-checked={visual.accent === "auto"}
                    onClick={() => setVisual({ accent: "auto" })}
                  >
                    <i style={{ background: "var(--blue)" }} />
                    <span>跟随主题</span>
                  </button>
                  {ACCENTS.map((a) => (
                    <button
                      key={a.key}
                      type="button"
                      className="accent"
                      role="radio"
                      aria-checked={visual.accent === a.key}
                      onClick={() => setVisual({ accent: a.key as AccentKey })}
                    >
                      <i style={{ background: dark ? a.night[0] : a.day[0] }} />
                      <span>{a.name}</span>
                    </button>
                  ))}
                </div>
                <p className="hint mt">
                  强调色会替换主按钮、选中态与进度条；日间与夜间各有一套取值，保证按钮文字对比度达标。
                </p>
              </Panel>

              <Panel
                title="主题编辑器"
                en="EDITOR"
                right={
                  <span className="mono">
                    当前：{theme === "custom" ? "自定义" : THEME_META[theme].label} · 6 色派生 30 token
                  </span>
                }
              >
                <div className="row3">
                  {CUSTOM_DRAFT_FIELDS.map((f) => (
                    <label className="field" key={f.key}>
                      <span className="lb">{f.label}</span>
                      <span className="color">
                        <input
                          type="color"
                          value={normalizeHex(draft[f.key]) ?? "#000000"}
                          onChange={(e) => setDraft({ ...draft, [f.key]: e.target.value })}
                          title={f.hint}
                        />
                        <input
                          type="text"
                          value={draft[f.key]}
                          onChange={(e) => setDraft({ ...draft, [f.key]: e.target.value })}
                          aria-label={f.label + " 色值"}
                          spellCheck={false}
                        />
                      </span>
                      <span className="hint">{f.hint}</span>
                    </label>
                  ))}
                </div>
                <div className="inline wrap mt">
                  <button type="button" className="btn btn-primary" onClick={applyCustom} disabled={!derived}>
                    应用自定义主题
                  </button>
                  <button type="button" className="btn" onClick={() => void exportTheme()} disabled={!derived && !customReady}>
                    导出 JSON
                  </button>
                  <button type="button" className="btn" onClick={importTheme}>
                    导入 JSON
                  </button>
                  <button type="button" className="btn" onClick={() => setDraft(draftFromTheme(themeTokens(theme)))}>
                    重置为当前主题
                  </button>
                  <span className="hint">{derived ? "配色合法 · 可应用" : "存在非法色值（需 #RRGGBB）"}</span>
                </div>
                {customHint ? <p className="hint mt">{customHint}</p> : null}
              </Panel>
            </>
          ) : null}

          {tab === "mei" ? (
            <Panel title="操作员 · 枚依" en="OPERATOR">
              <div className="avatars" role="radiogroup" aria-label="选择头像">
                {OPERATORS.map((m) => (
                  <button
                    key={m.id}
                    type="button"
                    role="radio"
                    aria-checked={operator.id === m.id}
                    title={m.name + " · " + m.greet}
                    onClick={() => {
                      setOperator(presetConfig(m.id, operator));
                      playThemeTick();
                    }}
                  >
                    <img src={assetFor(m.file)} alt="" />
                    <span>{m.name.split("·")[1] ?? m.name}</span>
                    {hasSticker(m.id) ? <em>立绘</em> : null}
                  </button>
                ))}
                <button
                  type="button"
                  role="radio"
                  aria-checked={operator.id === "custom"}
                  title="从本机选择一张图片作为头像"
                  onClick={async () => {
                    const url = await chooseCustomAvatar();
                    setCustomHint(url ? "自定义头像已生效（仅本机保存，不上传）" : "");
                  }}
                >
                  {operator.id === "custom" && operator.avatar ? (
                    <img src={operator.avatar} alt="" />
                  ) : (
                    <span
                      style={{
                        width: 58,
                        height: 58,
                        borderRadius: "50%",
                        border: "2px dashed var(--line)",
                        display: "grid",
                        placeItems: "center",
                        fontSize: 22,
                      }}
                    >
                      +
                    </span>
                  )}
                  <span>自定义</span>
                </button>
              </div>
              <p className="hint mt">
                带「立绘」的头像有六种心情的贴纸立绘（待命 / 扫描中 / 命中 / 待定 / 完成 / 离线）；其余头像在看板里用圆形头像。
              </p>
              {customHint ? <p className="hint">{customHint}</p> : null}

              <div className="row2 mt">
                <div className="field">
                  <label htmlFor="op-callsign">代号（侧栏 / 通知称呼）</label>
                  <div className="inline">
                    <input
                      id="op-callsign"
                      className="input"
                      maxLength={12}
                      value={callsignDraft}
                      onChange={(e) => setCallsignDraft(e.target.value)}
                      placeholder="枚依"
                      spellCheck={false}
                    />
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => setOperator({ ...operator, callsign: callsignDraft.trim() || "枚依" })}
                    >
                      保存
                    </button>
                  </div>
                </div>
                <div className="field">
                  <label htmlFor="op-greet">口头禅（侧栏问候语）</label>
                  <div className="inline">
                    <input
                      id="op-greet"
                      className="input"
                      maxLength={24}
                      value={greetDraft}
                      onChange={(e) => setGreetDraft(e.target.value)}
                      placeholder="随时可以开工！"
                      spellCheck={false}
                    />
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => setOperator({ ...operator, greet: greetDraft.trim() })}
                    >
                      保存
                    </button>
                  </div>
                </div>
              </div>

              <div className="mt">
                <OptRow
                  label="扫描播报"
                  desc="状态变化时更新台词气泡；扫描结束后发系统通知"
                  on={operator.speak}
                  onChange={(v) => setOperator({ ...operator, speak: v })}
                />
                <OptRow
                  label="操作员音效"
                  desc="命中、待定、完成时播放提示音"
                  on={operator.sound}
                  onChange={(v) => setOperator({ ...operator, sound: v })}
                />
                <div className="opt">
                  <div>
                    <b>试听音效</b>
                    <span>不落库，点了就响</span>
                  </div>
                  <button type="button" className="btn btn-sm" onClick={() => playThemeTick()}>
                    叮一声
                  </button>
                </div>
                <div className="opt">
                  <div>
                    <b>重置操作员</b>
                    <span>回到默认头像、代号与口头禅</span>
                  </div>
                  <button type="button" className="btn btn-sm" onClick={resetOperator}>
                    重置
                  </button>
                </div>
              </div>
            </Panel>
          ) : null}

          {tab === "engine" ? (
            <>
              <Panel
                title="后端连接"
                en="BACKEND"
                right={
                  <button type="button" className="btn btn-sm" onClick={() => void refreshHealth()}>
                    <Icon n="refresh" s={14} />
                    重新探测
                  </button>
                }
              >
                <div className="field">
                  <label htmlFor="set-base">服务地址</label>
                  <div className="inline">
                    <input
                      id="set-base"
                      className="input"
                      placeholder="http://127.0.0.1:8123"
                      value={baseInput}
                      onChange={(e) => setBaseInput(e.target.value)}
                      spellCheck={false}
                    />
                    <button type="button" className="btn btn-sm" onClick={() => void applyBase()}>
                      保存并连接
                    </button>
                    <button type="button" className="btn btn-sm" onClick={() => void resetBase()}>
                      恢复默认
                    </button>
                  </div>
                  <p className="hint">
                    Tauri 模式下后端由应用自动拉起（127.0.0.1:8123）。仅当 sidecar 部署在远程主机时才需要修改，配置持久化到本地。
                  </p>
                </div>
                <Kv
                  rows={[
                    ["运行状态", online ? "在线" : "离线"],
                    ["最近错误", lastError || "—"],
                  ]}
                />
              </Panel>

              <Panel title="指纹探测" en="FINGERPRINT">
                <div className="field">
                  <label htmlFor="set-fp">目标</label>
                  <div className="inline">
                    <input
                      id="set-fp"
                      className="input"
                      placeholder="http://target:8080/"
                      value={fpTarget}
                      onChange={(e) => setFpTarget(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") void probeFingerprint();
                      }}
                      spellCheck={false}
                    />
                    <button type="button" className="btn btn-sm" onClick={() => void probeFingerprint()} disabled={fpBusy || !online}>
                      {fpBusy ? "探测中…" : "探测"}
                    </button>
                  </div>
                  <p className="hint">调用 GET /api/system/fingerprint，轻量探测不入任务表。</p>
                </div>
                {fpResult ? <div className="note">{fpResult}</div> : null}
                {fpErr ? (
                  <p className="err" role="alert">
                    <Icon n="alert" s={14} />
                    {fpErr}
                  </p>
                ) : null}
              </Panel>

              <Panel title="引擎信息" en="ENGINE">
                <Kv
                  rows={[
                    ["版本", engine ? "v" + engine.version : "—"],
                    ["作者", engine?.author || "—"],
                    ["Python", engine ? "PY " + engine.python_version : "—"],
                    ["服务地址", apiBase],
                    ["运行时长", metrics ? "UP " + fmtUptime(metrics.uptime) : "—"],
                    ["活跃任务", metrics ? metrics.active + " RUNNING" : "—"],
                    ["插件", pluginCount === null ? "—" : pluginCount + " 个 POC"],
                  ]}
                />
                <div className="inline wrap mt">
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      if (engine?.github) {
                        void openExternalUrl(engine.github).catch((e) => {
                          toast("打开项目主页失败", e instanceof Error ? e.message : String(e));
                        });
                      }
                    }}
                  >
                    项目主页
                    <Icon n="arrow" s={14} />
                  </button>
                </div>
              </Panel>

              <Panel title="实时指标" en="METRICS">
                {metrics ? (
                  <Kv
                    rows={[
                      ["任务统计", Object.entries(metrics.tasks).map(([k, v]) => k + ":" + v).join("  ") || "0"],
                      ["结果统计", Object.entries(metrics.results).map(([k, v]) => k + ":" + v).join("  ") || "0"],
                      ["持久化任务", metrics.storageTasks !== null ? String(metrics.storageTasks) : "不可用"],
                      ["指标端点", apiBase + "/api/system/metrics"],
                    ]}
                  />
                ) : (
                  <p className="muted">{online ? "指标加载中…" : "引擎离线 —— 指标不可用"}</p>
                )}
              </Panel>

              <Panel title="在线更新" en="UPDATE">
                <Kv
                  rows={[
                    ["当前版本", engine ? "v" + engine.version : "—"],
                    ["运行环境", tauriRuntime ? "DESKTOP" : "BROWSER / CLI"],
                  ]}
                />
                <div className="inline wrap mt">
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => void runUpdateCheck(false)}
                    disabled={!tauriRuntime || updateBusy}
                  >
                    <Icon n="refresh" s={14} />
                    {updateBusy ? "检查中…" : "检查更新"}
                  </button>
                  {updateInfo ? (
                    <button type="button" className="btn btn-sm btn-primary" onClick={() => void runUpdateInstall()} disabled={updateBusy}>
                      <Icon n="download" s={14} />
                      下载并安装 v{updateInfo.version}
                    </button>
                  ) : null}
                  {updateMsg ? <span className="hint">{updateMsg}</span> : null}
                </div>
                {updateProgress !== null ? (
                  <div className="prog mt" role="progressbar" aria-label="更新下载进度" aria-valuenow={updateProgress} aria-valuemin={0} aria-valuemax={100}>
                    <i style={{ width: updateProgress + "%" }} />
                  </div>
                ) : null}
                {updateErr ? (
                  <p className="err" role="alert">
                    <Icon n="alert" s={14} />
                    {updateErr}
                  </p>
                ) : null}
                {updateInfo?.body ? <pre className="code mt">{updateInfo.body}</pre> : null}
                <p className="hint mt">
                  {tauriRuntime
                    ? "更新包由 Tauri 使用内置 Ed25519 公钥验签后安装；下载完成后应用自动重启。"
                    : "在线更新仅在桌面端 Tauri 运行时可用；CLI 请使用 ruoyi-scan --check-update / --self-update。"}
                </p>
              </Panel>
            </>
          ) : null}

          {tab === "ai" ? <AiSettingsCard /> : null}

          {tab === "keys" ? (
            <Panel title="快捷键" en="KEYS">
              <div className="keys">
                {SHORTCUTS.map(([k, d]) => (
                  <div key={k} style={{ display: "contents" }}>
                    <kbd>{k}</kbd>
                    <span>{d}</span>
                  </div>
                ))}
              </div>
            </Panel>
          ) : null}

          {tab === "about" ? (
            <Panel title="关于" en="ABOUT">
              <Kv
                rows={[
                  ["版本", engine ? "v" + engine.version : "—"],
                  ["引擎", apiBase + " · " + (online ? "在线" : "离线")],
                  ["插件", pluginCount === null ? "—" : pluginCount + " 个 POC"],
                  ["技术栈", "Tauri 2 · React 19 · Tailwind 4"],
                  ["报告格式", "6 种（html / json / csv / pdf / docx / xlsx）"],
                  ["设计系统", "描边波普 · INK & POP"],
                  ["素材说明", "枚依头像与贴纸为 AI 生成，仅作界面装饰"],
                ]}
              />
              <p className="hint mt">
                主题、强调色、动效、挂件与操作员配置都保存在本机 localStorage，不上传。主题可在「主题与强调色」里导出成 JSON 分享。
              </p>
              <details className="lic mt" data-testid="capability-levels">
                <summary>
                  能力分级 · 已验证 {CAPABILITY_COUNTS.verified} / 实验性 {CAPABILITY_COUNTS.experimental} / 仅代码{" "}
                  {CAPABILITY_COUNTS["code-only"]}
                </summary>
                <p className="hint">
                  分级是「证据强度」声明，不是质量评级。与 `--help` 标记、`docs/capability-levels.md` 同源生成。
                </p>
                {(["experimental", "code-only"] as CapabilityLevel[]).map((lv) => (
                  <div key={lv} className="mt">
                    <strong>
                      {CAPABILITY_LEVEL_LABEL[lv]}：{CAPABILITY_LEVEL_RULE[lv]}
                    </strong>
                    <ul>
                      {CAPABILITIES.filter((c) => c.level === lv).map((c) => (
                        <li key={c.id}>
                          {c.name}
                          {c.deprecatedVersion ? `（v${c.deprecatedVersion} 删除）` : ""}
                        </li>
                      ))}
                    </ul>
                  </div>
                ))}
              </details>
              <details className="lic mt">
                <summary>第三方许可 · 得意黑 Smiley Sans（SIL OFL 1.1）</summary>
                <pre>{oflText}</pre>
              </details>
            </Panel>
          ) : null}
        </div>
      </div>
    </>
  );
}

/** 键值列表：与抽屉里的 kv 同一套样式 */
function Kv({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="kv">
      {rows.map(([k, v]) => (
        <div key={k} style={{ display: "contents" }}>
          <dt>{k}</dt>
          <dd>{v}</dd>
        </div>
      ))}
    </dl>
  );
}
