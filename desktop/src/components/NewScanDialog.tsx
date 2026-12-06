/**
 * 新建扫描弹窗（描边波普 Modal）：目标 → 模式 → 引擎参数 → 报告格式 → 插件子集。
 * 提交逻辑与校验口径不变；格式按钮的无障碍名仍是后端格式名（json / html …），大写只靠 CSS。
 */
import { useEffect, useRef, useState } from "react";
import { useApp } from "../state/AppCtx";
import { api, type PluginMeta, type ScanMode, type ScanSubmitPayload } from "../services/backend";
import { validateTarget } from "../services/target";
import { Icon } from "./icons";
import { Modal, OptRow } from "./pop";
import { MODE_INFO, MODE_KEYS } from "../views/util";

const REPORT_FORMATS = ["html", "json", "csv", "pdf", "docx", "xlsx"] as const;

export function NewScanDialog() {
  const { dialogOpen, dialogPreset, closeDialog, submitting, submitScan, online } = useApp();
  const [target, setTarget] = useState("");
  const [mode, setMode] = useState<ScanMode>("u");
  const [cms, setCms] = useState<"" | "ruoyi" | "spring">("");
  const [threads, setThreads] = useState(8);
  const [rate, setRate] = useState(0);
  const [timeout, setTimeoutV] = useState(10);
  const [passLevel, setPassLevel] = useState<"top100" | "top1000" | "full">("top100");
  const [bypassWaf, setBypassWaf] = useState<"auto" | "on" | "off">("auto");
  const [portscan, setPortscan] = useState(false);
  const [ports, setPorts] = useState("");
  const [proxy, setProxy] = useState("");
  const [noDedup, setNoDedup] = useState(false);
  const [formats, setFormats] = useState<Set<string>>(new Set(["json", "html", "csv"]));
  const [plugins, setPlugins] = useState<PluginMeta[]>([]);
  const [picked, setPicked] = useState<Set<string>>(new Set()); // 空 = 全部插件
  const [showPlugins, setShowPlugins] = useState(false);
  const [err, setErr] = useState("");
  const [note, setNote] = useState("");
  const [probing, setProbing] = useState(false);
  const [probeMsg, setProbeMsg] = useState("");
  const [probeOk, setProbeOk] = useState<boolean | null>(null);
  // v2.1 A4：认证与预算（可选）。口令只存在于组件 state，不落 localStorage——
  // 一旦写进去，浏览器/WebView 的存储里就长期留着账号口令。
  const [authLogin, setAuthLogin] = useState("");
  const [surfaceAccount, setSurfaceAccount] = useState("");
  const [timeBudget, setTimeBudget] = useState(0);
  const [showAuth, setShowAuth] = useState(false);

  // 每次打开：清空目标/错误，恢复默认模式；漏洞库 / 资产页 / 定时任务页可预置插件、模式与目标。
  // 旧实现会记住上次的爆破模式但清空目标，重开后很容易误用旧模式（测评 P2-23）。
  useEffect(() => {
    if (!dialogOpen) return;
    setTarget(dialogPreset?.target ?? "");
    setErr("");
    setNote("");
    setProbeMsg("");
    setProbeOk(null);
    setShowPlugins(false);
    setMode(dialogPreset?.mode ?? "u");
    setPicked(new Set(dialogPreset?.plugins ?? []));
    // 高级参数必须回到默认值。只重置 mode 是不够的：上次填的代理 / 端口 / 线程 /
    // 限速 / 免去重都折叠在「引擎参数」里，用户看不见却被下一次扫描静默沿用
    // （与 P2-23 同一类问题；静默走代理、静默改并发比记错模式更危险）。
    setCms("");
    setThreads(8);
    setRate(0);
    setTimeoutV(dialogPreset?.timeout ?? 10);
    setPassLevel("top100");
    setBypassWaf(dialogPreset?.bypassWaf ?? "auto");
    setPortscan(false);
    setPorts("");
    setProxy("");
    setNoDedup(false);
    setFormats(new Set(["json", "html", "csv"]));
    // 「带条件重扫」的预填：能安全预填的直接填，需要凭据的只展开区块并提示
    setAuthLogin("");
    setSurfaceAccount("");
    setTimeBudget(dialogPreset?.timeBudget ?? 0);
    setShowAuth(Boolean(dialogPreset?.needAuthLogin || dialogPreset?.needSurfaceAccount || dialogPreset?.timeBudget));
  }, [dialogOpen, dialogPreset]);

  // 弹窗打开时拉一次插件列表（供选择）
  useEffect(() => {
    if (!dialogOpen || !online || plugins.length > 0) return;
    api.listPlugins().then((list) => setPlugins(list)).catch(() => { /* 静默 */ });
  }, [dialogOpen, online, plugins.length]);

  // 提交重入保护：disabled 只挡点击，Ctrl+Enter 会直接调 doSubmit（且 state 更新是异步的）。
  // 必须位于提前 return 之前：Hooks 数量不得随 dialogOpen 变化，否则触发 React #310。
  const busyRef = useRef(false);
  // Ctrl + Enter 提交（Esc 由 Modal 的焦点陷阱处理）
  const submitRef = useRef<() => void>(() => {});
  useEffect(() => {
    if (!dialogOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
        e.preventDefault();
        submitRef.current();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [dialogOpen]);

  const toggleFormat = (f: string) => {
    const next = new Set(formats);
    if (next.has(f)) {
      if (next.size > 1) next.delete(f); // 至少保留一个
    } else {
      next.add(f);
    }
    setFormats(next);
  };

  const togglePlugin = (name: string) => {
    const next = new Set(picked);
    if (next.has(name)) next.delete(name);
    else next.add(name);
    setPicked(next);
  };

  const doSubmit = async () => {
    if (busyRef.current || submitting) return;
    if (!online) {
      setErr("引擎离线，无法提交扫描。请确认后端已启动（设置页可重新探测）");
      return;
    }
    const check = validateTarget(target);
    if (!check.ok) {
      setErr(check.error);
      setNote("");
      return;
    }
    const t = check.url;
    setNote(check.note ?? "");
    const portTokens = ports.split(",").map((p) => p.trim()).filter(Boolean);
    const badPorts = portTokens.filter((p) => !/^\d+$/.test(p) || Number(p) < 1 || Number(p) > 65535);
    if (badPorts.length > 0) {
      setErr("端口格式无效（1-65535，逗号分隔）：" + badPorts.join(", "));
      return;
    }
    const proxyUrl = proxy.trim();
    if (proxyUrl) {
      try {
        const u = new URL(proxyUrl);
        if (!/^(https?|socks[45]?):$/.test(u.protocol)) throw new Error("unsupported scheme");
      } catch {
        setErr("代理地址无效，需为完整 URL（如 http://127.0.0.1:7890）");
        return;
      }
    }
    setErr("");
    const payload: ScanSubmitPayload = {
      target: t,
      mode,
      threads,
      rate,
      timeout,
      pass_level: passLevel,
      bypass_waf: bypassWaf,
      portscan,
      report_format: [...formats].join(","),
    };
    if (cms) payload.cms = cms;
    if (proxyUrl) payload.proxy = proxyUrl;
    if (ports.trim()) payload.ports = ports.trim();
    if (noDedup) payload.no_dedup = true;
    if (picked.size > 0) payload.plugins = [...picked];
    // 认证：两项都是 user:pass，格式不对时后端会 422；这里先本地拦一次给出人话提示
    const login = authLogin.trim();
    if (login && !login.includes(":")) {
      setErr("高权账号需为「用户名:口令」");
      return;
    }
    const lowpriv = surfaceAccount.trim();
    if (lowpriv && !lowpriv.includes(":")) {
      setErr("低权账号需为「用户名:口令」");
      return;
    }
    if (login) payload.auth_login = login;
    if (lowpriv) payload.surface_account = [lowpriv];
    if (timeBudget > 0) payload.time_budget = timeBudget;
    busyRef.current = true;
    try {
      await submitScan(payload);
      setTarget("");
      setShowPlugins(false);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      busyRef.current = false;
    }
  };
  submitRef.current = () => {
    void doSubmit();
  };

  const doProbe = async () => {
    const check = validateTarget(target);
    if (!check.ok) {
      setProbeOk(false);
      setProbeMsg(check.error);
      return;
    }
    if (!online) {
      setProbeOk(false);
      setProbeMsg("引擎离线，无法检查连通性");
      return;
    }
    setProbing(true);
    setProbeOk(null);
    setProbeMsg("正在检查 TCP/HTTP…");
    try {
      const r = await api.probe(check.url);
      setProbeOk(r.ok);
      setProbeMsg(r.ok ? "目标可达（" + r.elapsed_ms + "ms）" : "不可达（" + r.stage.toUpperCase() + "）：" + r.reason);
    } catch (e) {
      setProbeOk(false);
      setProbeMsg(e instanceof Error ? e.message : String(e));
    } finally {
      setProbing(false);
    }
  };

  if (!dialogOpen) return null;

  return (
    <Modal
      title="新建扫描"
      sub="先选目标，再选模式；证据会随任务一起存档。"
      onClose={closeDialog}
      width={720}
      footer={
        <>
          <span className="hint">
            <Icon n="cmd" s={14} />
            Ctrl + Enter 提交
          </span>
          <span className="grow" />
          <button type="button" className="btn" onClick={closeDialog}>
            取消
          </button>
          <button type="button" className="btn btn-primary" onClick={doSubmit} disabled={submitting || !online}>
            <Icon n="play" s={16} />
            {!online ? "引擎离线" : submitting ? "提交中…" : "开始扫描"}
          </button>
        </>
      }
    >
      <div className="field">
        <label htmlFor="ns-target">目标地址</label>
        <div className="inline">
          <input
            id="ns-target"
            className="input"
            placeholder="https://demo.example.com/"
            value={target}
            onChange={(e) => {
              setTarget(e.target.value);
              setErr("");
              setProbeMsg("");
              setProbeOk(null);
            }}
            autoComplete="off"
            spellCheck={false}
            autoFocus
          />
          <button
            type="button"
            className="btn btn-sm"
            onClick={doProbe}
            disabled={probing || !online}
            title="扫描前检查目标 TCP/HTTP 是否可达"
          >
            {probing ? "检查中…" : "连通性"}
          </button>
        </div>
        <p className="hint">支持 http / https；没写协议会自动补 http://</p>
        {note ? <p className="hint">{note}</p> : null}
        {probeMsg ? <p className={probeOk === false ? "err" : "hint"}>{probeMsg}</p> : null}
        {err ? (
          <p className="err" role="alert">
            <Icon n="alert" s={14} />
            {err}
          </p>
        ) : null}
      </div>

      {dialogPreset?.reason ? (
        <p className="hint" data-testid="preset-reason">
          <Icon n="question" s={14} />
          {dialogPreset.reason}
          {dialogPreset.needOast ? "（OAST 需在「设置」里配置回调地址，本弹窗暂不支持）" : ""}
        </p>
      ) : null}

      <div className="field">
        <span className="lb">扫描模式</span>
        <div className="modes" role="group" aria-label="扫描模式">
          {MODE_KEYS.map((m) => (
            <button key={m} type="button" className="mode" aria-pressed={mode === m} onClick={() => setMode(m)}>
              <b>{MODE_INFO[m].name}</b>
              <span>{MODE_INFO[m].desc}</span>
            </button>
          ))}
        </div>
      </div>

      <div className="row3">
        <div className="field">
          <label htmlFor="ns-cms">CMS 指定</label>
          <select id="ns-cms" className="select" value={cms} onChange={(e) => setCms(e.target.value as "" | "ruoyi" | "spring")}>
            <option value="">自动识别</option>
            <option value="ruoyi">ruoyi</option>
            <option value="spring">spring</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="ns-pass">口令字典</label>
          <select id="ns-pass" className="select" value={passLevel} onChange={(e) => setPassLevel(e.target.value as "top100" | "top1000" | "full")}>
            <option value="top100">top100</option>
            <option value="top1000">top1000</option>
            <option value="full">full</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="ns-waf">WAF 绕过</label>
          <select id="ns-waf" className="select" value={bypassWaf} onChange={(e) => setBypassWaf(e.target.value as "auto" | "on" | "off")}>
            <option value="auto">auto 自动</option>
            <option value="on">on 强制</option>
            <option value="off">off 禁用</option>
          </select>
        </div>
      </div>

      <div className="row3">
        <div className="field">
          <label htmlFor="ns-threads">线程（1-50）</label>
          <input
            id="ns-threads"
            type="number"
            min={1}
            max={50}
            className="input"
            value={threads}
            onChange={(e) => setThreads(Math.max(1, Math.min(50, Number(e.target.value) || 1)))}
          />
        </div>
        <div className="field">
          <label htmlFor="ns-rate">限速 RPS（0 = 不限）</label>
          <input
            id="ns-rate"
            type="number"
            min={0}
            className="input"
            value={rate}
            onChange={(e) => setRate(Math.max(0, Number(e.target.value) || 0))}
          />
        </div>
        <div className="field">
          <label htmlFor="ns-timeout">超时（秒）</label>
          <input
            id="ns-timeout"
            type="number"
            min={1}
            max={120}
            className="input"
            value={timeout}
            onChange={(e) => setTimeoutV(Math.max(1, Math.min(120, Number(e.target.value) || 10)))}
          />
        </div>
      </div>

      <div className="row2">
        <div className="field">
          <label htmlFor="ns-ports">自定义端口</label>
          <input
            id="ns-ports"
            className="input"
            placeholder="80,443,8080（留空用默认）"
            value={ports}
            onChange={(e) => setPorts(e.target.value)}
            spellCheck={false}
          />
        </div>
        <div className="field">
          <label htmlFor="ns-proxy">代理（可选）</label>
          <input
            id="ns-proxy"
            className="input"
            placeholder="http://127.0.0.1:7890（留空直连）"
            value={proxy}
            onChange={(e) => setProxy(e.target.value)}
            spellCheck={false}
          />
        </div>
      </div>

      <div className="field">
        <div className="inline wrap">
          <button
            type="button"
            className="chip"
            aria-expanded={showAuth}
            onClick={() => setShowAuth(!showAuth)}
            title="待定项（UNKNOWN）大多缺外部条件：高权会话、低权账号或时间预算"
          >
            认证与预算（可选）
            {authLogin.trim() || surfaceAccount.trim() || timeBudget > 0 ? " · 已填写" : ""}
          </button>
          {dialogPreset?.needAuthLogin ? <span className="hint">该项建议填高权账号</span> : null}
          {dialogPreset?.needSurfaceAccount ? <span className="hint">该项建议填低权账号</span> : null}
        </div>
        {showAuth ? (
          <>
            <div className="row2">
              <div className="field">
                <label htmlFor="ns-auth">高权账号（用户名:口令）</label>
                <input
                  id="ns-auth"
                  className="input"
                  placeholder="admin:admin123（留空则不登录）"
                  value={authLogin}
                  onChange={(e) => setAuthLogin(e.target.value)}
                  autoComplete="off"
                  spellCheck={false}
                  data-testid="ns-auth"
                />
              </div>
              <div className="field">
                <label htmlFor="ns-surface">低权账号（用户名:口令）</label>
                <input
                  id="ns-surface"
                  className="input"
                  placeholder="user:user123（越权对照用）"
                  value={surfaceAccount}
                  onChange={(e) => setSurfaceAccount(e.target.value)}
                  autoComplete="off"
                  spellCheck={false}
                  data-testid="ns-surface"
                />
              </div>
            </div>
            <div className="field">
              <label htmlFor="ns-budget">时间预算（秒，0 = 不限）</label>
              <input
                id="ns-budget"
                type="number"
                min={0}
                max={7200}
                className="input"
                value={timeBudget}
                onChange={(e) => setTimeBudget(Math.max(0, Math.min(7200, Number(e.target.value) || 0)))}
                data-testid="ns-budget"
              />
              <p className="hint">凭据只随本次请求发送，不写入本地存储，也不进报告。</p>
            </div>
          </>
        ) : null}
      </div>

      <OptRow label="端口预扫描" desc="扫描前先探测开放端口" on={portscan} onChange={setPortscan} />
      <OptRow label="结果去重" desc="相同插件与路径只保留一条" on={!noDedup} onChange={(v) => setNoDedup(!v)} />

      <div className="field">
        <span className="lb">报告格式 · 至少选一个（PDF / DOCX / XLSX 需后端依赖）</span>
        <div className="fmt">
          {REPORT_FORMATS.map((f) => (
            <button key={f} type="button" aria-pressed={formats.has(f)} onClick={() => toggleFormat(f)}>
              {f}
            </button>
          ))}
        </div>
      </div>

      <div className="field">
        <div className="inline wrap">
          <button type="button" className="chip" aria-expanded={showPlugins} onClick={() => setShowPlugins(!showPlugins)}>
            插件选择 · {picked.size === 0 ? "全部插件" : "已选 " + picked.size + " / " + plugins.length}
          </button>
          {picked.size > 0 ? (
            <button type="button" className="chip" onClick={() => setPicked(new Set())}>
              清空（用全部）
            </button>
          ) : null}
        </div>
        {showPlugins ? (
          <div className="chips" style={{ maxHeight: 168, overflow: "auto" }}>
            {plugins.length === 0 ? (
              <span className="hint">{online ? "插件加载中…" : "引擎离线，无法加载插件列表"}</span>
            ) : (
              plugins.map((p) => (
                <button
                  key={p.name}
                  type="button"
                  className="chip"
                  aria-pressed={picked.has(p.name)}
                  onClick={() => togglePlugin(p.name)}
                  title={p.name + " · " + p.severity + (p.cve ? " · " + p.cve : "")}
                >
                  {p.name}
                </button>
              ))
            )}
          </div>
        ) : null}
      </div>
    </Modal>
  );
}
