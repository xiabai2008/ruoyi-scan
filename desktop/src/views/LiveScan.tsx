/**
 * 扫描现场：任务标签 → 任务概览 + 实时终端 → 枚依看板 + 判定结果。
 * 终端行、进度、三态统计与结果明细都来自 useScanConsole（WS 事件流 + 终态 REST 兜底）。
 */
import { useEffect, useMemo, useRef, useState } from "react";
import { Icon } from "../components/icons";
import { AiModeSwitch } from "../components/AiModeSwitch";
import { MeiBoard } from "../components/MeiBoard";
import { ResultDetail } from "../components/ResultDetail";
import { Banner, EmptyState, PageHead, Panel, Sev, Stamp, StatusPill, cssVars } from "../components/pop";
import { useApp } from "../state/AppCtx";
import { useScanConsole, type LogLevel } from "../state/useScanConsole";
import { api, fmtDuration, sevToUi, type ScanResultItem } from "../services/backend";
import { fingerprintText, fmtDateTime, isRunning, modeName, shortTarget, sortFindings, wafText } from "./util";

const LOG_KIND: Record<LogLevel, string> = {
  info: "I",
  route: "R",
  confirmed: "C",
  safe: "S",
  unknown: "U",
  error: "E",
  meiyi: "M",
};

const TAB_COLOR: Record<string, string> = {
  pending: "var(--amber)",
  running: "var(--blue)",
  done: "var(--green)",
  failed: "var(--red)",
  cancelled: "var(--text-3)",
  interrupted: "var(--text-3)",
};

function useNow(ms: number | null) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    if (ms === null) return;
    setNow(Date.now());
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [ms]);
  return now;
}

/** 数字变化时给一次弹跳（.tally .t.bump）；动效关闭时由全局 no-motion 兜住 */
function useBump(value: number): boolean {
  const [on, setOn] = useState(false);
  const prev = useRef(value);
  useEffect(() => {
    if (prev.current === value) return;
    prev.current = value;
    setOn(true);
    const t = window.setTimeout(() => setOn(false), 420);
    return () => window.clearTimeout(t);
  }, [value]);
  return on;
}

export function LiveScan() {
  const { tasks, online, openDialog, refreshTasks, selectedTaskId, selectTask, dismissed, dismissTask } = useApp();
  // 只在未被关闭的标签中选任务：旧实现回退到 tasks[0]（含已关闭任务），
  // 选中态会落在不可见的标签上，表现为“关掉后又选中/关不掉”（测评 P2-18）。
  const visibleTasks = useMemo(() => tasks.filter((t) => !dismissed.has(t.task_id)), [tasks, dismissed]);
  const active = useMemo(
    () => visibleTasks.find((t) => t.task_id === selectedTaskId) ?? visibleTasks[0] ?? null,
    [visibleTasks, selectedTaskId],
  );
  // 断线重连用的连接代次：自增后 useScanConsole 以新 key 重建 WebSocket。
  // 自动退避最多 6 次就放弃，旧实现放弃后界面只显示「ws 已断开」，没有任何恢复入口。
  const [wsRetry, setWsRetry] = useState(0);
  const console = useScanConsole(active, (active?.task_id ?? "none") + ":" + wsRetry);
  const boxRef = useRef<HTMLDivElement>(null);
  const [actionError, setActionError] = useState("");
  const [detail, setDetail] = useState<ScanResultItem | null>(null);
  const now = useNow(active && isRunning(active) ? active.started_at : null);
  // 徽标以 WS 实时状态为准：列表轮询有 2.5s 延迟，旧实现会出现
  // “WS 已 running，徽标仍 PENDING”（测评 P2-12）。
  const liveStatus = active ? console.status || active.status : "";
  const running = liveStatus === "running" || liveStatus === "pending";

  // 到达页面时若从未选过任务（或选中的已被关闭），聚焦最新可见任务。
  // 刚提交的新任务可能还没进入 tasks 列表（refreshTasks 尚未返回），
  // 此时不能因为“选中的 id 暂时不在列表里”就改选 tasks[0]。
  useEffect(() => {
    if (selectedTaskId && dismissed.has(selectedTaskId)) {
      selectTask(visibleTasks[0]?.task_id ?? null);
      return;
    }
    if (!selectedTaskId && visibleTasks.length > 0) {
      selectTask(visibleTasks[0].task_id);
    }
  }, [visibleTasks, selectedTaskId, dismissed, selectTask]);

  useEffect(() => {
    boxRef.current?.scrollTo({ top: boxRef.current.scrollHeight });
  }, [console.lines]);

  const results = useMemo(() => sortFindings(console.results), [console.results]);
  const bumpC = useBump(console.tally.CONFIRMED);
  const bumpS = useBump(console.tally.SAFE);
  const bumpU = useBump(console.tally.UNKNOWN);

  const terminal =
    liveStatus === "done" || liveStatus === "failed" || liveStatus === "cancelled" || liveStatus === "interrupted";
  const elapsed = active
    ? terminal
      ? fmtDuration(
          // WS 可能先送 status:done、后送 complete(duration)：拿到权威 duration 前先用
          // 「现在 - started_at」过渡，绝不能显示 00:00:00。
          console.duration || active.duration || Math.max(0, (Date.now() - active.started_at * 1000) / 1000),
        )
      : fmtDuration((now - active.started_at * 1000) / 1000)
    : "00:00:00";

  const stop = async () => {
    if (!active) return;
    if (!window.confirm("确认停止任务 " + active.task_id.slice(0, 8) + "？已收集的结果会保留，不再启动后续插件。")) return;
    setActionError("");
    try {
      await api.cancelScan(active.task_id);
      await refreshTasks();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : String(e));
    }
  };

  const pct = running
    ? console.progress.percent
    : console.progress.total > 0
      ? console.progress.percent
      : liveStatus === "done"
        ? 100
        : 0;
  const conf = active?.fingerprint?.confidence ?? 0;
  const fp = console.fingerprint || (active ? fingerprintText(active) : "");
  const waf = console.waf || (active ? wafText(active.waf) : "");
  const errBanner =
    actionError || console.error || (liveStatus === "failed" || liveStatus === "interrupted" ? active?.error || "" : "");

  return (
    <>
      <PageHead
        eyebrow="LIVE SCAN · 扫描现场"
        title={<>扫描<mark>现场</mark></>}
        sub={
          active
            ? running
              ? "正在实时接收引擎事件（WebSocket）"
              : "选一个任务，查看判定过程与证据"
            : "还没有任务 —— 点右上角「新建扫描」开始"
        }
      >
        <AiModeSwitch />
        {running ? (
          <button type="button" className="btn btn-danger" onClick={stop}>
            <Icon n="stop" s={16} />
            停止
          </button>
        ) : null}
        <button type="button" className="btn btn-primary" onClick={() => openDialog()}>
          <Icon n="plus" s={16} />
          新建扫描
        </button>
      </PageHead>

      {visibleTasks.length === 0 ? (
        <section className="pn">
          <div className="pn-b">
            <EmptyState
              icon="scan"
              title="还没有扫描任务"
              text={online ? "填写目标后提交，实时日志会出现在这里。" : "引擎未连接，请确认本地后端已启动。"}
            />
            <div className="inline" style={{ justifyContent: "center" }}>
              <button type="button" className="btn btn-primary" onClick={() => openDialog()}>
                <Icon n="plus" s={16} />
                新建扫描
              </button>
              <button type="button" className="btn" onClick={refreshTasks}>
                <Icon n="refresh" s={16} />
                重试
              </button>
            </div>
          </div>
        </section>
      ) : (
        <>
          <div className="tabs" role="tablist" aria-label="任务">
            <div className="tabs-scroll">
              {visibleTasks.map((t) => {
                const sel = t.task_id === active?.task_id;
                return (
                  <div
                    key={t.task_id}
                    className="tab"
                    role="tab"
                    aria-selected={sel}
                    tabIndex={0}
                    title={t.target}
                    onClick={() => selectTask(t.task_id)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        selectTask(t.task_id);
                      }
                    }}
                  >
                    <span
                      className="st"
                      data-live={t.status === "running" ? "1" : undefined}
                      style={cssVars({ "--sc": TAB_COLOR[t.status] ?? "var(--text-3)" })}
                    />
                    <span className="id">#{t.task_id.slice(0, 8)}</span>
                    <span className="tg">{shortTarget(t.target)}</span>
                    <button
                      type="button"
                      className="x"
                      aria-label={"关闭任务 " + t.task_id.slice(0, 8) + " 的标签"}
                      title="关闭此任务标签（只在前端隐藏）"
                      onClick={(e) => {
                        e.stopPropagation();
                        dismissTask(t.task_id);
                      }}
                    >
                      ×
                    </button>
                  </div>
                );
              })}
            </div>
            {/* v2.4.0 UX：标签行末尾的「+ 新建」与页面右上角的「+ 新建扫描」重复，
                用户反馈冗余，已移除（新建入口统一走右上角主按钮）。 */}
          </div>

          {errBanner ? (
            <Banner
              title="任务出错"
              action={
                actionError ? (
                  <button type="button" className="btn btn-sm" onClick={() => setActionError("")}>
                    知道了
                  </button>
                ) : undefined
              }
            >
              {errBanner}
            </Banner>
          ) : null}

          <div className="g g-side">
            <div className="stack fill">
              {active ? (
                <Panel
                  title="任务"
                  en={"#" + active.task_id.slice(0, 8)}
                  right={<StatusPill status={liveStatus} />}
                >
                  <dl className="kv cols">
                    <dt>目标</dt>
                    <dd>{active.target}</dd>
                    <dt>模式</dt>
                    <dd>{modeName(active.mode)}</dd>
                    <dt>指纹</dt>
                    <dd>{fp || (running ? "识别中…" : "未识别")}</dd>
                    <dt>置信度</dt>
                    <dd>{conf ? Math.round(conf * 100) + "%" : "—"}</dd>
                    <dt>WAF</dt>
                    <dd>{waf || "—"}</dd>
                    <dt>开始</dt>
                    <dd>{fmtDateTime(active.started_at)}</dd>
                  </dl>
                  <div
                    className="prog mt"
                    data-live={running ? "1" : "0"}
                    role="progressbar"
                    aria-label="扫描进度"
                    aria-valuenow={Math.round(pct)}
                    aria-valuemin={0}
                    aria-valuemax={100}
                  >
                    <i style={{ width: Math.max(0, Math.min(100, pct)) + "%" }} />
                  </div>
                  <div className="prog-meta">
                    <span>
                      已完成 <b>{console.progress.done}/{console.progress.total}</b> 个插件
                    </span>
                    <span>
                      已用时 <b>{elapsed}</b>
                    </span>
                  </div>
                </Panel>
              ) : null}

              <section className="term" aria-label="扫描日志">
                <div className="term-h">
                  <Icon n="terminal" s={14} />
                  <span>ruoyi-scan · {active ? modeName(active.mode) : "—"}</span>
                  <span className="ws" data-s={console.wsState === "open" ? "open" : "closed"}>
                    {console.wsState === "open" ? "ws 已连接" : console.wsState === "connecting" ? "ws 连接中" : "ws 已断开"}
                  </span>
                  {running && console.wsState === "closed" ? (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => setWsRetry((n) => n + 1)}
                      title="实时流已断开（自动重试可能已用尽），点此重新连接并补播事件"
                    >
                      重连
                    </button>
                  ) : null}
                </div>
                <div className="term-b" ref={boxRef}>
                  {console.lines.map((l) => (
                    <div className="ln" key={l.id}>
                      <span className="ts">{l.time}</span>
                      <span className={"k k-" + LOG_KIND[l.level]}>{LOG_KIND[l.level]}</span>
                      <span>{l.text}</span>
                    </div>
                  ))}
                  {running ? (
                    <div className="ln">
                      <span className="ts"> </span>
                      <span className="k"> </span>
                      <span>
                        <span className="cursor" />
                      </span>
                    </div>
                  ) : null}
                </div>
              </section>
            </div>

            <div className="stack">
              <MeiBoard compact />
              <Panel title="判定结果" en="RESULTS" right={<span className="mono">{results.length} 条发现</span>}>
                <div className="tally">
                  <div className={bumpC ? "t c bump" : "t c"}>
                    <b>{console.tally.CONFIRMED}</b>
                    <span>CONFIRMED</span>
                  </div>
                  <div className={bumpS ? "t s bump" : "t s"}>
                    <b>{console.tally.SAFE}</b>
                    <span>SAFE</span>
                  </div>
                  <div className={bumpU ? "t u bump" : "t u"}>
                    <b>{console.tally.UNKNOWN}</b>
                    <span>UNKNOWN</span>
                  </div>
                </div>
                <div className="res mt">
                  {results.length === 0 ? (
                    <EmptyState
                      icon="vulndb"
                      title="还没有判定结果"
                      text={running ? "插件正在逐个验证…" : "这个任务没有产生发现"}
                    />
                  ) : (
                    results.map((r, i) => (
                      <button
                        key={r.name + "|" + r.url + "|" + i}
                        type="button"
                        className="res-row"
                        onClick={() => setDetail(r)}
                      >
                        <span className="tx">
                          <b>{r.name || "（未命名）"}</b>
                          <small>{shortTarget(r.url)}</small>
                        </span>
                        <Stamp v={r.status} slam={running && i === results.length - 1} />
                        <Sev s={sevToUi(r.severity)} />
                      </button>
                    ))
                  )}
                </div>
              </Panel>
            </div>
          </div>
        </>
      )}

      {detail ? <ResultDetail item={detail} taskId={active?.task_id ?? ""} onClose={() => setDetail(null)} /> : null}
    </>
  );
}
