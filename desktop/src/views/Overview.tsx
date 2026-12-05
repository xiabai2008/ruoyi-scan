/**
 * 总览：判定分布（页面主张）→ 近 7 天 → 优先处理 → 最近任务 / 资产速览 / 定时任务。
 * 数字全部从 AppCtx 的任务列表派生；发现明细按需从最近几个终态任务拉取。
 */
import { useEffect, useMemo, useState } from "react";
import { Icon } from "../components/icons";
import { MeiBoard } from "../components/MeiBoard";
import { ResultDetail } from "../components/ResultDetail";
import { CmdButton, EmptyState, PageHead, Panel, SchPill, Sev, StatusPill, Tri } from "../components/pop";
import { useApp } from "../state/AppCtx";
import { api, sevToUi, type ScanResultItem, type ScanTask, type ScheduleJob } from "../services/backend";
import {
  dayKey, fingerprintText, fmtDateTime, fmtDay, fmtDur, hostOf, isRunning, modeName, sevRank, shortTarget,
} from "./util";
import { useRecentFindings } from "./useFindings";

interface TriageGroup {
  name: string;
  sev: string;
  targets: Set<string>;
  item: ScanResultItem;
}

export function Overview() {
  const { tasks, online, openDialog, setView, selectTask, setCmdOpen } = useApp();
  const [pluginCount, setPluginCount] = useState<number | null>(null);
  const [jobs, setJobs] = useState<ScheduleJob[]>([]);
  const [detail, setDetail] = useState<ScanResultItem | null>(null);
  const rows = useRecentFindings(tasks, online);

  useEffect(() => {
    if (!online) {
      setPluginCount(null);
      return;
    }
    let alive = true;
    api.listPlugins().then((p) => { if (alive) setPluginCount(p.length); }).catch(() => { /* ignore */ });
    return () => { alive = false; };
  }, [online]);

  useEffect(() => {
    if (!online) {
      setJobs([]);
      return;
    }
    let alive = true;
    api.listSchedules().then((list) => { if (alive) setJobs(list); }).catch(() => { if (alive) setJobs([]); });
    return () => { alive = false; };
  }, [online]);

  const totals = useMemo(() => {
    let c = 0;
    let s = 0;
    let u = 0;
    for (const t of tasks) {
      c += t.confirmed_count || 0;
      s += t.safe_count || 0;
      u += t.unknown_count || 0;
    }
    return { c, s, u, all: c + s + u };
  }, [tasks]);

  const assets = useMemo(() => {
    const hosts = new Set<string>();
    const identified = new Map<string, boolean>();
    for (const t of tasks) {
      const key = t.target.replace(/\/+$/, "");
      hosts.add(hostOf(t.target));
      identified.set(key, (identified.get(key) || false) || !!fingerprintText(t));
    }
    return {
      targets: identified.size,
      hosts: hosts.size,
      identified: [...identified.values()].filter(Boolean).length,
    };
  }, [tasks]);

  // 近 7 天：按任务结束时间（没有就用开始时间）归到本地自然日
  const week = useMemo(() => {
    const base = new Date();
    base.setHours(0, 0, 0, 0);
    const days = Array.from({ length: 7 }, (_, i) => {
      const ts = Math.floor((base.getTime() - (6 - i) * 86400000) / 1000);
      return { key: dayKey(ts), label: fmtDay(ts), c: 0, s: 0, u: 0 };
    });
    const idx = new Map(days.map((d, i) => [d.key, i]));
    for (const t of tasks) {
      const ts = t.finished_at || t.started_at;
      if (!ts) continue;
      const i = idx.get(dayKey(ts));
      if (i === undefined) continue;
      days[i].c += t.confirmed_count || 0;
      days[i].s += t.safe_count || 0;
      days[i].u += t.unknown_count || 0;
    }
    return days;
  }, [tasks]);
  const weekMax = Math.max(1, ...week.map((d) => d.c + d.s + d.u));

  // 优先处理：命中项按漏洞名聚合，严重度高的排前面，同级看影响面
  const triage = useMemo(() => {
    const map = new Map<string, TriageGroup>();
    for (const r of rows) {
      if (r.item.status !== "CONFIRMED") continue;
      const name = r.item.name || "（未命名）";
      const host = hostOf(r.item.url || r.taskTarget);
      const cur = map.get(name);
      if (!cur) {
        map.set(name, { name, sev: r.item.severity, targets: new Set([host]), item: r.item });
        continue;
      }
      cur.targets.add(host);
      if (sevRank(r.item.severity) < sevRank(cur.sev)) {
        cur.sev = r.item.severity;
        cur.item = r.item;
      }
    }
    return [...map.values()]
      .sort((a, b) => sevRank(a.sev) - sevRank(b.sev) || b.targets.size - a.targets.size)
      .slice(0, 5);
  }, [rows]);

  const latest = tasks.find((t) => t.status === "done" || t.status === "running") ?? tasks[0] ?? null;
  const running = tasks.filter((t) => t.status === "running").length;
  const segs = [
    { cls: "c", n: totals.c, label: "CONFIRMED" },
    { cls: "s", n: totals.s, label: "SAFE" },
    { cls: "u", n: totals.u, label: "UNKNOWN" },
  ].filter((x) => x.n > 0);

  return (
    <>
      <PageHead
        eyebrow="OVERVIEW · 总览"
        title={<>今天扫得<mark>怎么样</mark></>}
        sub={
          online ? (
            <>
              {tasks.length} 个任务 · {assets.targets} 个目标 ·{" "}
              {pluginCount === null ? "插件加载中…" : pluginCount + " 个 POC 插件在线"}
              {running > 0 ? <> · <b>{running} 个正在跑</b></> : null}
            </>
          ) : (
            "引擎离线 —— 任务与插件都读不到，先到设置页检查后端"
          )
        }
      >
        <CmdButton onClick={() => setCmdOpen(true)} />
        <button type="button" className="btn btn-primary" onClick={() => openDialog()}>
          <Icon n="plus" s={16} />
          新建扫描
          <kbd>Ctrl N</kbd>
        </button>
      </PageHead>

      <div className="g g-hero">
        <section className="pn hero">
          <div className="eyebrow">判定结果 · 累计</div>
          {totals.all > 0 ? (
            <>
              <p className="thesis">
                {totals.all} 条发现里，<em>{totals.c}</em> 条要修
              </p>
              <p className="lede">
                另有 <b>{totals.u}</b> 条待定（证据不足，需人工复核），<b>{totals.s}</b> 条已判安全。
                <b>先看可利用性，再看数量。</b>
              </p>
              <div
                className="vbar"
                role="img"
                aria-label={"命中 " + totals.c + " 条，安全 " + totals.s + " 条，待定 " + totals.u + " 条"}
              >
                {segs.map((x) => (
                  <div
                    key={x.cls}
                    className={"seg " + x.cls}
                    style={{ flexGrow: x.n }}
                    title={x.label + " " + x.n + " 条"}
                  >
                    <b>{x.n}</b>
                    {(x.n / totals.all) * 100 > 13 ? <span>{x.label}</span> : null}
                  </div>
                ))}
              </div>
            </>
          ) : (
            <>
              <p className="thesis">还没有判定结果</p>
              <p className="lede">
                发起一次扫描后，这里会给出命中 / 待定 / 安全的分布。<b>先看可利用性，再看数量。</b>
              </p>
            </>
          )}
          <div className="vlegend">
            <div className="item">
              <b>{totals.c}</b>
              <span>
                <strong>命中 CONFIRMED</strong>有响应证据，可直接复现
              </span>
            </div>
            <div className="item">
              <b>{totals.u}</b>
              <span>
                <strong>待定 UNKNOWN</strong>证据不足，需人工复核
              </span>
            </div>
            <div className="item">
              <b>{totals.s}</b>
              <span>
                <strong>安全 SAFE</strong>未受影响，不必处理
              </span>
            </div>
          </div>
          <div className="hero-foot">
            {latest ? (
              <>
                <span className="mono">
                  最近一次 · {fmtDateTime(latest.started_at)} · {shortTarget(latest.target)} · 命中{" "}
                  {latest.confirmed_count || 0} / 待定 {latest.unknown_count || 0}
                </span>
                <span className="grow" />
                <button
                  type="button"
                  className="tbtn"
                  onClick={() => {
                    selectTask(latest.task_id);
                    setView("livescan");
                  }}
                >
                  查看现场
                  <Icon n="chev" s={14} />
                </button>
              </>
            ) : (
              <>
                <span className="mono">还没有任务</span>
                <span className="grow" />
                <button type="button" className="tbtn" onClick={() => openDialog()}>
                  新建扫描
                  <Icon n="chev" s={14} />
                </button>
              </>
            )}
          </div>
        </section>
        <MeiBoard />
      </div>

      <div className="g g-2 mt">
        <Panel
          className="fill"
          title="近 7 天判定"
          en="WEEK"
          right={
            <span className="legend">
              <span><i className="c" />命中</span>
              <span><i className="u" />待定</span>
              <span><i className="s" />安全</span>
            </span>
          }
        >
          <div className="week">
            {week.map((d, i) => {
              const sum = d.c + d.s + d.u;
              const h = (n: number) => (sum ? (n / sum) * 100 : 0);
              return (
                <div
                  key={d.key}
                  className={i === week.length - 1 ? "d today" : "d"}
                  title={d.label + " · 命中 " + d.c + " / 安全 " + d.s + " / 待定 " + d.u}
                >
                  <div className="bar" style={{ height: Math.max(5, (sum / weekMax) * 84) + "%" }}>
                    <i className="c" style={{ height: h(d.c) + "%" }} />
                    <i className="s" style={{ height: h(d.s) + "%" }} />
                    <i className="u" style={{ height: h(d.u) + "%" }} />
                  </div>
                  <span>{d.label}</span>
                </div>
              );
            })}
          </div>
        </Panel>
        <Panel
          title="优先处理"
          en="TRIAGE"
          right={
            <button type="button" className="tbtn" onClick={() => setView("livescan")}>
              全部结果
              <Icon n="chev" s={14} />
            </button>
          }
        >
          <div className="rows">
            {triage.length === 0 ? (
              <EmptyState
                icon="check"
                title={online ? "没有需要修的" : "读不到结果"}
                text={online ? "最近的任务里没有命中项" : "引擎离线，无法加载发现明细"}
              />
            ) : (
              triage.map((g, i) => (
                <button key={g.name} type="button" className="triage" onClick={() => setDetail(g.item)}>
                  <span className="rk">{i + 1}</span>
                  <span className="tx">
                    <b>{g.name}</b>
                    <small>{shortTarget(g.item.url)}</small>
                  </span>
                  <Sev s={sevToUi(g.sev)} />
                  <span className="ct">{g.targets.size} 个目标</span>
                </button>
              ))
            )}
          </div>
        </Panel>
      </div>

      <div className="g g-side mt">
        <Panel title="最近任务" en="TASKS" flush>
          <TasksTable tasks={tasks.slice(0, 8)} />
        </Panel>
        <div className="stack">
          <Panel title="资产速览" en="ASSETS">
            <div className="stats">
              <div className="stat">
                <em>TARGETS</em>
                <b>{assets.targets}</b>
                <span>个目标</span>
              </div>
              <div className="stat">
                <em>HOSTS</em>
                <b>{assets.hosts}</b>
                <span>去重主机</span>
              </div>
              <div className="stat">
                <em>FINGERPRINT</em>
                <b>{assets.identified}</b>
                <span>已识别指纹</span>
              </div>
              <div className="stat">
                <em>CONFIRMED</em>
                <b>{totals.c}</b>
                <span>累计命中</span>
              </div>
            </div>
          </Panel>
          <Panel
            title="定时任务"
            en="CRON"
            right={
              <button type="button" className="tbtn" onClick={() => setView("schedules")}>
                管理
                <Icon n="chev" s={14} />
              </button>
            }
          >
            {jobs.length === 0 ? (
              <EmptyState
                icon="schedules"
                title="还没有定时计划"
                text={online ? "到定时任务页新建一个" : "引擎离线"}
              />
            ) : (
              jobs.slice(0, 4).map((j) => (
                <div className="mini" key={j.job_id}>
                  <div>
                    <b>{shortTarget(j.target)}</b>
                    <small>
                      {modeName(j.mode)} · {j.cron}
                    </small>
                  </div>
                  <span className="r">
                    <SchPill state={j.paused ? "paused" : j.degraded ? "degraded" : "active"} />
                    <small>上次 {fmtDateTime(j.last_run_at)}</small>
                  </span>
                </div>
              ))
            )}
          </Panel>
        </div>
      </div>

      {detail ? <ResultDetail item={detail} onClose={() => setDetail(null)} /> : null}
    </>
  );
}

function taskLabel(t: ScanTask): string {
  const fp = fingerprintText(t);
  if (fp) return fp;
  return isRunning(t) ? "识别中…" : "未识别指纹";
}

/** 最近任务表：整行可点（鼠标 / Enter / 空格），进入扫描现场 */
function TasksTable({ tasks }: { tasks: ScanTask[] }) {
  const { setView, selectTask } = useApp();
  if (tasks.length === 0) {
    return <EmptyState icon="scan" title="还没有任务" text="点右上角「新建扫描」开始第一轮" />;
  }
  const open = (t: ScanTask) => {
    selectTask(t.task_id);
    setView("livescan");
  };
  return (
    <div className="tbl-wrap">
      <table className="tbl">
        <thead>
          <tr>
            <th>目标</th>
            <th>模式</th>
            <th>判定 命中 / 安全 / 待定</th>
            <th>耗时</th>
            <th>时间</th>
            <th>状态</th>
          </tr>
        </thead>
        <tbody>
          {tasks.map((t) => (
            <tr
              key={t.task_id}
              data-act="open-task"
              tabIndex={0}
              onClick={() => open(t)}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  open(t);
                }
              }}
            >
              <td>
                <div className="name">{shortTarget(t.target)}</div>
                <div className="url">
                  #{t.task_id.slice(0, 8)} · {taskLabel(t)}
                </div>
              </td>
              <td className="nw">{modeName(t.mode)}</td>
              <td>
                <Tri c={t.confirmed_count || 0} s={t.safe_count || 0} u={t.unknown_count || 0} />
              </td>
              <td className="num">{fmtDur(t.duration)}</td>
              <td className="num muted">{fmtDateTime(t.started_at)}</td>
              <td>
                <StatusPill status={t.status} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
