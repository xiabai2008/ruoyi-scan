/**
 * 定时任务：计划清单（/api/schedule）+ 新建计划弹窗。
 * 后端没有「暂停」与「下次执行时间」字段：只提供恢复 / 删除 / 立即运行（带目标与模式打开新建扫描），
 * 不伪造下次时间。
 */
import { useCallback, useEffect, useState } from "react";
import { Icon } from "../components/icons";
import { Banner, EmptyState, Modal, PageHead, Panel, SchPill } from "../components/pop";
import { useApp } from "../state/AppCtx";
import { api, type ScanMode, type ScheduleJob } from "../services/backend";
import { validateTarget } from "../services/target";
import { toast } from "../state/toast";
import { MODE_INFO, MODE_KEYS, fmtDateTime, modeName, shortTarget, statusZh } from "./util";

const POLL_MS = 10_000;

const CRON_PRESETS: { label: string; cron: string }[] = [
  { label: "每 5 分钟", cron: "*/5 * * * *" },
  { label: "每 30 分钟", cron: "*/30 * * * *" },
  { label: "每小时", cron: "0 * * * *" },
  { label: "每天 09:00", cron: "0 9 * * *" },
  { label: "每周一 09:00", cron: "0 9 * * 1" },
  { label: "每 10 分钟", cron: "every:600" },
];

const CRON_HELP: [string, string][] = [
  ["*/30 * * * *", "每 30 分钟"],
  ["0 9 * * *", "每天 09:00"],
  ["0 9 * * 1", "每周一 09:00"],
  ["every:600", "每 600 秒"],
];

const modeOf = (m: string): ScanMode => (MODE_INFO[m as ScanMode] ? (m as ScanMode) : "u");

export function Schedules() {
  const { online, openDialog } = useApp();
  const [jobs, setJobs] = useState<ScheduleJob[]>([]);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState("");
  const [actionErr, setActionErr] = useState("");
  const [armed, setArmed] = useState("");
  const [modal, setModal] = useState(false);
  const [target, setTarget] = useState("");
  const [mode, setMode] = useState<ScanMode>("u");
  const [cron, setCron] = useState("*/30 * * * *");
  const [busy, setBusy] = useState(false);
  const [formErr, setFormErr] = useState("");

  const load = useCallback(async () => {
    if (!online) {
      setJobs([]);
      return;
    }
    setLoading(true);
    try {
      setJobs(await api.listSchedules());
      setErr("");
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, [online]);

  useEffect(() => {
    void load();
    if (!online) return;
    const t = setInterval(() => void load(), POLL_MS);
    return () => clearInterval(t);
  }, [online, load]);

  const openModal = () => {
    setTarget("");
    setMode("u");
    setCron("*/30 * * * *");
    setFormErr("");
    setModal(true);
  };

  const create = async () => {
    const check = validateTarget(target);
    if (!check.ok) {
      setFormErr(check.error);
      return;
    }
    if (!cron.trim()) {
      setFormErr("调度表达式必填");
      return;
    }
    setBusy(true);
    setFormErr("");
    try {
      const r = await api.createSchedule({ cron: cron.trim(), target: check.url, mode });
      setModal(false);
      if (r.warning || r.degraded) toast("计划已创建（降级）", r.warning || "当前构建不支持 cron，已降级为每 5 分钟执行");
      else toast("计划已创建", shortTarget(r.target) + " · " + r.cron);
      await load();
    } catch (e) {
      setFormErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const remove = async (jobId: string) => {
    setActionErr("");
    try {
      await api.deleteSchedule(jobId);
      setArmed("");
      toast("计划已删除", jobId);
      await load();
    } catch (e) {
      setActionErr("删除失败：" + (e instanceof Error ? e.message : String(e)));
    }
  };

  const resume = async (jobId: string) => {
    setActionErr("");
    try {
      await api.resumeSchedule(jobId);
      toast("计划已恢复", jobId);
      await load();
    } catch (e) {
      setActionErr("恢复失败：" + (e instanceof Error ? e.message : String(e)));
    }
  };

  const degraded = jobs.filter((j) => j.degraded);
  const activeCount = jobs.filter((j) => !j.paused && !j.degraded).length;
  const pausedCount = jobs.filter((j) => j.paused).length;

  return (
    <>
      <PageHead
        eyebrow="SCHEDULES · 定时任务"
        title={<>定时<mark>任务</mark></>}
        sub={
          online
            ? jobs.length + " 个计划 · " + activeCount + " 个启用 · " + pausedCount + " 个暂停" + (degraded.length ? " · " + degraded.length + " 个降级" : "")
            : "引擎离线 —— 无法加载调度"
        }
      >
        <button type="button" className="btn" onClick={() => void load()}>
          <Icon n="refresh" s={16} />
          刷新
        </button>
        <button type="button" className="btn btn-primary" onClick={openModal} disabled={!online}>
          <Icon n="plus" s={16} />
          新建计划
        </button>
      </PageHead>

      {err ? (
        <Banner title="调度列表加载失败" action={<button type="button" className="btn btn-sm" onClick={() => setErr("")}>知道了</button>}>
          {err}
        </Banner>
      ) : null}
      {actionErr ? (
        <Banner title="操作失败" action={<button type="button" className="btn btn-sm" onClick={() => setActionErr("")}>知道了</button>}>
          {actionErr}
        </Banner>
      ) : null}
      {degraded.map((j) => (
        <Banner
          key={j.job_id}
          title={shortTarget(j.target) + " 已降级"}
          action={
            <button type="button" className="btn btn-sm" onClick={() => void resume(j.job_id)}>
              恢复
            </button>
          }
        >
          {j.warning || "当前构建不支持 cron，已按 " + (j.effective_cron || "每 5 分钟") + " 执行。"}
        </Banner>
      ))}

      <div className="g g-side">
        <Panel title="计划清单" en="CRON" right={<span className="mono">{loading ? "LOADING…" : jobs.length + " JOBS"}</span>}>
          {jobs.length === 0 ? (
            <EmptyState
              icon="schedules"
              title="还没有定时计划"
              text={online ? "点右上角「新建计划」" : "引擎离线"}
            />
          ) : (
            <div className="rows">
              {jobs.map((j) => (
                <div className="sch-card" key={j.job_id}>
                  <div className="sc-main">
                    <div className="sc-t">
                      <b>{shortTarget(j.target)}</b>
                      <code>{j.cron}</code>
                      <SchPill state={j.paused ? "paused" : j.degraded ? "degraded" : "active"} />
                    </div>
                    <div className="sc-s">
                      {modeName(j.mode)} · 上次 {fmtDateTime(j.last_run_at)}
                      {j.last_status ? " · 结果 " + statusZh(j.last_status) : " · 尚未触发"}
                      {j.paused && j.paused_reason ? " · " + j.paused_reason : ""}
                      {j.effective_cron && j.effective_cron !== j.cron ? " · 实际节奏 " + j.effective_cron : ""}
                    </div>
                  </div>
                  <div className="acts">
                    {j.paused ? (
                      <button type="button" className="btn btn-sm" onClick={() => void resume(j.job_id)}>
                        恢复
                      </button>
                    ) : null}
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => openDialog({ target: j.target, mode: modeOf(j.mode) })}
                    >
                      立即运行
                    </button>
                    <button
                      type="button"
                      className={armed === j.job_id ? "btn btn-sm btn-danger" : "btn btn-sm"}
                      onClick={() => (armed === j.job_id ? void remove(j.job_id) : setArmed(j.job_id))}
                    >
                      {armed === j.job_id ? "确认删除" : "删除"}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </Panel>

        <Panel title="怎么写 cron" en="HELP">
          <div className="keys">
            {CRON_HELP.map(([expr, label]) => (
              <div key={expr} style={{ display: "contents" }}>
                <kbd>{expr}</kbd>
                <span>{label}</span>
              </div>
            ))}
          </div>
          <p className="hint mt">
            cron 依赖 APScheduler；当前构建缺失时会降级为每 5 分钟并在清单里标注。目标连续 3 次不可达会自动暂停，可在这里手动恢复。
          </p>
        </Panel>
      </div>

      {modal ? (
        <Modal
          title="新建定时计划"
          sub="到点自动起任务；引擎异常时计划会降级，不会静默跳过。"
          onClose={() => setModal(false)}
          width={680}
          footer={
            <>
              <span className="hint">创建后可在清单里恢复或删除</span>
              <span className="grow" />
              <button type="button" className="btn" onClick={() => setModal(false)}>
                取消
              </button>
              <button type="button" className="btn btn-primary" onClick={() => void create()} disabled={busy || !online}>
                <Icon n="check" s={16} />
                {busy ? "提交中…" : "创建计划"}
              </button>
            </>
          }
        >
          <div className="field">
            <label htmlFor="sch-target">目标地址</label>
            <input
              id="sch-target"
              className="input"
              placeholder="https://demo.example.com/"
              value={target}
              onChange={(e) => {
                setTarget(e.target.value);
                setFormErr("");
              }}
              autoComplete="off"
              spellCheck={false}
              autoFocus
            />
            {formErr ? (
              <p className="err" role="alert">
                <Icon n="alert" s={14} />
                {formErr}
              </p>
            ) : null}
          </div>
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
          <div className="field">
            <label htmlFor="sch-cron">cron 表达式</label>
            <input
              id="sch-cron"
              className="input"
              placeholder="*/30 * * * * 或 every:秒"
              value={cron}
              onChange={(e) => setCron(e.target.value)}
              spellCheck={false}
            />
            <div className="chips mt">
              {CRON_PRESETS.map((p) => (
                <button key={p.cron} type="button" className="chip" aria-pressed={cron === p.cron} onClick={() => setCron(p.cron)}>
                  {p.label}
                  <small>{p.cron}</small>
                </button>
              ))}
            </div>
          </div>
        </Modal>
      ) : null}
    </>
  );
}
