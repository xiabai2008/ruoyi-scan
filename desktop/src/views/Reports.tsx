/**
 * 报告中心：选任务 → 选格式 → 下载 / 预览 / 重建。
 * 报告由引擎在扫描完成时生成；「最近导出」只是本次会话的下载记录（不落库，不假装持久化）。
 */
import { useEffect, useMemo, useState } from "react";
import { AiReportPanel } from "../components/AiReportPanel";
import { RescanPlanPanel } from "../components/RescanPlanPanel";
import { Icon } from "../components/icons";
import { CmdButton, EmptyState, FmtTag, Modal, PageHead, Panel, Sev, Stamp } from "../components/pop";
import { useApp } from "../state/AppCtx";
import { api, sevToUi, type ScanTask } from "../services/backend";
import { revealPath, saveReport } from "../services/export";
import { toast } from "../state/toast";
import { fingerprintText, fmtDateTime, fmtDur, isTerminal, modeName, shortTarget, sortFindings, wafText } from "./util";
import { useTaskFindings } from "./useFindings";

const FMT_ALL = ["html", "json", "csv", "pdf", "docx", "xlsx"] as const;

interface ReportRow {
  task: ScanTask;
  formats: string[];
}

interface ExportRec {
  id: string;
  target: string;
  fmt: string;
  at: string;
  path: string;
}

/** 本次会话的导出记录：组件随换页卸载（App 用 key={view} 重挂），放模块级才能兑现「最近导出」。 */
let sessionExports: ExportRec[] = [];

export function Reports() {
  const { tasks, online, setCmdOpen } = useApp();
  const [rows, setRows] = useState<ReportRow[]>([]);
  const [pickedId, setPickedId] = useState("");
  const [fmts, setFmts] = useState<Set<string>>(new Set(["html"]));
  const [busy, setBusy] = useState("");
  const [actionErr, setActionErr] = useState("");
  const [preview, setPreview] = useState<ScanTask | null>(null);
  const [exports, setExports] = useState<ExportRec[]>(() => sessionExports);
  const [batchOpen, setBatchOpen] = useState(false);

  useEffect(() => {
    sessionExports = exports;
  }, [exports]);

  // 终态任务 → 逐个查询可用报告格式。依赖用 id+状态串：任务轮询每 2.5s 换一批新对象，
  // 引用比较会每次都重拉一遍全部 reportMeta。
  const finished = tasks.filter(isTerminal);
  const key = finished.map((t) => t.task_id + ":" + t.status).join("|");
  useEffect(() => {
    if (!online) {
      setRows([]);
      return;
    }
    let alive = true;
    Promise.all(
      finished.map(async (t): Promise<ReportRow> => {
        try {
          const meta = await api.reportMeta(t.task_id);
          return { task: t, formats: meta.formats };
        } catch {
          return { task: t, formats: [] };
        }
      }),
    ).then((list) => {
      // 有报告的任务 + 有结果但报告缺失的历史任务（可重建），其余不展示
      if (alive) setRows(list.filter((r) => r.formats.length > 0 || (r.task.result_count || 0) > 0));
    });
    return () => {
      alive = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, online]);

  const current = useMemo(
    () => rows.find((r) => r.task.task_id === pickedId) ?? rows.find((r) => r.formats.length > 0) ?? rows[0] ?? null,
    [rows, pickedId],
  );
  const { items, loading } = useTaskFindings(current?.task.task_id ?? null, online);
  const findings = useMemo(() => sortFindings(items), [items]);

  // 当前任务实际可导出的格式；任务没有报告文件时（历史任务/已取消）允许按所选格式走「重建」路径
  const currentFormats = current?.formats ?? [];
  const currentTaskId = current?.task.task_id ?? "";
  const availablePicked = currentFormats.length > 0 ? currentFormats.filter((f) => fmts.has(f)) : [...fmts];
  const canDownload = !!current && online && busy === "" && availablePicked.length > 0;

  // 切换任务时把已选格式收敛到该任务真实拥有的格式：
  // 旧逻辑保持默认 html，遇到只有 json/csv 的任务时按钮可点但点了没有任何反应。
  useEffect(() => {
    if (!current || current.formats.length === 0) return;
    setFmts((prev) => {
      const kept = [...prev].filter((f) => current.formats.includes(f));
      return new Set(kept.length > 0 ? kept : [current.formats[0]]);
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [currentTaskId]);

  const toggleFmt = (f: string) => {
    const next = new Set(fmts);
    if (next.has(f)) {
      if (next.size > 1) next.delete(f);
    } else {
      next.add(f);
    }
    setFmts(next);
  };

  const download = async (task: ScanTask, list: string[]) => {
    if (list.length === 0 || busy) return;
    setBusy(task.task_id);
    setActionErr("");
    try {
      for (const fmt of list) {
        const path = await saveReport(task.task_id, fmt);
        // 用户取消保存 = 放弃整批：旧实现 continue，会接着为下一个格式再弹保存框
        if (!path) break;
        setExports((prev) => [
          { id: task.task_id, target: task.target, fmt, at: fmtDateTime(Date.now() / 1000), path },
          ...prev,
        ]);
        toast("报告已保存", fmt.toUpperCase() + " · " + path);
      }
    } catch (e) {
      setActionErr("下载失败：" + (e instanceof Error ? e.message : String(e)));
    } finally {
      setBusy("");
    }
  };

  const rebuild = async (task: ScanTask) => {
    if (busy) return;
    setBusy(task.task_id + ":rebuild");
    setActionErr("");
    try {
      const r = await api.rebuildReport(task.task_id);
      const meta = await api.reportMeta(task.task_id);
      setRows((prev) => prev.map((row) => (row.task.task_id === task.task_id ? { ...row, formats: meta.formats } : row)));
      toast("报告已重建", r.paths.length + " 个文件");
    } catch (e) {
      setActionErr("重建失败：" + (e instanceof Error ? e.message : String(e)));
    } finally {
      setBusy("");
    }
  };

  // v21-10：历史任务（旧版本把所有任务写进同一个共享 report.*）的报告文件
  // 已被归属校验正确拒认，UI 显示「历史报告已失效」。这些任务的结果明细还在库里，
  // 可以按当前任务的 {task_id}_report.* 重新生成。
  // 批量重建会写磁盘，所以分两步：先在弹窗里列出「将要重建哪些」，逐个确认后才执行。
  const stale = rows.filter((r) => r.formats.length === 0);

  const rebuildAll = async () => {
    if (busy || stale.length === 0) return;
    setBusy("batch:rebuild");
    setActionErr("");
    let ok = 0;
    const failed: string[] = [];
    for (const row of stale) {
      try {
        await api.rebuildReport(row.task.task_id);
        ok += 1;
      } catch (e) {
        failed.push("#" + row.task.task_id.slice(0, 8) + " " + (e instanceof Error ? e.message : String(e)));
      }
    }
    // 只刷一次全量元数据：逐个 reportMeta 会把 6 种格式 × N 任务放大成 N 次请求风暴
    const refreshed = await Promise.all(
      rows.map(async (row): Promise<ReportRow> => {
        try {
          return { task: row.task, formats: (await api.reportMeta(row.task.task_id)).formats };
        } catch {
          return { task: row.task, formats: [] };
        }
      }),
    );
    setRows(refreshed);
    setBusy("");
    setBatchOpen(false);
    if (ok > 0) toast("批量重建完成", ok + " 个任务已重建" + (failed.length ? "，" + failed.length + " 个失败" : ""));
    if (failed.length) setActionErr("以下任务重建失败：" + failed.join("；"));
  };

  return (
    <>
      <PageHead
        eyebrow="REPORTS · 报告中心"
        title={<>报告<mark>中心</mark></>}
        sub={
          online
            ? (rows.length - stale.length) + " 个任务有可下载报告" +
              (stale.length > 0 ? " · " + stale.length + " 个可按结果明细重建" : "") +
              " · 命中项带证据与复现命令 · 引擎生成，本机保存"
            : "引擎离线 —— 无法加载报告"
        }
      >
        <CmdButton onClick={() => setCmdOpen(true)} />
      </PageHead>

      {actionErr ? (
        <div className="banner">
          <Icon n="alert" s={20} />
          <b>操作失败</b>
          <span>{actionErr}</span>
          <button type="button" className="btn btn-sm" onClick={() => setActionErr("")}>
            知道了
          </button>
        </div>
      ) : null}

      <div className="g g-side">
        <div className="stack">
          <Panel title="导出报告" en="EXPORT">
            {rows.length === 0 ? (
              <EmptyState
                icon="reports"
                title="还没有报告"
                text={online ? "完成一次扫描后，任务会出现在这里" : "引擎离线"}
              />
            ) : (
              <>
                <div className="field">
                  <label htmlFor="rep-task">任务</label>
                  <select
                    id="rep-task"
                    className="select"
                    value={current?.task.task_id ?? ""}
                    onChange={(e) => setPickedId(e.target.value)}
                  >
                    {rows.map((r) => (
                      <option key={r.task.task_id} value={r.task.task_id}>
                        #{r.task.task_id.slice(0, 8)} · {shortTarget(r.task.target)} · {modeName(r.task.mode)}
                        {r.formats.length === 0
                          ? r.task.status === "done"
                            ? "（历史报告已失效，可重建）"
                            : "（无报告文件，可重建）"
                          : ""}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="field mt">
                  <span className="lb">格式（可多选）</span>
                  <div className="fmt">
                    {FMT_ALL.map((f) => {
                      const missing = currentFormats.length > 0 && !currentFormats.includes(f);
                      return (
                        <button
                          key={f}
                          type="button"
                          aria-pressed={fmts.has(f)}
                          disabled={missing}
                          title={missing ? "该任务没有 " + f + " 报告文件，可先「重建报告」" : undefined}
                          onClick={() => toggleFmt(f)}
                        >
                          {f}
                        </button>
                      );
                    })}
                  </div>
                </div>
                <div className="inline wrap mt">
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={!canDownload}
                    onClick={() => {
                      if (!current || !canDownload) return;
                      void download(current.task, availablePicked);
                    }}
                  >
                    <Icon n="download" s={16} />
                    {busy === current?.task.task_id ? "保存中…" : "生成并下载"}
                  </button>
                  {current && current.formats.includes("html") ? (
                    <button type="button" className="btn" onClick={() => setPreview(current.task)}>
                      <Icon n="eye" s={16} />
                      预览 HTML
                    </button>
                  ) : null}
                  {current && current.formats.length === 0 ? (
                    <button type="button" className="btn" disabled={busy !== ""} onClick={() => void rebuild(current.task)}>
                      <Icon n="refresh" s={16} />
                      {busy === current.task.task_id + ":rebuild" ? "重建中…" : "重建报告"}
                    </button>
                  ) : null}
                </div>
                <p className="hint mt">
                  报告由引擎在扫描完成时自动生成（默认 json / html / csv）。PDF / DOCX / XLSX 需后端安装 reportlab / python-docx / openpyxl；
                  任务没有报告文件时可用「重建报告」按持久化的结果明细重新生成。
                </p>
                {stale.length > 0 ? (
                  <div className="inline wrap mt">
                    <button type="button" className="btn btn-sm" disabled={busy !== ""} onClick={() => setBatchOpen(true)}>
                      <Icon n="refresh" s={14} />
                      批量重建历史报告（{stale.length}）
                    </button>
                  </div>
                ) : null}
              </>
            )}
          </Panel>

          {current ? (
            <Panel title="报告预览" en="PREVIEW">
              <div className="rep-prev">
                <div className="rp-h">
                  <b>Ruoyi-Scan 安全扫描报告</b>
                  <span className="mono">
                    #{current.task.task_id.slice(0, 8)} · {fmtDateTime(current.task.started_at)}
                  </span>
                </div>
                <dl className="kv cols">
                  <dt>目标</dt>
                  <dd>{current.task.target}</dd>
                  <dt>模式</dt>
                  <dd>{modeName(current.task.mode)}</dd>
                  <dt>指纹</dt>
                  <dd>{fingerprintText(current.task) || "未识别"}</dd>
                  <dt>WAF</dt>
                  <dd>{wafText(current.task.waf) || "—"}</dd>
                  <dt>耗时</dt>
                  <dd>{fmtDur(current.task.duration)}</dd>
                  <dt>判定</dt>
                  <dd>
                    命中 {current.task.confirmed_count || 0} / 安全 {current.task.safe_count || 0} / 待定{" "}
                    {current.task.unknown_count || 0}
                  </dd>
                </dl>
                <div className="rows mt">
                  {loading ? (
                    <p className="muted">正在读取结果明细…</p>
                  ) : findings.length === 0 ? (
                    <EmptyState icon="check" title="没有发现" text="这个任务没有产生结果明细" />
                  ) : (
                    findings.slice(0, 6).map((f, i) => (
                      <div className="res-row" key={f.name + "|" + f.url + "|" + i}>
                        <span className="tx">
                          <b>{f.name || "（未命名）"}</b>
                          <small>{shortTarget(f.url)}</small>
                        </span>
                        <Stamp v={f.status} />
                        <Sev s={sevToUi(f.severity)} />
                      </div>
                    ))
                  )}
                </div>
                {findings.length > 6 ? <p className="hint mt">… 另有 {findings.length - 6} 条，导出后可见</p> : null}
              </div>
            </Panel>
          ) : null}
        </div>

        <div className="stack">
          {currentTaskId ? <RescanPlanPanel taskId={currentTaskId} /> : null}
          {currentTaskId ? <AiReportPanel taskId={currentTaskId} /> : null}
          <Panel title="最近导出" en="HISTORY">
            {exports.length === 0 ? (
              <EmptyState icon="download" title="还没有导出记录" text="选一个任务，点「生成并下载」" />
            ) : (
              exports.map((e, i) => (
                <div className="exp" key={e.id + e.fmt + i}>
                  <div className="exp-main">
                    <b>
                      #{e.id.slice(0, 8)}
                      <FmtTag t={e.fmt.toUpperCase()} />
                    </b>
                    <small>
                      {shortTarget(e.target)} · {e.at} · {e.path}
                    </small>
                  </div>
                  <div className="acts">
                    <button
                      type="button"
                      className="btn btn-sm btn-icon"
                      aria-label={"在文件管理器中定位 " + e.fmt.toUpperCase() + " 报告"}
                      title="在文件管理器中定位"
                      onClick={() => void revealPath(e.path)}
                    >
                      <Icon n="target" s={14} />
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm btn-icon"
                      aria-label={"删除 #" + e.id.slice(0, 8) + " 的 " + e.fmt.toUpperCase() + " 记录"}
                      title="删除这条记录（不删文件）"
                      onClick={() => setExports((prev) => prev.filter((_, idx) => idx !== i))}
                    >
                      <Icon n="trash" s={14} />
                    </button>
                  </div>
                </div>
              ))
            )}
          </Panel>
        </div>
      </div>

      {batchOpen ? (
        <Modal
          title="批量重建历史报告"
          sub={"将写入 " + stale.length + " 个任务的新报告文件（不改动原始结果）"}
          onClose={() => setBatchOpen(false)}
          width={720}
        >
          <p className="hint">
            以下任务没有可用报告文件（旧版本所有任务共用同一个 report.*，或任务在生成报告前被取消 / 中断）。
            重建会用库里持久化的结果明细重新生成 <code>{"{task_id}_report.*"}</code>，每个任务写 3 个文件（html / json / csv）。
          </p>
          <dl className="kv cols">
            {stale.map((r) => (
              <div key={r.task.task_id} style={{ display: "contents" }}>
                <dt>#{r.task.task_id.slice(0, 8)}</dt>
                <dd>
                  {shortTarget(r.task.target)} · {modeName(r.task.mode)} · {r.task.result_count || 0} 条结果
                </dd>
              </div>
            ))}
          </dl>
          <div className="inline wrap mt">
            <button type="button" className="btn btn-primary" disabled={busy !== ""} onClick={() => void rebuildAll()}>
              <Icon n="refresh" s={16} />
              {busy === "batch:rebuild" ? "重建中…" : "确认重建 " + stale.length + " 个任务"}
            </button>
            <button type="button" className="btn" disabled={busy !== ""} onClick={() => setBatchOpen(false)}>
              取消
            </button>
          </div>
        </Modal>
      ) : null}

      {preview ? (
        <Modal
          title="报告预览"
          sub={"#" + preview.task_id + " · " + preview.target}
          onClose={() => setPreview(null)}
          width={1100}
        >
          <iframe
            title="扫描报告预览"
            src={api.reportPreviewUrl(preview.task_id)}
            sandbox="allow-scripts"
            style={{ width: "100%", height: "min(70vh, 720px)", border: 0, background: "#fff", borderRadius: 10 }}
          />
        </Modal>
      ) : null}
    </>
  );
}
