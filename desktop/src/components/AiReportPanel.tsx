/**
 * v2.6 WP-C：Reports 页「AI 分析（可选）」面板。
 * - AI 未启用/未配置时整块隐藏（不占主路径、不打扰）；
 * - 显式点击才调用模型，结果写入独立侧车，不修改基础报告与三态判定；
 * - 「导出增强版」生成独立 HTML 文件，不覆盖基础报告。
 */
import { useEffect, useState } from "react";
import { Icon } from "./icons";
import { Panel } from "./pop";
import { api, type AiEnvelope, type AiEnvelopeSection } from "../services/backend";
import { saveTextFile } from "../services/export";
import { aiReasonLabel, useAiStatus } from "../state/aiMode";
import { toast } from "../state/toast";

function findSection(env: AiEnvelope | null, type: string): AiEnvelopeSection | null {
  if (!env) return null;
  return env.sections.find((s) => s && s.type === type) ?? null;
}

export function AiReportPanel({ taskId }: { taskId: string }) {
  const { status } = useAiStatus();
  const [env, setEnv] = useState<AiEnvelope | null>(null);
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");
  const [exportMsg, setExportMsg] = useState("");

  const enabled =
    !!status && !!status.enabled && !!status.configured && !status.hard_disabled && !status.kill_switch;

  useEffect(() => {
    setEnv(null);
    setErr("");
    setExportMsg("");
    if (!enabled || !taskId) return;
    let alive = true;
    api
      .aiGetAnalysis(taskId, "report")
      .then((e) => {
        if (!alive) return;
        if (e.status !== "disabled" && (e.sections?.length ?? 0) > 0) setEnv(e);
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [enabled, taskId]);

  if (!enabled) return null;

  const generate = async (force: boolean) => {
    if (!taskId || busy) return;
    setBusy(force ? "force" : "gen");
    setErr("");
    try {
      const e = await api.aiAnalyze(taskId, { feature: "report", lang: "zh", force });
      setEnv(e);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy("");
    }
  };

  const exportEnhanced = async () => {
    if (!taskId || busy) return;
    setBusy("export");
    setErr("");
    try {
      const r = await api.aiExport(taskId);
      const path = await saveTextFile(r.filename, r.html, "text/html");
      setExportMsg(path ? `已导出增强版：${path}` : "已取消保存");
      toast("AI 增强版报告已生成", r.filename);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy("");
    }
  };

  const narrative = findSection(env, "narrative");
  const facts = findSection(env, "report_facts");
  const findings = (facts?.key_findings ?? []) as Array<Record<string, unknown>>;
  const plan = (facts?.remediation_plan ?? []) as Array<Record<string, unknown>>;
  const generated = (facts?.generated_from ?? {}) as Record<string, unknown>;
  const isFallback = env && env.status !== "ready";

  return (
    <div data-testid="ai-report-panel">
      <Panel
        title="AI 分析（可选）"
        en="AI ANALYSIS"
        right={
          env ? (
            <span className="ai-state-pill" data-ai-state={env.status === "ready" ? "on" : "on_degraded"}>
              <i aria-hidden="true" />
              {env.status === "ready" ? "已生成" : aiReasonLabel(env.reason ?? env.status)}
            </span>
          ) : undefined
        }
      >
        <p className="note">
          AI 生成，仅供参考；不改变三态判定与基础报告。分析结果写入独立侧车，只有你主动点击才会调用模型。
        </p>
        {err ? (
          <p className="note mt" data-testid="ai-report-error">
            {err}
          </p>
        ) : null}
        {isFallback ? (
          <p className="note mt" data-testid="ai-report-fallback">
            本次未产出可用 AI 内容，已回退模板/规则模式（原因：{aiReasonLabel(env?.reason)}）。
          </p>
        ) : null}
        <div className="inline wrap mt">
          <button
            type="button"
            className="btn btn-sm btn-primary"
            data-testid="ai-report-generate"
            disabled={busy !== "" || !taskId}
            onClick={() => void generate(false)}
          >
            <Icon n="bolt" s={14} />
            {busy === "gen" ? "生成中…" : env ? "重新查看缓存" : "生成 AI 解读"}
          </button>
          {env ? (
            <button
              type="button"
              className="btn btn-sm"
              data-testid="ai-report-force"
              disabled={busy !== ""}
              onClick={() => void generate(true)}
            >
              <Icon n="refresh" s={14} />
              {busy === "force" ? "重新分析中…" : "强制重新分析"}
            </button>
          ) : null}
          {env ? (
            <button
              type="button"
              className="btn btn-sm"
              data-testid="ai-report-export"
              disabled={busy !== ""}
              onClick={() => void exportEnhanced()}
            >
              <Icon n="download" s={14} />
              {busy === "export" ? "导出中…" : "导出增强版"}
            </button>
          ) : null}
        </div>
        {exportMsg ? (
          <p className="hint mt" data-testid="ai-report-export-msg">
            {exportMsg}
          </p>
        ) : null}
        {env && narrative?.markdown ? (
          <>
            <pre className="code ai-md mt" data-testid="ai-report-narrative">
              {String(narrative.markdown)}
            </pre>
            {findings.length > 0 ? (
              <div className="mt" data-testid="ai-report-findings">
                <b className="ai-sub">关键发现</b>
                {findings.map((f, i) => (
                  <div className="ai-line" key={String(f.ref_id ?? i) + i}>
                    <span className="mono">[{String(f.ref_id ?? "")}]</span>{" "}
                    <b>{String(f.summary ?? "")}</b>
                    {f.impact ? <span className="muted"> — {String(f.impact)}</span> : null}
                  </div>
                ))}
              </div>
            ) : null}
            {plan.length > 0 ? (
              <div className="mt" data-testid="ai-report-plan">
                <b className="ai-sub">修复优先级</b>
                {plan.map((p, i) => (
                  <div className="ai-line" key={i}>
                    <span className="mono">P{String(p.priority ?? i + 1)}</span> {String(p.action ?? "")}
                    {Array.isArray(p.ref_ids) && p.ref_ids.length ? (
                      <span className="muted">（{p.ref_ids.join(", ")}）</span>
                    ) : null}
                  </div>
                ))}
              </div>
            ) : null}
            {facts?.compliance_gap ? (
              <p className="hint mt">合规缺口：{String(facts.compliance_gap)}</p>
            ) : null}
            {facts?.limitations ? <p className="hint mt">局限与未覆盖范围：{String(facts.limitations)}</p> : null}
            <p className="hint mt">
              model={env.model || "—"} · prompt={env.prompt_version || "—"} · data_level={env.data_level} ·
              fact_pack={String(generated.fact_pack_hash ?? "").slice(0, 12) || "—"}
            </p>
          </>
        ) : (
          <p className="hint mt">选择任务后可生成 AI 解读；导出增强版会生成独立文件，不覆盖基础报告。</p>
        )}
      </Panel>
    </div>
  );
}
