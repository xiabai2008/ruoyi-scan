/**
 * v2.8：复扫计划面板（Reports 页 / 任务详情）。
 * - 计划顺序与插件集合由引擎的确定性规划器决定，AI 只补说明文字（标注「仅供参考」）；
 * - AI 未启用/未配置/失败时照常展示确定性计划（不空面板、不报错）；
 * - 通过 API 读取/生成，不直接读侧车文件。
 */
import { useCallback, useEffect, useState } from "react";
import { Icon } from "./icons";
import { Panel } from "./pop";
import { api, type RescanPlanResult, type RescanStep } from "../services/backend";
import { aiReasonLabel } from "../state/aiMode";

function stepGain(step: RescanStep): string {
  const n = Number(step.expected_gain ?? 0);
  return n > 0 ? `预期收益 ${n} 个插件` : "预期收益 0";
}

export function RescanPlanPanel({ taskId }: { taskId: string }) {
  const [result, setResult] = useState<RescanPlanResult | null>(null);
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");
  const [loaded, setLoaded] = useState(false);

  const load = useCallback(async () => {
    if (!taskId) return;
    try {
      const r = await api.getRescanPlan(taskId);
      setResult(r);
    } catch {
      // 尚未生成过计划：静默（面板提示可生成）
      setResult(null);
    } finally {
      setLoaded(true);
    }
  }, [taskId]);

  useEffect(() => {
    setResult(null);
    setErr("");
    setLoaded(false);
    void load();
  }, [load]);

  const generate = async (withAi: boolean) => {
    if (!taskId || busy) return;
    setBusy(withAi ? "ai" : "rule");
    setErr("");
    try {
      const r = await api.planRescan({ task_id: taskId, with_ai: withAi });
      setResult(r);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy("");
    }
  };

  const plan = result?.plan ?? null;
  const ai = result?.ai ?? null;
  const steps = plan?.steps ?? [];
  const aiActive = !!ai?.enabled && ai.status === "ready";

  return (
    <div data-testid="rescan-plan-panel">
      <Panel
        title="复扫计划"
        en="RESCAN PLAN"
        right={
          result ? (
            <span className="ai-state-pill" data-ai-state={aiActive ? "on" : "on_degraded"}>
              <i aria-hidden="true" />
              {aiActive ? "含 AI 说明" : "确定性规则"}
            </span>
          ) : undefined
        }
      >
        <p className="note">
          步骤顺序与插件集合由引擎的确定性规则决定（按预期收益排序）；AI 仅补充说明文字，
          仅供参考，不改变计划与判定。计划仅为建议，不会自动执行。
        </p>
        {err ? (
          <p className="note mt" data-testid="rescan-plan-error">
            {err}
          </p>
        ) : null}
        <div className="inline wrap mt">
          <button
            type="button"
            className="btn btn-sm btn-primary"
            data-testid="rescan-plan-generate"
            disabled={!!busy || !taskId}
            onClick={() => void generate(false)}
          >
            <Icon n="refresh" s={14} />
            {busy === "rule" ? "生成中…" : "生成复扫计划"}
          </button>
          <button
            type="button"
            className="btn btn-sm"
            data-testid="rescan-plan-generate-ai"
            disabled={!!busy || !taskId}
            onClick={() => void generate(true)}
          >
            <Icon n="bolt" s={14} />
            {busy === "ai" ? "生成中…" : "生成（含 AI 说明）"}
          </button>
          {result ? (
            <button
              type="button"
              className="btn btn-sm"
              data-testid="rescan-plan-reload"
              disabled={!!busy || !taskId}
              onClick={() => void load()}
            >
              <Icon n="refresh" s={14} />
              重新读取
            </button>
          ) : null}
        </div>

        {plan && steps.length > 0 ? (
          <div className="mt" data-testid="rescan-plan-steps">
            <b className="ai-sub">复扫步骤（按预期收益排序）</b>
            {steps.map((s) => (
              <div className="ai-line" key={s.step_id} data-testid={`rescan-step-${s.step_id}`}>
                <span className="ai-tag">P{s.priority}</span>{" "}
                <b>{s.action || s.step_id}</b>
                <span className="muted"> · {stepGain(s)}</span>
                {s.cost_label ? <span className="muted"> · 补齐成本 {s.cost_label}</span> : null}
                {s.risk_level ? <span className="muted"> · 风险 {s.risk_level}</span> : null}
                {s.plugins?.length ? (
                  <div className="muted">涉及插件：{s.plugins.join("、")}</div>
                ) : null}
                {(s.preconditions ?? []).map((p, i) => (
                  <div className="hint" key={`${s.step_id}-pc-${i}`} data-testid={`rescan-precondition-${s.step_id}`}>
                    前置条件：{p.description}
                    {p.flag ? <code className="mono"> {p.flag}</code> : null}
                    {p.requires_user_authorization ? <span className="muted"> · 需你提供授权凭据</span> : null}
                  </div>
                ))}
                {s.command_hint ? (
                  <div className="hint mono">命令：{s.command_hint}</div>
                ) : null}
                {s.ai_explanation ? (
                  <div className="hint" data-testid={`rescan-ai-note-${s.step_id}`}>
                    AI 说明（仅供参考）：{s.ai_explanation}
                  </div>
                ) : null}
              </div>
            ))}
          </div>
        ) : null}

        {plan && steps.length === 0 ? (
          <p className="hint mt" data-testid="rescan-plan-empty">
            没有可自动复扫的待定项（人工复核与不适用项不进入自动步骤）。
          </p>
        ) : null}

        {ai?.ai_summary ? (
          <p className="hint mt" data-testid="rescan-ai-summary">
            AI 概览（仅供参考）：{ai.ai_summary}
          </p>
        ) : null}

        {ai && !aiActive ? (
          <p className="hint mt" data-testid="rescan-plan-ai-state">
            AI 说明不可用（{aiReasonLabel(ai.reason || ai.status)}）；已使用确定性规则计划。
          </p>
        ) : null}

        {plan ? (
          <p className="hint mt">{plan.disclaimer || "计划仅为建议，不会自动执行；凭据与授权由用户提供。"}</p>
        ) : loaded ? (
          <p className="hint mt">该任务尚未生成复扫计划，可点击上方按钮生成。</p>
        ) : (
          <p className="hint mt">正在读取复扫计划…</p>
        )}
      </Panel>
    </div>
  );
}
