/**
 * v2.6 WP-B：结果详情抽屉里的 UNKNOWN「AI 辅助解释」侧车面板。
 * - AI 未启用/未配置时不渲染；
 * - 只展示分组分流理由/置信度/建议动作，明确「仅供参考，不改变判定」；
 * - 不替代既有「带条件重扫」入口。
 */
import { useEffect, useMemo, useState } from "react";
import { Icon } from "./icons";
import { api, type AiEnvelope, type ScanResultItem } from "../services/backend";
import { aiReasonLabel, useAiStatus } from "../state/aiMode";

function findGroup(env: AiEnvelope | null, plugin: string, reason: string): Record<string, unknown> | null {
  if (!env) return null;
  const triage = env.sections.find((s) => s && s.type === "triage");
  const groups = (triage?.groups ?? []) as Array<Record<string, unknown>>;
  const exact = groups.find((g) => String(g.plugin ?? "") === plugin && String(g.unknown_reason ?? "") === reason);
  if (exact) return exact;
  return groups.find((g) => String(g.plugin ?? "") === plugin) ?? null;
}

export function AiTriagePanel({ taskId, item }: { taskId: string; item: ScanResultItem }) {
  const { status } = useAiStatus();
  const [env, setEnv] = useState<AiEnvelope | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  const enabled =
    !!status && !!status.enabled && !!status.configured && !status.hard_disabled && !status.kill_switch;
  const plugin = item.name || "";
  const reason = (item as unknown as { unknown_reason?: string }).unknown_reason || "";
  const group = useMemo(() => findGroup(env, plugin, reason), [env, plugin, reason]);

  useEffect(() => {
    setEnv(null);
    setErr("");
    if (!enabled || !taskId) return;
    let alive = true;
    api
      .aiGetAnalysis(taskId, "triage")
      .then((e) => {
        if (alive && e.status !== "disabled" && (e.sections?.length ?? 0) > 0) setEnv(e);
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [enabled, taskId, plugin, reason]);

  if (!enabled) return null;

  const explain = async () => {
    if (!taskId || busy) return;
    setBusy(true);
    setErr("");
    try {
      const e = await api.aiAnalyze(taskId, { feature: "triage" });
      setEnv(e);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const action = (group?.suggested_action ?? {}) as Record<string, unknown>;
  const refs = Array.isArray(group?.evidence_refs) ? (group?.evidence_refs as unknown[]).map(String) : [];

  return (
    <div className="ai-panel" data-testid="ai-triage-panel">
      <div className="ai-panel-head">
        <b>AI 辅助解释（可选）</b>
        <span className="muted">仅供参考，不改变三态判定</span>
      </div>
      {err ? (
        <p className="note" data-testid="ai-triage-error">
          {err}
        </p>
      ) : null}
      {group ? (
        <div data-testid="ai-triage-result">
          <div className="ai-line">
            <span className="ai-tag">{String(group.label ?? "")}</span>
            {group.sub_label ? <span className="mono"> {String(group.sub_label)}</span> : null}
            {typeof group.confidence === "number" ? (
              <span className="muted"> · 置信度 {group.confidence.toFixed(2)}</span>
            ) : null}
            <span className="muted"> · 来源 {String(group.source ?? "rule")}</span>
          </div>
          {group.rationale ? (
            <p className="note" data-testid="ai-triage-rationale">
              {String(group.rationale)}
            </p>
          ) : null}
          {action.action ? (
            <p className="hint">
              建议：{String(action.action)}
              {action.flag ? <code className="mono"> {String(action.flag)}</code> : null}
            </p>
          ) : null}
          {refs.length > 0 ? <p className="hint">证据引用：{refs.join(", ")}</p> : null}
        </div>
      ) : (
        <p className="note">尚未生成该任务的分流侧车；可点击下方按钮让 AI 解释当前待定项。</p>
      )}
      {env && env.status !== "ready" ? (
        <p className="hint">分流状态：{aiReasonLabel(env.reason ?? env.status)}（已回退规则/模板）</p>
      ) : null}
      <div className="inline wrap mt">
        <button
          type="button"
          className="btn btn-sm"
          data-testid="ai-triage-explain"
          disabled={busy || !taskId}
          onClick={() => void explain()}
        >
          <Icon n="question" s={13} />
          {busy ? "生成中…" : group ? "刷新 AI 分流" : "AI 辅助解释"}
        </button>
      </div>
      <p className="hint mt">{env?.disclaimer || "AI 辅助分流，不构成三态判定；最终结论以三态引擎与人工复核为准。"}</p>
    </div>
  );
}
