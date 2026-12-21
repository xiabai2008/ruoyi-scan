/**
 * v2.6 WP-I：LiveScan 顶部「AI 增强模式」三态开关（灰=关闭/绿=已开启/琥珀=已开启但降级）。
 * - 未配置时点击只打开轻量引导，不报错、不弹红错；
 * - 已配置时点击 → 持久化意图 → 连通性预检 → 成功绿 / 失败琥珀并自动回退传统流水线；
 * - 降级态点击可查看原因、重试检查或关闭；关闭后再次点击可重新开启（跨重启持久化）。
 */
import { useState } from "react";
import { createPortal } from "react-dom";
import { Icon } from "./icons";
import { Modal } from "./pop";
import { api } from "../services/backend";
import {
  aiReasonLabel,
  aiStateLabel,
  deriveAiModeState,
  publishAiStatus,
  useAiStatus,
} from "../state/aiMode";

const SETUP_CMD = "python main.py --ai-setup --preset ollama --model qwen2.5:7b --non-interactive";

export function AiModeSwitch() {
  const { status, loading, refresh } = useAiStatus();
  const [busy, setBusy] = useState(false);
  const [dialog, setDialog] = useState<null | "guide" | "degraded">(null);
  const [note, setNote] = useState("");

  const state = deriveAiModeState(status);
  const configured = !!status?.configured;
  const killSwitch = !!(status?.hard_disabled || status?.kill_switch);
  const reason = status?.orchestrator?.reason ?? status?.reason ?? "";

  const disable = async () => {
    setBusy(true);
    try {
      const next = await api.aiSetMode({ enabled: false, orchestrator: false });
      publishAiStatus(next);
      setDialog(null);
      setNote("");
    } catch (e) {
      setNote(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const enableFlow = async () => {
    setBusy(true);
    setNote("");
    try {
      const next = await api.aiSetMode({ enabled: true, orchestrator: true });
      publishAiStatus(next);
      const pf = await api.aiPreflight();
      if (pf.status) publishAiStatus(pf.status);
      else await refresh();
      if (!pf.ok) {
        setNote(aiReasonLabel(pf.reason ?? "preflight_failed"));
        setDialog("degraded");
      }
    } catch (e) {
      await refresh();
      setNote(e instanceof Error ? e.message : String(e));
      setDialog(configured && !killSwitch ? "degraded" : "guide");
    } finally {
      setBusy(false);
    }
  };

  const onSwitchClick = async () => {
    if (busy || loading) return;
    setNote("");
    if (state === "on") {
      await disable();
      return;
    }
    if (state === "on_degraded") {
      if (killSwitch) {
        setNote(aiReasonLabel("kill_switch"));
        setDialog("guide");
      } else {
        setDialog("degraded");
      }
      return;
    }
    if (!configured || killSwitch) {
      setDialog("guide");
      if (killSwitch) setNote(aiReasonLabel("kill_switch"));
      return;
    }
    await enableFlow();
  };

  const retryCheck = async () => {
    setBusy(true);
    setNote("");
    try {
      const pf = await api.aiPreflight();
      if (pf.status) publishAiStatus(pf.status);
      else await refresh();
      if (pf.ok) {
        setDialog(null);
      } else {
        setNote(aiReasonLabel(pf.reason ?? "preflight_failed"));
        setDialog("degraded");
      }
    } catch (e) {
      setNote(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const tooltip =
    state === "on"
      ? `AI 增强已开启 · ${status?.model || "—"} · 预算 ${status?.budget_tokens ?? 0} tokens / ${status?.max_calls ?? 0} 次`
      : state === "on_degraded"
        ? `已开启但降级：${aiReasonLabel(reason)}（扫描自动走传统流水线）`
        : "AI 增强（可选）未启用；零配置不影响扫描与报告";

  return (
    <>
      <button
        type="button"
        className="ai-switch"
        data-ai-state={state}
        data-testid="ai-mode-switch"
        aria-label="AI 增强模式开关"
        aria-pressed={state !== "off"}
        title={tooltip}
        disabled={busy || loading}
        onClick={() => void onSwitchClick()}
      >
        <span className="ai-dot" aria-hidden="true" />
        <span>{aiStateLabel(state)}</span>
      </button>

      {dialog === "guide"
        ? createPortal(
            <Modal
              title="AI 辅助（可选）"
              sub="未启用（可选）· 不影响核心扫描与报告"
              onClose={() => setDialog(null)}
              width={560}
              footer={
                <>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      void refresh();
                    }}
                    disabled={busy || loading}
                  >
                    <Icon n="refresh" s={14} />
                    重新读取状态
                  </button>
                  <button type="button" className="btn btn-sm btn-primary" onClick={() => setDialog(null)}>
                    知道了
                  </button>
                </>
              }
            >
              <p className="note">
                AI 增强是可选插头：未配置时不发起任何 AI 请求、不打印警告，扫描/报告与既有流程完全一致。
              </p>
              {note ? (
                <p className="note" data-testid="ai-guide-note">
                  {note}
                </p>
              ) : null}
              <dl className="kv mt">
                <dt>当前状态</dt>
                <dd>{aiStateLabel(state)}</dd>
                <dt>模型端点</dt>
                <dd>{configured ? `${status?.provider} · ${status?.model}` : "未配置（可选）"}</dd>
                <dt>Key</dt>
                <dd>{status?.key_configured ? "已配置" : "未配置"}</dd>
                <dt>强制关闭</dt>
                <dd>{killSwitch ? "是（kill switch）" : "否"}</dd>
              </dl>
              <p className="hint mt">需要启用时，在终端执行以下命令完成配置后回到这里点击开关：</p>
              <pre className="code mt">{SETUP_CMD}</pre>
              <p className="hint mt">
                支持预设：ollama / lmstudio / vllm / openai-compatible；Key 由环境变量或 ~/.ruoyi-scan/ai.key（0600）保管，不写入浏览器存储。
              </p>
            </Modal>,
            document.body,
          )
        : null}

      {dialog === "degraded"
        ? createPortal(
            <Modal
              title="AI 增强 · 已降级"
              sub="已开启但当前降级；扫描自动走传统流水线"
              onClose={() => setDialog(null)}
              width={540}
              footer={
                <>
                  <button type="button" className="btn btn-sm" onClick={() => setDialog(null)} disabled={busy}>
                    关闭
                  </button>
                  <button type="button" className="btn btn-sm" onClick={() => void disable()} disabled={busy}>
                    关闭 AI 增强
                  </button>
                  <button type="button" className="btn btn-sm btn-primary" onClick={() => void retryCheck()} disabled={busy}>
                    <Icon n="refresh" s={14} />
                    {busy ? "检查中…" : "重试检查"}
                  </button>
                </>
              }
            >
              <p className="note">原因：{aiReasonLabel(reason || note)}</p>
              <p className="note mt">降级期间不调用 LLM，核心判定与报告契约不受影响；修复配置或端点后可重试检查恢复绿色。</p>
              <dl className="kv mt">
                <dt>生效模式</dt>
                <dd>传统流水线（pipeline）</dd>
                <dt>模型</dt>
                <dd>{status?.model || "—"}</dd>
                <dt>端点</dt>
                <dd>{status?.base_url || "—"}</dd>
                <dt>最近检查</dt>
                <dd>{status?.orchestrator?.last_check ? new Date(status.orchestrator.last_check * 1000).toLocaleString() : "—"}</dd>
              </dl>
            </Modal>,
            document.body,
          )
        : null}
    </>
  );
}
