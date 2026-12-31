/**
 * v2.6 WP-I：Settings →「AI 辅助（可选）」卡片。
 * 与 LiveScan 顶部开关共用同一后端状态源（/api/ai/status），未配置时保持低显著度灰态。
 */
import { useState, type ReactNode } from "react";
import { Icon } from "./icons";
import { AiProviderSetup } from "./AiProviderSetup";
import { Panel } from "./pop";
import { api } from "../services/backend";
import {
  aiModeName,
  aiReasonLabel,
  deriveAiModeState,
  publishAiStatus,
  useAiStatus,
} from "../state/aiMode";

const SETUP_CMD = "python main.py --ai-setup --preset ollama --model qwen2.5:7b --non-interactive";

export function AiSettingsCard() {
  const { status, loading, refresh } = useAiStatus();
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");

  const state = deriveAiModeState(status);
  const configured = !!status?.configured;
  const killSwitch = !!(status?.hard_disabled || status?.kill_switch);
  const reason = status?.orchestrator?.reason ?? status?.reason ?? "";

  const enable = async () => {
    if (!configured || killSwitch) return;
    setBusy(true);
    setMsg("");
    try {
      const next = await api.aiSetMode({ enabled: true, orchestrator: true });
      publishAiStatus(next);
      const pf = await api.aiPreflight();
      if (pf.status) publishAiStatus(pf.status);
      else await refresh();
      setMsg(pf.ok ? "连通性检查通过，AI 增强已开启" : `已开启但降级：${aiReasonLabel(pf.reason ?? "")}`);
    } catch (e) {
      setMsg(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const disable = async () => {
    setBusy(true);
    setMsg("");
    try {
      const next = await api.aiSetMode({ enabled: false, orchestrator: false });
      publishAiStatus(next);
      setMsg("AI 增强已关闭（意图已持久化）");
    } catch (e) {
      setMsg(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const retry = async () => {
    setBusy(true);
    setMsg("");
    try {
      const pf = await api.aiPreflight();
      if (pf.status) publishAiStatus(pf.status);
      else await refresh();
      setMsg(pf.ok ? "重试检查通过，已恢复开启" : `仍降级：${aiReasonLabel(pf.reason ?? "")}`);
    } catch (e) {
      setMsg(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div data-testid="ai-settings-card">
      <Panel
        title="AI 辅助（可选）"
        en="AI (OPTIONAL)"
        right={
          <span className="ai-state-pill" data-ai-state={state}>
            <i aria-hidden="true" />
            {aiModeName(state)}
          </span>
        }
      >
        {!configured ? (
          <p className="note">
            AI 辅助为可选增强：未配置时不发起任何 AI 请求、不显示警告，扫描与 7 格式报告保持传统流水线。
            在下面选择供应商、填入 API Key，点「一键开启枚依助手」即可；也可以用命令行 --ai-setup 完成配置。
          </p>
        ) : (
          <Kv
            rows={[
              ["状态", aiModeName(state)],
              ["模型档位", status?.profile || "—"],
              ["模型", status?.model || "—"],
              ["端点", status?.base_url || "—"],
              ["数据级别", status?.data_level || "—"],
              ["Key", status?.key_configured ? "已配置" : "未配置"],
              ["预算", `${status?.budget_tokens ?? 0} tokens / ${status?.max_calls ?? 0} 次`],
              ["强制关闭", killSwitch ? "是（kill switch）" : "否"],
            ]}
          />
        )}
        <AiProviderSetup />
        {!configured ? (
          <details className="mt">
            <summary className="hint">命令行等价操作（可选）</summary>
            <pre className="code mt">{SETUP_CMD}</pre>
          </details>
        ) : null}
        {state === "on_degraded" ? (
          <p className="note mt">降级原因：{aiReasonLabel(reason)}；当前扫描自动回退传统流水线，核心产物不受影响。</p>
        ) : null}
        {killSwitch ? <p className="note mt">{aiReasonLabel("kill_switch")}</p> : null}
        {msg ? (
          <p className="note mt" data-testid="ai-settings-msg">
            {msg}
          </p>
        ) : null}
        <div className="inline wrap mt">
          <button type="button" className="btn btn-sm" onClick={() => void refresh()} disabled={loading || busy}>
            <Icon n="refresh" s={14} />
            重新读取状态
          </button>
          {configured && !killSwitch ? (
            state === "off" ? (
              <button type="button" className="btn btn-sm btn-primary" onClick={() => void enable()} disabled={busy}>
                <Icon n="bolt" s={14} />
                {busy ? "检查中…" : "测试连接并开启"}
              </button>
            ) : state === "on_degraded" ? (
              <>
                <button type="button" className="btn btn-sm btn-primary" onClick={() => void retry()} disabled={busy}>
                  <Icon n="refresh" s={14} />
                  {busy ? "检查中…" : "重试检查"}
                </button>
                <button type="button" className="btn btn-sm" onClick={() => void disable()} disabled={busy}>
                  关闭 AI 增强
                </button>
              </>
            ) : (
              <button type="button" className="btn btn-sm" onClick={() => void disable()} disabled={busy}>
                关闭 AI 增强
              </button>
            )
          ) : null}
        </div>
        <p className="hint mt">
          Key 只由环境变量（RUOYI_AI_API_KEY）或本机密钥文件（~/.ruoyi-scan/ai.key，0600）保管，不经过 HTTP 请求体、不写入 localStorage。
          配置也可在命令行运行 <code>--ai-setup</code> / <code>--ai-status</code> / <code>--ai-doctor</code>。
        </p>
      </Panel>
    </div>
  );
}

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
