/**
 * 枚依助手页：AI 未启用/未配置时显示「未启用（可选）」态（零配置等价、不发请求）；
 * 已启用时进入自然语言对话，发起扫描必须经过白名单 + 授权提醒 + 用户确认。
 */
import { useCallback, useEffect, useState } from "react";
import { AgentChat } from "../components/AgentChat";
import { Icon } from "../components/icons";
import { EmptyState, PageHead, Panel } from "../components/pop";
import { STICKERS } from "../assets/stickers";
import { api, type AgentStatus } from "../services/backend";
import { useApp } from "../state/AppCtx";

const SETUP_HINT = "python main.py --ai-setup";

export function Assistant() {
  const { online } = useApp();
  const [status, setStatus] = useState<AgentStatus | null>(null);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState("");
  const [reloadKey, setReloadKey] = useState(0);

  const load = useCallback(async (alive: () => boolean) => {
    setLoading(true);
    setErr("");
    try {
      const st = await api.agentStatus();
      if (alive()) setStatus(st);
    } catch (e) {
      if (alive()) {
        setStatus(null);
        setErr(e instanceof Error ? e.message : String(e));
      }
    } finally {
      if (alive()) setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!online) {
      setStatus(null);
      setLoading(false);
      return;
    }
    let active = true;
    void load(() => active);
    return () => {
      active = false;
    };
  }, [online, load, reloadKey]);

  const handleTurnComplete = useCallback(() => {
    setReloadKey((n) => n + 1);
  }, []);
  const available = !!status?.available;
  const runtimeErr = available && status?.runtime_degraded ? status.last_runtime_error || "ai_error" : "";
  const stateLabel = !online
    ? "引擎离线"
    : loading && !status
      ? "读取状态中"
      : runtimeErr
        ? runtimeErr === "auth_error"
          ? "Key 鉴权失败"
          : "调用异常"
        : available
          ? "可用"
          : "未启用（可选）";
  const stateCode = !online
    ? "offline"
    : loading && !status
      ? "loading"
      : runtimeErr
        ? "degraded"
        : available
          ? "ready"
          : status?.state || "disabled";
  const gate = status?.scan_gate;
  const targets = gate?.allow_targets || [];

  return (
    <div className="assistant-page" data-testid="assistant-view">
      <PageHead
        eyebrow="AGENT · BUILT-IN"
        title={
          <>
            枚依<mark>助手</mark>
          </>
        }
        sub="用自然语言操作扫描器：查现状、看结果、出计划、解释与修复；发起扫描需命中白名单并经你本人确认。"
      >
        <span className="agent-state-pill" data-state={stateCode} data-testid="agent-state-pill" title={status?.hint || undefined}>
          <i aria-hidden="true" />
          {stateLabel}
        </span>
        <button
          type="button"
          className="btn btn-sm"
          disabled={!online || loading}
          onClick={() => setReloadKey((n) => n + 1)}
        >
          <Icon n="refresh" s={14} />
          刷新状态
        </button>
      </PageHead>

      <div className="assistant-grid">
        <div className="assistant-main">
          <Panel
            title="枚依助手"
            en="AGENT CHAT"
            right={
              available ? (
                <span className="muted">
                  模型 {status?.model || "—"} · 工具 {status?.tools?.length ?? 0} 个
                </span>
              ) : undefined
            }
          >
            {!online ? (
              <EmptyState
                icon="info"
                title="引擎离线"
                text="无法连接后端读取枚依助手状态；启动引擎后这里会显示「未启用（可选）」或可用对话。"
              />
            ) : loading && !status ? (
              <p className="note">正在读取枚依助手状态…</p>
            ) : err ? (
              <div data-testid="agent-status-error">
                <p className="note">无法读取枚依助手状态：{err}</p>
                <button type="button" className="btn btn-sm mt" onClick={() => setReloadKey((n) => n + 1)}>
                  <Icon n="refresh" s={14} />
                  重试
                </button>
              </div>
            ) : status && status.available ? (
              <AgentChat status={status} onTurnComplete={handleTurnComplete} />
            ) : (
              <div className="agent-disabled" data-testid="agent-disabled-state">
                <div className="agent-disabled-h">
                  <img src={STICKERS.idle} alt="枚依" draggable={false} />
                  <div>
                    <h3>未启用（可选）</h3>
                    <p className="note">
                      {status?.hint || "AI 未启用或未配置：不加载 AI 模块、不发任何请求、不产生 AI 输出，扫描器行为与零配置一致。"}
                    </p>
                  </div>
                </div>
                <pre className="code mt">{SETUP_HINT}</pre>
                <p className="hint mt">
                  运行 <code>--ai-setup</code> 并在配置中启用 AI 后重启引擎，即可用自然语言查任务、看结果、出计划、解释与修复；
                  发起扫描默认关闭，还需以 <code>--agent-allow-scan</code> 与 <code>--agent-allow-target</code> 显式开启白名单。
                </p>
              </div>
            )}
          </Panel>
        </div>

        <aside className="assistant-side">
          <section className="agent-persona" aria-label="枚依助手形象">
            <img src={STICKERS.idle} alt="枚依" draggable={false} />
            <div>
              <b>枚依</b>
              <span>内置 Agent · 与 MCP 共用同一层进程内工具</span>
            </div>
          </section>
          <Panel title="运行状态" en="STATUS">
            <dl className="kv">
              <dt>状态</dt>
              <dd data-testid="agent-state-text">{stateLabel}</dd>
              <dt>模型</dt>
              <dd>{status?.model || "—"}</dd>
              <dt>提供方</dt>
              <dd>{status?.provider || "—"}</dd>
              <dt>发起扫描</dt>
              <dd>
                {gate?.allow_scan ? (
                  <span className="agent-gate-on">已开启（白名单 {targets.length} 个目标）</span>
                ) : (
                  <span>关闭（默认关闭）</span>
                )}
              </dd>
              <dt>工具层</dt>
              <dd>{status ? status.tools.length + " 个（与 MCP 共用）" : "—"}</dd>
            </dl>
            {runtimeErr ? (
              <p className="hint mt" data-testid="agent-runtime-degraded-note">
                {status?.hint}
              </p>
            ) : null}
            {targets.length > 0 ? (
              <div className="agent-targets mt" data-testid="agent-targets">
                <b className="sub-h">目标白名单</b>
                {targets.map((t) => (
                  <code key={t} className="agent-target">
                    {t}
                  </code>
                ))}
              </div>
            ) : null}
            <p className="hint mt">
              判定权在引擎，AI 只做解释和建议；UNKNOWN 不得说成安全；结论以工具返回的证据引用为准。
              不提供插件管理、定时任务、AI 模式切换、任意文件或 shell、凭据入口；取消扫描需另开
              --agent-allow-cancel（默认关闭，且只作用于白名单内目标）。
            </p>
          </Panel>
        </aside>
      </div>
    </div>
  );
}
