/**
 * 授权提醒条：文案逐字使用定稿版；只有用户点确认按钮才会触发 onConfirm（Agent 不自答）。
 */
import { Icon } from "./icons";
import { AUTHORIZATION_NOTICE } from "../data/agentNotice";

export function AgentAuthorizationNotice({
  notice,
  target,
  mode,
  busy,
  onConfirm,
}: {
  notice?: string;
  target?: string;
  mode?: string;
  busy?: boolean;
  onConfirm?: () => void;
}) {
  const text = (notice || "").trim() || AUTHORIZATION_NOTICE;
  return (
    <div className="agent-notice" role="alert" data-testid="agent-auth-notice">
      <div className="agent-notice-h">
        <Icon n="alert" s={18} />
        <b>授权提醒</b>
      </div>
      <p className="agent-notice-text">{text}</p>
      {target ? (
        <p className="agent-notice-target">
          待确认目标：<code>{target}</code>
          {mode ? <span> · 模式 <code>{mode}</code></span> : null}
        </p>
      ) : null}
      {onConfirm ? (
        <button
          type="button"
          className="btn btn-sm btn-primary"
          data-testid="agent-confirm-btn"
          disabled={!!busy}
          onClick={onConfirm}
        >
          <Icon n="check" s={14} />
          {busy ? "提交中…" : "我确认已获授权，继续扫描"}
        </button>
      ) : null}
    </div>
  );
}
