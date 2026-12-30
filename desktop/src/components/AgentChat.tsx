/**
 * 枚依助手对话区：自然语言 → 后端 /api/agent/chat（只读工具 + 授权确认发起扫描）。
 * - 授权提醒条必须由用户点确认按钮才提交 confirm_token；Agent 不会自答确认；
 * - 工具调用与证据引用直接展示后端结构化字段，不额外编造结论。
 */
import { useEffect, useRef, useState } from "react";
import { AgentAuthorizationNotice } from "./AgentAuthorizationNotice";
import { AgentComposer } from "./AgentComposer";
import { AgentToolCall } from "./AgentToolCall";
import { Icon } from "./icons";
import { stripNoticePrefix } from "../data/agentNotice";
import {
  ApiError,
  api,
  type AgentChatResponse,
  type AgentConfirmation,
  type AgentEvidenceRef,
  type AgentStatus,
  type AgentToolCallRecord,
} from "../services/backend";

export interface AgentUiMessage {
  id: string;
  role: "user" | "assistant";
  text: string;
  notice?: string;
  requiresConfirmation?: AgentConfirmation | null;
  toolCalls?: AgentToolCallRecord[];
  evidenceRefs?: AgentEvidenceRef[];
  degraded?: boolean;
  error?: string;
  terminal?: string;
}

let seq = 0;
const nextId = () => "agent-msg-" + ++seq;

const SUGGESTIONS = [
  "现在有哪些扫描任务？",
  "看一下任务结果里的 UNKNOWN 项",
  "给任务出一个复扫计划",
  "解释一下结论和修复建议",
];

function refLabel(ref: AgentEvidenceRef): string {
  const extras: string[] = [];
  if (ref.task_id) extras.push(ref.task_id);
  if (Array.isArray(ref.items) && ref.items.length) extras.push(ref.items.length + " 条结果");
  if (Array.isArray(ref.steps) && ref.steps.length) extras.push(ref.steps.length + " 步");
  if (Array.isArray(ref.tasks) && ref.tasks.length) extras.push(ref.tasks.length + " 个任务");
  if (ref.status && typeof ref.status === "string") extras.push(ref.status);
  return extras.length ? ref.tool + " · " + extras.join(" · ") : ref.tool;
}

function toUiMessage(res: AgentChatResponse): AgentUiMessage {
  return {
    id: nextId(),
    role: "assistant",
    text: res.reply || "",
    notice: res.authorization_notice || undefined,
    requiresConfirmation: res.requires_confirmation || null,
    toolCalls: res.tool_calls || [],
    evidenceRefs: res.evidence_refs || [],
    degraded: !!res.degraded,
    error: res.error || undefined,
    terminal: res.terminal || undefined,
  };
}

export function AgentChat({ status }: { status: AgentStatus }) {
  const [messages, setMessages] = useState<AgentUiMessage[]>([]);
  const [sessionId, setSessionId] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [confirmed, setConfirmed] = useState<Set<string>>(new Set());
  const listRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (listRef.current) listRef.current.scrollTop = listRef.current.scrollHeight;
  }, [messages, busy]);

  const fail = (e: unknown) => {
    // 确认流程的终态（拒绝/取消/过期）以 409 返回但带有完整 stopped 负载：
    // 按正常助手消息展示终态标记，不冒充通用请求失败或降级。
    if (e instanceof ApiError && e.status === 409 && e.body && e.body.status === "stopped") {
      const res = e.body as unknown as AgentChatResponse;
      if (res.session_id) setSessionId(res.session_id);
      setMessages((prev) => [...prev, toUiMessage(res)]);
      return;
    }
    const detail = e instanceof Error ? e.message : String(e);
    setError(detail);
    setMessages((prev) => [
      ...prev,
      { id: nextId(), role: "assistant", text: "请求失败：" + detail, error: detail, degraded: true },
    ]);
  };

  const send = async (text: string) => {
    const message = text.trim();
    if (!message || busy) return;
    setError("");
    setMessages((prev) => [...prev, { id: nextId(), role: "user", text: message }]);
    setBusy(true);
    try {
      const res = await api.agentChat({ session_id: sessionId || undefined, message });
      if (res.session_id) setSessionId(res.session_id);
      setMessages((prev) => [...prev, toUiMessage(res)]);
    } catch (e) {
      fail(e);
    } finally {
      setBusy(false);
    }
  };

  const confirmScan = async (messageId: string, confirmation: AgentConfirmation) => {
    if (busy) return;
    setError("");
    setConfirmed((prev) => new Set(prev).add(messageId));
    setBusy(true);
    try {
      const res = await api.agentChat({ session_id: sessionId || undefined, confirm_token: confirmation.token });
      if (res.session_id) setSessionId(res.session_id);
      setMessages((prev) => [...prev, toUiMessage(res)]);
    } catch (e) {
      fail(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="agent-chat" data-testid="agent-chat">
      <div className="agent-messages" ref={listRef}>
        {messages.length === 0 ? (
          <div className="agent-welcome">
            <b>用自然语言操作扫描器</b>
            <p className="note">
              我可以查任务与现状、看结果、出复扫计划、解释结论与修复建议。判定权在引擎，UNKNOWN 不代表安全；
              发起扫描必须先命中白名单并由你亲自点击确认。
            </p>
            <div className="agent-suggestions">
              {SUGGESTIONS.map((item) => (
                <button
                  key={item}
                  type="button"
                  className="agent-suggest"
                  disabled={busy}
                  onClick={() => void send(item)}
                >
                  <Icon n="arrow" s={13} />
                  {item}
                </button>
              ))}
            </div>
          </div>
        ) : null}
        {messages.map((msg) => {
          const pending = msg.requiresConfirmation || null;
          const showNotice = msg.role === "assistant" && (msg.notice || pending);
          const noticeText = msg.notice || pending?.notice || "";
          const shownReply = msg.role === "assistant" ? stripNoticePrefix(msg.text, msg.notice) : msg.text;
          return (
            <div key={msg.id} className={"agent-msg " + msg.role} data-role={msg.role} data-testid={"agent-msg-" + msg.role}>
              {showNotice ? (
                <AgentAuthorizationNotice
                  notice={noticeText}
                  target={pending?.target}
                  mode={pending?.mode}
                  attempt={pending?.attempt}
                  schema={pending?.schema}
                  busy={busy}
                  onConfirm={
                    pending && !confirmed.has(msg.id)
                      ? () => void confirmScan(msg.id, pending)
                      : undefined
                  }
                />
              ) : null}
              {shownReply ? <div className="agent-msg-text">{shownReply}</div> : null}
              {msg.toolCalls && msg.toolCalls.length > 0 ? (
                <div className="agent-tools">
                  {msg.toolCalls.map((call, idx) => (
                    <AgentToolCall key={msg.id + "-tool-" + idx} call={call} />
                  ))}
                </div>
              ) : null}
              {msg.evidenceRefs && msg.evidenceRefs.length > 0 ? (
                <div className="agent-evidence" data-testid="agent-evidence">
                  <span className="agent-evidence-h">证据引用</span>
                  {msg.evidenceRefs.map((ref, idx) => (
                    <span className="agent-ref" key={msg.id + "-ref-" + idx}>
                      <code>{refLabel(ref)}</code>
                    </span>
                  ))}
                </div>
              ) : null}
              {msg.degraded && msg.error && msg.role === "assistant" && !msg.toolCalls?.length ? (
                <div className="agent-degraded">已降级：{msg.error}</div>
              ) : null}
              {msg.terminal && msg.role === "assistant" ? (
                <div className="agent-terminal" data-testid="agent-terminal" data-terminal={msg.terminal}>
                  已停止（{msg.terminal === "expired" ? "已过期" : msg.terminal === "cancelled" ? "已取消" : "已拒绝"}：
                  {msg.terminal}）
                </div>
              ) : null}
            </div>
          );
        })}
        {busy ? <div className="agent-thinking">枚依助手思考中…</div> : null}
      </div>
      {error ? (
        <div className="agent-error" role="status">
          {error}
        </div>
      ) : null}
      <AgentComposer busy={busy} onSend={(text) => void send(text)} />
      <p className="hint agent-foot-hint">
        当前模型：{status.model || "—"} · 会话仅保存在内存，不落盘对话原文。
      </p>
    </div>
  );
}
