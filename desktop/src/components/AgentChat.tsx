/**
 * 枚依助手对话区：自然语言 → 后端 POST /api/agent/chat/stream（SSE；旧同步 /api/agent/chat 保留兼容）。
 * - 授权提醒条必须由用户点确认按钮才提交 confirm_token；Agent 不会自答确认；
 * - 工具进度只展示「正在调用哪个工具 / 成功 / 失败」，不展示参数、凭据或证据原文；
 * - 流式中断：有 partial 就保留并标降级；普通消息无 partial 时回落同步接口；
 *   确认请求绝不自动重试（令牌可能已被消费），只提示降级；
 * - 修复建议与 diff 只读展示引擎/插件语料，不改文件、不执行命令、不提供一键修复。
 */
import { useEffect, useRef, useState } from "react";
import { AgentAuthorizationNotice } from "./AgentAuthorizationNotice";
import { AgentComposer } from "./AgentComposer";
import { AgentFixSuggestions } from "./AgentFixSuggestions";
import { AgentToolCall, TOOL_LABELS } from "./AgentToolCall";
import { Icon } from "./icons";
import { stripNoticePrefix } from "../data/agentNotice";
import { aiReasonLabel } from "../state/aiMode";
import {
  ApiError,
  api,
  type AgentChatResponse,
  type AgentConfirmation,
  type AgentEvidenceRef,
  type AgentStatus,
  type AgentStreamEvent,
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

type LiveToolStatus = "running" | "ok" | "error";

interface LiveTool {
  key: string;
  name: string;
  status: LiveToolStatus;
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

function toUiMessage(res: AgentChatResponse, id?: string): AgentUiMessage {
  return {
    id: id || nextId(),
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

function replaceOrAppend(prev: AgentUiMessage[], msg: AgentUiMessage, placeholderId?: string): AgentUiMessage[] {
  if (placeholderId && prev.some((item) => item.id === placeholderId)) {
    return prev.map((item) => (item.id === placeholderId ? msg : item));
  }
  return [...prev, msg];
}

function liveStatusText(status: LiveToolStatus): string {
  if (status === "running") return "正在调用";
  return status === "ok" ? "成功" : "失败";
}

// 运行时降级错误码的中文解释与下一步指引（纯展示层，不改引擎判定或后端契约）。
const AGENT_DEGRADE_LABELS: Record<string, string> = {
  auth_error: "API Key 鉴权失败（Key 无效、过期或无权限）",
  claim_mismatch: "回复中的部分计数或声明未通过一致性核验",
  prompt_unavailable: "内置提示词资源加载失败（安装包可能缺少提示词文件）",
  gateway_unavailable: "AI 网关不可用",
};

const AGENT_DEGRADE_HINTS: Record<string, string> = {
  auth_error: "；请到「设置 → AI 辅助」检查或更新 API Key 后重试",
  prompt_unavailable: "；可尝试修复安装或改用完整发行包",
};

export function formatAgentDegradeText(code: string): string {
  const raw = (code || "").trim();
  const known = AGENT_DEGRADE_LABELS[raw] || aiReasonLabel(raw);
  const hint = AGENT_DEGRADE_HINTS[raw] || "";
  if (known && known !== raw) {
    return `已降级：${known}${hint}（${raw}）`;
  }
  // 未识别的中文/自定义描述保持原有「已降级：<原文>」格式，兼容既有展示与测试。
  return `已降级：${raw}${hint}`;
}

export function AgentChat({
  status,
  onTurnComplete,
}: {
  status: AgentStatus;
  onTurnComplete?: () => void;
}) {
  const [messages, setMessages] = useState<AgentUiMessage[]>([]);
  const [sessionId, setSessionId] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [confirmed, setConfirmed] = useState<Set<string>>(new Set());
  const [liveTools, setLiveTools] = useState<LiveTool[]>([]);
  const [streamingId, setStreamingId] = useState("");
  const listRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (listRef.current) listRef.current.scrollTop = listRef.current.scrollHeight;
  }, [messages, busy, liveTools]);

  const fail = (e: unknown, placeholderId?: string) => {
    // 确认流程的终态（拒绝/取消/过期）以 409 返回但带有完整 stopped 负载：
    // 按正常助手消息展示终态标记，不冒充通用请求失败或降级。
    if (e instanceof ApiError && e.status === 409 && e.body && e.body.status === "stopped") {
      const res = e.body as unknown as AgentChatResponse;
      if (res.session_id) setSessionId(res.session_id);
      setMessages((prev) => replaceOrAppend(prev, toUiMessage(res, placeholderId), placeholderId));
      return;
    }
    const detail = e instanceof Error ? e.message : String(e);
    setError(detail);
    setMessages((prev) =>
      replaceOrAppend(
        prev,
        { id: placeholderId || nextId(), role: "assistant", text: "请求失败：" + detail, error: detail, degraded: true },
        placeholderId,
      ),
    );
  };

  const runTurn = async (
    body: { session_id?: string; message?: string; confirm_token?: string },
    mode: "message" | "confirm",
  ) => {
    const placeholderId = nextId();
    setBusy(true);
    setError("");
    setLiveTools([]);
    setStreamingId(placeholderId);
    setMessages((prev) => [...prev, { id: placeholderId, role: "assistant", text: "" }]);
    let partial = "";
    const updateLive = (name: string, nextStatus: LiveToolStatus) => {
      setLiveTools((prev) => {
        if (nextStatus !== "running") {
          for (let i = prev.length - 1; i >= 0; i--) {
            if (prev[i].name === name && prev[i].status === "running") {
              const copy = prev.slice();
              copy[i] = { ...copy[i], status: nextStatus };
              return copy;
            }
          }
        }
        return [...prev, { key: placeholderId + "-live-" + prev.length, name, status: nextStatus }];
      });
    };
    const onEvent = (evt: AgentStreamEvent) => {
      if (evt.type === "tool_started" && evt.name) {
        updateLive(evt.name, "running");
      } else if (evt.type === "tool_result" && evt.name) {
        updateLive(evt.name, evt.status === "ok" ? "ok" : "error");
      } else if (evt.type === "delta" && evt.text) {
        partial += evt.text;
        setMessages((prev) => prev.map((m) => (m.id === placeholderId ? { ...m, text: partial } : m)));
      }
    };
    try {
      const res = await api.agentChatStream(body, { onEvent });
      if (res.session_id) setSessionId(res.session_id);
      setMessages((prev) => replaceOrAppend(prev, toUiMessage(res, placeholderId), placeholderId));
    } catch (e) {
      if (partial) {
        // 保留已收到的部分回复并标注降级；确认请求不重试、不编造结论
        const detail =
          mode === "confirm"
            ? "流式确认中断，未确认扫描是否已发起；请刷新任务列表核实，不会自动重复提交确认。"
            : "流式中断，以上为已收到的部分回复（可能不完整）。";
        setError(detail);
        setMessages((prev) =>
          prev.map((m) => (m.id === placeholderId ? { ...m, text: partial, degraded: true, error: detail } : m)),
        );
      } else if (mode === "message" && e instanceof ApiError && (e.status === 0 || e.status >= 500)) {
        // 无 partial 且不是确认令牌请求：静默回落旧同步接口
        try {
          const res = await api.agentChat(body);
          if (res.session_id) setSessionId(res.session_id);
          setMessages((prev) => replaceOrAppend(prev, toUiMessage(res, placeholderId), placeholderId));
        } catch (syncErr) {
          fail(syncErr, placeholderId);
        }
      } else {
        fail(e, placeholderId);
      }
    } finally {
      setLiveTools([]);
      setStreamingId("");
      setBusy(false);
      if (onTurnComplete) onTurnComplete();
    }
  };

  const send = async (text: string) => {
    const message = text.trim();
    if (!message || busy) return;
    setMessages((prev) => [...prev, { id: nextId(), role: "user", text: message }]);
    await runTurn({ session_id: sessionId || undefined, message }, "message");
  };

  const confirmScan = async (messageId: string, confirmation: AgentConfirmation) => {
    if (busy) return;
    setConfirmed((prev) => new Set(prev).add(messageId));
    await runTurn({ session_id: sessionId || undefined, confirm_token: confirmation.token }, "confirm");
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
          const showLive = msg.role === "assistant" && streamingId === msg.id && liveTools.length > 0;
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
              {showLive ? (
                <div className="agent-live-tools" data-testid="agent-live-tools">
                  {liveTools.map((tool) => (
                    <div
                      key={tool.key}
                      className="agent-live-tool"
                      data-status={tool.status}
                      data-testid={"agent-live-tool-" + tool.name}
                    >
                      <Icon n={tool.status === "running" ? "refresh" : tool.status === "ok" ? "check" : "alert"} s={13} />
                      <b>{TOOL_LABELS[tool.name] || tool.name}</b>
                      <span className="mono agent-tool-name">{tool.name}</span>
                      <span className="agent-live-tool-state">{liveStatusText(tool.status)}</span>
                    </div>
                  ))}
                </div>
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
              {msg.role === "assistant" ? <AgentFixSuggestions refs={msg.evidenceRefs} /> : null}
              {msg.degraded && msg.error && msg.role === "assistant" ? (
                <div className="agent-degraded" data-testid="agent-degraded">
                  {formatAgentDegradeText(msg.error)}
                </div>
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
