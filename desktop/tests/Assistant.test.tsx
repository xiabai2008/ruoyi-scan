/**
 * v2.9 内置 Agent（枚依助手）桌面测试：
 * - NAV 第一项为「枚依助手」，其余七项顺延到 2–8；
 * - 未启用时显示「未启用（可选）」态，不渲染输入框；
 * - 自然语言只读对话展示工具调用与证据引用；
 * - 授权提醒条必须用户点击确认才发起（Agent 不自答），文案逐字一致。
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  app: { current: { online: true } as Record<string, unknown> },
  agentStatus: vi.fn(),
  agentChat: vi.fn(),
}));

vi.mock("../src/state/AppCtx", () => ({ useApp: () => mocks.app.current }));
vi.mock("../src/services/backend", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/services/backend")>();
  return {
    ...actual,
    api: { ...actual.api, agentStatus: mocks.agentStatus, agentChat: mocks.agentChat },
  };
});

import { ApiError } from "../src/services/backend";
import { NAV } from "../src/data/mock";
import { AUTHORIZATION_NOTICE } from "../src/data/agentNotice";
import { AgentAuthorizationNotice } from "../src/components/AgentAuthorizationNotice";
import { Assistant } from "../src/views/Assistant";

const EXPECTED_NOTICE =
  "⚠️ 授权提醒：扫描只应针对你拥有或已获得书面授权的目标。" +
  "对未获授权的系统发起扫描可能违反法律或违反他人权益，" +
  "由此产生的一切后果由使用者自行承担；本工具不提供法律意见。" +
  "确认继续前，请确认该目标属于你或你已获授权。";

const readyStatus = {
  feature: "agent",
  state: "ready",
  available: true,
  enabled: true,
  configured: true,
  reason: "",
  label: "可用",
  hint: "已启用（openai-compatible · mock-model）",
  model: "mock-model",
  provider: "openai-compatible",
  profile: "local",
  scan_gate: { allow_scan: true, allow_targets: ["http://127.0.0.1:18080/"] },
  tools: [
    { name: "list_tasks", title: "列出扫描任务", read_only: true },
    { name: "submit_scan", title: "发起扫描（默认关闭）", read_only: false, requires_scan: true },
  ],
  authorization_notice: EXPECTED_NOTICE,
};

const disabledStatus = {
  ...readyStatus,
  state: "not_configured",
  available: false,
  enabled: false,
  configured: false,
  reason: "not_configured",
  label: "未启用（可选）",
  hint: "未启用（可选）：AI 未配置完成，可运行 --ai-setup 启用",
  scan_gate: { allow_scan: false, allow_targets: [] },
};

const okResponse = {
  session_id: "sess-1",
  status: "ok",
  reply: "已查询：共有 1 个任务（引用 list_tasks）。",
  authorization_notice: "",
  requires_confirmation: null,
  tool_calls: [{ name: "list_tasks", arguments: { limit: 10 }, ok: true, summary: "返回 1 个任务" }],
  evidence_refs: [{ tool: "list_tasks", tasks: [{ task_id: "task-1", status: "done" }] }],
  degraded: false,
  error: "",
};

const intentNotice = AUTHORIZATION_NOTICE;
const intentResponse = {
  session_id: "sess-1",
  status: "needs_confirmation",
  reply: intentNotice + "\n\n已确认目标 http://127.0.0.1:18080/ 在白名单内（模式 p）。请确认该目标属于你或你已获得书面授权；点击确认后才会发起扫描。",
  authorization_notice: intentNotice,
  requires_confirmation: {
    token: "confirm-token-1",
    target: "http://127.0.0.1:18080/",
    mode: "p",
    notice: intentNotice,
    attempt: 1,
    state: "pending",
    expires_at: 1700000000,
    schema: {
      type: "object",
      properties: { target: { const: "http://127.0.0.1:18080/" }, mode: { const: "p" } },
      required: ["target", "mode"],
      additionalProperties: false,
    },
  },
  tool_calls: [],
  evidence_refs: [],
  degraded: false,
  error: "",
};

const confirmResponse = {
  session_id: "sess-1",
  status: "scan_submitted",
  reply: intentNotice + "\n\n已确认授权并提交扫描（任务 new-task-1，目标 http://127.0.0.1:18080/，模式 p）.",
  authorization_notice: intentNotice,
  requires_confirmation: null,
  tool_calls: [{ name: "submit_scan", arguments: { target: "http://127.0.0.1:18080/", mode: "p" }, ok: true, summary: "已提交扫描任务 new-task-1" }],
  evidence_refs: [{ tool: "submit_scan", task_id: "new-task-1", status: "pending" }],
  degraded: false,
  error: "",
};

beforeEach(() => {
  mocks.app.current = { online: true };
  mocks.agentStatus.mockReset();
  mocks.agentChat.mockReset();
});

describe("枚依助手导航与授权提醒", () => {
  it("NAV 第一项是枚依助手，其余七项顺延到 2–8", () => {
    expect(NAV[0]).toMatchObject({ id: "assistant", num: "1", label: "枚依助手", icon: "assistant" });
    expect(NAV.map((n) => n.num)).toEqual(["1", "2", "3", "4", "5", "6", "7", "8"]);
    expect(NAV.map((n) => n.label)).toEqual([
      "枚依助手",
      "总览",
      "扫描现场",
      "漏洞库",
      "资产管理",
      "报告中心",
      "定时任务",
      "设置",
    ]);
  });

  it("授权提醒文案与定稿逐字一致，按钮只在点击后触发回调", () => {
    expect(AUTHORIZATION_NOTICE).toBe(EXPECTED_NOTICE);
    const onConfirm = vi.fn();
    const { rerender } = render(<AgentAuthorizationNotice notice={intentNotice} target="http://127.0.0.1:18080/" mode="p" />);
    expect(screen.getByTestId("agent-auth-notice")).toHaveTextContent(EXPECTED_NOTICE);
    expect(screen.queryByTestId("agent-confirm-btn")).not.toBeInTheDocument();
    expect(onConfirm).not.toHaveBeenCalled();

    rerender(
      <AgentAuthorizationNotice notice={intentNotice} target="http://127.0.0.1:18080/" mode="p" onConfirm={onConfirm} />,
    );
    const btn = screen.getByTestId("agent-confirm-btn");
    expect(btn).toBeInTheDocument();
    expect(onConfirm).not.toHaveBeenCalled();
    fireEvent.click(btn);
    expect(onConfirm).toHaveBeenCalledTimes(1);
  });
});

describe("枚依助手页面", () => {
  it("AI 未启用/未配置时显示「未启用（可选）」态且不渲染输入框", async () => {
    mocks.agentStatus.mockResolvedValue(disabledStatus);
    render(<Assistant />);
    expect(await screen.findByTestId("agent-disabled-state")).toBeInTheDocument();
    expect(screen.getAllByText("未启用（可选）").length).toBeGreaterThan(0);
    expect(screen.getByTestId("agent-state-text")).toHaveTextContent("未启用（可选）");
    expect(screen.queryByTestId("agent-input")).not.toBeInTheDocument();
    expect(screen.queryByTestId("agent-confirm-btn")).not.toBeInTheDocument();
  });

  it("在线对话展示工具调用与证据引用", async () => {
    mocks.agentStatus.mockResolvedValue(readyStatus);
    mocks.agentChat.mockResolvedValue(okResponse);
    render(<Assistant />);
    const input = await screen.findByTestId("agent-input");
    fireEvent.change(input, { target: { value: "现在有哪些扫描任务？" } });
    fireEvent.click(screen.getByTestId("agent-send"));
    await waitFor(() => expect(mocks.agentChat).toHaveBeenCalledWith({ session_id: undefined, message: "现在有哪些扫描任务？" }));
    expect(await screen.findByTestId("agent-tool-list_tasks")).toHaveTextContent("返回 1 个任务");
    expect(screen.getByTestId("agent-evidence")).toHaveTextContent("list_tasks");
    expect(screen.getByText(/已查询：共有 1 个任务/)).toBeInTheDocument();
  });

  it("扫描意图先出提醒并由用户点击确认后才发起 submit_scan", async () => {
    mocks.agentStatus.mockResolvedValue(readyStatus);
    mocks.agentChat.mockResolvedValueOnce(intentResponse).mockResolvedValueOnce(confirmResponse);
    render(<Assistant />);
    const input = await screen.findByTestId("agent-input");
    fireEvent.change(input, { target: { value: "帮我扫描 http://127.0.0.1:18080/" } });
    fireEvent.click(screen.getByTestId("agent-send"));

    const confirmBtn = await screen.findByTestId("agent-confirm-btn");
    expect(screen.getByTestId("agent-auth-notice")).toHaveTextContent(EXPECTED_NOTICE);
    expect(screen.getByText(/点击确认后才会发起扫描/)).toBeInTheDocument();
    expect(screen.getByTestId("agent-notice-schema")).toHaveTextContent("待确认参数：target、mode");
    expect(screen.getByTestId("agent-notice-attempt")).toHaveTextContent("确认尝试：第 1 次");
    expect(mocks.agentChat).toHaveBeenCalledTimes(1);
    expect(mocks.agentChat).toHaveBeenNthCalledWith(1, {
      session_id: undefined,
      message: "帮我扫描 http://127.0.0.1:18080/",
    });

    fireEvent.click(confirmBtn);
    await waitFor(() => expect(mocks.agentChat).toHaveBeenCalledTimes(2));
    expect(mocks.agentChat).toHaveBeenNthCalledWith(2, { session_id: "sess-1", confirm_token: "confirm-token-1" });
    expect(await screen.findByTestId("agent-tool-submit_scan")).toHaveTextContent("已提交扫描任务 new-task-1");
    expect(screen.queryByTestId("agent-confirm-btn")).not.toBeInTheDocument();
    expect(screen.getAllByTestId("agent-auth-notice").length).toBeGreaterThanOrEqual(2);
    for (const node of screen.getAllByTestId("agent-auth-notice")) {
      expect(node).toHaveTextContent(EXPECTED_NOTICE);
    }
  });

  it("取消/拒绝/过期终态有独立标记，不冒充降级", async () => {
    mocks.agentStatus.mockResolvedValue(readyStatus);
    mocks.agentChat.mockResolvedValue({
      ...intentResponse,
      status: "stopped",
      terminal: "cancelled",
      reply: "已取消，未发起扫描。",
      authorization_notice: "",
      requires_confirmation: null,
      error: "confirmation_cancelled",
      degraded: false,
      attempt: 1,
    });
    render(<Assistant />);
    const input = await screen.findByTestId("agent-input");
    fireEvent.change(input, { target: { value: "取消" } });
    fireEvent.click(screen.getByTestId("agent-send"));
    const badge = await screen.findByTestId("agent-terminal");
    expect(badge).toHaveAttribute("data-terminal", "cancelled");
    expect(badge).toHaveTextContent("已停止（已取消：cancelled）");
    expect(screen.queryByText(/已降级/)).not.toBeInTheDocument();
  });

  it("确认终态 409 展示为 stopped 标记而不是通用失败降级", async () => {
    mocks.agentStatus.mockResolvedValue(readyStatus);
    const expiredBody = {
      session_id: "sess-1",
      status: "stopped",
      terminal: "expired",
      reply: "授权确认已过期，本次不会发起扫描。请重新提出扫描请求。",
      authorization_notice: "",
      requires_confirmation: null,
      tool_calls: [],
      evidence_refs: [],
      degraded: false,
      error: "confirmation_expired",
      attempt: 1,
    };
    mocks.agentChat
      .mockResolvedValueOnce(intentResponse)
      .mockRejectedValueOnce(new ApiError(409, expiredBody.reply, expiredBody));
    render(<Assistant />);
    const input = await screen.findByTestId("agent-input");
    fireEvent.change(input, { target: { value: "帮我扫描 http://127.0.0.1:18080/" } });
    fireEvent.click(screen.getByTestId("agent-send"));
    fireEvent.click(await screen.findByTestId("agent-confirm-btn"));
    const badge = await screen.findByTestId("agent-terminal");
    expect(badge).toHaveAttribute("data-terminal", "expired");
    expect(badge).toHaveTextContent("已停止（已过期：expired）");
    expect(screen.getByText(/授权确认已过期/)).toBeInTheDocument();
    expect(screen.queryByText(/请求失败/)).not.toBeInTheDocument();
    expect(screen.queryByText(/已降级/)).not.toBeInTheDocument();
  });

  it("离线时显示离线态而不是伪造对话", () => {
    mocks.app.current = { online: false };
    render(<Assistant />);
    expect(screen.getAllByText("引擎离线").length).toBeGreaterThan(0);
    expect(screen.queryByTestId("agent-input")).not.toBeInTheDocument();
  });
});
