/**
 * v2.9 内置 Agent（枚依助手）桌面测试：
 * - NAV 第一项为「枚依助手」，其余七项顺延到 2–8；
 * - 未启用时显示「未启用（可选）」态，不渲染输入框；
 * - 自然语言只读对话展示工具调用与证据引用；
 * - 授权提醒条必须用户点击确认才发起（Agent 不自答），文案逐字一致。
 */
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  app: { current: { online: true } as Record<string, unknown> },
  agentStatus: vi.fn(),
  agentChat: vi.fn(),
  agentChatStream: vi.fn(),
}));

vi.mock("../src/state/AppCtx", () => ({ useApp: () => mocks.app.current }));
vi.mock("../src/services/backend", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/services/backend")>();
  return {
    ...actual,
    api: {
      ...actual.api,
      agentStatus: mocks.agentStatus,
      agentChat: mocks.agentChat,
      agentChatStream: mocks.agentChatStream,
    },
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
  mocks.agentChatStream.mockReset();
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

  it("在线对话展示工具状态与证据引用，不显示参数与摘要", async () => {
    mocks.agentStatus.mockResolvedValue(readyStatus);
    mocks.agentChatStream.mockResolvedValue(okResponse);
    render(<Assistant />);
    const input = await screen.findByTestId("agent-input");
    fireEvent.change(input, { target: { value: "现在有哪些扫描任务？" } });
    fireEvent.click(screen.getByTestId("agent-send"));
    await waitFor(() =>
      expect(mocks.agentChatStream).toHaveBeenCalledWith(
        { session_id: undefined, message: "现在有哪些扫描任务？" },
        expect.objectContaining({ onEvent: expect.any(Function) }),
      ),
    );
    const tool = await screen.findByTestId("agent-tool-list_tasks");
    expect(tool).toHaveTextContent("成功");
    expect(tool).toHaveTextContent("list_tasks");
    expect(tool).not.toHaveTextContent("limit");
    expect(tool).not.toHaveTextContent("返回 1 个任务");
    expect(screen.getByTestId("agent-evidence")).toHaveTextContent("list_tasks");
    expect(screen.getByText(/已查询：共有 1 个任务/)).toBeInTheDocument();
    expect(screen.queryByTestId("agent-fixes")).not.toBeInTheDocument();
    expect(mocks.agentChat).not.toHaveBeenCalled();
  });

  it("扫描意图先出提醒并由用户点击确认后才发起 submit_scan", async () => {
    mocks.agentStatus.mockResolvedValue(readyStatus);
    mocks.agentChatStream.mockResolvedValueOnce(intentResponse).mockResolvedValueOnce(confirmResponse);
    render(<Assistant />);
    const input = await screen.findByTestId("agent-input");
    fireEvent.change(input, { target: { value: "帮我扫描 http://127.0.0.1:18080/" } });
    fireEvent.click(screen.getByTestId("agent-send"));

    const confirmBtn = await screen.findByTestId("agent-confirm-btn");
    expect(screen.getByTestId("agent-auth-notice")).toHaveTextContent(EXPECTED_NOTICE);
    expect(screen.getByText(/点击确认后才会发起扫描/)).toBeInTheDocument();
    expect(screen.getByTestId("agent-notice-schema")).toHaveTextContent("待确认参数：target、mode");
    expect(screen.getByTestId("agent-notice-attempt")).toHaveTextContent("确认尝试：第 1 次");
    expect(mocks.agentChatStream).toHaveBeenCalledTimes(1);
    expect(mocks.agentChatStream).toHaveBeenNthCalledWith(
      1,
      { session_id: undefined, message: "帮我扫描 http://127.0.0.1:18080/" },
      expect.objectContaining({ onEvent: expect.any(Function) }),
    );
    expect(mocks.agentChat).not.toHaveBeenCalled();

    fireEvent.click(confirmBtn);
    await waitFor(() => expect(mocks.agentChatStream).toHaveBeenCalledTimes(2));
    expect(mocks.agentChatStream).toHaveBeenNthCalledWith(
      2,
      { session_id: "sess-1", confirm_token: "confirm-token-1" },
      expect.objectContaining({ onEvent: expect.any(Function) }),
    );
    expect(mocks.agentChat).not.toHaveBeenCalled();
    const submitted = await screen.findByTestId("agent-tool-submit_scan");
    expect(submitted).toHaveTextContent("成功");
    expect(submitted).not.toHaveTextContent("已提交扫描任务 new-task-1");
    expect(submitted).not.toHaveTextContent("target");
    expect(submitted).not.toHaveTextContent("mode");
    expect(screen.queryByTestId("agent-confirm-btn")).not.toBeInTheDocument();
    expect(screen.getAllByTestId("agent-auth-notice").length).toBeGreaterThanOrEqual(2);
    for (const node of screen.getAllByTestId("agent-auth-notice")) {
      expect(node).toHaveTextContent(EXPECTED_NOTICE);
    }
  });

  it("取消/拒绝/过期终态有独立标记，不冒充降级", async () => {
    mocks.agentStatus.mockResolvedValue(readyStatus);
    mocks.agentChatStream.mockResolvedValue({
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
    mocks.agentChatStream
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

  it("流式工具进度展示正在调用/成功，且不显示参数与凭据", async () => {
    mocks.agentStatus.mockResolvedValue(readyStatus);
    let emit: ((evt: { type: string; name?: string; status?: string; text?: string }) => void) | undefined;
    let resolveStream: ((res: typeof okResponse) => void) | undefined;
    mocks.agentChatStream.mockImplementation((_body: unknown, options?: { onEvent?: typeof emit }) => {
      emit = options?.onEvent;
      emit?.({ type: "start" });
      emit?.({ type: "tool_started", name: "list_tasks" });
      return new Promise((resolve) => {
        resolveStream = resolve;
      });
    });
    render(<Assistant />);
    const input = await screen.findByTestId("agent-input");
    fireEvent.change(input, { target: { value: "现在有哪些扫描任务？" } });
    fireEvent.click(screen.getByTestId("agent-send"));

    const live = await screen.findByTestId("agent-live-tool-list_tasks");
    expect(live).toHaveTextContent("正在调用");
    expect(live).toHaveTextContent("list_tasks");
    expect(live).not.toHaveTextContent("limit");
    expect(screen.getByTestId("agent-live-tools")).toBeInTheDocument();

    act(() => {
      emit?.({ type: "tool_result", name: "list_tasks", status: "ok" });
    });
    await waitFor(() => expect(screen.getByTestId("agent-live-tool-list_tasks")).toHaveTextContent("成功"));

    act(() => {
      emit?.({ type: "delta", text: "已查询：共有 " });
    });
    expect(await screen.findByText("已查询：共有")).toBeInTheDocument();
    act(() => {
      emit?.({ type: "delta", text: "1 个任务（引用 list_tasks）。" });
    });
    expect(await screen.findByText("已查询：共有 1 个任务（引用 list_tasks）。")).toBeInTheDocument();

    await act(async () => {
      resolveStream?.(okResponse);
    });
    await waitFor(() => expect(screen.queryByTestId("agent-live-tools")).not.toBeInTheDocument());
    const tool = await screen.findByTestId("agent-tool-list_tasks");
    expect(tool).toHaveTextContent("成功");
    expect(tool).not.toHaveTextContent("limit");
    expect(tool).not.toHaveTextContent("返回 1 个任务");
    expect(screen.queryByText(/正在调用/)).not.toBeInTheDocument();
    expect(mocks.agentChat).not.toHaveBeenCalled();
  });

  it("工具失败状态显示为失败且不回显错误原文", async () => {
    mocks.agentStatus.mockResolvedValue(readyStatus);
    let emit: ((evt: { type: string; name?: string; status?: string; text?: string }) => void) | undefined;
    let resolveStream: ((res: typeof okResponse) => void) | undefined;
    mocks.agentChatStream.mockImplementation((_body: unknown, options?: { onEvent?: typeof emit }) => {
      emit = options?.onEvent;
      emit?.({ type: "tool_started", name: "get_task" });
      return new Promise((resolve) => {
        resolveStream = resolve;
      });
    });
    render(<Assistant />);
    const input = await screen.findByTestId("agent-input");
    fireEvent.change(input, { target: { value: "看一下任务状态" } });
    fireEvent.click(screen.getByTestId("agent-send"));
    expect(await screen.findByTestId("agent-live-tool-get_task")).toHaveTextContent("正在调用");
    act(() => {
      emit?.({ type: "tool_result", name: "get_task", status: "error" });
    });
    await waitFor(() => expect(screen.getByTestId("agent-live-tool-get_task")).toHaveTextContent("失败"));
    await act(async () => {
      resolveStream?.({
        ...okResponse,
        reply: "工具调用失败，未形成结论。",
        tool_calls: [
          {
            name: "get_task",
            arguments: { task_id: "secret-task-id" },
            ok: false,
            error: "tool_failed 内部错误原文",
            summary: "能力分级摘要不应展示",
          },
        ],
      });
    });
    await waitFor(() => expect(screen.queryByTestId("agent-live-tools")).not.toBeInTheDocument());
    const tool = await screen.findByTestId("agent-tool-get_task");
    expect(tool).toHaveTextContent("失败");
    expect(tool).not.toHaveTextContent("secret-task-id");
    expect(tool).not.toHaveTextContent("内部错误原文");
    expect(tool).not.toHaveTextContent("不应展示");
  });

  it("流中断保留 partial 并标记降级，不回落同步接口", async () => {
    mocks.agentStatus.mockResolvedValue(readyStatus);
    mocks.agentChatStream.mockImplementation((_body: unknown, options?: { onEvent?: (evt: { type: string; name?: string; status?: string; text?: string }) => void }) => {
      options?.onEvent?.({ type: "tool_started", name: "list_tasks" });
      options?.onEvent?.({ type: "delta", text: "部分回复" });
      return Promise.reject(new ApiError(0, "流式响应中断（未收到完成事件）"));
    });
    render(<Assistant />);
    const input = await screen.findByTestId("agent-input");
    fireEvent.change(input, { target: { value: "现在有哪些扫描任务？" } });
    fireEvent.click(screen.getByTestId("agent-send"));
    expect(await screen.findByText("部分回复")).toBeInTheDocument();
    expect(await screen.findByText(/已降级：流式中断/)).toBeInTheDocument();
    expect(screen.getAllByText(/以上为已收到的部分回复/).length).toBeGreaterThan(0);
    expect(mocks.agentChat).not.toHaveBeenCalled();
    expect(screen.queryByTestId("agent-live-tools")).not.toBeInTheDocument();
    await waitFor(() => expect(screen.getByTestId("agent-input")).not.toBeDisabled());
  });

  it("流无 partial 中断时回落同步接口", async () => {
    mocks.agentStatus.mockResolvedValue(readyStatus);
    mocks.agentChatStream.mockRejectedValue(new ApiError(0, "流式响应中断（未收到完成事件）"));
    mocks.agentChat.mockResolvedValue(okResponse);
    render(<Assistant />);
    const input = await screen.findByTestId("agent-input");
    fireEvent.change(input, { target: { value: "现在有哪些扫描任务？" } });
    fireEvent.click(screen.getByTestId("agent-send"));
    await waitFor(() =>
      expect(mocks.agentChat).toHaveBeenCalledWith({ session_id: undefined, message: "现在有哪些扫描任务？" }),
    );
    expect(await screen.findByTestId("agent-tool-list_tasks")).toHaveTextContent("成功");
    expect(screen.getByText(/已查询：共有 1 个任务/)).toBeInTheDocument();
    expect(screen.queryByText(/请求失败/)).not.toBeInTheDocument();
    await waitFor(() => expect(screen.getByTestId("agent-input")).not.toBeDisabled());
  });

  it("确认请求流中断不自动重试同步，不重复提交确认", async () => {
    mocks.agentStatus.mockResolvedValue(readyStatus);
    mocks.agentChatStream
      .mockResolvedValueOnce(intentResponse)
      .mockImplementationOnce((_body: unknown, options?: { onEvent?: (evt: { type: string; name?: string; status?: string; text?: string }) => void }) => {
        options?.onEvent?.({ type: "delta", text: "已确认授权并提交扫描" });
        return Promise.reject(new ApiError(0, "流式响应中断（未收到完成事件）"));
      });
    render(<Assistant />);
    const input = await screen.findByTestId("agent-input");
    fireEvent.change(input, { target: { value: "帮我扫描 http://127.0.0.1:18080/" } });
    fireEvent.click(screen.getByTestId("agent-send"));
    fireEvent.click(await screen.findByTestId("agent-confirm-btn"));
    expect(await screen.findByText("已确认授权并提交扫描")).toBeInTheDocument();
    expect(screen.getAllByText(/流式确认中断/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/不会自动重复提交确认/).length).toBeGreaterThan(0);
    expect(mocks.agentChatStream).toHaveBeenCalledTimes(2);
    expect(mocks.agentChat).not.toHaveBeenCalled();
    await waitFor(() => expect(screen.getByTestId("agent-input")).not.toBeDisabled());
  });

  it("修复建议与 diff 只读展示，不提供任何写操作", async () => {
    mocks.agentStatus.mockResolvedValue(readyStatus);
    const fixResponse = {
      ...okResponse,
      evidence_refs: [
        {
          tool: "get_results",
          task_id: "task-1",
          items: [
            {
              name: "SQL 注入",
              status: "CONFIRMED",
              severity: "high",
              url: "http://127.0.0.1:18080/sql",
              fix: "使用参数化查询",
              fix_detail: '--- a/app.py\n+++ b/app.py\n-    query = "select 1"\n+    query = "select ?"',
            },
            {
              name: "任意文件读取",
              status: "UNKNOWN",
              severity: "high",
              url: "http://127.0.0.1:18080/download",
              unknown_reason: "auth_wall",
            },
          ],
        },
      ],
    };
    mocks.agentChatStream.mockResolvedValue(fixResponse);
    render(<Assistant />);
    const input = await screen.findByTestId("agent-input");
    fireEvent.change(input, { target: { value: "解释一下结论和修复建议" } });
    fireEvent.click(screen.getByTestId("agent-send"));
    const fixes = await screen.findByTestId("agent-fixes");
    expect(fixes).toHaveAttribute("data-readonly", "1");
    expect(fixes).toHaveTextContent("使用参数化查询");
    expect(fixes).toHaveTextContent("只读展示：不会修改文件、不会执行命令，也不提供一键修复。");
    expect(fixes).not.toHaveTextContent("任意文件读取");
    const diff = screen.getByTestId("agent-fix-diff");
    expect(diff.tagName).toBe("PRE");
    expect(diff).toHaveAttribute("data-readonly", "1");
    expect(diff.textContent).toContain('-    query = "select 1"');
    expect(diff.textContent).toContain('+    query = "select ?"');
    expect(diff.textContent).toContain("\n");
    expect(fixes.querySelectorAll("button")).toHaveLength(0);
    expect(screen.queryByRole("button", { name: /一键修复|应用修复|自动修复|应用/ })).not.toBeInTheDocument();
    expect(mocks.agentChatStream).toHaveBeenCalledTimes(1);
    expect(mocks.agentChat).not.toHaveBeenCalled();
  });

  it("离线时显示离线态而不是伪造对话", () => {
    mocks.app.current = { online: false };
    render(<Assistant />);
    expect(screen.getAllByText("引擎离线").length).toBeGreaterThan(0);
    expect(screen.queryByTestId("agent-input")).not.toBeInTheDocument();
  });
});

describe("枚依助手运行时错误状态一致性（v2.7.3）", () => {
  it("上次鉴权失败时状态灯显示降级告警，但保留对话输入以便重试", async () => {
    mocks.agentStatus.mockResolvedValue({
      ...readyStatus,
      runtime_degraded: true,
      last_runtime_error: "auth_error",
      label: "Key 鉴权失败",
      hint: "已启用（openai-compatible · mock-model）；上次调用 Key 鉴权失败，请到「设置 → AI 辅助」更新 Key",
    });
    render(<Assistant />);
    const pill = await screen.findByTestId("agent-state-pill");
    expect(pill).toHaveAttribute("data-state", "degraded");
    expect(pill).toHaveTextContent("Key 鉴权失败");
    expect(screen.getByTestId("agent-state-text")).toHaveTextContent("Key 鉴权失败");
    expect(screen.getByTestId("agent-runtime-degraded-note")).toHaveTextContent("AI 辅助");
    expect(await screen.findByTestId("agent-input")).toBeInTheDocument();
  });

  it("旧版后端未返回 runtime_degraded 字段时保持可用绿点（向后兼容）", async () => {
    mocks.agentStatus.mockResolvedValue(readyStatus);
    render(<Assistant />);
    const pill = await screen.findByTestId("agent-state-pill");
    expect(pill).toHaveAttribute("data-state", "ready");
    expect(pill).toHaveTextContent("可用");
    expect(screen.queryByTestId("agent-runtime-degraded-note")).not.toBeInTheDocument();
  });

  it("对话结束后自动重新拉取状态灯，无需手动点刷新", async () => {
    mocks.agentStatus
      .mockResolvedValueOnce(readyStatus)
      .mockResolvedValue({
        ...readyStatus,
        runtime_degraded: true,
        last_runtime_error: "auth_error",
        label: "Key 鉴权失败",
      });
    mocks.agentChatStream.mockResolvedValue({
      ...okResponse,
      status: "fallback",
      reply: "AI 调用失败（auth_error）",
      degraded: true,
      error: "auth_error",
    });
    render(<Assistant />);
    const pillBefore = await screen.findByTestId("agent-state-pill");
    expect(pillBefore).toHaveAttribute("data-state", "ready");
    const input = await screen.findByTestId("agent-input");
    fireEvent.change(input, { target: { value: "查一下最近任务" } });
    fireEvent.click(screen.getByTestId("agent-send"));
    await waitFor(() => expect(mocks.agentStatus.mock.calls.length).toBeGreaterThanOrEqual(2));
    await waitFor(() => expect(screen.getByTestId("agent-state-pill")).toHaveAttribute("data-state", "degraded"));
    expect(screen.getByTestId("agent-state-pill")).toHaveTextContent("Key 鉴权失败");
  });
});
