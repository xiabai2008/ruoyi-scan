import { fireEvent, render, screen, waitFor } from "@testing-library/react";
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

import { AgentChat, formatAgentDegradeText } from "../src/components/AgentChat";
import type { AgentStatus } from "../src/services/backend";

const readyStatus = {
  feature: "agent",
  state: "ready",
  available: true,
  enabled: true,
  configured: true,
  reason: "",
  label: "可用",
  hint: "已启用",
  model: "mock-model",
  provider: "deepseek",
  profile: "fast",
  scan_gate: { allow_scan: false, allow_targets: [] },
  tools: [],
  authorization_notice: "",
} as unknown as AgentStatus;

describe("AgentChat 降级提示人性化", () => {
  beforeEach(() => {
    mocks.agentChatStream.mockReset();
    mocks.agentChat.mockReset();
  });

  it("auth_error 给出中文原因与设置页指引", () => {
    const text = formatAgentDegradeText("auth_error");
    expect(text).toContain("鉴权失败");
    expect(text).toContain("设置 → AI 辅助");
    expect(text).toContain("auth_error");
  });

  it("claim_mismatch 给出中文解释，未识别的中文描述保持旧格式", () => {
    expect(formatAgentDegradeText("claim_mismatch")).toContain("一致性核验");
    expect(formatAgentDegradeText("流式中断")).toBe("已降级：流式中断");
  });

  it("组件降级气泡渲染人性化提示并带 testid", async () => {
    mocks.agentChatStream.mockResolvedValue({
      session_id: "sess-deg",
      status: "fallback",
      reply: "AI 调用失败（auth_error），本次未形成最终结论。",
      authorization_notice: "",
      requires_confirmation: null,
      tool_calls: [],
      evidence_refs: [],
      degraded: true,
      error: "auth_error",
    });
    render(<AgentChat status={readyStatus} />);
    const input = await screen.findByTestId("agent-input");
    fireEvent.change(input, { target: { value: "你可以做什么" } });
    fireEvent.click(screen.getByTestId("agent-send"));
    await waitFor(() => expect(screen.getByTestId("agent-degraded").textContent).toContain("API Key 鉴权失败"));
  });
});
