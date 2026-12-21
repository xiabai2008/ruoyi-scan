import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AiModeSwitch } from "../src/components/AiModeSwitch";
import { AiSettingsCard } from "../src/components/AiSettingsCard";
import { api, type AiStatus } from "../src/services/backend";
import { resetAiStatusCache } from "../src/state/aiMode";

function makeStatus(over: Partial<AiStatus> = {}): AiStatus {
  const base: AiStatus = {
    enabled: false,
    configured: false,
    reason: "not_configured",
    status: "disabled",
    provider: "openai-compatible",
    profile: "local",
    base_url: "",
    model: "",
    data_level: "redacted",
    key_configured: false,
    budget_tokens: 60000,
    max_calls: 20,
    timeout_sec: 60,
    features: { triage: false, report: false, orchestrator: false },
    hard_disabled: false,
    kill_switch: false,
    orchestrator: {
      state: "off",
      intent: false,
      enabled: false,
      configured: false,
      effective_mode: "pipeline",
      reason: null,
      last_check: null,
      last_check_ok: false,
      model: "",
      tool_calling: null,
      budget: { budget_tokens: 60000, max_calls: 20, timeout_sec: 60 },
      steps: null,
    },
  };
  return { ...base, ...over, orchestrator: { ...base.orchestrator, ...(over.orchestrator ?? {}) } };
}

const configuredOff = makeStatus({
  enabled: false,
  configured: true,
  base_url: "http://127.0.0.1:11434/v1",
  model: "qwen2.5:7b",
  features: { triage: true, report: true, orchestrator: false },
});
const onStatus = makeStatus({
  enabled: true,
  configured: true,
  reason: null,
  base_url: "http://127.0.0.1:11434/v1",
  model: "qwen2.5:7b",
  features: { triage: true, report: true, orchestrator: true },
  orchestrator: {
    state: "on",
    intent: true,
    enabled: true,
    configured: true,
    effective_mode: "pipeline",
    reason: null,
    last_check: 1790000000,
    last_check_ok: true,
    model: "qwen2.5:7b",
    tool_calling: null,
    budget: { budget_tokens: 60000, max_calls: 20, timeout_sec: 60 },
    steps: null,
  },
});
const degradedStatus = makeStatus({
  enabled: true,
  configured: true,
  reason: "connectivity_failed",
  base_url: "http://127.0.0.1:11434/v1",
  model: "qwen2.5:7b",
  features: { triage: true, report: true, orchestrator: true },
  orchestrator: {
    state: "on_degraded",
    intent: true,
    enabled: true,
    configured: true,
    effective_mode: "pipeline",
    reason: "connectivity_failed",
    last_check: 1790000000,
    last_check_ok: false,
    model: "qwen2.5:7b",
    tool_calling: null,
    budget: { budget_tokens: 60000, max_calls: 20, timeout_sec: 60 },
    steps: null,
  },
});

beforeEach(() => {
  resetAiStatusCache();
  vi.restoreAllMocks();
});

describe("AiModeSwitch 三态与持久化交互", () => {
  it("未配置：灰态“未启用”，点击只打开轻量引导，不报错也不调用开启接口", async () => {
    vi.spyOn(api, "aiStatus").mockResolvedValue(makeStatus());
    const setMode = vi.spyOn(api, "aiSetMode");
    render(<AiModeSwitch />);
    const sw = await screen.findByTestId("ai-mode-switch");
    await waitFor(() => expect(sw).toHaveAttribute("data-ai-state", "off"));
    expect(sw).toHaveTextContent("AI 增强 · 未启用");
    fireEvent.click(sw);
    expect(await screen.findByText("AI 辅助（可选）")).toBeInTheDocument();
    expect(screen.getByText(/--ai-setup --preset ollama/)).toBeInTheDocument();
    expect(setMode).not.toHaveBeenCalled();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("已配置且关闭：点击开启 -> 持久化意图并预检成功 -> 绿态", async () => {
    const statusSpy = vi.spyOn(api, "aiStatus").mockResolvedValue(configuredOff);
    const setMode = vi.spyOn(api, "aiSetMode").mockResolvedValue({
      ...onStatus,
      enabled: true,
      orchestrator: { ...onStatus.orchestrator, state: "on" },
    });
    vi.spyOn(api, "aiPreflight").mockResolvedValue({ ok: true, latency_ms: 12, model: "qwen2.5:7b", status: onStatus });
    render(<AiModeSwitch />);
    const sw = await screen.findByTestId("ai-mode-switch");
    await waitFor(() => expect(statusSpy).toHaveBeenCalled());
    fireEvent.click(sw);
    await waitFor(() => expect(sw).toHaveAttribute("data-ai-state", "on"));
    expect(sw).toHaveTextContent("AI 增强 · 已开启");
    expect(setMode).toHaveBeenCalledWith({ enabled: true, orchestrator: true });
  });

  it("已开启：点击关闭 -> 调用模式关闭接口并恢复灰态（意图持久化）", async () => {
    const statusSpy = vi.spyOn(api, "aiStatus").mockResolvedValue(onStatus);
    const setMode = vi.spyOn(api, "aiSetMode").mockResolvedValue(makeStatus({ ...configuredOff, enabled: false }));
    render(<AiModeSwitch />);
    const sw = await screen.findByTestId("ai-mode-switch");
    await waitFor(() => expect(sw).toHaveAttribute("data-ai-state", "on"));
    fireEvent.click(sw);
    await waitFor(() => expect(setMode).toHaveBeenCalledWith({ enabled: false, orchestrator: false }));
    await waitFor(() => expect(sw).toHaveAttribute("data-ai-state", "off"));
    expect(statusSpy).toHaveBeenCalled();
  });

  it("已开启但降级：琥珀态，点击看原因，重试检查成功恢复绿态", async () => {
    vi.spyOn(api, "aiStatus").mockResolvedValue(degradedStatus);
    const pf = vi.spyOn(api, "aiPreflight").mockResolvedValue({ ok: true, status: onStatus });
    render(<AiModeSwitch />);
    const sw = await screen.findByTestId("ai-mode-switch");
    await waitFor(() => expect(sw).toHaveAttribute("data-ai-state", "on_degraded"));
    expect(sw).toHaveTextContent("AI 增强 · 已开启（已降级）");
    fireEvent.click(sw);
    expect(await screen.findByText("AI 增强 · 已降级")).toBeInTheDocument();
    expect(screen.getAllByText(/连通性检查失败/).length).toBeGreaterThanOrEqual(1);
    fireEvent.click(screen.getByRole("button", { name: /重试检查/ }));
    await waitFor(() => expect(sw).toHaveAttribute("data-ai-state", "on"));
    expect(pf).toHaveBeenCalledTimes(1);
  });

  it("开启时预检失败 -> 自动切琥珀降级并显示原因（不弹红错）", async () => {
    vi.spyOn(api, "aiStatus").mockResolvedValue(configuredOff);
    vi.spyOn(api, "aiSetMode").mockResolvedValue(degradedStatus);
    vi.spyOn(api, "aiPreflight").mockResolvedValue({
      ok: false,
      reason: "connectivity_failed",
      status: degradedStatus,
    });
    render(<AiModeSwitch />);
    const sw = await screen.findByTestId("ai-mode-switch");
    await waitFor(() => expect(sw).toHaveAttribute("data-ai-state", "off"));
    fireEvent.click(sw);
    await waitFor(() => expect(sw).toHaveAttribute("data-ai-state", "on_degraded"));
    expect(await screen.findByText("AI 增强 · 已降级")).toBeInTheDocument();
  });
});

describe("AiSettingsCard 可选入口", () => {
  it("未配置时显示灰态可选卡片与配置命令，不显示红色错误", async () => {
    vi.spyOn(api, "aiStatus").mockResolvedValue(makeStatus());
    render(<AiSettingsCard />);
    const card = await screen.findByTestId("ai-settings-card");
    expect(card).toHaveTextContent("AI 辅助（可选）");
    expect(card).toHaveTextContent("未启用（可选）");
    expect(card).toHaveTextContent("--ai-setup --preset ollama");
    expect(card.querySelector('[data-ai-state="off"]')).not.toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("已配置关闭时可测试连接并开启；失败降级显示原因", async () => {
    const statusSpy = vi.spyOn(api, "aiStatus").mockResolvedValue(configuredOff);
    const setMode = vi.spyOn(api, "aiSetMode").mockResolvedValue(degradedStatus);
    vi.spyOn(api, "aiPreflight").mockResolvedValue({ ok: false, reason: "connectivity_failed", status: degradedStatus });
    render(<AiSettingsCard />);
    const card = await screen.findByTestId("ai-settings-card");
    await waitFor(() => expect(statusSpy).toHaveBeenCalled());
    const btn = await screen.findByRole("button", { name: /测试连接并开启/ });
    fireEvent.click(btn);
    await waitFor(() => expect(setMode).toHaveBeenCalledWith({ enabled: true, orchestrator: true }));
    expect(await screen.findByTestId("ai-settings-msg")).toHaveTextContent(/已开启但降级/);
    expect(card.querySelector('[data-ai-state="on_degraded"]')).not.toBeNull();
  });
});
