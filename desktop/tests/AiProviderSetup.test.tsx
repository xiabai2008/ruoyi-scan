import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AiProviderSetup } from "../src/components/AiProviderSetup";
import { api, type AiProviderEntry, type AiStatus } from "../src/services/backend";
import { resetAiStatusCache } from "../src/state/aiMode";
import { clearAiKey, writeAiKey } from "../src/services/secureKey";

vi.mock("../src/services/secureKey", () => ({
  tauriAvailable: () => true,
  aiKeyInfo: vi.fn(async () => ({ path: "C:/Users/test/.ruoyi-scan/ai.key", exists: false })),
  writeAiKey: vi.fn(async () => ({ path: "C:/Users/test/.ruoyi-scan/ai.key", exists: true })),
  clearAiKey: vi.fn(async () => ({ path: "C:/Users/test/.ruoyi-scan/ai.key", exists: false })),
}));

const providers: AiProviderEntry[] = [
  {
    id: "deepseek",
    label: "DeepSeek 官方 API",
    group: "国内厂商",
    api_format: "openai",
    base_url: "https://api.deepseek.com/v1",
    default_model: "deepseek-chat",
    models: ["deepseek-chat", "deepseek-reasoner"],
    needs_key: true,
    profile: "fast",
    provider: "deepseek",
    hint: "深度求索官方开放平台",
    source: "https://api-docs.deepseek.com/zh-cn/",
  },
  {
    id: "zhipu-coding",
    label: "智谱 BigModel Coding Plan（Anthropic 兼容）",
    group: "国内厂商",
    api_format: "anthropic",
    base_url: "https://open.bigmodel.cn/api/anthropic",
    default_model: "glm-4.6",
    models: ["glm-4.6"],
    needs_key: true,
    profile: "fast",
    provider: "zhipu-anthropic",
    hint: "Coding Plan 套餐入口",
    source: "https://open.bigmodel.cn/dev/anthropic",
  },
  {
    id: "custom",
    label: "创建自定义供应商",
    group: "自定义",
    api_format: "openai",
    base_url: "",
    default_model: "",
    models: [],
    needs_key: true,
    profile: "fast",
    provider: "custom",
    hint: "自填 Base URL、API 格式与模型名",
    source: "",
  },
];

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

beforeEach(() => {
  resetAiStatusCache();
  vi.restoreAllMocks();
  vi.spyOn(api, "aiProviders").mockResolvedValue({ providers, api_formats: ["openai", "anthropic"] });
  vi.spyOn(api, "aiStatus").mockResolvedValue(makeStatus());
});

describe("AiProviderSetup 供应商配置面板", () => {
  it("厂商清单来自引擎目录，选中后自动带出端点与模型", async () => {
    render(<AiProviderSetup />);
    const select = (await screen.findByTestId("ai-provider-select")) as HTMLSelectElement;
    await waitFor(() => expect(select.value).toBe("deepseek"));
    expect((screen.getByTestId("ai-base-url") as HTMLInputElement).value).toBe("https://api.deepseek.com/v1");
    expect((screen.getByTestId("ai-model-select") as HTMLSelectElement).value).toBe("deepseek-chat");
    expect((screen.getByTestId("ai-format-select") as HTMLSelectElement).value).toBe("openai");
    // 清单里的协议必须都是引擎已实现的两种
    const formats = [...(screen.getByTestId("ai-format-select") as HTMLSelectElement).options].map((o) => o.value);
    expect(formats).toEqual(["openai", "anthropic"]);
  });

  it("切到 Anthropic 兼容厂商时协议与端点同步切换", async () => {
    render(<AiProviderSetup />);
    await screen.findByTestId("ai-provider-select");
    fireEvent.change(screen.getByTestId("ai-provider-select"), { target: { value: "zhipu-coding" } });
    await waitFor(() =>
      expect((screen.getByTestId("ai-base-url") as HTMLInputElement).value).toBe(
        "https://open.bigmodel.cn/api/anthropic",
      ),
    );
    expect((screen.getByTestId("ai-format-select") as HTMLSelectElement).value).toBe("anthropic");
  });

  it("创建自定义供应商时可手填端点、格式与模型", async () => {
    render(<AiProviderSetup />);
    await screen.findByTestId("ai-provider-select");
    fireEvent.change(screen.getByTestId("ai-provider-select"), { target: { value: "custom" } });
    await waitFor(() => expect((screen.getByTestId("ai-base-url") as HTMLInputElement).value).toBe(""));
    fireEvent.change(screen.getByTestId("ai-base-url"), { target: { value: "https://my-proxy.example/v1" } });
    fireEvent.change(screen.getByTestId("ai-format-select"), { target: { value: "anthropic" } });
    fireEvent.change(screen.getByTestId("ai-model-input"), { target: { value: "my-model" } });
    expect((screen.getByTestId("ai-model-input") as HTMLInputElement).value).toBe("my-model");
  });

  it("一键开启：Key 写本机密钥文件，配置请求体里没有 Key", async () => {
    const setConfig = vi.spyOn(api, "aiSetConfig").mockResolvedValue(
      makeStatus({ enabled: true, configured: true, base_url: "https://api.deepseek.com/v1", model: "deepseek-chat" }),
    );
    vi.spyOn(api, "aiPreflight").mockResolvedValue({ ok: true, latency_ms: 10, model: "deepseek-chat" });
    render(<AiProviderSetup />);
    await screen.findByTestId("ai-provider-select");
    fireEvent.change(screen.getByTestId("ai-api-key"), { target: { value: "sk-secret-value" } });
    fireEvent.click(screen.getByTestId("ai-enable"));
    await waitFor(() => expect(setConfig).toHaveBeenCalled());
    expect(writeAiKey).toHaveBeenCalledWith("sk-secret-value");
    const payload = setConfig.mock.calls[0][0];
    expect(JSON.stringify(payload)).not.toContain("sk-secret-value");
    expect(payload.base_url).toBe("https://api.deepseek.com/v1");
    expect(payload.model).toBe("deepseek-chat");
    expect(payload.api_format).toBe("openai");
    expect(payload.enabled).toBe(true);
    expect(await screen.findByTestId("ai-provider-msg")).toHaveTextContent(/已开启/);
  });

  it("Key 输入框是密码型且可切换显示", async () => {
    render(<AiProviderSetup />);
    await screen.findByTestId("ai-provider-select");
    const input = screen.getByTestId("ai-api-key") as HTMLInputElement;
    expect(input.type).toBe("password");
    fireEvent.click(screen.getByTestId("ai-key-toggle"));
    expect((screen.getByTestId("ai-api-key") as HTMLInputElement).type).toBe("text");
  });

  it("停用只关意图，不清配置", async () => {
    const setMode = vi.spyOn(api, "aiSetMode").mockResolvedValue(makeStatus());
    render(<AiProviderSetup />);
    await screen.findByTestId("ai-provider-select");
    fireEvent.click(screen.getByTestId("ai-disable"));
    await waitFor(() => expect(setMode).toHaveBeenCalledWith({ enabled: false, orchestrator: false }));
    expect(await screen.findByTestId("ai-provider-msg")).toHaveTextContent(/已停用/);
  });

  it("清除已保存 Key 需要二次确认，并提示会删本机密钥文件", async () => {
    render(<AiProviderSetup />);
    await screen.findByTestId("ai-provider-select");
    fireEvent.click(screen.getByTestId("ai-clear-key"));
    expect(screen.getByTestId("ai-clear-confirm-hint")).toHaveTextContent(/密钥文件/);
    expect(clearAiKey).not.toHaveBeenCalled();
    fireEvent.click(screen.getByTestId("ai-clear-key-confirm"));
    await waitFor(() => expect(clearAiKey).toHaveBeenCalled());
    expect(await screen.findByTestId("ai-provider-msg")).toHaveTextContent(/已清除/);
  });

  it("文案说明「开启助手 ≠ 允许发起扫描」", async () => {
    render(<AiProviderSetup />);
    await screen.findByTestId("ai-provider-select");
    expect(screen.getByTestId("ai-provider-setup")).toHaveTextContent(/不等于允许它发起扫描/);
  });
});
