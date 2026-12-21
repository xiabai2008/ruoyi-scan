/**
 * v2.6 WP-B/WP-C 桌面侧车面板：
 * - AI 未启用时面板整体隐藏（不打扰零配置用户）；
 * - 启用后 Reports 可生成/缓存/强制重新分析/导出增强版；
 * - ResultDetail 对 UNKNOWN 展示 AI 分流解释，且不替代三态判定。
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  status: null as unknown,
  aiGetAnalysis: vi.fn(),
  aiAnalyze: vi.fn(),
  aiExport: vi.fn(),
  saveTextFile: vi.fn(),
  toast: vi.fn(),
  app: { current: { openDialog: vi.fn() } as Record<string, unknown> },
}));

vi.mock("../src/state/aiMode", () => ({
  useAiStatus: () => ({ status: mocks.status, loading: false, refresh: vi.fn() }),
  aiReasonLabel: (r?: string | null) => r || "—",
}));

vi.mock("../src/services/backend", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/services/backend")>();
  return {
    ...actual,
    api: {
      ...actual.api,
      aiGetAnalysis: mocks.aiGetAnalysis,
      aiAnalyze: mocks.aiAnalyze,
      aiExport: mocks.aiExport,
    },
  };
});

vi.mock("../src/services/export", () => ({
  saveTextFile: mocks.saveTextFile,
  revealPath: vi.fn(),
}));

vi.mock("../src/state/toast", () => ({ toast: mocks.toast }));
vi.mock("../src/state/AppCtx", () => ({ useApp: () => mocks.app.current }));

import { AiReportPanel } from "../src/components/AiReportPanel";
import { AiTriagePanel } from "../src/components/AiTriagePanel";
import { ResultDetail } from "../src/components/ResultDetail";
import type { AiEnvelope, ScanResultItem } from "../src/services/backend";

const enabledStatus = {
  enabled: true,
  configured: true,
  hard_disabled: false,
  kill_switch: false,
  features: {},
  orchestrator: { state: "on", intent: true, enabled: true, configured: true, effective_mode: "pipeline", reason: null },
} as unknown;

const disabledStatus = {
  ...(enabledStatus as Record<string, unknown>),
  enabled: false,
  configured: false,
} as unknown;

const baseEnv: AiEnvelope = {
  schema_version: "1.0",
  feature: "report",
  task_id: "task-1",
  status: "disabled",
  enabled: false,
  reason: null,
  provider: "",
  model: "",
  profile: "",
  prompt_version: "",
  data_level: "redacted",
  generated_at: 1,
  usage: { calls: 0, input_tokens: 0, output_tokens: 0, estimated_cost: 0 },
  sections: [],
  warnings: [],
  disclaimer: "AI 辅助分析，仅供参考；不构成三态判定。",
};

const readyReportEnv: AiEnvelope = {
  ...baseEnv,
  status: "ready",
  enabled: true,
  model: "mock-model",
  prompt_version: "report-v2.1.0",
  sections: [
    { type: "narrative", source: "llm", markdown: "# AI 分析\n共 1 个漏洞" },
    {
      type: "report_facts",
      source: "llm",
      key_findings: [{ ref_id: "F1", summary: "任意文件读取（high）", impact: "升级若依", priority: "high" }],
      remediation_plan: [{ priority: 1, action: "升级若依", ref_ids: ["F1"] }],
      compliance_gap: "等保2.0 8.1.4",
      limitations: "仅基于事实包",
      generated_from: { fact_pack_hash: "abcdef1234567890" },
    },
  ],
};

const triageEnv: AiEnvelope = {
  ...baseEnv,
  feature: "triage",
  status: "ready",
  enabled: true,
  sections: [
    {
      type: "triage",
      groups: [
        {
          plugin: "file_read",
          unknown_reason: "insufficient_evidence",
          label: "evidence_insufficient",
          sub_label: "generic_error_page",
          confidence: 0.62,
          rationale: "响应长度与基线一致，缺少报错特征",
          evidence_refs: ["result:0"],
          suggested_action: { action: "人工复核该端点", flag: "" },
          source: "llm",
        },
      ],
    },
  ],
};

const unknownItem = {
  kind: "info",
  name: "file_read",
  severity: "high",
  status: "UNKNOWN",
  url: "http://127.0.0.1:18080/a",
  evidence: "响应形态未知",
  extra: {},
  fix: "",
  reproduce: "",
  unknown_reason: "insufficient_evidence",
  next_action: "证据不足，需人工复核该端点",
  next_action_flag: "",
} as unknown as ScanResultItem;

describe("AiReportPanel", () => {
  beforeEach(() => {
    mocks.status = disabledStatus;
    mocks.aiGetAnalysis.mockReset();
    mocks.aiAnalyze.mockReset();
    mocks.aiExport.mockReset();
    mocks.saveTextFile.mockReset();
    mocks.toast.mockReset();
  });

  it("AI 未启用时整块隐藏且不请求分析接口", () => {
    render(<AiReportPanel taskId="task-1" />);
    expect(screen.queryByTestId("ai-report-panel")).toBeNull();
    expect(mocks.aiGetAnalysis).not.toHaveBeenCalled();
  });

  it("启用后读取缓存、生成解读并导出增强版", async () => {
    mocks.status = enabledStatus;
    mocks.aiGetAnalysis.mockResolvedValue({ ...baseEnv });
    mocks.aiAnalyze.mockResolvedValue(readyReportEnv);
    mocks.aiExport.mockResolvedValue({
      task_id: "task-1",
      filename: "task-1_report.ai.html",
      html: "<html>enhanced</html>",
      written_path: "",
      base_report_untouched: true,
    });
    mocks.saveTextFile.mockResolvedValue("C:/reports/task-1_report.ai.html");

    render(<AiReportPanel taskId="task-1" />);
    expect(screen.getByTestId("ai-report-panel")).toBeInTheDocument();
    await waitFor(() => expect(mocks.aiGetAnalysis).toHaveBeenCalledWith("task-1", "report"));

    fireEvent.click(screen.getByTestId("ai-report-generate"));
    await waitFor(() => expect(screen.getByTestId("ai-report-narrative")).toHaveTextContent("共 1 个漏洞"));
    expect(mocks.aiAnalyze).toHaveBeenCalledWith("task-1", { feature: "report", lang: "zh", force: false });
    expect(screen.getByTestId("ai-report-findings")).toHaveTextContent("任意文件读取");
    expect(screen.getByTestId("ai-report-plan")).toHaveTextContent("升级若依");

    fireEvent.click(screen.getByTestId("ai-report-export"));
    await waitFor(() => expect(mocks.saveTextFile).toHaveBeenCalled());
    expect(mocks.saveTextFile).toHaveBeenCalledWith(
      "task-1_report.ai.html",
      "<html>enhanced</html>",
      "text/html",
    );
    await waitFor(() =>
      expect(screen.getByTestId("ai-report-export-msg")).toHaveTextContent("C:/reports/task-1_report.ai.html"),
    );
  });

  it("强制重新分析传 force=true；失败显示错误但不崩溃", async () => {
    mocks.status = enabledStatus;
    mocks.aiGetAnalysis.mockResolvedValue(readyReportEnv);
    mocks.aiAnalyze.mockRejectedValueOnce(new Error("network down"));
    render(<AiReportPanel taskId="task-1" />);
    await waitFor(() => expect(screen.getByTestId("ai-report-narrative")).toBeInTheDocument());
    fireEvent.click(screen.getByTestId("ai-report-force"));
    await waitFor(() => expect(screen.getByTestId("ai-report-error")).toHaveTextContent("network down"));
    expect(mocks.aiAnalyze).toHaveBeenCalledWith("task-1", { feature: "report", lang: "zh", force: true });
  });
});

describe("AiTriagePanel / ResultDetail 集成", () => {
  beforeEach(() => {
    mocks.status = enabledStatus;
    mocks.aiGetAnalysis.mockReset();
    mocks.aiAnalyze.mockReset();
  });

  it("未启用时不渲染", () => {
    mocks.status = disabledStatus;
    render(<AiTriagePanel taskId="task-1" item={unknownItem} />);
    expect(screen.queryByTestId("ai-triage-panel")).toBeNull();
  });

  it("启用后展示匹配分组的理由/置信度/建议动作与免责声明", async () => {
    mocks.aiGetAnalysis.mockResolvedValue(triageEnv);
    render(<AiTriagePanel taskId="task-1" item={unknownItem} />);
    await waitFor(() => expect(screen.getByTestId("ai-triage-result")).toBeInTheDocument());
    expect(screen.getByTestId("ai-triage-rationale")).toHaveTextContent("响应长度与基线一致");
    expect(screen.getByTestId("ai-triage-result")).toHaveTextContent("0.62");
    expect(screen.getByTestId("ai-triage-result")).toHaveTextContent("人工复核该端点");
    expect(screen.getByTestId("ai-triage-panel")).toHaveTextContent("不改变三态判定");
  });

  it("点击 AI 辅助解释触发 triage 分析并更新面板", async () => {
    mocks.aiGetAnalysis.mockResolvedValue({ ...baseEnv, feature: "triage" });
    mocks.aiAnalyze.mockResolvedValue(triageEnv);
    render(<AiTriagePanel taskId="task-1" item={unknownItem} />);
    fireEvent.click(screen.getByTestId("ai-triage-explain"));
    await waitFor(() => expect(mocks.aiAnalyze).toHaveBeenCalledWith("task-1", { feature: "triage" }));
    await waitFor(() => expect(screen.getByTestId("ai-triage-result")).toBeInTheDocument());
  });

  it("ResultDetail 仅在传入 taskId 时挂载 AI 面板", async () => {
    mocks.aiGetAnalysis.mockResolvedValue(triageEnv);
    const { rerender } = render(<ResultDetail item={unknownItem} onClose={vi.fn()} />);
    expect(screen.queryByTestId("ai-triage-panel")).toBeNull();
    rerender(<ResultDetail item={unknownItem} onClose={vi.fn()} taskId="task-1" />);
    await waitFor(() => expect(screen.getByTestId("ai-triage-panel")).toBeInTheDocument());
  });
});
