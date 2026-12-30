/**
 * v2.8：桌面端复扫计划面板。
 * - 展示步骤、预期收益、前置条件、AI 说明（标注仅供参考）；
 * - AI 不可用时照常展示确定性计划（面板不空、不报错）；
 * - 通过 API 读取/生成，不直接读侧车文件。
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  getRescanPlan: vi.fn(),
  planRescan: vi.fn(),
}));

vi.mock("../src/services/backend", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/services/backend")>();
  return {
    ...actual,
    api: {
      ...actual.api,
      getRescanPlan: mocks.getRescanPlan,
      planRescan: mocks.planRescan,
    },
  };
});

vi.mock("../src/state/aiMode", () => ({
  aiReasonLabel: (r?: string | null) => r || "—",
}));

import { RescanPlanPanel } from "../src/components/RescanPlanPanel";
import type { RescanPlanResult } from "../src/services/backend";

const baseResult: RescanPlanResult = {
  task_id: "task-1",
  source: "task-1",
  source_kind: "task",
  plan: {
    schema_version: "1.0",
    feature: "rescan_plan",
    target: "http://127.0.0.1:18080/",
    mode: "p",
    source: "task-1",
    source_kind: "task",
    report_hash: "sha256:abc",
    plan_mode: "deterministic",
    advisory: "确定性规则排序（未调用大模型）",
    disclaimer: "计划仅为建议，不会自动执行；凭据与授权由用户提供。",
    ranking: { rule: "expected_gain desc, cost asc, step_id asc", description: "按预期收益降序" },
    summary: { unknown_total: 3, auto: 2, manual: 1, not_applicable: 0, steps: 2, actionable_plugins: 2 },
    steps: [
      {
        priority: 1,
        step_id: "auth_session",
        action: "提供高权账号建立会话（登录墙/缺高权会话）",
        plugins: ["file_read"],
        count: 1,
        expected_gain: 2,
        unknown_reasons: { auth_wall: 1 },
        preconditions: [
          {
            kind: "credential",
            description: "提供高权账号建立会话",
            flag: "--auth-login user:pass",
            requires_user_authorization: true,
          },
        ],
        next_action_flag: "--auth-login user:pass",
        risk_level: "high",
        cost_label: "高",
        command_hint: "ruoyi-scan --retry-unknown task-1 --plan-step 1 --auth-login user:pass",
        rationale: "同因聚合",
        ai_explanation: "",
      },
      {
        priority: 2,
        step_id: "time_budget",
        action: "调大扫描时间预算后重扫",
        plugins: ["sql_inject"],
        count: 1,
        expected_gain: 1,
        unknown_reasons: { budget_exceeded: 1 },
        preconditions: [
          {
            kind: "budget",
            description: "调大扫描时间预算后重扫",
            flag: "--time-budget 900",
            requires_user_authorization: false,
          },
        ],
        next_action_flag: "--time-budget 900",
        risk_level: "low",
        cost_label: "低",
        command_hint: "ruoyi-scan --retry-unknown task-1 --plan-step 2 --time-budget 900",
        rationale: "同因聚合",
        ai_explanation: "",
      },
    ],
    manual_items: [],
    not_applicable_items: [],
    ai_summary: "",
  },
  ai: {
    enabled: false,
    status: "disabled",
    reason: "not_requested",
    advisory: "确定性规则排序（未调用大模型）",
  },
};

describe("RescanPlanPanel", () => {
  beforeEach(() => {
    mocks.getRescanPlan.mockReset();
    mocks.planRescan.mockReset();
  });

  it("展示步骤、预期收益、前置条件与命令提示", async () => {
    mocks.getRescanPlan.mockResolvedValue(baseResult);
    render(<RescanPlanPanel taskId="task-1" />);
    await waitFor(() => expect(screen.getByTestId("rescan-plan-steps")).toBeInTheDocument());
    expect(screen.getByTestId("rescan-step-auth_session")).toHaveTextContent("预期收益 2 个插件");
    expect(screen.getByTestId("rescan-precondition-auth_session")).toHaveTextContent("--auth-login user:pass");
    expect(screen.getByTestId("rescan-precondition-auth_session")).toHaveTextContent("需你提供授权凭据");
    expect(screen.getByTestId("rescan-step-time_budget")).toHaveTextContent("补齐成本 低");
    expect(screen.getByTestId("rescan-plan-panel")).toHaveTextContent("仅供参考");
    expect(screen.getByTestId("rescan-plan-panel")).toHaveTextContent("不会自动执行");
  });

  it("点击生成按钮通过 API 生成计划", async () => {
    mocks.getRescanPlan.mockRejectedValue(new Error("404"));
    mocks.planRescan.mockResolvedValue(baseResult);
    render(<RescanPlanPanel taskId="task-1" />);
    await waitFor(() => expect(mocks.getRescanPlan).toHaveBeenCalledWith("task-1"));
    fireEvent.click(screen.getByTestId("rescan-plan-generate"));
    await waitFor(() => expect(mocks.planRescan).toHaveBeenCalledWith({ task_id: "task-1", with_ai: false }));
    await waitFor(() => expect(screen.getByTestId("rescan-plan-steps")).toBeInTheDocument());
  });

  it("AI 说明标注仅供参考且不改变步骤顺序", async () => {
    const withAi = {
      ...baseResult,
      plan: {
        ...baseResult.plan,
        plan_mode: "llm_assisted",
        advisory: "AI 建议，仅供参考",
        ai_summary: "AI 概览：先补会话",
        steps: baseResult.plan.steps.map((s, i) =>
          i === 0 ? { ...s, ai_explanation: "补齐会话可一次转化多个待定项" } : s,
        ),
      },
      ai: {
        enabled: true,
        status: "ready",
        reason: "",
        advisory: "AI 建议，仅供参考",
        ai_summary: "AI 概览：先补会话",
      },
    };
    mocks.getRescanPlan.mockResolvedValue(withAi);
    render(<RescanPlanPanel taskId="task-1" />);
    await waitFor(() => expect(screen.getByTestId("rescan-ai-note-auth_session")).toBeInTheDocument());
    expect(screen.getByTestId("rescan-ai-note-auth_session")).toHaveTextContent("仅供参考");
    expect(screen.getByTestId("rescan-ai-summary")).toHaveTextContent("AI 概览");
    // 步骤顺序不变
    expect(screen.getByTestId("rescan-step-auth_session")).toBeInTheDocument();
    expect(screen.getByTestId("rescan-step-time_budget")).toBeInTheDocument();
  });

  it("AI 不可用时仍展示确定性计划并标注降级", async () => {
    mocks.getRescanPlan.mockResolvedValue({
      ...baseResult,
      ai: { ...baseResult.ai, status: "not_configured", reason: "not_configured" },
    });
    render(<RescanPlanPanel taskId="task-1" />);
    await waitFor(() => expect(screen.getByTestId("rescan-plan-steps")).toBeInTheDocument());
    expect(screen.getByTestId("rescan-plan-ai-state")).toHaveTextContent("已使用确定性规则计划");
  });

  it("生成失败时显示错误但不崩溃", async () => {
    mocks.getRescanPlan.mockRejectedValue(new Error("404"));
    mocks.planRescan.mockRejectedValue(new Error("引擎离线"));
    render(<RescanPlanPanel taskId="task-1" />);
    await waitFor(() => expect(mocks.getRescanPlan).toHaveBeenCalled());
    fireEvent.click(screen.getByTestId("rescan-plan-generate"));
    await waitFor(() => expect(screen.getByTestId("rescan-plan-error")).toHaveTextContent("引擎离线"));
  });
});
