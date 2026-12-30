import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  app: { current: {} as Record<string, unknown> },
  persona: { current: {} as Record<string, unknown> },
  listPlugins: vi.fn(),
  toast: vi.fn(),
}));

vi.mock("../src/state/AppCtx", () => ({ useApp: () => mocks.app.current }));
vi.mock("../src/state/PersonaCtx", () => ({ usePersona: () => mocks.persona.current }));
vi.mock("../src/state/personalize", () => ({ playThemeTick: vi.fn() }));
vi.mock("../src/state/toast", () => ({ toast: mocks.toast }));
vi.mock("../src/services/backend", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/services/backend")>();
  return { ...actual, api: { ...actual.api, listPlugins: mocks.listPlugins } };
});

import { CommandPalette } from "../src/components/CommandPalette";
import { NAV } from "../src/data/mock";

function app(overrides: Record<string, unknown> = {}) {
  return {
    cmdOpen: true,
    setCmdOpen: vi.fn(),
    setView: vi.fn(),
    openDialog: vi.fn(),
    tasks: [],
    online: true,
    selectTask: vi.fn(),
    theme: "bluewhite",
    setTheme: vi.fn(),
    ...overrides,
  };
}

beforeEach(() => {
  mocks.app.current = app();
  mocks.persona.current = {
    operator: { id: "c04_cel", sound: true },
    setOperator: vi.fn(),
  };
  mocks.listPlugins.mockReset();
  mocks.listPlugins.mockResolvedValue([]);
  mocks.toast.mockReset();
});

describe("CommandPalette", () => {
  it("关闭时不渲染，打开时列出全部导航并自动聚焦输入框", () => {
    mocks.app.current = app({ cmdOpen: false });
    const { container } = render(<CommandPalette />);
    expect(container).toBeEmptyDOMElement();

    mocks.app.current = app({ cmdOpen: true });
    render(<CommandPalette />);
    expect(screen.getByRole("dialog", { name: "命令面板" })).toBeInTheDocument();
    for (const item of NAV) expect(screen.getByText("前往 " + item.label)).toBeInTheDocument();
    expect(screen.getByText("新建扫描")).toBeInTheDocument();
    expect(screen.getByLabelText("命令")).toHaveFocus();
  });

  it("输入过滤命令；没有匹配时说明原因而不是留空列表", () => {
    render(<CommandPalette />);
    const input = screen.getByLabelText("命令");

    fireEvent.change(input, { target: { value: "报告" } });
    expect(screen.getByText("前往 报告中心")).toBeInTheDocument();
    expect(screen.queryByText("前往 总览")).not.toBeInTheDocument();

    fireEvent.change(input, { target: { value: "不存在的东西" } });
    // 面板同时搜页面 / 任务 / 插件，空态文案不应只说「命令」
    expect(screen.getByText("没有匹配的结果")).toBeInTheDocument();
  });

  it("方向键移动选中项，Enter 执行并关闭面板", () => {
    render(<CommandPalette />);
    const input = screen.getByLabelText("命令");
    fireEvent.keyDown(input, { key: "ArrowDown" });
    fireEvent.keyDown(input, { key: "Enter" });

    expect(mocks.app.current.setCmdOpen).toHaveBeenCalledWith(false);
    // v2.9 导航第一项是「枚依助手」，第二项是「总览」（原第一项）
    expect(mocks.app.current.setView).toHaveBeenCalledWith("overview");
  });

  it("新建扫描命令打开全局弹窗", () => {
    render(<CommandPalette />);
    fireEvent.change(screen.getByLabelText("命令"), { target: { value: "新建" } });
    fireEvent.click(screen.getByText("新建扫描"));
    expect(mocks.app.current.openDialog).toHaveBeenCalledTimes(1);
  });

  it("主题命令在日间 / 夜间之间切换并给出反馈", () => {
    render(<CommandPalette />);
    fireEvent.change(screen.getByLabelText("命令"), { target: { value: "主题" } });
    fireEvent.click(screen.getByText("切换日间 / 夜间主题"));
    expect(mocks.app.current.setTheme).toHaveBeenCalledWith("darkneon");
    expect(mocks.toast).toHaveBeenCalledWith("主题", "墨色霓虹（夜间）");
  });

  it("音效命令按当前状态显示，并存回完整 operator", () => {
    render(<CommandPalette />);
    fireEvent.change(screen.getByLabelText("命令"), { target: { value: "音效" } });
    fireEvent.click(screen.getByText("关闭操作员音效"));

    expect(mocks.persona.current.setOperator).toHaveBeenCalledWith({
      id: "c04_cel",
      sound: false,
    });
    expect(mocks.toast).toHaveBeenCalledWith("音效", "已关闭");
  });

  it("在线时搜索插件并打开抽屉；从抽屉可直接发起漏洞检测", async () => {
    mocks.listPlugins.mockResolvedValue([
      {
        name: "测试插件",
        category: "vuln",
        severity: "HIGH",
        description: "测试描述",
        cve: "CVE-2026-0001",
        affected_versions: "<= 1.0",
        vuln_type: "rce",
        supports_waf_bypass: true,
      },
    ]);
    render(<CommandPalette />);
    fireEvent.change(screen.getByLabelText("命令"), { target: { value: "测试" } });

    const plugin = await screen.findByText("测试插件");
    fireEvent.click(plugin);
    await waitFor(() => expect(screen.getByRole("dialog", { name: "测试插件" })).toBeInTheDocument());
    expect(screen.getByText("测试描述")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /用漏洞检测模式扫一次/ }));
    expect(mocks.app.current.openDialog).toHaveBeenCalledWith({ plugins: ["测试插件"], mode: "p" });
  });

  it("Esc 关闭面板，不让按键继续冒泡到全局快捷键", () => {
    render(<CommandPalette />);
    fireEvent.keyDown(document, { key: "Escape" });
    expect(mocks.app.current.setCmdOpen).toHaveBeenCalledWith(false);
  });
});
