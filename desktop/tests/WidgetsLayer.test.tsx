import { render } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  app: { current: {} as Record<string, unknown> },
}));

vi.mock("../src/state/AppCtx", () => ({ useApp: () => mocks.app.current }));

import { WidgetsLayer } from "../src/state/widgets";

// v21-10：浮窗会盖住设置页控件（实测 CRT 开关被 RUNNING 卡片挡住点不到）。
// 约定是「按视图让位」：设置页不渲染浮窗，其他页恢复原位——不改用户保存的坐标。
describe("WidgetsLayer 挂件避让", () => {
  beforeEach(() => {
    window.localStorage.clear();
    mocks.app.current = {
      online: true,
      engine: { version: "2.1.0" },
      tasks: [],
      view: "overview",
    };
  });

  it("非设置页渲染浮窗", () => {
    const { container } = render(<WidgetsLayer prefs={{ findings: true, engine: true, progress: true }} />);
    expect(container.querySelectorAll(".widget").length).toBeGreaterThan(0);
  });

  it("设置页不渲染浮窗（避免遮挡控件）", () => {
    mocks.app.current = { ...mocks.app.current, view: "settings" };
    const { container } = render(<WidgetsLayer prefs={{ findings: true, engine: true, progress: true }} />);
    expect(container.querySelectorAll(".widget").length).toBe(0);
  });

  it("全部关闭时不渲染", () => {
    const { container } = render(<WidgetsLayer prefs={{ findings: false, engine: false, progress: false }} />);
    expect(container.querySelectorAll(".widget").length).toBe(0);
  });
});
