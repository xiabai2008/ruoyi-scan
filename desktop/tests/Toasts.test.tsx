import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// toast 是模块级单例。这里按顺序用一个完整生命周期用例覆盖：
// 上限 3 条 → 点击关闭 → 3.2s 自动消失。结束时把所有定时器跑完，避免污染后续用例。
import { Toasts } from "../src/components/Toasts";
import { toast } from "../src/state/toast";

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(new Date("2026-12-05T00:00:00Z"));
});

afterEach(() => {
  vi.useRealTimers();
});

describe("Toasts", () => {
  it("最多同时显示 3 条，点击可关闭，HOLD 到期自动消失", () => {
    const { container } = render(<Toasts />);
    expect(container).toBeEmptyDOMElement();

    act(() => toast("复制", "已复制到剪贴板"));
    expect(screen.getByText("复制")).toBeInTheDocument();
    expect(screen.getByText("已复制到剪贴板")).toBeInTheDocument();

    act(() => toast("导出", "报告已生成"));
    act(() => toast("创建", "计划已保存"));
    expect(container.querySelectorAll(".toast")).toHaveLength(3);

    // 第 4 条挤掉最旧的第 1 条
    act(() => toast("更新", "发现新版本"));
    expect(container.querySelectorAll(".toast")).toHaveLength(3);
    expect(screen.queryByText("复制")).not.toBeInTheDocument();
    expect(screen.getByText("更新")).toBeInTheDocument();

    fireEvent.click(screen.getByText("导出"));
    expect(screen.queryByText("导出")).not.toBeInTheDocument();
    expect(container.querySelectorAll(".toast")).toHaveLength(2);

    act(() => vi.advanceTimersByTime(3200));
    expect(container).toBeEmptyDOMElement();
  });

  it("单独调用也会在 HOLD 后清理，不残留空容器", () => {
    const { container } = render(<Toasts />);
    act(() => toast("单条"));
    expect(container.querySelectorAll(".toast")).toHaveLength(1);
    act(() => vi.advanceTimersByTime(3200));
    expect(container).toBeEmptyDOMElement();
  });
});
