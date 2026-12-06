/**
 * 在线更新浮层：可关闭、不强制跳转。
 * 断网环境无法自然触发 updateAvailable，这里 mock updater 服务把浮层拉起来。
 */
import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../src/services/updater", () => ({
  isTauriRuntime: () => true,
  checkForUpdate: vi.fn().mockResolvedValue({
    currentVersion: "2.1.0",
    version: "2.2.0",
    date: "2026-12-06T00:00:00Z",
    body: "## v2.2.0",
  }),
  installPendingUpdate: vi.fn(),
}));

import App from "../src/App";

describe("在线更新浮层", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    localStorage.clear();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("启动检查发现新版本后出现浮层，点关闭可收起且不跳页", async () => {
    render(<App />);
    await act(async () => {
      vi.advanceTimersByTime(2600);
      await Promise.resolve();
    });
    await act(async () => {
      await Promise.resolve();
    });

    expect(screen.getByText(/发现新版本 v2\.2\.0/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "关闭更新提示" })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "关闭更新提示" }));
    expect(screen.queryByText(/发现新版本 v2\.2\.0/)).not.toBeInTheDocument();
    // 关闭不应把页面切到设置
    expect(document.querySelector(".eyebrow")?.textContent).toContain("OVERVIEW");
  });
});
