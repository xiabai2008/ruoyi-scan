import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  persona: { current: {} as Record<string, unknown> },
  mei: { current: { mood: "idle", line: "", key: 1 } },
}));

vi.mock("../src/state/PersonaCtx", () => ({
  usePersona: () => mocks.persona.current,
  operatorAvatarSrc: () => "avatar.png",
}));

vi.mock("../src/state/mei", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/state/mei")>();
  return { ...actual, useMei: () => mocks.mei.current };
});

vi.mock("../src/assets/stickers", () => ({
  STICKERS: {
    idle: "idle.png",
    scanning: "scanning.png",
    confirmed: "confirmed.png",
    unknown: "unknown.png",
    done: "done.png",
    offline: "offline.png",
  },
}));

import { MeiBoard } from "../src/components/MeiBoard";

beforeEach(() => {
  mocks.persona.current = {
    operator: { id: "c04_cel", callsign: "枚依", speak: true, avatar: "" },
  };
  mocks.mei.current = { mood: "confirmed", line: "", key: 1 };
});

describe("MeiBoard", () => {
  it("有贴纸的头像按心情切立绘，台词与状态胶囊同步", () => {
    const { container } = render(<MeiBoard />);
    expect(screen.getByLabelText("枚依看板")).toHaveAttribute("data-mood", "confirmed");
    expect(screen.getByRole("status")).toHaveTextContent("抓到了！这条有实锤。");
    expect(screen.getByText("命中")).toBeInTheDocument();
    expect(container.querySelector(".mei-sticker")).toHaveAttribute("src", "confirmed.png");
    expect(container.querySelector(".mei")).not.toHaveClass("portrait");
  });

  it("没有贴纸的头像退回圆形头像，不硬套立绘", () => {
    mocks.persona.current = {
      operator: { id: "c01_citypop", callsign: "枚依", speak: true, avatar: "" },
    };
    const { container } = render(<MeiBoard />);
    const img = container.querySelector(".mei-sticker");
    expect(img).toHaveClass("portrait");
    expect(img).toHaveAttribute("src", "avatar.png");
  });

  it("关闭播报时不渲染台词气泡", () => {
    mocks.persona.current = {
      operator: { id: "c04_cel", callsign: "枚依", speak: false, avatar: "" },
    };
    render(<MeiBoard />);
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
  });

  it("未知心情优先用事件台词，没有事件台词才回落到默认", () => {
    mocks.mei.current = { mood: "unknown", line: "这条证据不够", key: 2 };
    const first = render(<MeiBoard />);
    expect(screen.getByRole("status")).toHaveTextContent("这条证据不够");
    first.unmount();

    mocks.mei.current = { mood: "unknown", line: "", key: 3 };
    render(<MeiBoard />);
    expect(screen.getByRole("status")).toHaveTextContent("这条证据不够，先记为待定。");
  });

  it("compact 变体加类名，供窄栏复用", () => {
    const { container } = render(<MeiBoard compact />);
    expect(container.querySelector(".mei")).toHaveClass("compact");
  });
});
