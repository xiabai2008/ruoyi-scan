import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { MOODS, flashMood, meiLine, setBaseline, useMei } from "../src/state/mei";

// 枚依状态机是模块级单例：每个用例先把基线归零、清掉上一轮 flash 与定时器。
beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(new Date("2026-12-05T00:00:00Z"));
  setBaseline("offline");
  setBaseline("idle");
  vi.clearAllTimers();
});

afterEach(() => {
  vi.useRealTimers();
});

describe("枚依状态机", () => {
  it("默认心情是待命，台词回落到该心情第一句", () => {
    const { result } = renderHook(() => useMei());
    expect(result.current.mood).toBe("idle");
    expect(meiLine(result.current)).toBe(MOODS.idle.lines[0]);
  });

  it("基线随任务状态变化：idle → scanning", () => {
    const { result } = renderHook(() => useMei());
    act(() => setBaseline("scanning", "正在比对响应特征"));
    expect(result.current.mood).toBe("scanning");
    expect(result.current.line).toBe("正在比对响应特征");
  });

  it("瞬时心情顶掉基线，hold 到期后回落到基线", () => {
    const { result } = renderHook(() => useMei());
    act(() => setBaseline("scanning"));
    act(() => flashMood("confirmed", "抓到了！", 6000));

    expect(result.current.mood).toBe("confirmed");
    expect(result.current.line).toBe("抓到了！");

    act(() => vi.advanceTimersByTime(5999));
    expect(result.current.mood).toBe("confirmed");

    act(() => vi.advanceTimersByTime(1));
    expect(result.current.mood).toBe("scanning");
    expect(result.current.line).toBe("");
  });

  it("离线优先级最高：闪一下命中也会立刻被离线覆盖", () => {
    const { result } = renderHook(() => useMei());
    act(() => flashMood("confirmed", "命中", 6000));
    act(() => setBaseline("offline"));
    expect(result.current.mood).toBe("offline");

    act(() => vi.advanceTimersByTime(6000));
    expect(result.current.mood).toBe("offline");
  });

  it("心情与台词都没变时不递增 key，避免看板重放入场动画", () => {
    const { result } = renderHook(() => useMei());
    act(() => setBaseline("scanning"));
    const key = result.current.key;
    act(() => setBaseline("scanning"));
    expect(result.current.key).toBe(key);
  });

  it("事件不给台词时从该心情的默认台词里选一句", () => {
    const { result } = renderHook(() => useMei());
    act(() => flashMood("done", "", 9000));
    expect(MOODS.done.lines).toContain(result.current.line);
  });

  it("meiLine 优先用事件台词，空串才回落到默认", () => {
    expect(meiLine({ mood: "unknown", line: "", key: 0 })).toBe(MOODS.unknown.lines[0]);
    expect(meiLine({ mood: "unknown", line: "证据不够", key: 0 })).toBe("证据不够");
  });
});
