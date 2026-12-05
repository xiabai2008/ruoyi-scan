import { act, renderHook, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { ScanResultItem, ScanTask } from "../src/services/backend";

const h = vi.hoisted(() => ({ taskResults: vi.fn() }));

vi.mock("../src/services/backend", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/services/backend")>();
  return {
    ...actual,
    api: { ...actual.api, taskResults: h.taskResults },
  };
});

import { useRecentFindings, useTaskFindings } from "../src/views/useFindings";

const task = (over: Partial<ScanTask> = {}): ScanTask => ({
  task_id: "t1",
  status: "done",
  target: "http://a.example/",
  mode: "u",
  started_at: 100,
  finished_at: 100,
  duration: 0,
  request_count: 0,
  result_count: 1,
  confirmed_count: 0,
  safe_count: 0,
  unknown_count: 0,
  error: "",
  fingerprint: null,
  waf: null,
  report_paths: [],
  ...over,
});

const item = (name: string): ScanResultItem => ({
  name,
  status: "CONFIRMED",
  severity: "HIGH",
  url: "http://a.example/x",
  evidence: "ok",
  extra: {},
});

beforeEach(() => {
  h.taskResults.mockReset();
});

describe("useTaskFindings", () => {
  it("离线或没有 taskId 时清空结果，不发请求", () => {
    const { result } = renderHook(() => useTaskFindings("t1", false));
    expect(result.current).toEqual({ items: [], loading: false });
    expect(h.taskResults).not.toHaveBeenCalled();
  });

  it("在线时先进入 loading，成功后用真实结果替换", async () => {
    let resolve!: (v: ScanResultItem[]) => void;
    h.taskResults.mockReturnValue(new Promise((r) => (resolve = r)));

    const { result } = renderHook(() => useTaskFindings("t1", true));
    expect(result.current.loading).toBe(true);

    await act(async () => resolve([item("命中项")]));
    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(result.current.items.map((x) => x.name)).toEqual(["命中项"]);
  });

  it("请求失败时清空结果并结束 loading，不把错误当结果", async () => {
    h.taskResults.mockRejectedValue(new Error("offline"));
    const { result } = renderHook(() => useTaskFindings("t1", true));
    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(result.current.items).toEqual([]);
  });
});

describe("useRecentFindings", () => {
  it("离线时不聚合、不发请求", () => {
    const { result } = renderHook(() => useRecentFindings([task()], false));
    expect(result.current).toEqual([]);
    expect(h.taskResults).not.toHaveBeenCalled();
  });

  it("只取有结果的终态任务，按结束时间与结果序号倒序，并封顶 max", async () => {
    const tasks = [
      task({ task_id: "t1", finished_at: 100 }),
      task({ task_id: "t2", finished_at: 200 }),
      task({ task_id: "t3", status: "running", result_count: 0 }),
    ];
    h.taskResults.mockImplementation(async (id: string) =>
      id === "t1" ? [item("a"), item("b")] : [item("c")],
    );

    const { result } = renderHook(() => useRecentFindings(tasks, true, 3, 2));
    await waitFor(() => expect(result.current).toHaveLength(2));
    expect(result.current.map((r) => r.item.name)).toEqual(["c", "b"]);
    expect(h.taskResults).toHaveBeenCalledTimes(2);
    expect(h.taskResults).toHaveBeenCalledWith("t1");
    expect(h.taskResults).toHaveBeenCalledWith("t2");
  });

  it("单个任务读取失败只丢弃该任务，不影响其他任务", async () => {
    h.taskResults.mockImplementation(async (id: string) => {
      if (id === "t1") throw new Error("boom");
      return [item("c")];
    });
    const tasks = [task({ task_id: "t1", finished_at: 100 }), task({ task_id: "t2", finished_at: 200 })];
    const { result } = renderHook(() => useRecentFindings(tasks, true));
    await waitFor(() => expect(result.current).toHaveLength(1));
    expect(result.current[0]).toMatchObject({ taskId: "t2", item: { name: "c" } });
  });

  it("轮询换新对象但 task_id 不变时不重复拉取", async () => {
    h.taskResults.mockResolvedValue([item("x")]);
    const tasks = [task({ task_id: "t1" }), task({ task_id: "t2", finished_at: 200 })];
    const { result, rerender } = renderHook(
      ({ list }: { list: ScanTask[] }) => useRecentFindings(list, true),
      { initialProps: { list: tasks } },
    );
    await waitFor(() => expect(result.current).toHaveLength(2));
    expect(h.taskResults).toHaveBeenCalledTimes(2);

    rerender({ list: tasks.map((t) => ({ ...t })) });
    await act(async () => {});
    expect(h.taskResults).toHaveBeenCalledTimes(2);

    // task_id 集合变化后整体重拉三个候选（t3 + t2 + t1），不做增量补拉
    rerender({ list: [...tasks, task({ task_id: "t3", finished_at: 300 })] });
    await waitFor(() => expect(h.taskResults).toHaveBeenCalledTimes(5));
    expect(h.taskResults).toHaveBeenCalledWith("t3");
  });
});
