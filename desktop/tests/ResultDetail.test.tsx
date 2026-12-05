/**
 * 结果详情抽屉：UNKNOWN 条目要能一键「带条件重扫」。
 *
 * 这条链路的失败模式很隐蔽——按钮在、点了没反应，或者把触发路径当成扫描目标
 * （`http://h/prod-api/system/user/list` 不是站点根，重扫会扫错对象）。
 */
import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({ app: { current: {} as Record<string, unknown> } }));

vi.mock("../src/state/AppCtx", () => ({ useApp: () => mocks.app.current }));

import { ResultDetail, siteRootOf } from "../src/components/ResultDetail";
import type { ScanResultItem } from "../src/services/backend";

const base = {
  kind: "vuln",
  name: "后台默认口令",
  severity: "high",
  status: "UNKNOWN",
  url: "http://127.0.0.1:19105/system/user/list?pageNum=1",
  evidence: "登录墙拦截",
  extra: {},
  fix: "",
  reproduce: "",
} as unknown as ScanResultItem;

describe("ResultDetail · 带条件重扫", () => {
  beforeEach(() => {
    mocks.app.current = { openDialog: vi.fn() };
  });

  it("触发路径归一成站点根", () => {
    expect(siteRootOf("http://127.0.0.1:19105/system/user/list?pageNum=1")).toBe("http://127.0.0.1:19105/");
    expect(siteRootOf("not a url")).toBe("");
  });

  it("点按钮：关闭抽屉并按建议参数打开新建扫描", () => {
    const onClose = vi.fn();
    const item = { ...base, next_action_flag: "--auth-login user:pass" } as unknown as ScanResultItem;
    render(<ResultDetail item={item} onClose={onClose} />);
    fireEvent.click(screen.getByTestId("retry-with-conditions"));
    expect(onClose).toHaveBeenCalled();
    const preset = (mocks.app.current.openDialog as ReturnType<typeof vi.fn>).mock.calls[0][0];
    expect(preset.target).toBe("http://127.0.0.1:19105/");
    expect(preset.needAuthLogin).toBe(true);
  });

  it("非 UNKNOWN 条目没有重扫入口（SAFE 不需要补条件）", () => {
    render(<ResultDetail item={{ ...base, status: "SAFE" } as ScanResultItem} onClose={vi.fn()} />);
    expect(screen.queryByTestId("retry-with-conditions")).toBeNull();
  });

  it("旧任务（无 next_action）仍显示原文回退，不显示按钮文案为空", () => {
    render(<ResultDetail item={base} onClose={vi.fn()} />);
    expect(screen.getByTestId("unknown-next-action")).toHaveTextContent("为什么是待定");
  });
});
