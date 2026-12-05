import { fireEvent, render, screen } from "@testing-library/react";
import { useState } from "react";
import { describe, expect, it } from "vitest";

import { Modal, Stamp, Tri } from "../src/components/pop";

describe("描边波普原子组件", () => {
  it("UNKNOWN 印章用中文「待定」且保留三态 data 属性", () => {
    render(<Stamp v="UNKNOWN" zh />);
    const stamp = screen.getByTitle(/待定/);
    expect(stamp).toHaveAttribute("data-v", "UNKNOWN");
    expect(stamp).toHaveTextContent("待定");
  });

  it("三态小计把命中 / 安全 / 待定分开标注，不合并", () => {
    render(<Tri c={1} s={2} u={3} />);
    expect(screen.getByTitle("命中 1 · 安全 2 · 待定 3")).toHaveTextContent("123");
  });
});

function ModalHarness() {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button type="button" onClick={() => setOpen(true)}>
        打开
      </button>
      {open ? (
        <Modal title="测试弹窗" onClose={() => setOpen(false)}>
          <input aria-label="名称" />
          <button type="button">确定</button>
        </Modal>
      ) : null}
    </>
  );
}

describe("Modal 焦点陷阱", () => {
  it("打开时聚焦输入框，Esc 关闭并把焦点归还触发按钮", () => {
    render(<ModalHarness />);
    const opener = screen.getByRole("button", { name: "打开" });
    opener.focus();
    fireEvent.click(opener);

    const input = screen.getByLabelText("名称");
    expect(input).toHaveFocus();

    fireEvent.keyDown(document, { key: "Escape" });
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(opener).toHaveFocus();
  });

  it("Tab 在最后一个可聚焦元素上回卷到第一个", () => {
    render(<ModalHarness />);
    fireEvent.click(screen.getByRole("button", { name: "打开" }));

    const close = screen.getByRole("button", { name: "关闭" });
    const confirm = screen.getByRole("button", { name: "确定" });
    confirm.focus();
    fireEvent.keyDown(document, { key: "Tab" });
    expect(close).toHaveFocus();
  });

  it("Shift+Tab 在第一个可聚焦元素上回卷到最后一个", () => {
    render(<ModalHarness />);
    fireEvent.click(screen.getByRole("button", { name: "打开" }));

    const close = screen.getByRole("button", { name: "关闭" });
    const confirm = screen.getByRole("button", { name: "确定" });
    close.focus();
    fireEvent.keyDown(document, { key: "Tab", shiftKey: true });
    expect(confirm).toHaveFocus();
  });
});
