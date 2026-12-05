import "@testing-library/jest-dom/vitest";

// jsdom 不实现 matchMedia；部分主题/响应式组件会读取它。
if (!window.matchMedia) {
  window.matchMedia = (query: string): MediaQueryList =>
    ({
      matches: false,
      media: query,
      onchange: null,
      addListener: () => {},
      removeListener: () => {},
      addEventListener: () => {},
      removeEventListener: () => {},
      dispatchEvent: () => false,
    }) as unknown as MediaQueryList;
}

// jsdom 不实现布局，offsetParent 恒为 null；焦点陷阱用它过滤可见元素，
// 不补这个 getter 会让所有浮层在测试里拿不到可聚焦节点。
Object.defineProperty(HTMLElement.prototype, "offsetParent", {
  configurable: true,
  get() {
    return document.body;
  },
});
