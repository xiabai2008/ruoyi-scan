/**
 * 全局提示条（右下角浮层）—— 复制、导出、创建计划等一次性反馈。
 * 不走 context：任何模块都能直接 toast()，组件用 useToasts() 订阅。
 */
import { useSyncExternalStore } from "react";

export interface Toast {
  id: number;
  title: string;
  text: string;
}

const HOLD_MS = 3200;
const MAX = 3;

let items: Toast[] = [];
let seq = 0;
const listeners = new Set<() => void>();

function emit() {
  for (const fn of listeners) fn();
}

export function toast(title: string, text = "") {
  const id = ++seq;
  items = [...items.slice(-(MAX - 1)), { id, title, text }];
  emit();
  setTimeout(() => dismissToast(id), HOLD_MS);
}

export function dismissToast(id: number) {
  if (!items.some((t) => t.id === id)) return;
  items = items.filter((t) => t.id !== id);
  emit();
}

function subscribe(fn: () => void) {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
}

function getSnapshot(): Toast[] {
  return items;
}

export function useToasts(): Toast[] {
  return useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
}
