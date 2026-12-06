/**
 * 描边波普原子组件 —— 页面层的积木。
 * 样式全部来自 styles/pop.css 的组件类；这里只负责结构、无障碍属性与键盘行为。
 */
import { useEffect, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { Icon, type IconName } from "./icons";
import type { Severity } from "../data/mock";
import type { Verdict } from "../services/backend";

/* ---------- 三态印章 / 严重度 / 状态 ---------- */

export const VERDICT: Record<Verdict, { zh: string; ic: string; tip: string }> = {
  CONFIRMED: { zh: "命中", ic: "!", tip: "有响应证据，可复现" },
  SAFE: { zh: "安全", ic: "✓", tip: "未受影响" },
  UNKNOWN: { zh: "待定", ic: "?", tip: "证据不足，需人工复核" },
};

export function Stamp({ v, zh, slam }: { v: Verdict; zh?: boolean; slam?: boolean }) {
  const d = VERDICT[v] ?? VERDICT.UNKNOWN;
  return (
    <span className={slam ? "stamp slam" : "stamp"} data-v={v} title={d.zh + "：" + d.tip}>
      <i aria-hidden="true">{d.ic}</i>
      {zh ? d.zh : v}
    </span>
  );
}

const SEV_ZH: Record<Severity, string> = { CRITICAL: "严重", HIGH: "高危", MED: "中危", LOW: "低危" };

/** 色条 + 墨色字：严重度不靠彩色小字传意 */
export function Sev({ s }: { s: Severity }) {
  return (
    <span className="sev" data-s={s === "CRITICAL" ? "HIGH" : s} title={SEV_ZH[s] ?? s}>
      {s}
    </span>
  );
}

const STATUS: Record<string, [string, string]> = {
  pending: ["排队中", "var(--amber)"],
  running: ["扫描中", "var(--blue)"],
  done: ["已完成", "var(--green)"],
  failed: ["失败", "var(--red)"],
  cancelled: ["已取消", "var(--text-3)"],
  interrupted: ["已中断", "var(--text-3)"],
};

export function StatusPill({ status }: { status: string }) {
  const d = STATUS[status] ?? STATUS.pending;
  return (
    <span className="status">
      <i className={status === "running" ? "live" : undefined} style={{ background: d[1] }} />
      {d[0]}
    </span>
  );
}

const SCH_STATE: Record<string, [string, string]> = {
  active: ["启用中", "var(--green)"],
  paused: ["已暂停", "var(--text-3)"],
  degraded: ["降级", "var(--amber)"],
};

export function SchPill({ state }: { state: "active" | "paused" | "degraded" }) {
  const d = SCH_STATE[state] ?? SCH_STATE.paused;
  return (
    <span className="status">
      <i style={{ background: d[1] }} />
      {d[0]}
    </span>
  );
}

/** 命中 / 安全 / 待定 三态小计（方块 + 数字，形状与颜色一起传意） */
export function Tri({ c, s, u }: { c: number; s: number; u: number }) {
  return (
    <span className="tri" title={`命中 ${c} · 安全 ${s} · 待定 ${u}`}>
      <i className="c" />
      {c}
      <i className="s" />
      {s}
      <i className="u" />
      {u}
    </span>
  );
}

export function ConfBar({ v }: { v: number }) {
  const pct = Math.max(0, Math.min(100, Math.round(v * 100)));
  return (
    <>
      <span className="conf" aria-hidden="true">
        <i style={{ width: pct + "%" }} />
      </span>
      <span className="mono"> {pct}%</span>
    </>
  );
}

export function FmtTag({ t }: { t: string }) {
  return <span className="fmt-tag">{t}</span>;
}

/* ---------- 骨架 ---------- */

export function PageHead({ eyebrow, title, sub, children }: { eyebrow: string; title: ReactNode; sub?: ReactNode; children?: ReactNode }) {
  return (
    <header className="ph">
      <div>
        <div className="eyebrow">{eyebrow}</div>
        <h1>{title}</h1>
        {sub ? <p className="sub">{sub}</p> : null}
      </div>
      <div className="acts">{children}</div>
    </header>
  );
}

export function Panel({
  title,
  en,
  right,
  children,
  flush,
  className = "",
}: {
  title: ReactNode;
  en?: string;
  right?: ReactNode;
  children: ReactNode;
  flush?: boolean;
  className?: string;
}) {
  return (
    <section className={className ? "pn " + className : "pn"}>
      <div className="pn-h">
        <h2>
          {title}
          {en ? <span className="en">{en}</span> : null}
        </h2>
        {right ? <div className="right">{right}</div> : null}
      </div>
      <div className={flush ? "pn-b flush" : "pn-b"}>{children}</div>
    </section>
  );
}

export function EmptyState({ icon, title, text }: { icon: IconName; title: string; text: string }) {
  return (
    <div className="empty-state">
      <Icon n={icon} s={28} />
      <b>{title}</b>
      <span>{text}</span>
    </div>
  );
}

export function Banner({ title, children, action }: { title: ReactNode; children: ReactNode; action?: ReactNode }) {
  return (
    <div className="banner">
      <Icon n="alert" s={20} />
      <b>{title}</b>
      <span>{children}</span>
      {action}
    </div>
  );
}

export function SearchBox({
  value,
  onChange,
  placeholder,
  ariaLabel,
  id,
  autoFocus,
}: {
  value: string;
  onChange: (v: string) => void;
  placeholder: string;
  ariaLabel: string;
  id?: string;
  autoFocus?: boolean;
}) {
  return (
    <div className="search">
      <Icon n="search" s={16} />
      <input
        id={id}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        aria-label={ariaLabel}
        autoComplete="off"
        spellCheck={false}
        autoFocus={autoFocus}
      />
    </div>
  );
}

/** 页头的「搜索」入口：点开命令面板 */
export function CmdButton({ onClick }: { onClick: () => void }) {
  return (
    <button type="button" className="search" onClick={onClick} aria-label="打开命令面板">
      <Icon n="search" s={16} />
      <span className="grow">搜索插件、目标、CVE…</span>
      <kbd>Ctrl K</kbd>
    </button>
  );
}

/* ---------- 开关 ---------- */

export function Toggle({ on, onChange, label }: { on: boolean; onChange: (v: boolean) => void; label: string }) {
  return (
    <span className="toggle">
      {/* role=switch 用 aria-checked 表达开/关；aria-pressed 在 switch 上会被读屏忽略 */}
      <button type="button" role="switch" aria-checked={on} aria-label={label} onClick={() => onChange(!on)} />
    </span>
  );
}

export function OptRow({ label, desc, on, onChange }: { label: string; desc: string; on: boolean; onChange: (v: boolean) => void }) {
  return (
    <div className="opt">
      <div>
        <b>{label}</b>
        <span>{desc}</span>
      </div>
      <Toggle on={on} onChange={onChange} label={label} />
    </div>
  );
}

/* ---------- 浮层：焦点陷阱 + Esc 关闭 + 关闭后归还焦点 ---------- */

export function useFocusTrap(onClose: () => void) {
  // 回调 ref + state：容器是条件渲染的（命令面板常驻挂载、关闭时没有节点），
  // 用 useRef + 空依赖会拿不到节点 → Esc 关闭与自动聚焦都失效。
  const [box, setBox] = useState<HTMLElement | null>(null);
  const closeRef = useRef(onClose);
  closeRef.current = onClose;

  useEffect(() => {
    if (!box) return;
    const prev = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const focusables = () =>
      Array.from(box.querySelectorAll<HTMLElement>('button, input, select, textarea, [tabindex]:not([tabindex="-1"])')).filter(
        (el) => !el.hasAttribute("disabled") && el.offsetParent !== null,
      );
    (box.querySelector<HTMLElement>("input, select, textarea") ?? focusables()[0])?.focus();

    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        closeRef.current();
        return;
      }
      if (e.key !== "Tab") return;
      const f = focusables();
      if (!f.length) return;
      const cur = document.activeElement;
      if (e.shiftKey && cur === f[0]) {
        e.preventDefault();
        f[f.length - 1].focus();
      } else if (!e.shiftKey && cur === f[f.length - 1]) {
        e.preventDefault();
        f[0].focus();
      }
    };
    // 捕获阶段：浮层里的 Esc 不再冒到全局快捷键
    document.addEventListener("keydown", onKey, true);
    return () => {
      document.removeEventListener("keydown", onKey, true);
      // 归一焦点前确认节点还挂在文档上：浮层里触发的元素可能已随浮层卸载，
      // 对游离节点调 focus() 会把焦点丢回 body。
      if (prev?.isConnected) prev.focus();
    };
  }, [box]);

  return setBox;
}

export function Modal({
  title,
  sub,
  onClose,
  children,
  footer,
  width,
}: {
  title: string;
  sub?: string;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  width?: number;
}) {
  const ref = useFocusTrap(onClose);
  return (
    <div className="backdrop" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="modal" role="dialog" aria-modal="true" aria-label={title} ref={ref} style={width ? { width: `min(${width}px, 100%)` } : undefined}>
        <div className="modal-h">
          <div>
            <h2>{title}</h2>
            {sub ? <p>{sub}</p> : null}
          </div>
          <button type="button" className="btn btn-sm btn-icon" onClick={onClose} aria-label="关闭">
            <Icon n="x" s={16} />
          </button>
        </div>
        <div className="modal-b">{children}</div>
        {footer ? <div className="modal-f">{footer}</div> : null}
      </div>
    </div>
  );
}

export function Drawer({ title, meta, onClose, children }: { title: string; meta?: ReactNode; onClose: () => void; children: ReactNode }) {
  const ref = useFocusTrap(onClose);
  return (
    <div className="drawer-wrap">
      <div className="shade" onClick={onClose} />
      <aside className="drawer" role="dialog" aria-modal="true" aria-label={title} ref={ref}>
        <div className="drawer-h">
          <div>
            <h2>{title}</h2>
            {meta ? <div className="meta">{meta}</div> : null}
          </div>
          <div className="acts">
            <button type="button" className="btn btn-sm btn-icon" onClick={onClose} aria-label="关闭">
              <Icon n="x" s={16} />
            </button>
          </div>
        </div>
        <div className="drawer-b">{children}</div>
      </aside>
    </div>
  );
}

/** 弹窗 / 抽屉里的分区标题 */
export function Sec({ title, right, children }: { title: string; right?: ReactNode; children: ReactNode }) {
  return (
    <div className="sec">
      <h3>
        {title}
        {right}
      </h3>
      {children}
    </div>
  );
}

/** 表格空态：跨列的一行 */
export function TdEmpty({ colSpan, title, text }: { colSpan: number; title: string; text: string }) {
  return (
    <tr>
      <td colSpan={colSpan} className="empty">
        <b>{title}</b>
        {text}
      </td>
    </tr>
  );
}

/** 复制到剪贴板（带 textarea 回退），成功后返回 true */
export async function copyText(text: string): Promise<boolean> {
  if (!text) return false;
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      ta.remove();
      return ok;
    } catch {
      return false;
    }
  }
}

/** CSS 自定义属性写进 style 时需要的类型断言 */
export function cssVars(vars: Record<string, string>): CSSProperties {
  return vars as CSSProperties;
}
