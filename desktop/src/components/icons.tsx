/**
 * 图标：24 网格、2px 描边，全部内联 SVG（与原型 ui.js 的图标集一一对应），不引图标库。
 */
const ICONS = {
  assistant: '<path d="M4 5.5h16v10.5H9.5L5 19.5V16H4z"/><path d="M8 9.5h8M8 12.5h5"/>',
  overview: '<path d="M3 13a9 9 0 0 1 18 0"/><path d="M12 13l4.5-4.5"/><path d="M3 13h3M18 13h3"/>',
  scan: '<circle cx="12" cy="12" r="7.5"/><path d="M12 2v5M12 17v5M2 12h5M17 12h5"/><path d="M12 12h.01"/>',
  vulndb: '<path d="M12 3l7.5 3v5.5c0 4.4-3 7.6-7.5 9.5c-4.5-1.9-7.5-5.1-7.5-9.5V6z"/><path d="M12 8.5v4"/><path d="M12 15.8h.01"/>',
  assets: '<rect x="3.5" y="4.5" width="17" height="6.5" rx="2"/><rect x="3.5" y="13" width="17" height="6.5" rx="2"/><path d="M7.5 8h.01M7.5 16.5h.01"/>',
  reports: '<path d="M6.5 3.5h7.5l4 4v13h-11.5z"/><path d="M14 3.5v4h4"/><path d="M9.5 12h5M9.5 16h5"/>',
  schedules: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7v5l3.2 2"/>',
  settings: '<path d="M4 7h9M17 7h3M4 12h3M11 12h9M4 17h11M19 17h1"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="12" r="2"/><circle cx="17" cy="17" r="2"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  search: '<circle cx="11" cy="11" r="6.5"/><path d="M16 16l4.5 4.5"/>',
  x: '<path d="M6 6l12 12M18 6L6 18"/>',
  check: '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
  alert: '<path d="M12 4.5l8.5 15h-17z"/><path d="M12 10v4"/><path d="M12 16.8h.01"/>',
  question: '<circle cx="12" cy="12" r="8.5"/><path d="M9.6 9.6a2.5 2.5 0 1 1 3.6 2.3c-.8.4-1.2 1-1.2 1.8"/><path d="M12 16.8h.01"/>',
  arrow: '<path d="M5 12h14M13 6l6 6-6 6"/>',
  chev: '<path d="M9 6l6 6-6 6"/>',
  download: '<path d="M12 4v11M7 11l5 5 5-5M5 20h14"/>',
  play: '<path d="M8 5.5l11 6.5-11 6.5z"/>',
  stop: '<rect x="6" y="6" width="12" height="12" rx="1.5"/>',
  trash: '<path d="M4 7h16M9 7V4.5h6V7M6.5 7l1 13h9l1-13"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a1 1 0 0 1 1-1h9"/>',
  refresh: '<path d="M20 12a8 8 0 1 1-2.6-5.9"/><path d="M20 4.5v5h-5"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M18.7 5.3l-1.4 1.4M6.7 17.3l-1.4 1.4"/>',
  moon: '<path d="M20 14.2A8.3 8.3 0 1 1 9.8 4a6.6 6.6 0 0 0 10.2 10.2z"/>',
  sound: '<path d="M4 10v4h3l5 4V6l-5 4z"/><path d="M16 9.2a4 4 0 0 1 0 5.6M18.6 6.6a8 8 0 0 1 0 10.8"/>',
  mute: '<path d="M4 10v4h3l5 4V6l-5 4z"/><path d="M16 9.5l5 5M21 9.5l-5 5"/>',
  cmd: '<path d="M9 9h6v6H9z"/><path d="M9 9V6.5a2.5 2.5 0 1 0-2.5 2.5H9M15 9V6.5a2.5 2.5 0 1 1 2.5 2.5H15M9 15v2.5a2.5 2.5 0 1 1-2.5-2.5H9M15 15v2.5a2.5 2.5 0 1 0 2.5-2.5H15"/>',
  bolt: '<path d="M13 3L5 14h6l-1 7 8-11h-6z"/>',
  terminal: '<rect x="3" y="4.5" width="18" height="15" rx="2"/><path d="M7.5 9.5l3 3-3 3M13 15.5h4"/>',
  eye: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="2.8"/>',
  target: '<circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="4.5"/><path d="M12 12h.01"/>',
  info: '<circle cx="12" cy="12" r="8.5"/><path d="M12 11v5"/><path d="M12 8h.01"/>',
} as const;

export type IconName = keyof typeof ICONS;

export function Icon({ n, s = 18, className }: { n: IconName; s?: number; className?: string }) {
  return (
    <svg
      className={className ? "ic " + className : "ic"}
      width={s}
      height={s}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
      // 路径是本文件里的静态常量，不含外部输入
      dangerouslySetInnerHTML={{ __html: ICONS[n] }}
    />
  );
}
