/**
 * RuoYiTheme —— 主题 token（30 × 4 + 自定义）。
 * 单一数据源：CSS 变量（--c-*）与强调色都从这里出。
 * 设计系统（描边波普）的颜色角色在 styles/pop.css 里全部由 --c-* 派生，
 * 所以这里只管「配色」；线宽、硬投影、圆角、字体这些结构 token 在 pop.css。
 */

export type ThemeName = "darkneon" | "bluewhite" | "creampop" | "mintfresh" | "custom";

export type TokenKey =
  | "bgPage" | "bgSidebar" | "card" | "cardSoft" | "zebra" | "deep"
  | "bubbleBg" | "activeNav" | "divider" | "border" | "borderSoft" | "ghostBorder"
  | "textPrimary" | "textSecondary" | "textMuted" | "bubbleText" | "legendText"
  | "accentPrimary" | "btnText" | "accentPurple" | "accentPink" | "navNum"
  | "semRed" | "semRedTint" | "semGreen" | "semGreenTint" | "semAmber" | "semAmberTint"
  | "alertStroke" | "gridLine";

export type Theme = Record<TokenKey, string>;

export const THEME_ORDER: ThemeName[] = ["bluewhite", "darkneon", "creampop", "mintfresh"];

export const THEME_META: Record<Exclude<ThemeName, "custom">, { label: string; en: string; swatch: [string, string, string] }> = {
  bluewhite: { label: "描边波普",    en: "INK & POP",  swatch: ["#EEF0F7", "#2B5CFF", "#FF3D8B"] },
  darkneon:  { label: "墨色霓虹",    en: "INK NEON",   swatch: ["#101018", "#5C83FF", "#FF5C9E"] },
  creampop:  { label: "蜜桃 CityPop", en: "CREAM POP",  swatch: ["#FBF4EA", "#9B7BE8", "#FF8A70"] },
  mintfresh: { label: "白瓷薄荷",    en: "MINT FRESH", swatch: ["#F3FAF7", "#12A38A", "#F0708A"] },
};

/* 预设配色。bluewhite = 描边波普（日间），darkneon = 墨色霓虹（夜间）：
   语义色在这里是「填充色」，小字一律用 textPrimary（墨色），不靠彩色小字传意。 */
export const THEMES: Record<Exclude<ThemeName, "custom">, Theme> = {
  bluewhite: {
    bgPage: "#EEF0F7", bgSidebar: "#15151C", card: "#FFFFFF", cardSoft: "#F4F5FA", zebra: "#F4F5FA", deep: "#E4EAFF",
    bubbleBg: "#E4EAFF", activeNav: "#E4EAFF", divider: "#E6E8F1", border: "#D5D8E3", borderSoft: "#C2C6D6", ghostBorder: "#A9AEC2",
    textPrimary: "#15151C", textSecondary: "#4B4B5C", textMuted: "#76768C", bubbleText: "#2B5CFF", legendText: "#4B4B5C",
    accentPrimary: "#2B5CFF", btnText: "#FFFFFF", accentPurple: "#6D3BE8", accentPink: "#FF3D8B", navNum: "#2B5CFF",
    semRed: "#FF3B4E", semRedTint: "#FFE1E5", semGreen: "#0FB884", semGreenTint: "#D9F6EA", semAmber: "#FF9A1F", semAmberTint: "#FFF0D2",
    alertStroke: "#FFB3BC", gridLine: "#E6E8F1",
  },
  darkneon: {
    bgPage: "#101018", bgSidebar: "#09090F", card: "#1B1B27", cardSoft: "#23232F", zebra: "#23232F", deep: "#1C2550",
    bubbleBg: "#1C2550", activeNav: "#1C2550", divider: "#2B2B3B", border: "#34344A", borderSoft: "#3E3E58", ghostBorder: "#4A4A68",
    textPrimary: "#F1F1F8", textSecondary: "#C2C2D4", textMuted: "#8E8EA6", bubbleText: "#A9BCFF", legendText: "#C2C2D4",
    accentPrimary: "#5C83FF", btnText: "#0B0B12", accentPurple: "#A78BFF", accentPink: "#FF5C9E", navNum: "#5C83FF",
    semRed: "#FF5A6B", semRedTint: "#3D1721", semGreen: "#2FD39B", semGreenTint: "#103322", semAmber: "#FFB04A", semAmberTint: "#3A2A10",
    alertStroke: "#5A2230", gridLine: "#2B2B3B",
  },
  creampop: {
    bgPage: "#FBF4EA", bgSidebar: "#3A2B4A", card: "#FFFFFF", cardSoft: "#F6EDDE", zebra: "#FBF5EB", deep: "#F0E4D2",
    bubbleBg: "#EFE6FB", activeNav: "#EFE4F8", divider: "#EADFCB", border: "#E4D6BF", borderSoft: "#D9C8AC", ghostBorder: "#C9B48E",
    textPrimary: "#443655", textSecondary: "#6F607F", textMuted: "#9C8FA3", bubbleText: "#6B4FC4", legendText: "#6E5F85",
    accentPrimary: "#9B7BE8", btnText: "#FFFFFF", accentPurple: "#6C4FD8", accentPink: "#FF8A70", navNum: "#9B7BE8",
    semRed: "#F0455A", semRedTint: "#FDE6E6", semGreen: "#1FB07A", semGreenTint: "#E2F4EA", semAmber: "#F59A1F", semAmberTint: "#FDEFD2",
    alertStroke: "#F5BDBE", gridLine: "#EFE4D2",
  },
  mintfresh: {
    bgPage: "#F3FAF7", bgSidebar: "#12382E", card: "#FFFFFF", cardSoft: "#E9F5F0", zebra: "#F4FAF7", deep: "#DBEFE7",
    bubbleBg: "#DDF3EA", activeNav: "#D8F0E7", divider: "#DCEBE4", border: "#CDE4DA", borderSoft: "#BAD9CC", ghostBorder: "#A2CBB8",
    textPrimary: "#12382E", textSecondary: "#4F7266", textMuted: "#7F9E93", bubbleText: "#2F6E5C", legendText: "#47695E",
    accentPrimary: "#12A38A", btnText: "#FFFFFF", accentPurple: "#4A7DD6", accentPink: "#F0708A", navNum: "#12A38A",
    semRed: "#E5484D", semRedTint: "#FBE6E5", semGreen: "#22A56B", semGreenTint: "#DFF4E7", semAmber: "#F08C1A", semAmberTint: "#FBEFD6",
    alertStroke: "#F1C3C3", gridLine: "#E2EFE9",
  },
};

const kebab = (k: string) => k.replace(/[A-Z]/g, (m) => "-" + m.toLowerCase());

/* ================= 自定义主题 ================= */

const CUSTOM_KEY = "rs.customTheme";

/** 十六进制色 → #RRGGBB 规范化（容忍 3 位缩写） */
export function normalizeHex(input: string): string | null {
  const v = input.trim().replace(/^#/, "");
  if (/^[0-9a-fA-F]{6}$/.test(v)) return "#" + v.toLowerCase();
  if (/^[0-9a-fA-F]{3}$/.test(v)) return "#" + v.split("").map((c) => c + c).join("").toLowerCase();
  return null;
}

/** hex → [r,g,b] 0-255 */
function rgbOf(hex: string): [number, number, number] {
  const v = hex.replace("#", "");
  return [parseInt(v.slice(0, 2), 16), parseInt(v.slice(2, 4), 16), parseInt(v.slice(4, 6), 16)];
}

const clamp = (n: number, lo: number, hi: number) => Math.max(lo, Math.min(hi, n));
const toHex = (rgb: [number, number, number]) =>
  "#" + rgb.map((c) => clamp(Math.round(c), 0, 255).toString(16).padStart(2, "0")).join("");

/** 明度（0-1，YIQ 近似） */
export function luminance(hex: string): number {
  const [r, g, b] = rgbOf(hex);
  return (r * 299 + g * 587 + b * 114) / 255000;
}

/** 颜色混合：t=0 → base，t=1 → overlay */
function mix(base: string, overlay: string, t: number): string {
  const a = rgbOf(base);
  const b = rgbOf(overlay);
  return toHex([a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t]);
}

/** 半透明叠加（用于 tint 类 token：把前景色以低透明度铺在页面底色上） */
function tintOf(fg: string, bg: string, alpha: number): string {
  return mix(bg, fg, alpha);
}

export interface CustomThemeDraft {
  /** 页面底色（决定整套明暗气质） */
  bgPage: string;
  /** 强调色（按钮/激活态/图表主线） */
  accentPrimary: string;
  /** 品红点缀（OPERATOR 标签/次要点缀） */
  accentPink: string;
  /** 危险红（CONFIRMED 语义色） */
  semRed: string;
  /** 安全绿（SAFE 语义色） */
  semGreen: string;
  /** 待定黄（UNKNOWN 语义色） */
  semAmber: string;
}

export const CUSTOM_DRAFT_FIELDS: { key: keyof CustomThemeDraft; label: string; hint: string }[] = [
  { key: "bgPage", label: "页面底色", hint: "浅色=清爽 / 深色=霓虹" },
  { key: "accentPrimary", label: "强调色", hint: "主按钮 / 选中态 / 进度" },
  { key: "accentPink", label: "点缀色", hint: "OPERATOR 标签" },
  { key: "semRed", label: "命中红", hint: "CONFIRMED" },
  { key: "semGreen", label: "安全绿", hint: "SAFE" },
  { key: "semAmber", label: "待定橙", hint: "UNKNOWN" },
];

/** 从 6 个核心色派生完整 30 token（参考四套预设的配色关系） */
/* ---------- 派生阈值 / 基色（调参集中在此，注释说明意图） ---------- */
/** 底色明度低于此值 → 走深色系派生（浅色文字 + 加暗卡片） */
export const DARK_BG_LUMINANCE = 0.42;
/** 强调色明度高于此值 → 按钮文字用深色，否则用白色 */
const BTN_TEXT_CONTRAST = 0.62;
/** 深色底语义 tint 透明度：红色稍强，绿/黄稍弱；浅色底统一 0.12 */
const TINT_ALPHA_RED_DARK = 0.28;
const TINT_ALPHA_WARM_DARK = 0.26;
const TINT_ALPHA_LIGHT = 0.12;
/** 告警描边透明度：深色底更实、浅色底更淡 */
const ALERT_STROKE_ALPHA_DARK = 0.4;
const ALERT_STROKE_ALPHA_LIGHT = 0.72;
/** 主文字基色（不随 draft 变化）：浅色底墨色 / 深色底浅灰紫。
 *  设计系统里它同时是「墨线」与「硬投影」的颜色，所以取纯墨而不是偏蓝的深色。 */
const INK_LIGHT_BG = "#15151C";
const INK_DARK_BG = "#F1F1F8";
/** accentPurple 的混色基准（紫色点缀） */
const ACCENT_PURPLE_BASE = "#7B5CE0";

export function deriveCustomTheme(draft: CustomThemeDraft): Theme | null {
  const bg = normalizeHex(draft.bgPage);
  const accent = normalizeHex(draft.accentPrimary);
  const pink = normalizeHex(draft.accentPink);
  const red = normalizeHex(draft.semRed);
  const green = normalizeHex(draft.semGreen);
  const amber = normalizeHex(draft.semAmber);
  if (!bg || !accent || !pink || !red || !green || !amber) return null;

  const dark = luminance(bg) < DARK_BG_LUMINANCE;
  const textPrimary = dark ? INK_DARK_BG : INK_LIGHT_BG;
  const textSecondary = dark ? mix(bg, textPrimary, 0.55) : mix(bg, textPrimary, 0.62);
  const textMuted = dark ? mix(bg, textPrimary, 0.34) : mix(bg, textPrimary, 0.42);
  const card = dark ? mix(bg, "#000000", 0.18) : "#FFFFFF";
  const cardSoft = dark ? mix(bg, "#FFFFFF", 0.045) : mix(bg, "#FFFFFF", 0.55);
  const zebra = dark ? mix(bg, "#000000", 0.1) : mix(bg, "#FFFFFF", 0.3);
  const deep = dark ? mix(bg, accent, 0.09) : mix(bg, accent, 0.16);
  const sidebar = dark ? mix(card, "#000000", 0.12) : mix(textPrimary, "#000000", 0.2);
  const bubbleBg = dark ? mix(bg, accent, 0.16) : mix(bg, accent, 0.14);
  const border = dark ? mix(bg, "#FFFFFF", 0.11) : mix(bg, "#5B6C8F", 0.26);
  const divider = dark ? mix(border, bg, 0.25) : mix(border, "#FFFFFF", 0.45);
  const btnText = luminance(accent) > BTN_TEXT_CONTRAST ? "#061018" : "#FFFFFF";
  // 语义 tint 的衬底：深色底稍压暗，避免色块直接铺在页面上过亮
  const tintBase = dark ? mix(bg, "#000000", 0.1) : bg;

  return {
    bgPage: bg,
    bgSidebar: sidebar,
    card,
    cardSoft,
    zebra,
    deep,
    bubbleBg,
    activeNav: deep,
    divider,
    border,
    borderSoft: mix(border, textPrimary, 0.15),
    ghostBorder: mix(border, textPrimary, 0.3),
    textPrimary,
    textSecondary,
    textMuted,
    bubbleText: dark ? mix(bubbleBg, textPrimary, 0.55) : mix(bubbleBg, accent, 0.55),
    legendText: mix(bg, textPrimary, 0.72),
    accentPrimary: accent,
    btnText,
    accentPurple: mix(accent, ACCENT_PURPLE_BASE, 0.55),
    accentPink: pink,
    navNum: mix(accent, textPrimary, 0.18),
    semRed: red,
    semRedTint: tintOf(red, tintBase, dark ? TINT_ALPHA_RED_DARK : TINT_ALPHA_LIGHT),
    semGreen: green,
    semGreenTint: tintOf(green, tintBase, dark ? TINT_ALPHA_WARM_DARK : TINT_ALPHA_LIGHT),
    semAmber: amber,
    semAmberTint: tintOf(amber, tintBase, dark ? TINT_ALPHA_WARM_DARK : TINT_ALPHA_LIGHT),
    alertStroke: tintOf(red, dark ? card : "#FFFFFF", dark ? ALERT_STROKE_ALPHA_DARK : ALERT_STROKE_ALPHA_LIGHT),
    gridLine: mix(bg, textPrimary, dark ? 0.09 : 0.1),
  };
}

export function saveCustomTheme(t: Theme) {
  try {
    localStorage.setItem(CUSTOM_KEY, JSON.stringify(t));
  } catch {
    /* ignore */
  }
}

export function loadCustomTheme(): Theme | null {
  try {
    const raw = localStorage.getItem(CUSTOM_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<Theme>;
    const base = THEMES.bluewhite;
    const out = {} as Theme;
    for (const k of Object.keys(base) as TokenKey[]) {
      const v = parsed[k];
      // 存归一化后的 #RRGGBB：容忍手改/导入的 3 位缩写，避免下游 rgbOf 解出 NaN
      const normalized = typeof v === "string" ? normalizeHex(v) : null;
      if (normalized) out[k] = normalized;
      else return null;
    }
    return out;
  } catch {
    return null;
  }
}

/** 自定义主题是否存在（决定主题栅格是否亮起 custom 卡） */
export function hasCustomTheme(): boolean {
  return loadCustomTheme() !== null;
}

/** 解析主题名 → 实际生效的主题（custom 不存在时回退 bluewhite），applyTheme 与 themeOf 共用 */
function resolveTheme(name: ThemeName): { applied: ThemeName; theme: Theme } {
  if (name === "custom") {
    const custom = loadCustomTheme();
    if (custom) return { applied: "custom", theme: custom };
    return { applied: "bluewhite", theme: THEMES.bluewhite };
  }
  return { applied: name, theme: THEMES[name] };
}

/** 主题是否深色：按页面底色明度判定，自定义主题也走同一口径 */
export function isDarkTheme(name: ThemeName): boolean {
  return luminance(resolveTheme(name).theme.bgPage) < DARK_BG_LUMINANCE;
}

/** 把当前主题写到 <html data-theme data-mode> + --c-* CSS 变量上（custom 读 localStorage） */
export function applyTheme(name: ThemeName) {
  const root = document.documentElement;
  const { applied, theme } = resolveTheme(name);
  // data-theme 反映真正生效的调色板：custom 缺失时是 bluewhite，而不是留下无法解析的 "custom"
  root.dataset.theme = applied;
  // data-mode 是设计系统的明暗开关：侧栏书脊、高亮、斜纹第二色按它取深/浅两套
  root.dataset.mode = luminance(theme.bgPage) < DARK_BG_LUMINANCE ? "dark" : "light";
  for (const [k, v] of Object.entries(theme)) {
    root.style.setProperty("--c-" + kebab(k), v);
  }
}

/** 需要具体色值的场景（图表等）直接取 token */
export function themeOf(name: ThemeName): Theme {
  return resolveTheme(name).theme;
}

/* ================= 强调色 ================= */

export type AccentKey = "auto" | "blue" | "pink" | "yellow" | "mint" | "orange" | "grape";

/** 日间 / 夜间各一套（主色 / 浅底 / 按钮文字），保证文字对比度 */
export const ACCENTS: { key: Exclude<AccentKey, "auto">; name: string; day: [string, string, string]; night: [string, string, string] }[] = [
  { key: "blue", name: "电光蓝", day: ["#2B5CFF", "#E4EAFF", "#FFFFFF"], night: ["#5C83FF", "#1C2550", "#0B0B12"] },
  { key: "pink", name: "荧光粉", day: ["#FF3D8B", "#FFE3EF", "#15151C"], night: ["#FF5C9E", "#3D1226", "#0B0B12"] },
  { key: "yellow", name: "柠檬黄", day: ["#FFD93B", "#FFF5B8", "#15151C"], night: ["#FFD93B", "#3A3208", "#15151C"] },
  { key: "mint", name: "薄荷绿", day: ["#12C08A", "#D9F6EA", "#15151C"], night: ["#2FD39B", "#103322", "#0B0B12"] },
  { key: "orange", name: "活力橙", day: ["#FF7A1A", "#FFE8D6", "#15151C"], night: ["#FF9A4D", "#3A220E", "#0B0B12"] },
  { key: "grape", name: "葡萄紫", day: ["#6D3BE8", "#ECE4FF", "#FFFFFF"], night: ["#A78BFF", "#241A4D", "#0B0B12"] },
];

/**
 * 强调色只接管三个 token：--blue / --blue-tint / --blue-text。
 * auto = 清除覆盖，回到主题自带的强调色。
 */
export function applyAccent(key: AccentKey, dark: boolean) {
  const root = document.documentElement;
  root.dataset.accent = key;
  if (key === "auto") {
    root.style.removeProperty("--blue");
    root.style.removeProperty("--blue-tint");
    root.style.removeProperty("--blue-text");
    return;
  }
  const a = ACCENTS.find((x) => x.key === key);
  if (!a) return;
  const v = dark ? a.night : a.day;
  root.style.setProperty("--blue", v[0]);
  root.style.setProperty("--blue-tint", v[1]);
  root.style.setProperty("--blue-text", v[2]);
}
