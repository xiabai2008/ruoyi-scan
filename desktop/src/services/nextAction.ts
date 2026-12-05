/**
 * 把报告里的 `next_action_flag`（CLI 参数建议）翻译成新建扫描弹窗的预填值。
 *
 * 为什么不在后端翻译：同一条建议在 CLI（贴进终端）和桌面端（填表单）用法不同，
 * 后端只负责给出「可执行的参数文本」，解释权交给各自的消费方。
 *
 * 原则：**只预填能安全预填的东西**。`--auth-login user:pass` 这类占位口令绝不
 * 当作真实凭据填进去（靶场口令恰好叫 user:pass 的情况不存在，但把占位符当凭据
 * 提交会得到一个假的 failed 结果），只提示「需要你填写账号」。
 */
import type { ScanDialogPreset } from "../state/AppCtx";

/** 从 flag 文本里取某个参数的数值（如 `--time-budget 600` → 600）。 */
function numberAfter(flag: string, name: string): number | undefined {
  const m = new RegExp(`--${name}\\s+(\\d+)`).exec(flag);
  return m ? Number(m[1]) : undefined;
}

/**
 * 解析建议参数。
 *
 * 支持的形态（见 common/models.py 的 UNKNOWN_REASON_ACTIONS）：
 *   `--auth-login user:pass`            → 需要高权账号（不预填口令）
 *   `--surface-account user:pass`       → 需要低权账号（不预填口令）
 *   `--time-budget 600`                 → 预填预算
 *   `--timeout 30`                      → 预填超时
 *   `--bypass-waf`                      → 强制开启绕过
 *   `--oast --oast-host <可达地址>`      → 提示需手工配置（弹窗暂无 OAST 输入）
 *   `""`（无需条件）或无法识别           → 不预填
 */
export function presetFromNextActionFlag(flag: string | undefined, target: string): ScanDialogPreset {
  const preset: ScanDialogPreset = { target };
  const text = (flag ?? "").trim();
  if (!text) return preset;

  if (/--auth-login\b/.test(text)) preset.needAuthLogin = true;
  if (/--surface-account\b/.test(text)) preset.needSurfaceAccount = true;

  const budget = numberAfter(text, "time-budget");
  if (budget !== undefined) preset.timeBudget = budget;
  const timeout = numberAfter(text, "timeout");
  if (timeout !== undefined) preset.timeout = timeout;
  if (/--bypass-waf\b/.test(text)) preset.bypassWaf = "on";
  if (/--oast\b/.test(text)) preset.needOast = true;

  // 人类可读的「为什么这次要带条件」，直接显示在弹窗顶部
  preset.reason = "来自待定项的建议参数：" + text;
  return preset;
}
