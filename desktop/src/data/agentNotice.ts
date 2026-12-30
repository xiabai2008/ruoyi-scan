/** v2.9 内置 Agent 授权提醒逐字定稿版（与后端 lib/agent_guard.py 完全一致） */
export const AUTHORIZATION_NOTICE =
  "⚠️ 授权提醒：扫描只应针对你拥有或已获得书面授权的目标。" +
  "对未获授权的系统发起扫描可能违反法律或违反他人权益，" +
  "由此产生的一切后果由使用者自行承担；本工具不提供法律意见。" +
  "确认继续前，请确认该目标属于你或你已获授权。";

/** 去掉回复前缀里已经由提醒卡片单独渲染的授权提醒，避免同一条提醒显示两遍 */
export function stripNoticePrefix(reply: string, notice?: string): string {
  const n = (notice || "").trim();
  const text = (reply || "").trim();
  if (!n) return text;
  if (text === n) return "";
  if (text.startsWith(n)) return text.slice(n.length).replace(/^\s+/, "");
  return text;
}
