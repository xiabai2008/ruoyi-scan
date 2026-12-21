/**
 * v2.6 WP-I：AI 增强模式状态（LiveScan 顶部开关与 Settings 卡片共用同一后端状态源）。
 * 不在此处存任何 Key；Key 只存在于引擎侧环境变量/密钥文件。
 */
import { useCallback, useEffect, useState } from "react";
import { api, type AiStatus } from "../services/backend";

export type AiModeUiState = "off" | "on" | "on_degraded";

let cache: AiStatus | null = null;
const listeners = new Set<(s: AiStatus | null) => void>();

export function publishAiStatus(next: AiStatus | null): void {
  cache = next;
  for (const fn of listeners) {
    try {
      fn(next);
    } catch {
      /* ignore subscriber errors */
    }
  }
}

export function resetAiStatusCache(): void {
  publishAiStatus(null);
}

export function deriveAiModeState(status: AiStatus | null): AiModeUiState {
  if (!status) return "off";
  const state = status.orchestrator?.state;
  if (state === "on" || state === "on_degraded" || state === "off") return state;
  if (status.hard_disabled || !status.enabled) return "off";
  if (!status.configured) return "on_degraded";
  return "on";
}

export function aiStateLabel(state: AiModeUiState): string {
  if (state === "on") return "AI 增强 · 已开启";
  if (state === "on_degraded") return "AI 增强 · 已开启（已降级）";
  return "AI 增强 · 未启用（可选）";
}

export function aiModeName(state: AiModeUiState): string {
  if (state === "on") return "已开启";
  if (state === "on_degraded") return "已开启（已降级）";
  return "未启用（可选）";
}

const REASON_LABELS: Record<string, string> = {
  disabled_by_kill_switch: "被强制关闭（--ai-disabled / RUOYI_AI_DISABLED=1）",
  kill_switch: "被强制关闭（--ai-disabled / RUOYI_AI_DISABLED=1）",
  not_configured: "尚未配置模型端点",
  missing_key: "缺少 API Key",
  invalid_config: "配置损坏或字段非法（已按未配置处理）",
  invalid_json: "配置文件损坏（已按未配置处理）",
  feature_disabled: "功能开关未开启",
  disabled_by_config: "已在配置中关闭",
  connectivity_failed: "连通性检查失败（端点不可达 / Key 无效 / 模型不存在）",
  auth_error: "鉴权失败（Key 无效或无权限）",
  model_not_found: "模型名不存在或路径错误",
  network_error: "网络不可达",
  timeout: "请求超时",
  rate_limited: "触发限流",
  server_error: "模型服务端错误",
  budget_exhausted: "AI 调用预算耗尽",
  refused: "模型拒答（已回退规则/模板）",
  invalid_output: "模型输出格式非法（已回退规则/模板）",
  empty_output: "模型输出为空（已回退规则/模板）",
  preflight_failed: "预检失败",
  tool_calling_unsupported: "模型不支持工具调用",
  runtime_fallback_loop: "运行期回退（循环检测）",
  invalid_actions: "运行期回退（非法动作）",
  user_fallback: "已手动切回传统流水线",
};

export function aiReasonLabel(reason?: string | null): string {
  if (!reason) return "—";
  return REASON_LABELS[reason] ?? reason;
}

export interface UseAiStatusResult {
  status: AiStatus | null;
  loading: boolean;
  refresh: () => Promise<AiStatus | null>;
}

export function useAiStatus(pollMs = 0): UseAiStatusResult {
  const [status, setStatus] = useState<AiStatus | null>(cache);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    const fn = (s: AiStatus | null) => setStatus(s);
    listeners.add(fn);
    return () => {
      listeners.delete(fn);
    };
  }, []);

  const refresh = useCallback(async (): Promise<AiStatus | null> => {
    setLoading(true);
    try {
      const next = await api.aiStatus();
      publishAiStatus(next);
      return next;
    } catch {
      // 引擎离线/接口异常时不弹报错；保持当前展示
      return null;
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
    if (pollMs > 0) {
      const timer = window.setInterval(() => void refresh(), pollMs);
      return () => window.clearInterval(timer);
    }
    return undefined;
  }, [refresh, pollMs]);

  return { status, loading, refresh };
}
