/** 工具状态卡片：只展示工具名与状态（成功/失败），不展示参数、凭据或证据原文 */
import { Icon } from "./icons";
import type { AgentToolCallRecord } from "../services/backend";

export const TOOL_LABELS: Record<string, string> = {
  list_plugins: "列出插件",
  get_capabilities: "能力分级",
  list_tasks: "列出扫描任务",
  list_reports: "列出可读报告",
  get_task: "读取任务状态",
  get_results: "读取扫描结果",
  get_report: "读取报告结论",
  get_ai_analysis: "读取 AI 说明",
  plan_rescan: "生成复扫计划",
  fingerprint: "在线指纹探测",
  probe: "可达性预检",
  submit_scan: "发起扫描",
};

export function AgentToolCall({ call }: { call: AgentToolCallRecord }) {
  const label = TOOL_LABELS[call.name] || call.name;
  return (
    <div className="agent-tool" data-ok={call.ok ? "1" : "0"} data-testid={"agent-tool-" + call.name}>
      <div className="agent-tool-h">
        <Icon n={call.ok ? "check" : "alert"} s={14} />
        <b>{label}</b>
        <span className="mono agent-tool-name">{call.name}</span>
        <span className="agent-tool-state">{call.ok ? "成功" : "失败"}</span>
      </div>
    </div>
  );
}
