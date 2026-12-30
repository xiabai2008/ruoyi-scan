/** 工具调用卡片：只展示工具层真实返回的摘要/错误，不替引擎下结论 */
import { Icon } from "./icons";
import type { AgentToolCallRecord } from "../services/backend";

const TOOL_LABELS: Record<string, string> = {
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
  const args = call.arguments && Object.keys(call.arguments).length ? JSON.stringify(call.arguments) : "";
  return (
    <div className="agent-tool" data-ok={call.ok ? "1" : "0"} data-testid={"agent-tool-" + call.name}>
      <div className="agent-tool-h">
        <Icon n={call.ok ? "check" : "alert"} s={14} />
        <b>{label}</b>
        <span className="mono agent-tool-name">{call.name}</span>
        <span className="agent-tool-state">{call.ok ? "完成" : "失败"}</span>
      </div>
      {args ? <div className="agent-tool-args mono">{args}</div> : null}
      <div className="agent-tool-sum">{call.summary || call.error || ""}</div>
    </div>
  );
}
