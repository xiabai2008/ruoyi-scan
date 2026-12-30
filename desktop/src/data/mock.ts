/** 导航与界面共用的小型类型 / 常量（演示数据已随原型下线，页面全部接真实后端） */
import type { IconName } from "../components/icons";

export type Verdict = "CONFIRMED" | "SAFE" | "UNKNOWN";
export type Severity = "CRITICAL" | "HIGH" | "MED" | "LOW";

export const NAV = [
  { id: "assistant", num: "1", label: "枚依助手", icon: "assistant" },
  { id: "overview", num: "2", label: "总览", icon: "overview" },
  { id: "livescan", num: "3", label: "扫描现场", icon: "scan" },
  { id: "vulndb", num: "4", label: "漏洞库", icon: "vulndb" },
  { id: "assets", num: "5", label: "资产管理", icon: "assets" },
  { id: "reports", num: "6", label: "报告中心", icon: "reports" },
  { id: "schedules", num: "7", label: "定时任务", icon: "schedules" },
  { id: "settings", num: "8", label: "设置", icon: "settings" },
] as const satisfies readonly { id: string; num: string; label: string; icon: IconName }[];

export type ViewId = (typeof NAV)[number]["id"];
