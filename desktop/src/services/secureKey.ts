/**
 * v2.8 桌面端一键配置：本机 AI 密钥文件（~/.ruoyi-scan/ai.key）读写。
 *
 * 为什么走 Tauri 命令而不是引擎 HTTP 接口：
 * - Key 不经过任何 HTTP 请求体（引擎 /api/ai/config 只登记**文件引用**）；
 * - Key 不写 localStorage、不进日志/报告/提交，只存在于前端内存与本机密钥文件；
 * - 权限口径与引擎侧 lib/ai_config.py 一致（POSIX 0600 / 目录 0700，Windows 收紧 ACL）。
 *
 * 非桌面端环境（浏览器调试 / vitest）下这些函数会明确报「当前环境不可用」，
 * 由界面提示改用命令行配置，不静默失败。
 */
import { invoke } from "@tauri-apps/api/core";

export interface AiKeyState {
  path: string;
  exists: boolean;
}

export function tauriAvailable(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export async function aiKeyInfo(): Promise<AiKeyState | null> {
  if (!tauriAvailable()) return null;
  try {
    return await invoke<AiKeyState>("ai_key_info");
  } catch {
    return null;
  }
}

export async function writeAiKey(key: string): Promise<AiKeyState> {
  if (!tauriAvailable()) {
    throw new Error("当前环境无法写入本机密钥文件，请用命令行 --ai-setup 配置");
  }
  return invoke<AiKeyState>("write_ai_key", { key });
}

export async function clearAiKey(): Promise<AiKeyState> {
  if (!tauriAvailable()) {
    throw new Error("当前环境无法清除本机密钥文件，请手动删除 ~/.ruoyi-scan/ai.key");
  }
  return invoke<AiKeyState>("clear_ai_key");
}
