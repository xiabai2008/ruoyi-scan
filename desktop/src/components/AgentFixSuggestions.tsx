/** 修复建议与 diff 只读展示：语料来自引擎/插件 fix / fix_detail，不提供任何写操作按钮 */
import type { AgentEvidenceRef } from "../services/backend";

export interface AgentFixItem {
  name: string;
  url?: string;
  status?: string;
  fix?: string;
  fix_detail?: string;
}

export function collectFixItems(refs?: AgentEvidenceRef[]): AgentFixItem[] {
  const out: AgentFixItem[] = [];
  for (const ref of refs || []) {
    const items = Array.isArray(ref.items) ? ref.items : [];
    for (const raw of items) {
      if (!raw || typeof raw !== "object") continue;
      const fix = typeof raw.fix === "string" ? raw.fix : "";
      const detail = typeof raw.fix_detail === "string" ? raw.fix_detail : "";
      if (!fix && !detail) continue;
      out.push({
        name: typeof raw.name === "string" ? raw.name : "",
        url: typeof raw.url === "string" ? raw.url : "",
        status: typeof raw.status === "string" ? raw.status : "",
        fix,
        fix_detail: detail,
      });
    }
  }
  return out;
}

export function AgentFixSuggestions({ refs }: { refs?: AgentEvidenceRef[] }) {
  const items = collectFixItems(refs);
  if (!items.length) return null;
  return (
    <div className="agent-fixes" data-testid="agent-fixes" data-readonly="1">
      <span className="agent-fixes-h">修复建议（只读，来自引擎/插件语料）</span>
      {items.map((item, idx) => (
        <div className="agent-fix" data-testid="agent-fix" key={(item.name || "fix") + "-" + idx}>
          <div className="agent-fix-h">
            <b>{item.name || "未命名条目"}</b>
            {item.status ? <span className="agent-fix-tag">{item.status}</span> : null}
          </div>
          {item.url ? <div className="agent-fix-url mono">{item.url}</div> : null}
          {item.fix ? <p className="agent-fix-sum">{item.fix}</p> : null}
          {item.fix_detail ? (
            <pre className="agent-fix-diff" data-testid="agent-fix-diff" data-readonly="1">
              {item.fix_detail}
            </pre>
          ) : null}
        </div>
      ))}
      <p className="agent-fixes-hint">只读展示：不会修改文件、不会执行命令，也不提供一键修复。</p>
    </div>
  );
}
