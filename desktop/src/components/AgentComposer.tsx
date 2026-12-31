/** 对话输入框：未启用/忙碌时禁用；Enter 发送，Shift+Enter 换行 */
import { useState } from "react";
import { Icon } from "./icons";

export function AgentComposer({
  disabled,
  busy,
  onSend,
}: {
  disabled?: boolean;
  busy?: boolean;
  onSend: (text: string) => void;
}) {
  const [text, setText] = useState("");
  const canSend = !disabled && !busy && text.trim().length > 0;
  const submit = () => {
    if (!canSend) return;
    const value = text.trim();
    setText("");
    onSend(value);
  };
  return (
    <form
      className="agent-composer"
      onSubmit={(e) => {
        e.preventDefault();
        submit();
      }}
    >
      <textarea
        value={text}
        onChange={(e) => setText(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter" && !e.shiftKey) {
            e.preventDefault();
            submit();
          }
        }}
        placeholder={disabled ? "枚依助手未启用" : "用自然语言问我：查任务、看结果、出复扫计划、解释结论与修复…"}
        rows={2}
        disabled={disabled || busy}
        aria-label="给枚依助手发消息"
        data-testid="agent-input"
      />
      <button type="submit" className="btn btn-primary" disabled={!canSend} data-testid="agent-send">
        <Icon n="arrow" s={16} />
        {busy ? "思考中…" : "发送"}
      </button>
    </form>
  );
}
