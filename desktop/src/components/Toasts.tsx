import { dismissToast, useToasts } from "../state/toast";

/** 右下角提示条容器：挂在 Shell 里，内容由 state/toast.ts 推送 */
export function Toasts() {
  const items = useToasts();
  if (items.length === 0) return null;
  return (
    <div className="toasts" aria-live="polite">
      {items.map((t) => (
        <div className="toast" key={t.id} onClick={() => dismissToast(t.id)}>
          <b>{t.title}</b>
          {t.text ? <span>{t.text}</span> : null}
        </div>
      ))}
    </div>
  );
}
