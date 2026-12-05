/**
 * 枚依 · 分镜看板（签名元素）：贴纸立绘 + 台词气泡 + 状态胶囊。
 * 心情来自 state/mei.ts；有贴纸的头像用六种心情的立绘，其余头像退回圆形头像。
 */
import { useEffect } from "react";
import { STICKERS } from "../assets/stickers";
import { hasSticker } from "../persona";
import { MOODS, meiLine, useMei } from "../state/mei";
import { operatorAvatarSrc, usePersona } from "../state/PersonaCtx";
import { cssVars } from "./pop";

// 同一心情下换页 / 重渲染不重放入场动画：只有心情或台词真的变了才重播
let lastKey = -1;

export function MeiBoard({ compact }: { compact?: boolean }) {
  const { operator } = usePersona();
  const mei = useMei();
  const m = MOODS[mei.mood];
  const sticker = hasSticker(operator.id);
  const still = lastKey === mei.key;

  useEffect(() => {
    lastKey = mei.key;
  }, [mei.key]);

  return (
    <section
      className={"mei" + (compact ? " compact" : "") + (sticker ? "" : " portrait") + (still ? " still" : "")}
      data-mood={mei.mood}
      style={cssVars({ "--mei-bg": m.bg, "--mei-fg": m.fg })}
      aria-label="枚依看板"
    >
      <div className="mei-fx" />
      <div className="mei-h">
        <span className="tag">枚依</span>
        <span className="eyebrow">OPERATOR · {m.st}</span>
      </div>
      {operator.speak ? (
        <p className="bubble" role="status" key={"b" + mei.key}>
          {meiLine(mei)}
        </p>
      ) : null}
      {sticker ? (
        <img className="mei-sticker" key={"s" + mei.key} src={STICKERS[mei.mood]} alt="" draggable={false} />
      ) : (
        <img className="mei-sticker portrait" src={operatorAvatarSrc(operator)} alt="" draggable={false} />
      )}
      <div className="mei-state">{m.st}</div>
    </section>
  );
}
