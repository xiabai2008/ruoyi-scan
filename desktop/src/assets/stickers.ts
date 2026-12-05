/**
 * 枚依贴纸立绘：六种心情各一张透明 PNG（由 design/desktop-redesign/tools/make-assets.mjs 生成）。
 * 只有 persona.ts 里 STICKER_OWNERS 列出的头像有立绘，其余头像在看板里用圆形头像。
 */
import confirmed from "./stickers/confirmed.png";
import done from "./stickers/done.png";
import idle from "./stickers/idle.png";
import offline from "./stickers/offline.png";
import scanning from "./stickers/scanning.png";
import unknown from "./stickers/unknown.png";
import type { Mood } from "../state/mei";

export const STICKERS: Record<Mood, string> = { idle, scanning, confirmed, unknown, done, offline };
