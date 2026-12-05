#!/usr/bin/env node
/**
 * 原型素材生成 —— 把 desktop/src/assets/avatars 里的头像抠成「贴纸立绘」，
 * 并把字体一起转成 base64，写出 assets.json 供 build.mjs 内联进 index.html。
 *
 * 依赖：ffmpeg（解码 JPEG / 编码 PNG）、Node >= 18。无 npm 依赖，不改动仓库里的原图。
 *
 * 用法：
 *   node tools/make-assets.mjs [输出路径]        # 默认 ../.cache/assets.json
 *   SMILEY_WOFF2=<得意黑 woff2 路径> node tools/make-assets.mjs
 *
 * 流程（每张立绘）：
 *   1. 默认保留原图完整 1920x1920（含右下角「AI生成」水印）；只有显式设置
 *      CROP_WATERMARK=1 才裁掉底部 220px。对外发布前请确认素材授权与 AIGC 标识口径。
 *   2. 从画面边缘洪泛填充背景（近白 / 接近四角底色），只保留与顶边连通的背景，
 *      避免从底边、侧边漏进手臂、衣领等被墨线围住的白色区域
 *   3. 墨线外沿 3px 做软边：浅灰像素改成「墨色 + 按深度折算的 alpha」，去掉 JPEG 白边
 *   4. 3x 盒式降采样（预乘 alpha），到 640px 宽
 *   5. 距离变换做贴纸描边：白边 5px + 墨边 2px
 */
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..");
const REPO = path.resolve(ROOT, "..", "..");
const AVATARS = path.join(REPO, "desktop", "src", "assets", "avatars");
const OUT = path.resolve(process.argv[2] ?? path.join(ROOT, ".cache", "assets.json"));

const SRC_W = 1920;
const CROP_WATERMARK = process.env.CROP_WATERMARK === "1";
const CROP_H = CROP_WATERMARK ? 1700 : 1920;
if (CROP_WATERMARK) {
  console.warn("⚠️ CROP_WATERMARK=1：将裁掉原图右下角「AI生成」水印；仅限已确认授权与标识口径的使用场景。");
}
const SCALE = 3; // 1920 -> 640
const INK = [21, 21, 28];
const WHITE = [255, 255, 255];
const WHITE_RADIUS = 5;
const INK_RADIUS = 7.4;
const PAD = 10;
const CLOSE_R = 3; // 抠图前膨胀非背景掩膜的半径（px），用于堵住墨线断口

/** 扫描状态 -> 头像文件：表情跟着状态走 */
const STICKERS = {
  idle: "avatar_c04_classic_cel_shaded.jpg",
  scanning: "avatar_v04_frontal_gaze.jpg",
  confirmed: "avatar_v2_03_lollipop_wink.jpg",
  unknown: "avatar_v2_01_side_profile_rest_chin.jpg",
  done: "avatar_v01_lookback_smile.jpg",
  offline: "avatar_v2_02_tilt_back_tousle_hair.jpg",
};

/** 设置页头像选择器：全部 11 个预设 */
const THUMBS = {
  v01_smile: ["avatar_v01_lookback_smile.jpg", "回眸"],
  v02_pensive: ["avatar_v02_pensive_lookdown.jpg", "沉思"],
  v04_gaze: ["avatar_v04_frontal_gaze.jpg", "注视"],
  c01_citypop: ["avatar_c01_citypop_pastel.jpg", "CityPop"],
  c02_sunset: ["avatar_c02_sunset_warm.jpg", "落日"],
  c03_neon: ["avatar_c03_cyberpunk_neon.jpg", "霓虹"],
  c04_cel: ["avatar_c04_classic_cel_shaded.jpg", "赛璐璐"],
  v2_01_chin: ["avatar_v2_01_side_profile_rest_chin.jpg", "托腮"],
  v2_02_tousle: ["avatar_v2_02_tilt_back_tousle_hair.jpg", "乱发"],
  v2_03_lollipop: ["avatar_v2_03_lollipop_wink.jpg", "棒棒糖"],
  c2_02_wind: ["avatar_c2_02_wind_hair_sunset.jpg", "风吹"],
};

function ffmpeg(args, input) {
  const r = spawnSync("ffmpeg", ["-v", "error", ...args], { input, maxBuffer: 1 << 30 });
  if (r.status !== 0) throw new Error("ffmpeg 失败：" + r.stderr.toString());
  return r.stdout;
}

function decode(file, w, h) {
  const raw = ffmpeg(["-i", file, "-vf", `crop=${w}:${h}:0:0`, "-f", "rawvideo", "-pix_fmt", "rgba", "-"]);
  if (raw.length !== w * h * 4) throw new Error(`解码尺寸不符：${raw.length} != ${w * h * 4}`);
  return raw;
}

function encodePng(buf, w, h) {
  return ffmpeg(
    ["-y", "-f", "rawvideo", "-pix_fmt", "rgba", "-s", `${w}x${h}`, "-i", "-", "-frames:v", "1", "-f", "image2pipe", "-vcodec", "png", "-"],
    buf,
  );
}

/** 背景判定：近白，或接近四角底色 */
function makeBgTest(px, w, h) {
  const corner = (cx, cy) => {
    let r = 0, g = 0, b = 0, n = 0;
    for (let y = cy; y < cy + 8; y++) for (let x = cx; x < cx + 8; x++) {
      const i = (y * w + x) * 4;
      r += px[i]; g += px[i + 1]; b += px[i + 2]; n++;
    }
    return [r / n, g / n, b / n];
  };
  const refs = [corner(0, 0), corner(w - 8, 0), corner(0, h - 8), corner(w - 8, h - 8)];
  return (i) => {
    const r = px[i], g = px[i + 1], b = px[i + 2];
    if (Math.min(r, g, b) >= 249) return true;
    for (const ref of refs) {
      if (Math.abs(r - ref[0]) <= 18 && Math.abs(g - ref[1]) <= 18 && Math.abs(b - ref[2]) <= 18) return true;
    }
    return false;
  };
}

/** 抠图：返回 { px, w, h }（已裁到内容包围盒） */
function cutout(src, w, h) {
  const px = Buffer.from(src);
  const isBg = makeBgTest(px, w, h);
  const N = w * h;
  // 先把「非背景」掩膜膨胀 CLOSE_R 像素：墨线上 1~6px 的断口会被堵住，
  // 洪泛不会从断口漏进头发高光、五官等被墨线围住的白色区域。
  const solid = new Uint8Array(N);
  for (let p = 0; p < N; p++) solid[p] = isBg(p * 4) ? 0 : 1;
  const gap = distanceTo(solid, w, h);
  const filled = new Uint8Array(N);
  const stack = new Int32Array(N);
  let sp = 0;
  const push = (p) => {
    if (!filled[p] && !solid[p] && gap[p] > CLOSE_R) { filled[p] = 1; stack[sp++] = p; }
  };
  for (let x = 0; x < w; x++) { push(x); push((h - 1) * w + x); }
  for (let y = 0; y < h; y++) { push(y * w); push(y * w + w - 1); }
  while (sp) {
    const p = stack[--sp];
    const x = p % w, y = (p - x) / w;
    if (x > 0) push(p - 1);
    if (x < w - 1) push(p + 1);
    if (y > 0) push(p - w);
    if (y < h - 1) push(p + w);
  }

  // 只保留与顶边连通的背景分量（其余是从底边/侧边漏进封闭白色区域的填充）
  const label = new Uint8Array(N);
  let kept = 0, dropped = 0;
  for (let s = 0; s < N; s++) {
    if (!filled[s] || label[s]) continue;
    sp = 0; stack[sp++] = s; label[s] = 1;
    const comp = [s];
    let top = false;
    while (sp) {
      const p = stack[--sp];
      const x = p % w, y = (p - x) / w;
      if (y === 0) top = true;
      const nb = [];
      if (x > 0) nb.push(p - 1);
      if (x < w - 1) nb.push(p + 1);
      if (y > 0) nb.push(p - w);
      if (y < h - 1) nb.push(p + w);
      for (const q of nb) if (filled[q] && !label[q]) { label[q] = 1; stack[sp++] = q; comp.push(q); }
    }
    if (top) kept += comp.length;
    else { dropped += comp.length; for (const p of comp) filled[p] = 0; }
  }

  // 软边：背景外沿 3px 内的浅色像素 -> 墨色 + 按深度折算的 alpha
  const depth = new Uint8Array(N);
  sp = 0;
  for (let p = 0; p < N; p++) if (filled[p]) { depth[p] = 1; stack[sp++] = p; }
  while (sp) {
    const p = stack[--sp];
    if (depth[p] >= 4) continue;
    const x = p % w, y = (p - x) / w;
    const nb = [];
    if (x > 0) nb.push(p - 1);
    if (x < w - 1) nb.push(p + 1);
    if (y > 0) nb.push(p - w);
    if (y < h - 1) nb.push(p + w);
    for (const q of nb) if (!depth[q]) { depth[q] = depth[p] + 1; stack[sp++] = q; }
  }
  let softened = 0;
  for (let p = 0; p < N; p++) {
    const i = p * 4;
    if (filled[p]) { px[i + 3] = 0; continue; }
    if (depth[p]) {
      const m = Math.min(px[i], px[i + 1], px[i + 2]);
      if (m > 150) {
        px[i] = INK[0]; px[i + 1] = INK[1]; px[i + 2] = INK[2];
        px[i + 3] = Math.max(0, Math.min(255, Math.round(255 - m)));
        softened++;
      }
    }
  }

  // 包围盒
  let x0 = w, y0 = h, x1 = 0, y1 = 0;
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
    if (px[(y * w + x) * 4 + 3] > 8) {
      if (x < x0) x0 = x; if (x > x1) x1 = x;
      if (y < y0) y0 = y; if (y > y1) y1 = y;
    }
  }
  const cw = x1 - x0 + 1, ch = y1 - y0 + 1;
  const out = Buffer.alloc(cw * ch * 4);
  for (let y = 0; y < ch; y++) {
    px.copy(out, y * cw * 4, ((y0 + y) * w + x0) * 4, ((y0 + y) * w + x0 + cw) * 4);
  }
  return { px: out, w: cw, h: ch, stats: { kept, dropped, softened, bbox: [x0, y0, cw, ch] } };
}

/** 整数倍盒式降采样（预乘 alpha） */
function downscale(px, w, h, f) {
  const ow = Math.floor(w / f), oh = Math.floor(h / f);
  const out = Buffer.alloc(ow * oh * 4);
  for (let y = 0; y < oh; y++) for (let x = 0; x < ow; x++) {
    let r = 0, g = 0, b = 0, a = 0;
    for (let dy = 0; dy < f; dy++) for (let dx = 0; dx < f; dx++) {
      const i = ((y * f + dy) * w + x * f + dx) * 4;
      const al = px[i + 3];
      r += px[i] * al; g += px[i + 1] * al; b += px[i + 2] * al; a += al;
    }
    const o = (y * ow + x) * 4;
    if (a > 0) {
      out[o] = Math.round(r / a); out[o + 1] = Math.round(g / a); out[o + 2] = Math.round(b / a);
    }
    out[o + 3] = Math.round(a / (f * f));
  }
  return { px: out, w: ow, h: oh };
}

/** 倒角距离变换：每个像素到最近不透明像素的近似距离 */
function distanceToOpaque(px, w, h) {
  const mask = new Uint8Array(w * h);
  for (let p = 0; p < w * h; p++) mask[p] = px[p * 4 + 3] > 100 ? 1 : 0;
  return distanceTo(mask, w, h);
}

/** 倒角距离变换：每个像素到最近掩膜像素的近似距离（掩膜内为 0） */
function distanceTo(mask, w, h) {
  const INF = 1e9;
  const d = new Float32Array(w * h);
  for (let p = 0; p < w * h; p++) d[p] = mask[p] ? 0 : INF;
  const A = 1, B = Math.SQRT2;
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
    const p = y * w + x;
    let v = d[p];
    if (x > 0) v = Math.min(v, d[p - 1] + A);
    if (y > 0) {
      v = Math.min(v, d[p - w] + A);
      if (x > 0) v = Math.min(v, d[p - w - 1] + B);
      if (x < w - 1) v = Math.min(v, d[p - w + 1] + B);
    }
    d[p] = v;
  }
  for (let y = h - 1; y >= 0; y--) for (let x = w - 1; x >= 0; x--) {
    const p = y * w + x;
    let v = d[p];
    if (x < w - 1) v = Math.min(v, d[p + 1] + A);
    if (y < h - 1) {
      v = Math.min(v, d[p + w] + A);
      if (x < w - 1) v = Math.min(v, d[p + w + 1] + B);
      if (x > 0) v = Math.min(v, d[p + w - 1] + B);
    }
    d[p] = v;
  }
  return d;
}

/** 贴纸描边：角色 -> 白边 -> 墨边，四周留 PAD */
function sticker(px, w, h) {
  const d = distanceToOpaque(px, w, h);
  const W = w + PAD * 2, H = h + PAD * 2;
  const out = Buffer.alloc(W * H * 4);
  for (let y = 0; y < H; y++) for (let x = 0; x < W; x++) {
    const sx = x - PAD, sy = y - PAD;
    const o = (y * W + x) * 4;
    const inside = sx >= 0 && sy >= 0 && sx < w && sy < h;
    const a = inside ? px[(sy * w + sx) * 4 + 3] : 0;
    if (a >= 250) {
      const i = (sy * w + sx) * 4;
      out[o] = px[i]; out[o + 1] = px[i + 1]; out[o + 2] = px[i + 2]; out[o + 3] = 255;
      continue;
    }
    // 距离场在 PAD 外沿取不到值：越界时按最近边界像素的距离估算
    const cx = Math.max(0, Math.min(w - 1, sx)), cy = Math.max(0, Math.min(h - 1, sy));
    const dist = d[cy * w + cx] + Math.hypot(sx - cx, sy - cy);
    if (dist <= WHITE_RADIUS) {
      // 白边内部：把角色自身的半透明边缘按 alpha 叠到白底上
      const k = a / 255;
      out[o] = Math.round(WHITE[0] * (1 - k) + (inside ? px[(sy * w + sx) * 4] : 0) * k);
      out[o + 1] = Math.round(WHITE[1] * (1 - k) + (inside ? px[(sy * w + sx) * 4 + 1] : 0) * k);
      out[o + 2] = Math.round(WHITE[2] * (1 - k) + (inside ? px[(sy * w + sx) * 4 + 2] : 0) * k);
      out[o + 3] = 255;
    } else if (dist <= INK_RADIUS) {
      out[o] = INK[0]; out[o + 1] = INK[1]; out[o + 2] = INK[2]; out[o + 3] = 255;
    }
  }
  return { px: out, w: W, h: H };
}

function b64(buf, mime) {
  return `data:${mime};base64,${buf.toString("base64")}`;
}

const assets = { stickers: {}, thumbs: {}, fonts: {}, meta: {} };

for (const [state, file] of Object.entries(STICKERS)) {
  const full = path.join(AVATARS, file);
  const raw = decode(full, SRC_W, CROP_H);
  const cut = cutout(raw, SRC_W, CROP_H);
  const small = downscale(cut.px, cut.w, cut.h, SCALE);
  const st = sticker(small.px, small.w, small.h);
  const png = encodePng(st.px, st.w, st.h);
  assets.stickers[state] = b64(png, "image/png");
  if (process.env.PREVIEW_DIR) fs.writeFileSync(path.join(process.env.PREVIEW_DIR, `sticker-${state}.png`), png);
  assets.meta[state] = { file, w: st.w, h: st.h, kb: Math.round(png.length / 1024), ...cut.stats };
  console.log(`sticker ${state.padEnd(9)} ${st.w}x${st.h}  ${Math.round(png.length / 1024)} KB  bg=${cut.stats.kept} dropped=${cut.stats.dropped}`);
}

for (const [id, [file, label]] of Object.entries(THUMBS)) {
  const jpg = ffmpeg([
    "-i", path.join(AVATARS, file),
    "-vf", "crop=1600:1600:160:0,scale=144:144:flags=lanczos",
    "-frames:v", "1", "-f", "image2pipe", "-vcodec", "mjpeg", "-q:v", "4", "-",
  ]);
  assets.thumbs[id] = { label, file, src: b64(jpg, "image/jpeg") };
}
console.log(`thumbs   ${Object.keys(assets.thumbs).length} 张`);

// 字体：得意黑（展示）+ JetBrains Mono（数据/终端，取自 desktop/node_modules）
const monoDir = path.join(REPO, "desktop", "node_modules", "@fontsource", "jetbrains-mono", "files");
for (const w of [400, 500, 700]) {
  const f = path.join(monoDir, `jetbrains-mono-latin-${w}-normal.woff2`);
  if (fs.existsSync(f)) assets.fonts[`mono${w}`] = b64(fs.readFileSync(f), "font/woff2");
}
const smiley = process.env.SMILEY_WOFF2;
if (smiley && fs.existsSync(smiley)) {
  assets.fonts.smiley = b64(fs.readFileSync(smiley), "font/woff2");
  console.log(`font     smiley ${Math.round(fs.statSync(smiley).size / 1024)} KB`);
} else {
  console.log("font     得意黑缺失（SMILEY_WOFF2 未设置或路径不存在），build.mjs 会退回系统字体");
}

fs.mkdirSync(path.dirname(OUT), { recursive: true });
fs.writeFileSync(OUT, JSON.stringify(assets));
console.log(`写出 ${OUT}（${Math.round(fs.statSync(OUT).size / 1024)} KB）`);
