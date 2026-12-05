/**
 * 抓取桌面端 README 展示截图（6 个页面）
 *
 * 前置条件：
 *   1. vite dev 已运行：cd desktop && npm run dev（默认 http://localhost:5173）
 *   2. 引擎已运行：desktop/engine/dist/ruoyi-scan-engine.exe --serve --host 127.0.0.1 \
 *        --port 8123 --cors-origins "http://localhost:5173,http://127.0.0.1:5173"
 *
 * 用法：node desktop/scripts/capture-readme-shots.cjs
 * 产物：docs/images/desktop-0*.png（1440×900 @2x）
 *
 * 说明（2026-12 重写）：旧版按「描边波普」改版前的 DOM 编写，选择器全部失效。
 * 新版按当前结构：左侧 nav[aria-label=主导航] 的按钮文案切页 + 每页一个文本锚点确认渲染完成。
 */
const path = require("path");
const fs = require("fs");
const puppeteer = require("C:/Users/HZR/AppData/Roaming/npm/node_modules/puppeteer");

const CHROME = "C:/Program Files/Google/Chrome/Application/chrome.exe";
const URL = process.env.UI_URL || "http://localhost:5173";
const OUT = path.join(__dirname, "..", "..", "docs", "images");

const PAGES = [
  { file: "desktop-01-overview.png", nav: "总览", anchor: "今天扫得怎么样" },
  { file: "desktop-02-livescan.png", nav: "扫描现场", anchor: "判定结果" },
  { file: "desktop-03-vulndb.png", nav: "漏洞库", anchor: "插件清单" },
  { file: "desktop-04-assets.png", nav: "资产管理", anchor: "目标清单" },
  { file: "desktop-05-reports.png", nav: "报告中心", anchor: "导出报告" },
  { file: "desktop-06-settings.png", nav: "设置", anchor: "设置中心" },
];

async function clickNav(page, label) {
  const ok = await page.evaluate((l) => {
    const btn = Array.from(document.querySelectorAll('nav[aria-label="主导航"] button')).find((b) => b.innerText.trim() === l);
    if (!btn) return false;
    btn.click();
    return true;
  }, label);
  if (!ok) throw new Error("找不到导航项：" + label);
}

async function waitText(page, text, timeout = 12000) {
  await page.waitForFunction((t) => (document.querySelector("main")?.innerText || "").includes(t), { timeout }, text);
}

(async () => {
  if (!fs.existsSync(CHROME)) throw new Error("找不到 Chrome：" + CHROME);
  if (!fs.existsSync(OUT)) fs.mkdirSync(OUT, { recursive: true });

  const browser = await puppeteer.launch({
    executablePath: CHROME,
    headless: "new",
    defaultViewport: { width: 1440, height: 900, deviceScaleFactor: 2 },
  });
  const page = await browser.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("console", (m) => {
    // 资源 404 不算失败（字体/头像按需加载，离线引擎时也会 404）
    if (m.type() === "error" && !/Failed to load resource/i.test(m.text())) errors.push(m.text());
  });

  await page.goto(URL, { waitUntil: "networkidle2", timeout: 30000 });
  await page.waitForSelector('nav[aria-label="主导航"]', { timeout: 15000 });

  const shots = [];
  for (const p of PAGES) {
    await clickNav(page, p.nav);
    await waitText(page, p.anchor);
    // 等主题过渡/动画结束，避免截到半透明中间态
    await new Promise((r) => setTimeout(r, 700));
    const target = path.join(OUT, p.file);
    await page.screenshot({ path: target });
    const size = fs.statSync(target).size;
    shots.push(`${p.file} ${(size / 1024).toFixed(0)} KB`);
    console.log("OK", p.nav, "->", target, size);
  }

  await browser.close();
  if (errors.length) {
    console.error("页面存在脚本错误，截图可能不可信：");
    for (const e of errors.slice(0, 10)) console.error("  -", e);
    process.exit(1);
  }
  console.log("完成：", shots.join(" / "));
})().catch((e) => {
  console.error("截图失败：", e?.message || e);
  process.exit(1);
});
