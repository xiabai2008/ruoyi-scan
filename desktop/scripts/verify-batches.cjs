/**
 * 三批次（主题自由化 / 视觉签名 / 桌面 Widgets）端到端验证。
 * puppeteer + 本机 Chrome headless → vite 5173。
 *
 * 前置条件：cd desktop && npm run dev
 * 用法：node desktop/scripts/verify-batches.cjs
 *
 * 覆盖（2026-12 按新版「描边波普」DOM 重写）：
 *   1. 主题包可切换（日间 描边波普 ↔ 夜间 墨色霓虹），data-theme 跟随
 *   2. 数据字体：等宽 / 复古终端 / 像素街机，切换后 --f-mono 变化
 *   3. CRT 扫描线开关写 html[data-crt]
 *   4. 桌面挂件：开启后总览出现 .widget；**设置页必须不渲染**（v21-10 挂件避让），
 *      关闭后总览也消失
 *   5. 控制台零脚本错误（资源 404 不计）
 */
const puppeteer = require("C:/Users/HZR/AppData/Roaming/npm/node_modules/puppeteer");

const CHROME = "C:/Program Files/Google/Chrome/Application/chrome.exe";
const URL = process.env.UI_URL || "http://localhost:5173";
const results = [];

function ok(name, cond, extra = "") {
  results.push({ name, pass: !!cond, extra });
  console.log((cond ? "PASS " : "FAIL ") + name + (extra ? " | " + extra : ""));
}

async function clickNav(page, label) {
  const found = await page.evaluate((l) => {
    const b = Array.from(document.querySelectorAll('nav[aria-label="主导航"] button')).find((x) => x.innerText.trim() === l);
    if (!b) return false;
    b.click();
    return true;
  }, label);
  if (!found) throw new Error("找不到导航项：" + label);
  await new Promise((r) => setTimeout(r, 500));
}

async function switchOn(page, label) {
  const state = await page.evaluate((l) => {
    const sw = document.querySelector(`button[role="switch"][aria-label="${l}"]`);
    return sw ? sw.getAttribute("aria-pressed") : null;
  }, label);
  return state === "true";
}

async function toggle(page, label) {
  const clicked = await page.evaluate((l) => {
    const sw = document.querySelector(`button[role="switch"][aria-label="${l}"]`);
    if (!sw) return false;
    sw.click();
    return true;
  }, label);
  await new Promise((r) => setTimeout(r, 400));
  return clicked;
}

(async () => {
  const browser = await puppeteer.launch({
    executablePath: CHROME,
    headless: "new",
    defaultViewport: { width: 1440, height: 900, deviceScaleFactor: 2 },
  });
  const page = await browser.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("console", (m) => {
    if (m.type() === "error" && !/Failed to load resource/i.test(m.text())) errors.push(m.text());
  });

  // 复位挂件偏好，保证从「全关」开始（不污染用户已有设置：脚本结束会再关一次）
  await page.evaluateOnNewDocument(() => {
    if (!localStorage.getItem("rs.widgets")) {
      localStorage.setItem("rs.widgets", JSON.stringify({ findings: false, engine: false, progress: false }));
    }
  });

  await page.goto(URL, { waitUntil: "networkidle2", timeout: 30000 });
  await page.waitForSelector('nav[aria-label="主导航"]', { timeout: 15000 });
  ok("默认不渲染挂件", (await page.$$(".widget")).length === 0);

  await clickNav(page, "设置");
  // 主题包在「主题与强调色」分区；字体/CRT/挂件在「外观」分区
  await page.evaluate(() => {
    const b = Array.from(document.querySelectorAll("main button")).find((x) => x.innerText.trim() === "主题与强调色");
    if (b) b.click();
  });
  await new Promise((r) => setTimeout(r, 600));

  const themeCards = await page.$$(".theme-card");
  ok("主题包卡片渲染", themeCards.length >= 2, "cards=" + themeCards.length);

  const themeBefore = await page.evaluate(() => document.documentElement.dataset.theme);
  await page.evaluate(() => {
    const card = document.querySelector('.theme-card[data-theme="night"]');
    card?.click();
  });
  await new Promise((r) => setTimeout(r, 600));
  const themeNight = await page.evaluate(() => document.documentElement.dataset.theme);
  ok("切换到夜间主题", themeNight !== themeBefore && themeNight.length > 0, themeBefore + " -> " + themeNight);
  await page.evaluate(() => {
    const card = document.querySelector('.theme-card[data-theme="day"]');
    card?.click();
  });
  await new Promise((r) => setTimeout(r, 500));
  const themeDay = await page.evaluate(() => document.documentElement.dataset.theme);
  ok("切回日间主题", themeDay !== themeNight, themeNight + " -> " + themeDay);

  await page.evaluate(() => {
    const b = Array.from(document.querySelectorAll("main button")).find((x) => x.innerText.trim() === "外观");
    if (b) b.click();
  });
  await new Promise((r) => setTimeout(r, 500));

  const fontBefore = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue("--f-mono").trim());
  await page.evaluate(() => {
    const b = Array.from(document.querySelectorAll("main button")).find((x) => x.innerText.trim() === "复古终端");
    b?.click();
  });
  await new Promise((r) => setTimeout(r, 900));
  const fontRetro = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue("--f-mono").trim());
  ok("数据字体切换（复古终端）", fontRetro !== fontBefore, fontRetro.slice(0, 40));
  await page.evaluate(() => {
    const b = Array.from(document.querySelectorAll("main button")).find((x) => x.innerText.trim() === "等宽");
    b?.click();
  });
  await new Promise((r) => setTimeout(r, 400));

  const crtBefore = await page.evaluate(() => document.documentElement.dataset.crt);
  ok("CRT 开关存在", (await page.$('button[role="switch"][aria-label="CRT 扫描线"]')) !== null);
  await toggle(page, "CRT 扫描线");
  const crtAfter = await page.evaluate(() => document.documentElement.dataset.crt);
  ok("CRT 开关写 data-crt", crtBefore !== crtAfter, crtBefore + " -> " + crtAfter);
  await toggle(page, "CRT 扫描线");

  // 挂件：设置页开启「发现数」→ 总览出现，设置页不渲染
  ok("挂件开关存在（发现数）", (await page.$('button[role="switch"][aria-label="发现数"]')) !== null);
  if (!(await switchOn(page, "发现数"))) await toggle(page, "发现数");
  ok("设置页开启后发现数开关为开", await switchOn(page, "发现数"));
  ok("设置页不渲染挂件（避让）", (await page.$$(".widget")).length === 0);

  await clickNav(page, "总览");
  const widgetsOnOverview = await page.$$(".widget");
  ok("总览渲染挂件", widgetsOnOverview.length >= 1, "count=" + widgetsOnOverview.length);

  await clickNav(page, "设置");
  await page.evaluate(() => {
    const b = Array.from(document.querySelectorAll("main button")).find((x) => x.innerText.trim() === "外观");
    if (b) b.click();
  });
  await new Promise((r) => setTimeout(r, 500));
  ok("回到设置页仍不渲染挂件", (await page.$$(".widget")).length === 0);

  if (await switchOn(page, "发现数")) await toggle(page, "发现数");
  ok("关闭后发现数开关为关", !(await switchOn(page, "发现数")));
  await clickNav(page, "总览");
  ok("关闭后总览不再渲染挂件", (await page.$$(".widget")).length === 0);

  await page.screenshot({ path: require("path").join(__dirname, "..", ".cache", "verify-batches.png") }).catch(() => {});
  await browser.close();

  const failed = results.filter((r) => !r.pass);
  if (errors.length) {
    console.error("控制台脚本错误：");
    for (const e of errors.slice(0, 8)) console.error("  -", e);
  }
  console.log(`\n${results.length - failed.length}/${results.length} 通过`);
  process.exit(failed.length || errors.length ? 1 : 0);
})().catch((e) => {
  console.error("验证脚本异常：", e?.message || e);
  process.exit(1);
});
