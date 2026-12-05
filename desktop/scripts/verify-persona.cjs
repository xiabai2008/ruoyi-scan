/**
 * 操作员人格端到端验证（puppeteer + 本机 Chrome headless → vite dev 5173）
 *
 * 前置条件：cd desktop && npm run dev（引擎可选；离线时只跳过引擎相关断言）
 * 用法：node desktop/scripts/verify-persona.cjs
 *
 * 覆盖（2026-12 按新版「描边波普」DOM 重写）：
 *   1. 侧栏操作员卡渲染（头像 / 代号 / 状态行）
 *   2. 设置 →「操作员 · 枚依」：11 个预设 + 自定义 + 代号/口头禅输入
 *   3. 点预设头像 → 选中态切换 + 侧栏头像变化 + localStorage(rs.operator) 持久化
 *   4. 改代号/口头禅 → 保存后侧栏实时更新并持久化
 *   5. 主题按钮切换 data-theme（日间 ↔ 夜间）
 *   6. 「重置操作员」还原默认
 *   7. 控制台零脚本错误（资源 404 不计）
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

async function sidebar(page) {
  return page.evaluate(() => {
    const card = document.querySelector(".opcard");
    return {
      nm: card?.querySelector(".nm")?.innerText.trim() || "",
      st: card?.querySelector(".st")?.innerText.trim() || "",
      avatar: card?.querySelector("img")?.getAttribute("src") || "",
    };
  });
}

async function clickSaveFor(page, inputId) {
  const done = await page.evaluate((id) => {
    const input = document.getElementById(id);
    if (!input) return false;
    const btn = Array.from(input.closest(".inline")?.querySelectorAll("button") || []).find((b) => b.innerText.trim() === "保存");
    if (!btn) return false;
    btn.click();
    return true;
  }, inputId);
  await new Promise((r) => setTimeout(r, 400));
  return done;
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

  await page.goto(URL, { waitUntil: "networkidle2", timeout: 30000 });
  await page.waitForSelector(".opcard", { timeout: 15000 });

  const before = await sidebar(page);
  ok("侧栏操作员卡渲染", before.nm.length > 0 && before.avatar.length > 0, JSON.stringify(before));

  await clickNav(page, "设置");
  await page.evaluate(() => {
    const b = Array.from(document.querySelectorAll("main button")).find((x) => x.innerText.includes("操作员 · 枚依"));
    if (b) b.click();
  });
  await new Promise((r) => setTimeout(r, 700));

  const dom = await page.evaluate(() => ({
    presets: document.querySelectorAll('main button[role="radio"][title*="枚依"]').length,
    custom: Array.from(document.querySelectorAll("main button")).some((b) => b.innerText.includes("自定义")),
    callsign: !!document.getElementById("op-callsign"),
    greet: !!document.getElementById("op-greet"),
  }));
  ok("11 个预设头像", dom.presets >= 11, "presets=" + dom.presets);
  ok("自定义头像入口", dom.custom);
  ok("代号 / 口头禅输入框", dom.callsign && dom.greet);

  // 点第二个预设（沉思）→ 选中态 + 侧栏头像变化 + 持久化
  const clicked = await page.evaluate(() => {
    const radio = Array.from(document.querySelectorAll('main button[role="radio"][title*="沉思"]'))[0];
    if (!radio) return "";
    radio.click();
    return radio.getAttribute("title") || "";
  });
  await new Promise((r) => setTimeout(r, 500));
  const afterPreset = await sidebar(page);
  const checked = await page.evaluate(() => {
    const radio = Array.from(document.querySelectorAll('main button[role="radio"][title*="沉思"]'))[0];
    return radio?.getAttribute("aria-checked") === "true";
  });
  ok("预设可切换且选中态正确", clicked.length > 0 && checked, "title=" + clicked);
  ok("侧栏头像随预设变化", afterPreset.avatar !== before.avatar);
  const stored = await page.evaluate(() => {
    try {
      return JSON.parse(localStorage.getItem("rs.operator") || "null");
    } catch {
      return null;
    }
  });
  ok("localStorage(rs.operator) 已持久化", !!stored && !!stored.id, JSON.stringify(stored));

  // 改代号
  await page.click("#op-callsign", { clickCount: 3 });
  await page.type("#op-callsign", "验收员");
  ok("代号保存按钮可点", await clickSaveFor(page, "op-callsign"));
  const afterName = await sidebar(page);
  ok("侧栏代号实时更新", afterName.nm.includes("验收员"), afterName.nm);

  // 改口头禅
  await page.click("#op-greet", { clickCount: 3 });
  await page.type("#op-greet", "验收问候语");
  ok("口头禅保存按钮可点", await clickSaveFor(page, "op-greet"));
  const afterGreet = await sidebar(page);
  ok("侧栏问候语实时更新", afterGreet.st.includes("验收问候语"), afterGreet.st);

  // 主题切换
  const themeBefore = await page.evaluate(() => document.documentElement.dataset.theme);
  await page.click('button[aria-label="切换日间或夜间主题"]');
  await new Promise((r) => setTimeout(r, 500));
  const themeAfter = await page.evaluate(() => document.documentElement.dataset.theme);
  ok("主题按钮切换 data-theme", themeBefore !== themeAfter, themeBefore + " -> " + themeAfter);
  await page.click('button[aria-label="切换日间或夜间主题"]');
  await new Promise((r) => setTimeout(r, 300));

  // 重置操作员
  const resetClicked = await page.evaluate(() => {
    const b = Array.from(document.querySelectorAll("main button")).find((x) => x.innerText.trim() === "重置" && x.closest(".panel"));
    const panelReset = Array.from(document.querySelectorAll("main button")).filter((x) => x.innerText.trim() === "重置").pop();
    (panelReset || b)?.click();
    return !!(panelReset || b);
  });
  await new Promise((r) => setTimeout(r, 500));
  const afterReset = await sidebar(page);
  ok("重置操作员还原默认", resetClicked && afterReset.nm.includes("枚依") && !afterReset.st.includes("验收问候语"), afterReset.nm + " | " + afterReset.st);

  await page.screenshot({ path: require("path").join(__dirname, "..", ".cache", "verify-persona.png") }).catch(() => {});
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
