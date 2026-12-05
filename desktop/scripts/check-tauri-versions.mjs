/**
 * Tauri 双端版本对齐门禁（npm ↔ Cargo）。
 *
 * 背景：Dependabot 把 npm 与 cargo 分成两组 PR，先后合并会出现
 * 「@tauri-apps/api 已升 2.13、Rust tauri 还锁 2.12」的单边漂移。
 * `tauri build` 在版本检查阶段直接退出，桌面发布整条链路阻断。
 * 这里在 desktop-lint 里提前比一遍 major.minor，失败信息直接给出要改的包。
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function readJson(rel) {
  return JSON.parse(fs.readFileSync(path.join(root, rel), "utf8"));
}

/** 从 package-lock 取实际安装版本（package.json 里是 ^range，不能反映真实 minor）。 */
function npmVersion(lock, name) {
  const entry = lock.packages?.[`node_modules/${name}`];
  if (!entry?.version) throw new Error(`package-lock.json 缺少 ${name}，先执行 npm install`);
  return entry.version;
}

/** Cargo.lock 按 [[package]] 分块，取 name/version。 */
function cargoVersions() {
  const text = fs.readFileSync(path.join(root, "src-tauri", "Cargo.lock"), "utf8");
  const versions = new Map();
  for (const block of text.split("[[package]]").slice(1)) {
    const name = /^name = "([^"]+)"/m.exec(block)?.[1];
    const version = /^version = "([^"]+)"/m.exec(block)?.[1];
    if (name && version) versions.set(name, version);
  }
  return versions;
}

/** 「2.13.0」→「2.13」：Tauri 的兼容边界在 minor，patch 允许不同。 */
function minor(version) {
  const [major, min] = version.split(".");
  return `${major}.${min}`;
}

const pkg = readJson("package.json");
const lock = readJson("package-lock.json");
const cargo = cargoVersions();

// api ↔ tauri；每个直接依赖的 @tauri-apps/plugin-x ↔ tauri-plugin-x。
// 只查 package.json 的直接依赖，避免把传递依赖误当成需要双端声明的包。
const plugins = Object.keys(pkg.dependencies ?? {}).filter((name) =>
  name.startsWith("@tauri-apps/plugin-"),
);
const pairs = [
  ["@tauri-apps/api", "tauri"],
  ...plugins.map((name) => [name, name.replace("@tauri-apps/", "tauri-")]),
];

console.log("\n=== Tauri 双端版本对齐检查（major.minor）===");
let failed = 0;

for (const [npmName, crateName] of pairs) {
  const npmV = npmVersion(lock, npmName);
  const crateV = cargo.get(crateName);
  if (!crateV) {
    console.log(`  ${npmName.padEnd(28)} ${npmV.padEnd(8)} <-> ${crateName.padEnd(28)} MISSING`);
    failed += 1;
    continue;
  }
  const ok = minor(npmV) === minor(crateV);
  console.log(
    `  ${npmName.padEnd(28)} ${npmV.padEnd(8)} <-> ${crateName.padEnd(28)} ${crateV.padEnd(8)} ${
      ok ? "OK" : "MISMATCH"
    }`,
  );
  if (!ok) failed += 1;
}

if (failed > 0) {
  console.error(`\n[tauri-version] FAIL：${failed} 对版本 minor 不一致。`);
  console.error("请同时升级 npm 包与 src-tauri/Cargo.lock：tauri build 会在版本检查阶段直接失败。");
  process.exit(1);
}
console.log(`\n[tauri-version] OK：${pairs.length} 对全部对齐`);
