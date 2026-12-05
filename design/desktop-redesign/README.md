# Ruoyi-Scan 桌面端重设计原型 · 描边波普

先运行 `node tools/build.mjs`，再双击生成的 `index.html`：单文件、字体与立绘全部内联（约 3.5 MB），不需要联网，也不需要起服务。构建产物与素材缓存不入库。

## 目录

| 路径 | 作用 |
| --- | --- |
| `index.html` | 构建产物（不入库）：`node tools/build.mjs` 生成 |
| `src/styles.css` | 设计系统：token、日/夜主题、全部组件 |
| `src/data.js` | 插件、模式、报告格式取自项目真实信息；任务与发现是演示数据 |
| `src/ui.js` | 状态、图标、原子组件、枚依状态机、派生统计 |
| `src/views.js` | 7 个页面 + 新建扫描 / 新建计划 / 结果抽屉 / 插件抽屉 / 命令面板 |
| `src/main.js` | 外壳、事件委托、模拟扫描、快捷键、音效、提示 |
| `src/template.html` | 构建模板 |
| `tools/build.mjs` | 把 `src` 与素材合成单文件 |
| `tools/make-assets.mjs` | 从头像生成贴纸立绘与字体（需要 Node 与 ffmpeg） |
| `.cache/assets.json` | 素材缓存（6 张贴纸、11 张头像、字体；不入库） |

重新构建：`node tools/build.mjs`。重新生成素材：`node tools/make-assets.mjs`。

## 素材与许可

- **得意黑 Smiley Sans**：SIL Open Font License 1.1，许可全文见
  `desktop/src/assets/fonts/OFL.txt`；分发时需随包保留该许可文本。
- **枚依头像与派生的 6 张贴纸**：AI 生成素材，仓库内仅作界面装饰。`tools/make-assets.mjs`
  默认保留原图右下角的「AI生成」水印；只有显式设置 `CROP_WATERMARK=1` 才会裁切。
  对外发布前必须确认素材来源/授权与 AIGC 标识口径，不能默认沿用已裁切的贴纸。
- **JetBrains Mono**：SIL Open Font License 1.1，由 `@fontsource/jetbrains-mono` 依赖提供。

## 设计 token

- 墨 `#15151C`、底 `#EEF0F7`（网点）、纸白面板；2px 墨线、硬投影、圆角 14px。
- 波普三原色：电光蓝 `#2B5CFF`、荧光粉 `#FF3D8B`、柠檬黄 `#FFD93B`。
- 三态语义色：命中 `#FF3B4E`、安全 `#0FB884`、待定 `#FF9A1F`（待定额外用虚线描边与斜纹）。
- 规则：语义色只做填充、描边和图标，小字一律用墨色；不靠颜色单独传意。
- 字体：标题用得意黑 Smiley Sans（OFL 1.1），正文用系统中文黑体，数据用 JetBrains Mono。
- 夜间主题「墨色霓虹」：线条翻亮，硬投影换成电光蓝；6 个强调色各有一套日/夜取值。

## 覆盖范围

- 页面：总览、扫描现场、漏洞库、资产管理、报告中心、定时任务、设置。
- 浮层：新建扫描、结果抽屉、插件抽屉、命令面板、新建定时计划。
- 交互：模拟扫描（终端流、进度、印章、枚依换表情与台词）、Ctrl K 命令面板、Ctrl N 新建、Ctrl Enter 提交、Esc 关闭、Alt 1–7 导航。
- 侧栏「原型演示」：模拟扫描、注入命中、引擎离线/恢复。

## 移植到 desktop/src 的要点

1. 现有主题系统可以保留：日间 / 夜间两套主题 + 6 个强调色，强调色只需接管 `--blue`、`--blue-tint`、`--blue-text` 三个 token。
2. 需要新增结构 token：线宽、硬投影、圆角、三套字体。
3. 贴纸立绘：把 `.cache/assets.json` 里的 6 张透明 PNG 放进 `desktop/src/assets/stickers/`，按心情（idle / scanning / confirmed / unknown / done / offline）引用；其余 5 个头像暂时用圆形头像。
4. 枚依状态机：扫描事件 → 心情 → 立绘、台词、音效，三者共用一个状态，不要各写一份。
5. 原型里没有接真实后端：WebSocket 事件、报告文件生成（原型只导出文本摘要）、在线更新都还是占位。
