# 枚依贴纸立绘

6 张透明 PNG 由 `design/desktop-redesign/tools/make-assets.mjs` 从 `../avatars/` 的预设头像生成。

## 素材与标识

- 源头像与这些贴纸均为 **AI 生成素材**，仓库内仅作桌面端界面装饰。
- 已入库的 6 张产物在生成时裁掉了原图右下角的「AI生成」水印（历史产物）。
- 生成脚本现已默认保留原图完整画面；只有显式设置 `CROP_WATERMARK=1` 才会裁切。
- **对外发布前必须确认素材来源/授权与 AIGC 标识口径**，不能默认沿用已裁切的贴纸。
  设置页「关于」已注明素材属性；若要发布，建议替换为有明确许可的素材或补充合规标识。

重新生成：

```bash
cd design/desktop-redesign
node tools/make-assets.mjs
node tools/build.mjs
```
