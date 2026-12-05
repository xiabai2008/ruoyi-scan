import { readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => readFile(path.join(root, p), 'utf8');
const [tpl, css, data, ui, views, main, assetsRaw] = await Promise.all([
  read('src/template.html'), read('src/styles.css'), read('src/data.js'),
  read('src/ui.js'), read('src/views.js'), read('src/main.js'), read('.cache/assets.json'),
]);
const assets = JSON.parse(assetsRaw);

const face = (family, weight, src) =>
  '@font-face{font-family:"' + family + '";font-style:normal;font-weight:' + weight + ';font-display:swap;src:url(' + src + ') format("woff2");}';
const fonts = [
  face('Smiley Sans', 400, assets.fonts.smiley),
  face('JetBrains Mono', 400, assets.fonts.mono400),
  face('JetBrains Mono', 500, assets.fonts.mono500),
  face('JetBrains Mono', 700, assets.fonts.mono700),
].join('\n');
const assetsJs = 'window.__ASSETS__=' + JSON.stringify({ stickers: assets.stickers, thumbs: assets.thumbs }) + ';';

const inject = (html, marker, body) => {
  if (!html.includes(marker)) throw new Error('模板缺少标记：' + marker);
  return html.replace(marker, () => body);
};

let html = tpl;
html = inject(html, '<!-- assets:start -->', '<!-- assets:start -->\n<style>\n' + fonts + '\n</style>\n<script>\n' + assetsJs + '\n</script>');
html = inject(html, '/*__STYLES__*/', css);
html = inject(html, '/*__DATA__*/', data);
html = inject(html, '/*__UI__*/', ui);
html = inject(html, '/*__VIEWS__*/', views);
html = inject(html, '/*__MAIN__*/', main);

const out = path.join(root, 'index.html');
await writeFile(out, html);
console.log('built ' + path.relative(process.cwd(), out) + ' · ' + (Buffer.byteLength(html) / 1024).toFixed(0) + ' KB');
