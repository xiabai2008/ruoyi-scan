/* ============================================================
   UI 层：状态、工具、图标、原子组件、枚依状态机
   ============================================================ */
const A = window.__ASSETS__ || { stickers: {}, thumbs: {} };
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const pad2 = (n) => String(n).padStart(2, '0');
const fmtDur = (s) => { s = Math.max(0, Math.round(s)); const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), x = s % 60; return h ? h + ':' + pad2(m) + ':' + pad2(x) : m + ':' + pad2(x); };
const shortTarget = (u) => String(u).replace(/^https?:\/\//, '');
const hhmmss = (d) => pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
const pick = (a) => a[Math.floor(Math.random() * a.length)];
const hash = (s) => { let h = 0; for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0; return h; };

/* 全局状态：视图、偏好、演示控件 */
const S = {
  view: 'overview', taskId: '55270d1c',
  theme: 'day', accent: 'blue', sound: true, crt: false, motion: true, voice: true, avatar: 'c04_cel',
  mood: 'idle', line: '', meiKey: '',
  engine: true, sim: null, armed: null, overlay: null, modal: null,
  vdb: { pkg: 'all', sev: 'all', q: '' }, assetQ: '',
  report: { task: '55270d1c', fmts: ['html', 'pdf'], evidence: true, repro: true, fix: true, mask: true },
  exports: [
    { id: '55270d1c', fmt: 'html', size: '412 KB', at: '12-05 17:46' },
    { id: '55270d1c', fmt: 'pdf', size: '286 KB', at: '12-05 17:46' },
    { id: '9e8b3c46', fmt: 'sarif', size: '64 KB', at: '12-04 10:17' },
    { id: 'd51f0b7a', fmt: 'xlsx', size: '31 KB', at: '12-03 15:33' },
    { id: 'a6c2e84b', fmt: 'docx', size: '198 KB', at: '12-02 09:12' },
  ],
  sched: SCHEDULES.map((j) => Object.assign({}, j)),
  scan: { conc: 3, timeout: 10, proxy: '', ssl: false, autoreport: true, fmts: ['html'] },
  setTab: 'look', cmd: { q: '', i: 0, items: [] },
  logs: {}, logCur: {},
};

/* ---------- 图标（24 网格，2px 描边） ---------- */
const ICONS = {
  overview: '<path d="M3 13a9 9 0 0 1 18 0"/><path d="M12 13l4.5-4.5"/><path d="M3 13h3M18 13h3"/>',
  scan: '<circle cx="12" cy="12" r="7.5"/><path d="M12 2v5M12 17v5M2 12h5M17 12h5"/><path d="M12 12h.01"/>',
  vulndb: '<path d="M12 3l7.5 3v5.5c0 4.4-3 7.6-7.5 9.5c-4.5-1.9-7.5-5.1-7.5-9.5V6z"/><path d="M12 8.5v4"/><path d="M12 15.8h.01"/>',
  assets: '<rect x="3.5" y="4.5" width="17" height="6.5" rx="2"/><rect x="3.5" y="13" width="17" height="6.5" rx="2"/><path d="M7.5 8h.01M7.5 16.5h.01"/>',
  reports: '<path d="M6.5 3.5h7.5l4 4v13h-11.5z"/><path d="M14 3.5v4h4"/><path d="M9.5 12h5M9.5 16h5"/>',
  schedules: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7v5l3.2 2"/>',
  settings: '<path d="M4 7h9M17 7h3M4 12h3M11 12h9M4 17h11M19 17h1"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="12" r="2"/><circle cx="17" cy="17" r="2"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  search: '<circle cx="11" cy="11" r="6.5"/><path d="M16 16l4.5 4.5"/>',
  x: '<path d="M6 6l12 12M18 6L6 18"/>',
  check: '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
  alert: '<path d="M12 4.5l8.5 15h-17z"/><path d="M12 10v4"/><path d="M12 16.8h.01"/>',
  question: '<circle cx="12" cy="12" r="8.5"/><path d="M9.6 9.6a2.5 2.5 0 1 1 3.6 2.3c-.8.4-1.2 1-1.2 1.8"/><path d="M12 16.8h.01"/>',
  arrow: '<path d="M5 12h14M13 6l6 6-6 6"/>',
  chev: '<path d="M9 6l6 6-6 6"/>',
  download: '<path d="M12 4v11M7 11l5 5 5-5M5 20h14"/>',
  play: '<path d="M8 5.5l11 6.5-11 6.5z"/>',
  stop: '<rect x="6" y="6" width="12" height="12" rx="1.5"/>',
  trash: '<path d="M4 7h16M9 7V4.5h6V7M6.5 7l1 13h9l1-13"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a1 1 0 0 1 1-1h9"/>',
  refresh: '<path d="M20 12a8 8 0 1 1-2.6-5.9"/><path d="M20 4.5v5h-5"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M18.7 5.3l-1.4 1.4M6.7 17.3l-1.4 1.4"/>',
  moon: '<path d="M20 14.2A8.3 8.3 0 1 1 9.8 4a6.6 6.6 0 0 0 10.2 10.2z"/>',
  sound: '<path d="M4 10v4h3l5 4V6l-5 4z"/><path d="M16 9.2a4 4 0 0 1 0 5.6M18.6 6.6a8 8 0 0 1 0 10.8"/>',
  mute: '<path d="M4 10v4h3l5 4V6l-5 4z"/><path d="M16 9.5l5 5M21 9.5l-5 5"/>',
  cmd: '<path d="M9 9h6v6H9z"/><path d="M9 9V6.5a2.5 2.5 0 1 0-2.5 2.5H9M15 9V6.5a2.5 2.5 0 1 1 2.5 2.5H15M9 15v2.5a2.5 2.5 0 1 1-2.5-2.5H9M15 15v2.5a2.5 2.5 0 1 0 2.5-2.5H15"/>',
  bolt: '<path d="M13 3L5 14h6l-1 7 8-11h-6z"/>',
  terminal: '<rect x="3" y="4.5" width="18" height="15" rx="2"/><path d="M7.5 9.5l3 3-3 3M13 15.5h4"/>',
  eye: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="2.8"/>',
  target: '<circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="4.5"/><path d="M12 12h.01"/>',
  info: '<circle cx="12" cy="12" r="8.5"/><path d="M12 11v5"/><path d="M12 8h.01"/>',
};
ICONS.shield = ICONS.vulndb;
const icon = (n, s = 18) => '<svg class="ic" width="' + s + '" height="' + s + '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + (ICONS[n] || '') + '</svg>';

/* ---------- 原子组件 ---------- */
const VERDICT = {
  CONFIRMED: { zh: '命中', ic: '!', tip: '有响应证据，可复现' },
  SAFE: { zh: '安全', ic: '✓', tip: '未受影响' },
  UNKNOWN: { zh: '待定', ic: '?', tip: '证据不足，需人工复核' },
};
const stamp = (v, o = {}) => '<span class="stamp' + (o.slam ? ' slam' : '') + '" data-v="' + v + '" title="' + VERDICT[v].zh + '：' + VERDICT[v].tip + '"><i>' + VERDICT[v].ic + '</i>' + (o.zh ? VERDICT[v].zh : v) + '</span>';
const SEV_ZH = { HIGH: '高危', MED: '中危', LOW: '低危' };
const SEV_RANK = { HIGH: 0, MED: 1, LOW: 2 };
const sev = (s) => '<span class="sev" data-s="' + s + '" title="' + (SEV_ZH[s] || s) + '">' + s + '</span>';
const statusPill = (st) => { const d = STATUS[st] || STATUS.pending; return '<span class="status"><i style="background:' + d[1] + '"' + (st === 'running' ? ' class="live"' : '') + '></i>' + d[0] + '</span>'; };
const SCH_STATE = { active: ['启用中', 'var(--green)'], paused: ['已暂停', 'var(--text-3)'], degraded: ['降级', 'var(--amber)'] };
const schPill = (s) => { const d = SCH_STATE[s] || SCH_STATE.paused; return '<span class="status"><i style="background:' + d[1] + '"></i>' + d[0] + '</span>'; };
const tri = (c, s, u) => '<span class="tri" title="命中 ' + c + ' · 安全 ' + s + ' · 待定 ' + u + '"><i class="c"></i>' + c + '<i class="s"></i>' + s + '<i class="u"></i>' + u + '</span>';
const confBar = (v) => '<span class="conf" aria-hidden="true"><i style="width:' + Math.round(v * 100) + '%"></i></span><span class="mono"> ' + Math.round(v * 100) + '%</span>';
const fmtTag = (t) => '<span class="fmt-tag">' + esc(t) + '</span>';
const emptyState = (ic, title, text) => '<div class="empty-state">' + icon(ic, 28) + '<b>' + title + '</b><span>' + text + '</span></div>';
const pageHead = (eyebrow, title, sub, acts = '') => '<header class="ph"><div><div class="eyebrow">' + eyebrow + '</div><h1>' + title + '</h1>' + (sub ? '<p class="sub">' + sub + '</p>' : '') + '</div><div class="acts">' + acts + '</div></header>';
const cmdBtn = () => '<button class="search" data-act="cmd" aria-label="打开命令面板">' + icon('search', 16) + '<span class="grow">搜索插件、目标、CVE…</span><kbd>Ctrl K</kbd></button>';
const pn = (t, en, body, right = '', flush = false) => '<section class="pn"><div class="pn-h"><h2>' + t + (en ? '<span class="en">' + en + '</span>' : '') + '</h2>' + (right ? '<div class="right">' + right + '</div>' : '') + '</div><div class="pn-b' + (flush ? ' flush' : '') + '">' + body + '</div></section>';
const optRow = (act, key, on, label, desc) => '<div class="opt"><div><b>' + label + '</b><span>' + desc + '</span></div><span class="toggle"><button role="switch" aria-pressed="' + (!!on) + '" aria-label="' + label + '" data-act="' + act + '" data-key="' + key + '"></button></span></div>';

/* ---------- 枚依：六种心情 → 贴纸 / 底色 / 台词 ---------- */
const MOODS = {
  idle: { bg: 'var(--yellow)', fg: '#15151C', st: '待命', lines: ['今天想先扫哪儿？把目标交给我。', '63 个 POC 已就位，随时可以开工。', '没有任务在跑，我先歇会儿。'] },
  scanning: { bg: 'var(--blue)', fg: '#FFFFFF', st: '扫描中', lines: ['指纹对上了，正在逐个验证。', '别急，证据要一条条落实。', '正在比对响应特征……'] },
  confirmed: { bg: 'var(--pink)', fg: '#15151C', st: '命中', lines: ['抓到了！这条有实锤。', '命中确认，证据已存档。'] },
  unknown: { bg: '#FFB45E', fg: '#15151C', st: '待定', lines: ['这条证据不够，先记为待定。', '没回显，不代表安全。'] },
  done: { bg: 'var(--green)', fg: '#15151C', st: '完成', lines: ['收工！报告已经备好。', '全部跑完，要看看报告吗？'] },
  offline: { bg: 'var(--surface-3)', fg: 'var(--text)', st: '离线', lines: ['引擎断线了，我联系不上它。', '引擎没响应，先检查后端服务。'] },
};
const STICKER_SRC = { c04_cel: 1, v04_gaze: 1, v2_03_lollipop: 1, v2_01_chin: 1, v01_smile: 1, v2_02_tousle: 1 };
const AVATARS = Object.keys(A.thumbs).map((k) => ({ key: k, label: A.thumbs[k].label, src: A.thumbs[k].src, sticker: k in STICKER_SRC }));
const avatar = () => AVATARS.find((a) => a.key === S.avatar) || AVATARS[0];
const figure = (mood) => { const a = avatar(); return a.sticker ? { src: A.stickers[mood] || A.stickers.idle, portrait: false } : { src: a.src, portrait: true }; };
const meiPanel = (o = {}) => {
  const m = MOODS[S.mood] || MOODS.idle;
  const f = figure(S.mood);
  const line = S.line || m.lines[0];
  return '<section class="mei' + (o.compact ? ' compact' : '') + (f.portrait ? ' portrait' : '') + '" data-mood="' + S.mood + '" style="--mei-bg:' + m.bg + ';--mei-fg:' + m.fg + '" aria-label="枚依看板">'
    + '<div class="mei-fx"></div>'
    + '<div class="mei-h"><span class="tag">枚依</span><span class="eyebrow">OPERATOR · ' + m.st + '</span></div>'
    + (S.voice ? '<p class="bubble" role="status">' + esc(line) + '</p>' : '')
    + '<img class="mei-sticker' + (f.portrait ? ' portrait' : '') + '" src="' + f.src + '" alt="">'
    + '<div class="mei-state">' + m.st + '</div>'
    + '</section>';
};

/* ---------- 派生数据：所有统计都从 TASKS / FINDINGS 算出 ---------- */
const EXTRA = {
  'Fastjson 1.2.32': { sev: 'HIGH', pkg: 'common', type: 'rce', cve: '', ver: '<1.2.83', waf: false, desc: 'Fastjson 1.2.32 存在 autoType 绕过，可构造反序列化链触发远程代码执行；插件通过 dnslog 回显判定。', fix: '升级 Fastjson 到 1.2.83+ 或改用 Jackson；关闭 autoType。' },
  'SnakeYAML 反序列化': { sev: 'HIGH', pkg: 'common', type: 'rce', cve: '', ver: '<1.26', waf: false, desc: 'SnakeYAML 默认构造器允许反序列化任意类，可触发远程代码执行。', fix: '升级 SnakeYAML 到 1.26+ 并改用 SafeConstructor。' },
};
const mkFinding = (t, name, verdict) => {
  const p = PLUGIN_BY_NAME[name] || EXTRA[name] || { sev: 'MED', pkg: 'common', type: 'info', cve: '', ver: '', waf: false, desc: '', fix: '' };
  const path = PATH[name] || '/';
  return {
    id: t.id + '-' + name, task: t.id, target: t.target, date: t.date, name, verdict,
    sev: p.sev, pkg: p.pkg, type: p.type, cve: p.cve, ver: p.ver, waf: p.waf, desc: p.desc, fix: p.fix, path,
    ev: EVIDENCE[name] || ['GET ' + path + ' → 200', "curl -s 'http://TARGET" + path + "'"],
    why: UNKNOWN_REASON[name] || (verdict === 'UNKNOWN' ? '响应特征不明确，证据不足' : ''),
  };
};
const FINDINGS = [];
const buildFindings = () => {
  FINDINGS.length = 0;
  let off = 0;
  TASKS.forEach((t, ti) => {
    for (let i = 0; i < t.c; i++) FINDINGS.push(mkFinding(t, POOL.CONFIRMED[(off + i) % POOL.CONFIRMED.length], 'CONFIRMED'));
    off += t.c;
    for (let i = 0; i < t.u; i++) FINDINGS.push(mkFinding(t, POOL.UNKNOWN[(ti + i) % POOL.UNKNOWN.length], 'UNKNOWN'));
  });
};
const findingsOf = (id) => FINDINGS.filter((f) => f.task === id);
const sortFindings = (list) => list.slice().sort((a, b) => (a.verdict === 'CONFIRMED' ? 0 : 1) - (b.verdict === 'CONFIRMED' ? 0 : 1) || SEV_RANK[a.sev] - SEV_RANK[b.sev]);
const curTask = () => TASKS.find((t) => t.id === S.taskId) || TASKS[0];
const totals = (list = TASKS) => list.reduce((a, t) => { a.c += t.c; a.s += t.s; a.u += t.u; a.n++; return a; }, { c: 0, s: 0, u: 0, n: 0 });
const weekStats = () => WEEK.map((d) => Object.assign({ d }, totals(TASKS.filter((t) => t.date === d))));
const assets = () => {
  const m = new Map();
  TASKS.forEach((t) => {
    const a = m.get(t.target) || { target: t.target, cms: '', ver: '', conf: 0, waf: 'none', n: 0, c: 0, s: 0, u: 0, last: '', start: '', lastId: '' };
    a.n++; a.c += t.c; a.s += t.s; a.u += t.u;
    if (t.conf >= a.conf) { a.cms = t.cms; a.ver = t.ver; a.conf = t.conf; }
    if (t.waf !== 'none') a.waf = t.waf;
    if (t.date + t.start > a.last + a.start) { a.last = t.date; a.start = t.start; a.lastId = t.id; }
    m.set(t.target, a);
  });
  return Array.from(m.values());
};
const triage = () => {
  const m = new Map();
  FINDINGS.forEach((f) => {
    if (f.verdict !== 'CONFIRMED') return;
    const g = m.get(f.name) || { f, n: 0, targets: new Set() };
    g.n++; g.targets.add(f.target); m.set(f.name, g);
  });
  return Array.from(m.values()).sort((a, b) => SEV_RANK[a.f.sev] - SEV_RANK[b.f.sev] || b.n - a.n).slice(0, 5);
};
const hitCounts = () => { const h = {}; FINDINGS.forEach((f) => { if (f.verdict === 'CONFIRMED') h[f.name] = (h[f.name] || 0) + 1; }); return h; };

/* 强调色：日间 / 夜间各一套（主色 / 浅底 / 文字），保证文字对比度 */
const ACCENTS = [
  { key: 'blue', name: '电光蓝', day: ['#2B5CFF', '#E4EAFF', '#FFFFFF'], night: ['#5C83FF', '#1C2550', '#0B0B12'] },
  { key: 'pink', name: '荧光粉', day: ['#FF3D8B', '#FFE3EF', '#15151C'], night: ['#FF5C9E', '#3D1226', '#0B0B12'] },
  { key: 'yellow', name: '柠檬黄', day: ['#FFD93B', '#FFF5B8', '#15151C'], night: ['#FFD93B', '#3A3208', '#15151C'] },
  { key: 'mint', name: '薄荷绿', day: ['#12C08A', '#D9F6EA', '#15151C'], night: ['#2FD39B', '#103322', '#0B0B12'] },
  { key: 'orange', name: '活力橙', day: ['#FF7A1A', '#FFE8D6', '#15151C'], night: ['#FF9A4D', '#3A220E', '#0B0B12'] },
  { key: 'grape', name: '葡萄紫', day: ['#6D3BE8', '#ECE4FF', '#FFFFFF'], night: ['#A78BFF', '#241A4D', '#0B0B12'] },
];
