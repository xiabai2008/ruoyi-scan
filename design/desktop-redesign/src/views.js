/* ============================================================
   视图层：7 个页面 + 新建扫描弹窗 + 结果抽屉 + 命令面板 + 计划弹窗
   ============================================================ */
const VIEWS = {};
const NAV = [
  { key: 'overview', label: '总览', icon: 'overview', k: '1' },
  { key: 'scan', label: '扫描现场', icon: 'scan', k: '2' },
  { key: 'vulndb', label: '漏洞库', icon: 'vulndb', k: '3' },
  { key: 'assets', label: '资产管理', icon: 'assets', k: '4' },
  { key: 'reports', label: '报告中心', icon: 'reports', k: '5' },
  { key: 'schedules', label: '定时任务', icon: 'schedules', k: '6' },
  { key: 'settings', label: '设置', icon: 'settings', k: '7' },
];

/* ---------- 列表片段（总览 / 扫描现场 / 报告预览共用） ---------- */
const taskName = (t) => (t.status === 'running' && !t.cms ? '识别中…' : t.cms ? 'ruoyi ' + t.ver : '未识别若依');
const tasksTable = (list) => '<div class="tbl-wrap"><table class="tbl"><thead><tr><th>目标</th><th>模式</th><th>判定 命中 / 安全 / 待定</th><th>耗时</th><th>时间</th><th>状态</th></tr></thead><tbody>'
  + list.map((t) => '<tr data-act="open-task" data-id="' + t.id + '" tabindex="0"><td><div class="name">' + esc(shortTarget(t.target)) + '</div><div class="url">#' + t.id + ' · ' + taskName(t) + '</div></td><td>' + MODE[t.mode].name + '</td><td>' + tri(t.c, t.s, t.u) + '</td><td class="num">' + fmtDur(t.dur) + '</td><td class="num muted">' + t.date + ' ' + t.start + '</td><td>' + statusPill(t.status) + '</td></tr>').join('')
  + '</tbody></table></div>';
const triageRow = (g, i) => '<button class="triage" data-act="finding" data-id="' + esc(g.f.id) + '"><span class="rk">' + (i + 1) + '</span><span class="tx"><b>' + esc(g.f.name) + '</b><small>' + esc(g.f.path) + '</small></span>' + sev(g.f.sev) + '<span class="ct">' + g.n + ' 个目标</span></button>';
const resRow = (f, slam) => '<button class="res-row" data-act="finding" data-id="' + esc(f.id) + '"><span class="tx"><b>' + esc(f.name) + '</b><small>' + esc(f.path) + '</small></span>' + stamp(f.verdict, { slam }) + sev(f.sev) + '</button>';
const resListHtml = (t) => {
  const fs = sortFindings(findingsOf(t.id));
  if (!fs.length) return emptyState('vulndb', '还没有判定结果', t.status === 'running' ? '插件正在逐个验证…' : '这个任务没有产生发现');
  const newest = t.status === 'running' && S.sim && S.sim.t.id === t.id;
  return fs.map((f, i) => resRow(f, newest && i === fs.length - 1)).join('');
};
const termLine = (l) => '<div class="ln"><span class="ts">' + l.ts + '</span><span class="k k-' + l.k + '">' + l.k + '</span><span>' + esc(l.t) + '</span></div>';
const cursorLine = () => '<div class="ln"><span class="ts"> </span><span class="k"> </span><span><span class="cursor"></span></span></div>';
const logFor = (t) => {
  if (S.logs[t.id]) return S.logs[t.id];
  const L = [];
  const add = (k, x) => L.push({ ts: t.start, k, t: x });
  add('I', '目标 ' + t.target + ' · 模式 ' + MODE[t.mode].name);
  add('I', t.cms ? '指纹 ruoyi ' + t.ver + ' · 置信度 ' + t.conf + ' · WAF ' + (t.waf === 'none' ? '未检测到' : t.waf) : '未命中若依特征 · 置信度 ' + t.conf + ' · 建议改用目录扫描');
  findingsOf(t.id).forEach((f) => {
    add('R', '▶ ' + f.name + ' · ' + f.path);
    add(f.verdict === 'CONFIRMED' ? 'C' : 'U', f.verdict === 'CONFIRMED' ? '✖ 命中 · 证据已存档' : '? 待定 · ' + (f.why || '证据不足'));
  });
  if (t.s) add('I', '安全判定 ' + t.s + ' 条（响应特征均未命中）');
  add('I', '扫描完成 · 耗时 ' + fmtDur(t.dur));
  S.logs[t.id] = L;
  return L;
};

/* ================= 总览 ================= */
VIEWS.overview = () => {
  const T = totals();
  const all = Math.max(1, T.c + T.s + T.u);
  const W = weekStats();
  const max = Math.max(1, ...W.map((d) => d.c + d.s + d.u));
  const AS = assets();
  const old = AS.filter((a) => a.ver && parseFloat(a.ver) < 4.7).length;
  const running = TASKS.filter((t) => t.status === 'running').length;
  const share = (n) => (n / all) * 100;
  const seg = (cls, n, label) => '<div class="seg ' + cls + '" style="flex-grow:' + n + '" title="' + label + ' ' + n + ' 条"><b>' + n + '</b>' + (share(n) > 13 ? '<span>' + label + '</span>' : '') + '</div>';
  const bars = W.map((d, i) => {
    const sum = d.c + d.s + d.u;
    const h = (n) => (sum ? (n / sum) * 100 : 0);
    return '<div class="d' + (i === W.length - 1 ? ' today' : '') + '" title="' + d.d + ' · 命中 ' + d.c + ' / 安全 ' + d.s + ' / 待定 ' + d.u + '"><div class="bar" style="height:' + Math.max(5, (sum / max) * 84) + '%"><i class="c" style="height:' + h(d.c) + '%"></i><i class="s" style="height:' + h(d.s) + '%"></i><i class="u" style="height:' + h(d.u) + '%"></i></div><span>' + d.d + '</span></div>';
  }).join('');
  const top = triage();
  const stats = '<div class="stats">'
    + '<div class="stat"><em>TARGETS</em><b>' + AS.length + '</b><span>个目标</span></div>'
    + '<div class="stat"><em>RUOYI</em><b>' + AS.filter((a) => a.cms).length + '</b><span>识别为若依</span></div>'
    + '<div class="stat"><em>WAF</em><b>' + AS.filter((a) => a.waf !== 'none' && a.waf !== '—').length + '</b><span>在 WAF 后面</span></div>'
    + '<div class="stat"><em>OLD</em><b>' + old + '</b><span>版本低于 4.7</span></div></div>';
  const mini = S.sched.map((j) => '<div class="mini"><div><b>' + esc(j.label) + '</b><small>' + esc(shortTarget(j.target)) + ' · ' + MODE[j.mode].name + '</small></div><span class="r">' + schPill(j.state) + '<small>下次 ' + esc(j.next) + '</small></span></div>').join('');
  return pageHead('OVERVIEW · 总览', '今天扫得<mark>怎么样</mark>', T.n + ' 个任务 · ' + AS.length + ' 个目标 · ' + TOTAL_POC + ' 个 POC 插件在线' + (running ? ' · <b>' + running + ' 个正在跑</b>' : ''),
    cmdBtn() + '<button class="btn btn-primary" data-act="new-scan">' + icon('plus', 16) + '新建扫描<kbd>Ctrl N</kbd></button>')
    + '<div class="grid g-hero">'
    + '<section class="pn hero"><div class="eyebrow">判定结果 · 近 7 天</div>'
    + '<p class="thesis">' + all + ' 条发现里，<em>' + T.c + '</em> 条要修</p>'
    + '<p class="lede">另有 <b>' + T.u + '</b> 条待定（证据不足，需人工复核），<b>' + T.s + '</b> 条已判安全。<b>先看可利用性，再看数量。</b></p>'
    + '<div class="vbar" role="img" aria-label="命中 ' + T.c + ' 条，安全 ' + T.s + ' 条，待定 ' + T.u + ' 条">' + seg('c', T.c, 'CONFIRMED') + seg('s', T.s, 'SAFE') + seg('u', T.u, 'UNKNOWN') + '</div>'
    + '<div class="vlegend">'
    + '<div class="item"><b>' + T.c + '</b><span><strong>命中 CONFIRMED</strong>有响应证据，可直接复现</span></div>'
    + '<div class="item"><b>' + T.u + '</b><span><strong>待定 UNKNOWN</strong>证据不足，需人工复核</span></div>'
    + '<div class="item"><b>' + T.s + '</b><span><strong>安全 SAFE</strong>未受影响，不必处理</span></div>'
    + '</div>'
    + '<div class="hero-foot"><span class="mono">最近一次 · ' + TASKS[0].date + ' ' + TASKS[0].start + ' · ' + esc(shortTarget(TASKS[0].target)) + ' · 命中 ' + TASKS[0].c + ' / 待定 ' + TASKS[0].u + '</span><span class="grow"></span><button class="tbtn" data-act="open-task" data-id="' + TASKS[0].id + '">查看现场' + icon('chev', 14) + '</button></div>'
    + '</section>'
    + meiPanel()
    + '</div>'
    + '<div class="grid g-2 mt">'
    + '<section class="pn fill"><div class="pn-h"><h2>近 7 天判定<span class="en">WEEK</span></h2><div class="right"><span class="legend"><span><i class="c"></i>命中</span><span><i class="u"></i>待定</span><span><i class="s"></i>安全</span></span></div></div><div class="pn-b"><div class="week">' + bars + '</div></div></section>'
    + pn('优先处理', 'TRIAGE', '<div class="rows">' + (top.length ? top.map(triageRow).join('') : emptyState('check', '没有需要修的', '近 7 天没有命中项')) + '</div>', '<button class="tbtn" data-act="nav" data-view="scan">全部结果' + icon('chev', 14) + '</button>')
    + '</div>'
    + '<div class="grid g-side mt">'
    + pn('最近任务', 'TASKS', tasksTable(TASKS.slice(0, 8)), '', true)
    + '<div class="stack">' + pn('资产速览', 'ASSETS', stats) + pn('定时任务', 'CRON', mini, '<button class="tbtn" data-act="nav" data-view="schedules">管理' + icon('chev', 14) + '</button>') + '</div>'
    + '</div>';
};

/* ================= 扫描现场 ================= */
VIEWS.scan = () => {
  const t = curTask();
  const live = t.status === 'running';
  const L = logFor(t);
  S.logCur[t.id] = L.length;
  const total = t.sim ? SIM_PLAN.length : TOTAL_POC;
  const done = t.sim ? (t.prog || 0) : TOTAL_POC;
  const pct = Math.round((done / total) * 100);
  const tabs = TASKS.map((x) => '<button class="tab" role="tab" aria-selected="' + (x.id === t.id) + '" data-act="open-task" data-id="' + x.id + '"><span class="st" style="--sc:' + (STATUS[x.status] || STATUS.pending)[1] + '"' + (x.status === 'running' ? ' data-live="1"' : '') + '></span><span class="id">#' + x.id + '</span><span class="tg">' + esc(shortTarget(x.target)) + '</span></button>').join('');
  const kv = '<dl class="kv cols"><dt>目标</dt><dd>' + esc(t.target) + '</dd><dt>模式</dt><dd>' + MODE[t.mode].name + '</dd><dt>指纹</dt><dd>' + taskName(t) + '</dd><dt>置信度</dt><dd>' + (t.conf ? Math.round(t.conf * 100) + '%' : '—') + '</dd><dt>WAF</dt><dd>' + (t.waf === 'none' ? '未检测到' : t.waf === '—' ? '待探测' : esc(t.waf)) + '</dd><dt>开始</dt><dd>' + t.date + ' ' + t.start + '</dd></dl>';
  const prog = '<div class="prog mt" id="live-prog" data-live="' + (live ? '1' : '0') + '" role="progressbar" aria-label="扫描进度" aria-valuenow="' + pct + '" aria-valuemin="0" aria-valuemax="100"><i style="width:' + pct + '%"></i></div>'
    + '<div class="prog-meta"><span>已完成 <b id="live-done">' + done + '/' + total + '</b> 个插件' + (t.sim ? '（原型抽样）' : '') + '</span><span>已用时 <b id="live-dur">' + fmtDur(t.dur) + '</b></span></div>';
  const term = '<section class="term" aria-label="扫描日志"><div class="term-h">' + icon('terminal', 14) + '<span>ruoyi-scan · ' + MODE[t.mode].name + '</span><span class="ws" data-s="' + (S.engine ? 'open' : 'closed') + '">' + (S.engine ? 'ws 已连接' : 'ws 已断开') + '</span></div>'
    + '<div class="term-b" id="term-b">' + L.map(termLine).join('') + (live ? cursorLine() : '') + '</div></section>';
  const tally = '<div class="tally"><div class="t c"><b id="tally-c">' + t.c + '</b><span>CONFIRMED</span></div><div class="t s"><b id="tally-s">' + t.s + '</b><span>SAFE</span></div><div class="t u"><b id="tally-u">' + t.u + '</b><span>UNKNOWN</span></div></div>';
  const fs = findingsOf(t.id);
  return pageHead('LIVE SCAN · 扫描现场', '扫描<mark>现场</mark>', live ? '正在实时接收引擎事件（WebSocket）' : '选一个任务，查看判定过程与证据',
    (live ? '<button class="btn btn-danger" data-act="stop-scan">' + icon('stop', 16) + '停止</button>' : '') + '<button class="btn btn-primary" data-act="new-scan">' + icon('plus', 16) + '新建扫描</button>')
    + '<div class="tabs" role="tablist" aria-label="任务">' + tabs + '</div>'
    + '<div class="grid g-side"><div class="stack fill">'
    + pn('任务', '#' + t.id, kv + prog, statusPill(t.status))
    + term
    + '</div><div class="stack">'
    + meiPanel({ compact: true })
    + pn('判定结果', 'RESULTS', tally + '<div class="res mt" id="res-list">' + resListHtml(t) + '</div>', '<span class="mono">' + fs.length + ' 条发现</span>')
    + '</div></div>';
};

/* ================= 漏洞库 ================= */
const vdbRows = () => {
  const { pkg, sev: sv, q } = S.vdb;
  const k = q.trim().toLowerCase();
  const hits = hitCounts();
  const list = PLUGINS.filter((p) => (pkg === 'all' || p.pkg === pkg) && (sv === 'all' || p.sev === sv)
    && (!k || (p.name + ' ' + p.cve + ' ' + (PATH[p.name] || '') + ' ' + TYPE[p.type] + ' ' + PKG[p.pkg]).toLowerCase().includes(k)));
  if (!list.length) return '<tr><td colspan="8" class="empty"><b>没有匹配的插件</b>换个关键词，或清掉筛选再试</td></tr>';
  return list.map((p) => '<tr data-act="plugin" data-name="' + esc(p.name) + '" tabindex="0"><td><div class="name">' + esc(p.name) + '</div><div class="url">' + esc(PATH[p.name] || '') + '</div></td><td>' + sev(p.sev) + '</td><td>' + PKG[p.pkg] + '</td><td>' + TYPE[p.type] + '</td><td class="mono">' + (p.cve || '<span class="muted">—</span>') + '</td><td class="mono">' + (p.ver || '<span class="muted">—</span>') + '</td><td>' + (p.waf ? '<span class="status"><i style="background:var(--pink)"></i>可绕 WAF</span>' : '<span class="muted">—</span>') + '</td><td class="num">' + (hits[p.name] || '<span class="muted">0</span>') + '</td></tr>').join('');
};
VIEWS.vulndb = () => {
  const cnt = (k) => PLUGINS.filter((p) => p.pkg === k).length;
  const chips = ['all'].concat(Object.keys(PKG)).map((k) => '<button class="chip" aria-pressed="' + (S.vdb.pkg === k) + '" data-act="vdb-pkg" data-pkg="' + k + '">' + (k === 'all' ? '全部' : PKG[k]) + '<small>' + (k === 'all' ? PLUGINS.length : cnt(k)) + '</small></button>').join('');
  const sevs = [['all', '全部'], ['HIGH', '高危'], ['MED', '中危'], ['LOW', '低危']].map((x) => '<button aria-pressed="' + (S.vdb.sev === x[0]) + '" data-act="vdb-sev" data-sev="' + x[0] + '">' + x[1] + '</button>').join('');
  return pageHead('POC · 漏洞库', '漏洞<mark>库</mark>', '共 ' + TOTAL_POC + ' 个插件（原型展示 ' + PLUGINS.length + ' 条）· 含 14 个 CVE · 点一行看检测方式与修复建议', cmdBtn())
    + '<div class="stats c4">'
    + '<div class="stat"><em>HIGH</em><b>35</b><span>高危插件</span></div><div class="stat"><em>MED</em><b>21</b><span>中危插件</span></div>'
    + '<div class="stat"><em>LOW</em><b>7</b><span>低危插件</span></div><div class="stat"><em>CVE</em><b>14</b><span>带 CVE 编号</span></div></div>'
    + '<section class="pn mt"><div class="pn-h"><h2>插件清单<span class="en">PLUGINS</span></h2><div class="right"><div class="search">' + icon('search', 16) + '<input id="vdb-q" value="' + esc(S.vdb.q) + '" placeholder="过滤插件名、CVE、路径…" aria-label="过滤插件" autocomplete="off"></div></div></div>'
    + '<div class="pn-b"><div class="chips">' + chips + '<span class="grow"></span><div class="seg" role="group" aria-label="严重度">' + sevs + '</div></div></div>'
    + '<div class="tbl-wrap"><table class="tbl"><thead><tr><th>插件</th><th>严重度</th><th>分类</th><th>类型</th><th>CVE / CNVD</th><th>影响版本</th><th>WAF</th><th>命中</th></tr></thead><tbody id="vdb-body">' + vdbRows() + '</tbody></table></div></section>';
};

/* ================= 资产管理 ================= */
const assetRows = () => {
  const k = S.assetQ.trim().toLowerCase();
  const list = assets().filter((a) => !k || (a.target + ' ' + a.ver + ' ' + a.waf).toLowerCase().includes(k));
  if (!list.length) return '<tr><td colspan="8" class="empty"><b>没有匹配的目标</b>换个关键词再试</td></tr>';
  return list.map((a) => '<tr><td><div class="name mono">' + esc(a.target) + '</div></td><td class="nw">' + (a.cms ? 'ruoyi ' + a.ver : '<span class="muted">未识别</span>') + '</td><td>' + (a.waf === 'none' || a.waf === '—' ? '<span class="muted">—</span>' : esc(a.waf)) + '</td><td>' + confBar(a.conf) + '</td><td class="num">' + a.n + '</td><td>' + tri(a.c, a.s, a.u) + '</td><td class="num muted">' + a.last + ' ' + a.start + '</td><td><div class="acts"><button class="btn btn-sm" data-act="asset-scan" data-target="' + esc(a.target) + '">扫描</button><button class="btn btn-sm" data-act="asset-report" data-id="' + a.lastId + '">报告</button></div></td></tr>').join('');
};
VIEWS.assets = () => {
  const list = assets();
  const old = list.filter((a) => a.ver && parseFloat(a.ver) < 4.7);
  const banner = old.length ? '<div class="banner">' + icon('alert', 20) + '<b>' + old.length + ' 个目标版本低于 4.7</b><span>任意文件读取（CNVD-2021-01931）在 4.7 之前未修复，建议优先升级：' + old.map((a) => esc(shortTarget(a.target))).join('、') + '</span><button class="btn btn-sm" data-act="vdb-jump" data-q="任意文件读取">查看插件</button></div>' : '';
  return pageHead('ASSETS · 资产管理', '资产<mark>管理</mark>', list.length + ' 个目标 · ' + list.filter((a) => a.cms).length + ' 个识别为若依 · ' + list.filter((a) => a.waf !== 'none' && a.waf !== '—').length + ' 个在 WAF 后面', cmdBtn())
    + banner
    + '<section class="pn"><div class="pn-h"><h2>目标清单<span class="en">TARGETS</span></h2><div class="right"><div class="search">' + icon('search', 16) + '<input id="asset-q" value="' + esc(S.assetQ) + '" placeholder="过滤目标、版本、WAF…" aria-label="过滤目标" autocomplete="off"></div></div></div>'
    + '<div class="tbl-wrap"><table class="tbl"><thead><tr><th>目标</th><th>指纹</th><th>WAF</th><th>置信度</th><th>任务</th><th>判定 命中 / 安全 / 待定</th><th>最近扫描</th><th></th></tr></thead><tbody id="asset-body">' + assetRows() + '</tbody></table></div></section>';
};

/* ================= 报告中心 ================= */
const repOpt = (key, label, desc) => optRow('rep-opt', key, S.report[key], label, desc);
VIEWS.reports = () => {
  const t = TASKS.find((x) => x.id === S.report.task) || TASKS[0];
  S.report.task = t.id;
  const fs = sortFindings(findingsOf(t.id));
  const opts = TASKS.map((x) => '<option value="' + x.id + '"' + (x.id === t.id ? ' selected' : '') + '>#' + x.id + ' · ' + esc(shortTarget(x.target)) + ' · ' + MODE[x.mode].name + '</option>').join('');
  const fmts = FORMATS.map((f) => '<button aria-pressed="' + S.report.fmts.includes(f) + '" data-act="rep-fmt" data-fmt="' + f + '">' + f.toUpperCase() + '</button>').join('');
  const form = '<div class="field"><label for="rep-task">任务</label><select class="select" id="rep-task">' + opts + '</select></div>'
    + '<div class="field mt"><span class="lb">格式（可多选）</span><div class="fmt">' + fmts + '</div></div>'
    + '<div class="mt">' + repOpt('evidence', '包含判定证据', '响应片段与关键字段') + repOpt('repro', '包含复现命令', '可直接粘贴执行的 curl') + repOpt('fix', '包含修复建议', '每个命中项一段') + repOpt('mask', '敏感信息脱敏', '口令、密钥、token 打码') + '</div>'
    + '<div class="mt"><button class="btn btn-primary" data-act="rep-gen">' + icon('download', 16) + '生成并下载</button></div>';
  const preview = '<div class="rep-prev"><div class="rp-h"><b>Ruoyi-Scan 安全扫描报告</b><span class="mono">#' + t.id + ' · ' + t.date + '</span></div>'
    + '<dl class="kv cols"><dt>目标</dt><dd>' + esc(t.target) + '</dd><dt>模式</dt><dd>' + MODE[t.mode].name + '</dd><dt>指纹</dt><dd>' + taskName(t) + '</dd><dt>WAF</dt><dd>' + (t.waf === 'none' ? '未检测到' : esc(t.waf)) + '</dd><dt>耗时</dt><dd>' + fmtDur(t.dur) + '</dd><dt>判定</dt><dd>命中 ' + t.c + ' / 安全 ' + t.s + ' / 待定 ' + t.u + '</dd></dl>'
    + '<div class="rows mt">' + (fs.length ? fs.slice(0, 6).map((f) => resRow(f)).join('') : emptyState('check', '没有发现', '这个任务全部判为安全')) + '</div>'
    + (fs.length > 6 ? '<p class="hint mt">… 另有 ' + (fs.length - 6) + ' 条，导出后可见</p>' : '') + '</div>';
  const hist = S.exports.length ? S.exports.map((e, i) => { const x = TASKS.find((y) => y.id === e.id); return '<div class="exp"><div class="exp-main"><b>#' + e.id + fmtTag(e.fmt.toUpperCase()) + '</b><small>' + esc(x ? shortTarget(x.target) : '') + ' · ' + e.size + ' · ' + e.at + '</small></div><div class="acts"><button class="btn btn-sm btn-icon" data-act="rep-dl" data-i="' + i + '" aria-label="下载 #' + e.id + ' 的 ' + e.fmt.toUpperCase() + ' 报告">' + icon('download', 14) + '</button><button class="btn btn-sm btn-icon" data-act="rep-del" data-i="' + i + '" aria-label="删除 #' + e.id + ' 的 ' + e.fmt.toUpperCase() + ' 记录">' + icon('trash', 14) + '</button></div></div>'; }).join('') : emptyState('reports', '还没有导出记录', '选一个任务，点「生成并下载」');
  return pageHead('REPORTS · 报告中心', '报告<mark>中心</mark>', '7 种格式 · 命中项带证据与复现命令 · SARIF 可直接接入 CI', cmdBtn())
    + '<div class="grid g-side"><div class="stack">'
    + pn('生成报告', 'EXPORT', form)
    + pn('报告预览', 'PREVIEW', preview)
    + '</div>'
    + pn('最近导出', 'HISTORY', hist)
    + '</div>';
};

/* ================= 定时任务 ================= */
const CRON_LABEL = { '*/30 * * * *': '每 30 分钟', '0 9 * * *': '每天 09:00', '0 9 * * 1': '每周一 09:00', 'every:600': '每 10 分钟' };
const cronLabel = (c) => CRON_LABEL[c] || (c.indexOf('every:') === 0 ? '每 ' + Math.max(1, Math.round(+c.slice(6) / 60)) + ' 分钟' : c);
const schCard = (j) => {
  const armed = S.armed === j.id;
  return '<div class="sch-card"><div class="sc-main"><div class="sc-t"><b>' + esc(j.label) + '</b><code>' + esc(j.cron) + '</code>' + schPill(j.state) + '</div>'
    + '<div class="sc-s">' + esc(shortTarget(j.target)) + ' · ' + MODE[j.mode].name + ' · 上次 ' + esc(j.last) + ' · 下次 ' + esc(j.next) + (j.why ? ' · ' + esc(j.why) : '') + '</div></div>'
    + '<div class="acts"><button class="btn btn-sm" data-act="sch-toggle" data-id="' + j.id + '">' + (j.state === 'active' ? '暂停' : '恢复') + '</button><button class="btn btn-sm" data-act="sch-run" data-id="' + j.id + '">立即运行</button><button class="btn btn-sm' + (armed ? ' btn-danger' : '') + '" data-act="sch-del" data-id="' + j.id + '">' + (armed ? '确认删除' : '删除') + '</button></div></div>';
};
VIEWS.schedules = () => {
  const bad = S.sched.filter((j) => j.state === 'degraded');
  const active = S.sched.filter((j) => j.state === 'active').length;
  const paused = S.sched.filter((j) => j.state === 'paused').length;
  const banner = bad.map((j) => '<div class="banner">' + icon('alert', 20) + '<b>' + esc(j.label) + ' 未恢复</b><span>' + esc(j.why || '状态异常') + '：' + esc(shortTarget(j.target)) + '。下次执行时间未知，引擎恢复后需要手动恢复。</span><button class="btn btn-sm" data-act="sch-toggle" data-id="' + j.id + '">恢复</button></div>').join('');
  const table = S.sched.length ? '<div class="rows">' + S.sched.map(schCard).join('') + '</div>' : emptyState('schedules', '还没有定时计划', '点右上角「新建计划」');
  const help = '<div class="keys"><kbd>*/30 * * * *</kbd><span>每 30 分钟</span><kbd>0 9 * * *</kbd><span>每天 09:00</span><kbd>0 9 * * 1</kbd><span>每周一 09:00</span><kbd>every:600</kbd><span>每 600 秒</span></div>'
    + '<p class="hint mt">引擎重启后，未执行完的计划会降级而不是静默跳过；恢复前「下次」显示为等待引擎恢复。</p>';
  return pageHead('SCHEDULES · 定时任务', '定时<mark>任务</mark>', S.sched.length + ' 个计划 · ' + active + ' 个启用 · ' + paused + ' 个暂停' + (bad.length ? ' · ' + bad.length + ' 个降级' : ''),
    '<button class="btn btn-primary" data-act="sch-new">' + icon('plus', 16) + '新建计划</button>')
    + banner
    + '<div class="grid g-side">' + pn('计划清单', 'CRON', table) + pn('怎么写 cron', 'HELP', help) + '</div>';
};

/* ================= 设置 ================= */
const setOpt = (key, label, desc) => optRow('set-toggle', key, S[key], label, desc);
const SET_LOOK = () => pn('外观', 'LOOK',
  '<div class="opt"><div><b>界面主题</b><span>描边波普（日间）或墨色霓虹（夜间）</span></div><div class="seg" role="group" aria-label="界面主题"><button aria-pressed="' + (S.theme === 'day') + '" data-act="set-theme" data-theme="day">日间</button><button aria-pressed="' + (S.theme === 'night') + '" data-act="set-theme" data-theme="night">夜间</button></div></div>'
  + setOpt('motion', '界面动效', '关闭后所有过渡与弹跳立即完成')
  + setOpt('crt', 'CRT 扫描线', '叠加一层复古扫描线，怀念旧版仪表盘')
  + setOpt('sound', '操作员音效', '命中、待定、完成时播放提示音'));
const SET_THEME = () => pn('主题与强调色', 'THEME',
  '<div class="themes" role="radiogroup" aria-label="主题">'
  + '<button class="theme-card" role="radio" aria-checked="' + (S.theme === 'day') + '" data-act="set-theme" data-theme="day"><div class="sw"><i style="background:#EEF0F7"></i><i style="background:#15151C"></i><i style="background:#2B5CFF"></i><i style="background:#FF3D8B"></i><i style="background:#FFD93B"></i></div><b>描边波普</b><span>白底、墨线、硬投影，日间默认</span></button>'
  + '<button class="theme-card" role="radio" aria-checked="' + (S.theme === 'night') + '" data-act="set-theme" data-theme="night"><div class="sw"><i style="background:#101018"></i><i style="background:#1B1B27"></i><i style="background:#5C83FF"></i><i style="background:#FF5C9E"></i><i style="background:#FFD93B"></i></div><b>墨色霓虹</b><span>线条翻亮，硬投影换成电光蓝</span></button></div>'
  + '<h3 class="sub-h">强调色</h3><div class="accents" role="radiogroup" aria-label="强调色">'
  + ACCENTS.map((a) => '<button class="accent" role="radio" aria-checked="' + (S.accent === a.key) + '" data-act="set-accent" data-key="' + a.key + '"><i style="background:' + a.day[0] + '"></i><span>' + a.name + '</span></button>').join('')
  + '</div><p class="hint mt">强调色会替换主按钮、选中态与进度条；日间与夜间各有一套取值，保证按钮文字对比度达标。</p>');
const SET_MEI = () => pn('操作员 · 枚依', 'OPERATOR',
  '<div class="avatars" role="radiogroup" aria-label="选择头像">'
  + AVATARS.map((a) => '<button role="radio" aria-checked="' + (S.avatar === a.key) + '" data-act="set-avatar" data-key="' + a.key + '"><img src="' + a.src + '" alt=""><span>' + a.label + '</span>' + (a.sticker ? '<em>立绘</em>' : '') + '</button>').join('')
  + '</div><p class="hint mt">带「立绘」的 6 个头像有六种表情的贴纸立绘（待命 / 扫描中 / 命中 / 待定 / 完成 / 离线）；其余头像在看板里用圆形头像。</p>'
  + '<div class="mt">' + setOpt('voice', '扫描播报', '状态变化时更新台词气泡') + setOpt('sound', '操作员音效', '命中、待定、完成时播放提示音') + '</div>');
const SET_SCAN = () => pn('扫描默认值', 'DEFAULTS',
  '<div class="row3"><div class="field"><span class="lb">并发数</span><div class="seg" role="group" aria-label="并发数">' + [1, 3, 5, 8].map((n) => '<button aria-pressed="' + (S.scan.conc === n) + '" data-act="set-scan" data-key="conc" data-val="' + n + '">' + n + '</button>').join('') + '</div></div>'
  + '<div class="field"><label for="set-timeout">超时（秒）</label><input class="input" id="set-timeout" value="' + esc(S.scan.timeout) + '" data-set="timeout" inputmode="numeric"></div>'
  + '<div class="field"><label for="set-proxy">代理</label><input class="input" id="set-proxy" value="' + esc(S.scan.proxy) + '" data-set="proxy" placeholder="http://127.0.0.1:8080"></div></div>'
  + '<div class="mt">' + setOpt('ssl', '忽略 SSL 证书校验', '目标使用自签名证书时需要') + setOpt('autoreport', '扫描完成后自动生成报告', '按默认格式导出到报告中心') + '</div>'
  + '<div class="field mt"><span class="lb">默认报告格式</span><div class="fmt">' + FORMATS.map((f) => '<button aria-pressed="' + S.scan.fmts.includes(f) + '" data-act="set-fmt" data-fmt="' + f + '">' + f.toUpperCase() + '</button>').join('') + '</div></div>');
const SET_KEYS = () => pn('快捷键', 'KEYS',
  '<div class="keys"><kbd>Ctrl K</kbd><span>命令面板：跳转页面、搜索插件与任务</span><kbd>Ctrl N</kbd><span>新建扫描</span><kbd>Ctrl Enter</kbd><span>在弹窗里提交</span><kbd>Esc</kbd><span>关闭弹窗、抽屉或命令面板</span><kbd>Alt 1 – 7</kbd><span>直接切换到对应页面</span><kbd>Enter</kbd><span>激活聚焦的表格行</span></div>');
const SET_ABOUT = () => pn('关于', 'ABOUT',
  '<dl class="kv cols"><dt>版本</dt><dd>v1.4.2</dd><dt>引擎</dt><dd>127.0.0.1:8123 · ' + (S.engine ? '在线' : '离线') + '</dd><dt>插件</dt><dd>' + TOTAL_POC + ' 个 POC</dd><dt>技术栈</dt><dd>Tauri 2 · React 19 · Tailwind 4</dd><dt>报告格式</dt><dd>' + FORMATS.length + ' 种</dd><dt>原型</dt><dd>描边波普 · 单文件</dd></dl>'
  + '<p class="hint mt">本页是重设计原型：任务与发现是演示数据，但所有统计（总览、图表、资产、报告）都从同一份任务清单派生，口径与正式版一致。</p>'
  + '<div class="mt"><button class="btn" data-act="check-update">' + icon('refresh', 16) + '检查更新</button></div>');
VIEWS.settings = () => {
  const tabs = [['look', '外观', 'sun'], ['theme', '主题与强调色', 'bolt'], ['mei', '操作员 · 枚依', 'eye'], ['scan', '扫描默认值', 'scan'], ['keys', '快捷键', 'cmd'], ['about', '关于', 'info']];
  const body = { look: SET_LOOK, theme: SET_THEME, mei: SET_MEI, scan: SET_SCAN, keys: SET_KEYS, about: SET_ABOUT }[S.setTab]();
  return pageHead('SETTINGS · 设置', '设置<mark>中心</mark>', '外观、主题、操作员、扫描默认值与快捷键', cmdBtn())
    + '<div class="set"><nav class="set-nav" aria-label="设置分组">'
    + tabs.map((x) => '<button aria-current="' + (x[0] === S.setTab) + '" data-act="set-tab" data-tab="' + x[0] + '">' + icon(x[2], 16) + '<span>' + x[1] + '</span></button>').join('')
    + '</nav><div class="stack">' + body + '</div></div>';
};

/* ================= 新建扫描 ================= */
const newScanModal = () => {
  const m = S.modal;
  const modes = Object.keys(MODE).map((k) => '<button class="mode" role="radio" aria-checked="' + (m.mode === k) + '" data-act="ns-mode" data-mode="' + k + '"><b>' + MODE[k].name + '</b><span>' + MODE[k].desc + '</span></button>').join('');
  const conc = [1, 3, 5, 8].map((n) => '<button aria-pressed="' + (+m.conc === n) + '" data-act="ns-conc" data-val="' + n + '">' + n + '</button>').join('');
  const fmts = FORMATS.map((f) => '<button aria-pressed="' + m.fmts.includes(f) + '" data-act="ns-fmt" data-fmt="' + f + '">' + f.toUpperCase() + '</button>').join('');
  return '<div class="backdrop" data-act="backdrop"><div class="modal" role="dialog" aria-modal="true" aria-labelledby="ns-t">'
    + '<div class="modal-h"><div><h2 id="ns-t">新建扫描</h2><p>先选目标，再选模式；证据会随任务一起存档。</p></div><button class="btn btn-sm btn-icon" data-act="close" aria-label="关闭">' + icon('x', 16) + '</button></div>'
    + '<div class="modal-b">'
    + '<div class="field"><label for="ns-target">目标地址</label><input class="input" id="ns-target" value="' + esc(m.target) + '" placeholder="http://127.0.0.1:8080" autocomplete="off" spellcheck="false"><p class="hint">支持 http / https；多个目标用空格分隔（原型只跑第一个）</p>' + (m.err ? '<p class="err" id="ns-err" role="alert">' + icon('alert', 14) + esc(m.err) + '</p>' : '') + '</div>'
    + '<div class="field"><span class="lb">扫描模式</span><div class="modes" role="radiogroup" aria-label="扫描模式">' + modes + '</div></div>'
    + '<div class="row3"><div class="field"><span class="lb">并发数</span><div class="seg" role="group" aria-label="并发数">' + conc + '</div></div>'
    + '<div class="field"><label for="ns-timeout">超时（秒）</label><input class="input" id="ns-timeout" value="' + esc(m.timeout) + '" inputmode="numeric"></div>'
    + '<div class="field"><span class="lb">扫描完自动出报告</span><span class="toggle"><button role="switch" aria-pressed="' + (!!m.autoreport) + '" aria-label="扫描完自动出报告" data-act="ns-opt" data-key="autoreport"></button></span></div></div>'
    + '<div class="field"><span class="lb">报告格式（可多选）</span><div class="fmt">' + fmts + '</div></div>'
    + optRow('ns-opt', 'ssl', m.ssl, '忽略 SSL 证书校验', '目标使用自签名证书时需要')
    + '</div>'
    + '<div class="modal-f"><span class="hint">' + icon('cmd', 14) + 'Ctrl + Enter 提交</span><span class="grow"></span><button class="btn" data-act="close">取消</button><button class="btn btn-primary" data-act="ns-submit">' + icon('play', 16) + '开始扫描</button></div>'
    + '</div></div>';
};

/* ================= 新建定时计划 ================= */
const schModal = () => {
  const m = S.modal;
  const modes = Object.keys(MODE).map((k) => '<button class="mode" role="radio" aria-checked="' + (m.mode === k) + '" data-act="ns-mode" data-mode="' + k + '"><b>' + MODE[k].name + '</b><span>' + MODE[k].desc + '</span></button>').join('');
  const presets = Object.keys(CRON_LABEL).map((c) => '<button class="chip" data-act="sch-preset" data-cron="' + esc(c) + '">' + CRON_LABEL[c] + '<small>' + esc(c) + '</small></button>').join('');
  return '<div class="backdrop" data-act="backdrop"><div class="modal" role="dialog" aria-modal="true" aria-labelledby="sc-t">'
    + '<div class="modal-h"><div><h2 id="sc-t">新建定时计划</h2><p>到点自动起任务；引擎异常时计划会降级，不会静默跳过。</p></div><button class="btn btn-sm btn-icon" data-act="close" aria-label="关闭">' + icon('x', 16) + '</button></div>'
    + '<div class="modal-b">'
    + '<div class="field"><label for="sch-target">目标地址</label><input class="input" id="sch-target" value="' + esc(m.target) + '" placeholder="http://10.0.3.14:8080" autocomplete="off" spellcheck="false">' + (m.err ? '<p class="err" id="ns-err" role="alert">' + icon('alert', 14) + esc(m.err) + '</p>' : '') + '</div>'
    + '<div class="field"><span class="lb">扫描模式</span><div class="modes" role="radiogroup" aria-label="扫描模式">' + modes + '</div></div>'
    + '<div class="field"><label for="sch-cron">cron 表达式</label><input class="input" id="sch-cron" value="' + esc(m.cron) + '" spellcheck="false"><div class="chips mt">' + presets + '</div></div>'
    + '</div>'
    + '<div class="modal-f"><span class="hint">' + icon('cmd', 14) + 'Ctrl + Enter 提交</span><span class="grow"></span><button class="btn" data-act="close">取消</button><button class="btn btn-primary" data-act="sch-submit">' + icon('check', 16) + '创建计划</button></div>'
    + '</div></div>';
};

/* ================= 结果抽屉 / 插件抽屉 ================= */
const drawerHead = (title, meta) => '<div class="drawer-h"><div><h2 id="dr-t">' + esc(title) + '</h2><div class="meta">' + meta + '</div></div><div class="acts"><button class="btn btn-sm btn-icon" data-act="close" aria-label="关闭">' + icon('x', 16) + '</button></div></div>';
const findingDrawer = (f) => {
  const meta = stamp(f.verdict, { zh: true }) + sev(f.sev) + fmtTag(PKG[f.pkg]) + fmtTag(TYPE[f.type]) + (f.cve ? fmtTag(f.cve) : '');
  const body = (f.verdict === 'UNKNOWN' ? '<div class="note">' + icon('question', 16) + '<b>为什么是待定：</b>' + esc(f.why || '证据不足，需人工复核') + '</div>' : '')
    + '<div class="sec"><h3>判定依据<span>' + esc(shortTarget(f.target)) + '</span></h3><pre class="code">' + esc(f.ev[0] || '') + '</pre></div>'
    + '<div class="sec"><h3>复现命令<button class="tbtn" data-act="copy" data-text="' + esc(f.ev[1] || '') + '">' + icon('copy', 13) + '复制</button></h3><pre class="code">' + esc(f.ev[1] || '') + '</pre></div>'
    + '<div class="sec"><h3>触发路径</h3><pre class="code">' + esc(f.path) + '</pre></div>'
    + (f.desc ? '<div class="sec"><h3>漏洞说明</h3><p>' + esc(f.desc) + '</p></div>' : '')
    + (f.fix ? '<div class="sec"><h3>修复建议</h3><p>' + esc(f.fix) + '</p></div>' : '')
    + '<div class="sec"><h3>其他信息</h3><dl class="kv"><dt>影响版本</dt><dd>' + esc(f.ver || '不限') + '</dd><dt>CVE / CNVD</dt><dd>' + esc(f.cve || '—') + '</dd><dt>WAF 绕过</dt><dd>' + (f.waf ? '插件自带 WAF 绕过' : '无') + '</dd><dt>所属任务</dt><dd>#' + f.task + ' · ' + f.date + '</dd></dl></div>';
  return '<div class="drawer-wrap" data-act="backdrop"><div class="shade"></div><aside class="drawer" role="dialog" aria-modal="true" aria-labelledby="dr-t">' + drawerHead(f.name, meta) + '<div class="drawer-b">' + body + '</div></aside></div>';
};
const pluginDrawer = (name) => {
  const p = PLUGIN_BY_NAME[name];
  if (!p) return '';
  const hits = FINDINGS.filter((f) => f.name === name && f.verdict === 'CONFIRMED');
  const targets = Array.from(new Set(hits.map((f) => f.target)));
  const meta = sev(p.sev) + fmtTag(PKG[p.pkg]) + fmtTag(TYPE[p.type]) + (p.cve ? fmtTag(p.cve) : '');
  const body = '<div class="sec"><h3>检测方式</h3><p>' + esc(p.desc) + '</p></div>'
    + '<div class="sec"><h3>触发路径</h3><pre class="code">' + esc(PATH[name] || '/') + '</pre></div>'
    + '<div class="sec"><h3>修复建议</h3><p>' + esc(p.fix) + '</p></div>'
    + '<div class="sec"><h3>命中情况</h3>' + (hits.length ? '<p>演示数据里在 ' + targets.length + ' 个目标上命中：</p><ul class="ul">' + targets.map((x) => '<li class="mono">' + esc(x) + '</li>').join('') + '</ul>' : '<p class="muted">演示数据里暂无命中。</p>') + '</div>'
    + '<div class="sec"><h3>其他信息</h3><dl class="kv"><dt>影响版本</dt><dd>' + esc(p.ver || '不限') + '</dd><dt>CVE / CNVD</dt><dd>' + esc(p.cve || '—') + '</dd><dt>WAF 绕过</dt><dd>' + (p.waf ? '插件自带 WAF 绕过' : '无') + '</dd></dl></div>'
    + '<div><button class="btn btn-primary" data-act="vdb-scan">' + icon('play', 16) + '用漏洞检测模式扫一次</button></div>';
  return '<div class="drawer-wrap" data-act="backdrop"><div class="shade"></div><aside class="drawer" role="dialog" aria-modal="true" aria-labelledby="dr-t">' + drawerHead(p.name, meta) + '<div class="drawer-b">' + body + '</div></aside></div>';
};

/* ================= 命令面板 ================= */
const cmdItems = () => {
  const items = NAV.map((n) => ({ ic: n.icon, t: '前往 ' + n.label, s: 'Alt ' + n.k, run: () => go(n.key) }));
  items.push({ ic: 'plus', t: '新建扫描', s: 'Ctrl N', run: openNewScan });
  items.push({ ic: 'play', t: '模拟一次扫描', s: '原型演示', run: () => startSim('http://127.0.0.1:8080', 'u') });
  items.push({ ic: 'bolt', t: '切换日间 / 夜间主题', s: '', run: toggleTheme });
  items.push({ ic: 'sound', t: '开关操作员音效', s: '', run: toggleSound });
  items.push({ ic: 'download', t: '导出当前任务报告', s: 'HTML', run: () => genReport(['html']) });
  TASKS.forEach((t) => items.push({ ic: 'target', t: '任务 #' + t.id + ' · ' + shortTarget(t.target), s: MODE[t.mode].name, run: () => openTask(t.id) }));
  PLUGINS.forEach((p) => items.push({ ic: 'vulndb', t: p.name, s: p.sev + ' · ' + PKG[p.pkg], run: () => openPlugin(p.name) }));
  return items;
};
const cmdFiltered = () => { const k = S.cmd.q.trim().toLowerCase(); return (k ? cmdItems().filter((it) => (it.t + ' ' + it.s).toLowerCase().includes(k)) : cmdItems()).slice(0, 12); };
const cmdListHtml = () => (S.cmd.items.length ? S.cmd.items.map((it, i) => '<li role="option" aria-selected="' + (i === S.cmd.i) + '" data-act="cmd-item" data-i="' + i + '">' + icon(it.ic, 16) + '<b>' + esc(it.t) + '</b><span>' + esc(it.s) + '</span></li>').join('') : '<li class="none">没有匹配的命令</li>');
const cmdPalette = () => '<div class="backdrop" data-act="backdrop"><div class="cmd" role="dialog" aria-modal="true" aria-label="命令面板"><input id="cmd-q" value="' + esc(S.cmd.q) + '" placeholder="跳转页面、搜索插件或任务…" autocomplete="off" aria-label="命令"><ul role="listbox" id="cmd-list">' + cmdListHtml() + '</ul></div></div>';
