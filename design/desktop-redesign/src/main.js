/* ============================================================
   行为层：外壳、事件委托、模拟扫描、快捷键、音效、提示
   ============================================================ */
const PREFS_KEY = 'ruoyi-scan-proto-prefs';
const SIM_V = 'SSCSSUSSSSCSSSCSSUSSSSCSSSSSSSSS'.split('');
const SIM_PLAN = PLUGINS.map((p, i) => ({ name: p.name, v: SIM_V[i] }));
const toggleIn = (arr, v) => { const i = arr.indexOf(v); if (i >= 0) arr.splice(i, 1); else arr.push(v); };
let lastFocus = null;

/* ---------- 偏好 ---------- */
function loadPrefs() {
  try {
    const p = JSON.parse(localStorage.getItem(PREFS_KEY) || '{}');
    ['theme', 'accent', 'sound', 'crt', 'motion', 'voice', 'avatar'].forEach((k) => { if (k in p) S[k] = p[k]; });
    if (!AVATARS.some((a) => a.key === S.avatar)) S.avatar = 'c04_cel';
  } catch (e) { /* file:// 下可能不可用，用默认值 */ }
}
function savePrefs() {
  try { localStorage.setItem(PREFS_KEY, JSON.stringify({ theme: S.theme, accent: S.accent, sound: S.sound, crt: S.crt, motion: S.motion, voice: S.voice, avatar: S.avatar })); } catch (e) { /* ignore */ }
}
function applyLook() {
  const root = document.documentElement;
  root.dataset.theme = S.theme;
  const a = ACCENTS.find((x) => x.key === S.accent) || ACCENTS[0];
  const v = S.theme === 'night' ? a.night : a.day;
  root.style.setProperty('--blue', v[0]);
  root.style.setProperty('--blue-tint', v[1]);
  root.style.setProperty('--blue-text', v[2]);
  document.body.classList.toggle('crt', !!S.crt);
  document.body.classList.toggle('no-motion', S.motion === false);
}

/* ---------- 外壳 ---------- */
function shell() {
  const a = avatar();
  return '<div class="app"><aside class="side">'
    + '<div class="brand"><span class="logo">' + icon('bolt', 20) + '</span><div><b>Ruoyi-Scan</b><small>v1.4.2 · ' + TOTAL_POC + ' POC</small></div></div>'
    + '<div class="opcard"><img id="op-img" src="' + a.src + '" alt="操作员枚依"><div><div class="nm">枚依<span class="tag">OP-01</span></div><div class="st" id="op-st"></div></div></div>'
    + '<nav class="nav" id="nav" aria-label="主导航">' + NAV.map((n) => '<button data-act="nav" data-view="' + n.key + '" title="' + n.label + '（Alt ' + n.k + '）">' + icon(n.icon, 18) + '<span>' + n.label + '</span><span class="dot" hidden></span></button>').join('') + '</nav>'
    + '<div class="side-foot">'
    + '<div class="eng" id="eng"><i></i><span>引擎 127.0.0.1:8123</span><em id="eng-ms">12ms</em></div>'
    + '<div class="demo"><b>原型演示</b><div class="row"><button data-act="demo-scan">模拟扫描</button><button data-act="demo-hit">注入命中</button><button data-act="demo-engine" id="demo-engine">引擎离线</button></div></div>'
    + '<div class="tools"><button data-act="tool-theme" aria-label="切换日间或夜间主题" title="切换日间 / 夜间"></button><button data-act="tool-sound" aria-label="音效开关" title="音效开关"></button><button data-act="tool-cmd" aria-label="命令面板" title="命令面板 Ctrl K">' + icon('cmd', 16) + '</button></div>'
    + '</div></aside>'
    + '<main class="main"><div class="view" id="view" tabindex="-1"></div></main></div>'
    + '<div id="layer"></div><div class="toasts" id="toasts" aria-live="polite"></div>';
}
function updateChrome() {
  const m = MOODS[S.mood] || MOODS.idle;
  const st = $('#op-st');
  if (st) st.textContent = m.st + ' · ' + (S.sim ? '正在扫 ' + shortTarget(S.sim.t.target) : S.engine ? TOTAL_POC + ' 个 POC 就绪' : '引擎离线');
  const img = $('#op-img');
  if (img) img.src = avatar().src;
  $$('#nav button').forEach((b) => {
    if (b.dataset.view === S.view) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current');
    const dot = b.querySelector('.dot');
    if (dot) dot.hidden = !(b.dataset.view === 'scan' && S.sim);
  });
  const eng = $('#eng');
  if (eng) { eng.dataset.off = S.engine ? '0' : '1'; $('#eng-ms').textContent = S.engine ? '12ms' : '—'; }
  const de = $('#demo-engine');
  if (de) de.textContent = S.engine ? '引擎离线' : '引擎恢复';
  const th = $('[data-act="tool-theme"]');
  if (th) { th.innerHTML = icon(S.theme === 'day' ? 'moon' : 'sun', 16); th.setAttribute('aria-pressed', S.theme === 'night'); }
  const sd = $('[data-act="tool-sound"]');
  if (sd) { sd.innerHTML = icon(S.sound ? 'sound' : 'mute', 16); sd.setAttribute('aria-pressed', S.sound); }
  syncTabs();
}
function syncTabs() {
  $$('.tab').forEach((el) => {
    const t = TASKS.find((x) => x.id === el.dataset.id);
    const dot = el.querySelector('.st');
    if (!t || !dot) return;
    dot.style.setProperty('--sc', (STATUS[t.status] || STATUS.pending)[1]);
    if (t.status === 'running') dot.dataset.live = '1'; else delete dot.dataset.live;
  });
}

/* ---------- 枚依状态机 ---------- */
function meiKey() { return [S.mood, S.line, S.avatar, S.voice ? 1 : 0].join('|'); }
function settleMei() {
  const k = meiKey();
  const same = k === S.meiKey;
  S.meiKey = k;
  $$('.mei').forEach((el) => el.classList.toggle('still', same));
}
function refreshMei() {
  S.meiKey = meiKey();
  $$('.mei').forEach((el) => { el.outerHTML = meiPanel({ compact: el.classList.contains('compact') }); });
}
function setMood(mood, line, quiet) {
  S.mood = mood;
  S.line = line || '';
  refreshMei();
  updateChrome();
  if (!quiet) Snd.play(mood === 'confirmed' ? 'hit' : mood === 'unknown' ? 'unknown' : mood === 'done' ? 'done' : mood === 'offline' ? 'down' : 'tap');
}

/* ---------- 渲染与路由 ---------- */
function render(keep = false) {
  const el = $('#view');
  const sc = el.scrollTop;
  el.classList.toggle('no-anim', keep);
  el.innerHTML = (VIEWS[S.view] || VIEWS.overview)();
  el.scrollTop = keep ? sc : 0;
  settleMei();
  updateChrome();
  const b = $('#term-b');
  if (b) b.scrollTop = b.scrollHeight;
}
function go(view) {
  if (!VIEWS[view]) return;
  S.view = view;
  render();
  Snd.play('tap');
}
function openTask(id) {
  const same = S.view === 'scan';
  S.view = 'scan';
  S.taskId = id;
  render(same);
}
function refocus(sel) { const el = $('#view ' + sel) || $('#layer ' + sel); if (el) el.focus(); }
function focusId(id) { const el = document.getElementById(id); if (el) el.focus(); }

/* ---------- 浮层 ---------- */
function renderLayer() {
  const o = S.overlay;
  $('#layer').innerHTML = !o ? '' : o.type === 'modal' ? newScanModal() : o.type === 'sch' ? schModal() : o.type === 'cmd' ? cmdPalette() : o.type === 'finding' ? findingDrawer(o.f) : pluginDrawer(o.name);
}
function openOverlay(o) {
  lastFocus = document.activeElement;
  S.overlay = o;
  renderLayer();
  const box = $('#layer .modal, #layer .drawer, #layer .cmd');
  if (!box) return;
  const f = box.querySelector('input') || box.querySelector('button');
  if (f) f.focus();
  if (o.type === 'cmd') { const q = $('#cmd-q'); if (q) q.select(); }
}
function closeOverlay(noFocus) {
  if (!S.overlay) return;
  S.overlay = null;
  renderLayer();
  if (!noFocus && lastFocus && lastFocus.isConnected) lastFocus.focus();
}
function openFinding(id) { const f = FINDINGS.find((x) => x.id === id); if (f) openOverlay({ type: 'finding', f }); }
function openPlugin(name) { openOverlay({ type: 'plugin', name }); }
function openNewScan() {
  S.modal = { target: '', mode: 'u', conc: S.scan.conc, timeout: S.scan.timeout, fmts: S.scan.fmts.slice(), ssl: S.scan.ssl, autoreport: S.scan.autoreport, err: '' };
  openOverlay({ type: 'modal' });
}
function openSch() { S.modal = { target: '', mode: 'u', cron: '0 9 * * *', err: '' }; openOverlay({ type: 'sch' }); }
function openCmd() { S.cmd.q = ''; S.cmd.i = 0; S.cmd.items = cmdFiltered(); openOverlay({ type: 'cmd' }); }
function trapTab(e) {
  const box = $('#layer .modal, #layer .drawer, #layer .cmd');
  if (!box) return;
  const f = $$('button, input, select, textarea, [tabindex]:not([tabindex="-1"])', box).filter((x) => !x.disabled && x.offsetParent !== null);
  if (!f.length) return;
  const first = f[0], last = f[f.length - 1];
  if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
  else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
}

/* ---------- 提示 / 复制 / 下载 ---------- */
function toast(title, text) {
  const box = $('#toasts');
  if (!box) return;
  const el = document.createElement('div');
  el.className = 'toast';
  el.innerHTML = '<b>' + esc(title) + '</b><span>' + esc(text || '') + '</span>';
  box.appendChild(el);
  while (box.children.length > 3) box.firstElementChild.remove();
  setTimeout(() => { el.style.transition = 'opacity .25s'; el.style.opacity = '0'; setTimeout(() => el.remove(), 260); }, 2800);
}
async function copy(text) {
  try { await navigator.clipboard.writeText(text); } catch (e) {
    const ta = document.createElement('textarea');
    ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); } catch (e2) { /* ignore */ }
    ta.remove();
  }
  toast('已复制', text.length > 64 ? text.slice(0, 64) + '…' : text);
  Snd.play('tick');
}
function download(name, text) {
  const b = new Blob([text], { type: 'text/plain;charset=utf-8' });
  const u = URL.createObjectURL(b);
  const a = document.createElement('a');
  a.href = u; a.download = name;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(u), 1500);
}

/* ---------- 音效（WebAudio，全部由用户操作触发） ---------- */
const Snd = (() => {
  let ctx = null;
  const tone = (f, d, at, type, g) => {
    if (!ctx) return;
    const o = ctx.createOscillator(), v = ctx.createGain(), st = ctx.currentTime + (at || 0);
    o.type = type || 'square';
    o.frequency.setValueAtTime(f, st);
    v.gain.setValueAtTime(0.0001, st);
    v.gain.exponentialRampToValueAtTime(g || 0.045, st + 0.012);
    v.gain.exponentialRampToValueAtTime(0.0001, st + d);
    o.connect(v); v.connect(ctx.destination);
    o.start(st); o.stop(st + d + 0.03);
  };
  const P = {
    tap: [[660, 0.05, 0, 'triangle']],
    tick: [[880, 0.035, 0, 'triangle', 0.03]],
    hit: [[520, 0.09, 0, 'sawtooth'], [390, 0.09, 0.09, 'sawtooth'], [260, 0.17, 0.18, 'sawtooth']],
    unknown: [[440, 0.1, 0, 'triangle'], [494, 0.15, 0.11, 'triangle']],
    done: [[523, 0.09, 0, 'triangle'], [659, 0.09, 0.09, 'triangle'], [784, 0.17, 0.18, 'triangle']],
    down: [[330, 0.1, 0, 'square'], [220, 0.18, 0.1, 'square']],
  };
  return {
    play(kind) {
      if (!S.sound) return;
      try {
        const AC = window.AudioContext || window.webkitAudioContext;
        if (!AC) return;
        if (!ctx) ctx = new AC();
        if (ctx.state === 'suspended') ctx.resume();
        (P[kind] || P.tap).forEach((a) => tone.apply(null, a));
      } catch (e) { /* ignore */ }
    },
  };
})();

/* ---------- 模拟扫描：终端流 + 进度 + 印章 + 枚依换表情 ---------- */
function pushLog(t, k, text) { (S.logs[t.id] = S.logs[t.id] || []).push({ ts: hhmmss(new Date()), k, t: text }); }
const fpVer = (u) => ['4.7.8', '4.6.1', '4.8.0', '4.5.0', '4.7.1'][hash(u) % 5];
const fpConf = (u) => 0.78 + (hash(u) % 18) / 100;
function startSim(target, mode) {
  if (S.sim) { toast('已有任务在跑', '等它结束，或先点「停止」'); Snd.play('down'); return; }
  if (!S.engine) { toast('引擎离线', '先恢复引擎，再开始扫描'); Snd.play('down'); return; }
  const t = { id: Math.random().toString(16).slice(2, 10), date: WEEK[WEEK.length - 1], start: hhmmss(new Date()), target, mode, status: 'running', dur: 0, c: 0, s: 0, u: 0, cms: '', ver: '', conf: 0, waf: '—', prog: 0, sim: true };
  TASKS.unshift(t);
  S.logs[t.id] = [];
  S.taskId = t.id;
  S.view = 'scan';
  S.sim = { t, i: 0, step: 0, wait: 0, elapsed: 0, sent: false, timer: 0 };
  pushLog(t, 'I', '目标 ' + target + ' · 模式 ' + MODE[mode].name);
  setMood('scanning', '开工！先探指纹，再逐个验证。', true);
  Snd.play('tap');
  S.sim.timer = setInterval(tick, 380);
  render();
}
function tick() {
  const s = S.sim;
  if (!s) return;
  const t = s.t;
  s.elapsed += 0.38;
  t.dur = s.elapsed;
  if (s.wait > 0) { s.wait--; liveUpdate(); return; }
  if (s.step < 2) {
    if (s.step === 0) pushLog(t, 'I', '探测指纹：/login、/system/user、/druid …');
    else {
      if (t.mode === 'm') { t.conf = 0.31; pushLog(t, 'I', '未命中若依特征 · 置信度 0.31 · 仅执行目录扫描'); }
      else { t.cms = 'ruoyi'; t.ver = fpVer(t.target); t.conf = fpConf(t.target); pushLog(t, 'I', '指纹 ruoyi ' + t.ver + ' · 置信度 ' + t.conf.toFixed(2)); }
      t.waf = t.target.indexOf('10.0.3.14') >= 0 ? '阿里云 WAF' : 'none';
      pushLog(t, 'M', t.waf === 'none' ? 'WAF 未检测到' : 'WAF ' + t.waf + ' · 启用绕过插件');
      setMood('scanning', pick(MOODS.scanning.lines), true);
    }
    s.step++;
    liveUpdate();
    return;
  }
  if (s.i >= SIM_PLAN.length) { finishSim(); return; }
  const it = SIM_PLAN[s.i];
  if (it.v !== 'S' && !s.sent) {
    s.sent = true;
    pushLog(t, 'R', '▶ ' + it.name + ' · ' + (PATH[it.name] || '/'));
    liveUpdate();
    return;
  }
  s.sent = false;
  s.i++;
  t.prog = s.i;
  if (it.v === 'C') {
    t.c++;
    const f = mkFinding(t, it.name, 'CONFIRMED');
    FINDINGS.push(f);
    pushLog(t, 'C', '✖ 命中 ' + f.path + ' · 证据已存档');
    setMood('confirmed', '抓到了！' + it.name + '，有实锤。');
    s.wait = 6;
  } else if (it.v === 'U') {
    t.u++;
    const f = mkFinding(t, it.name, 'UNKNOWN');
    FINDINGS.push(f);
    pushLog(t, 'U', '? 待定 ' + f.path + ' · ' + f.why);
    setMood('unknown', pick(MOODS.unknown.lines));
    s.wait = 5;
  } else {
    t.s++;
    pushLog(t, 'S', '✓ ' + it.name + ' · 未受影响');
    if (s.i % 7 === 0) setMood('scanning', pick(MOODS.scanning.lines), true);
    Snd.play('tick');
  }
  liveUpdate();
}
function appendTerm(t) {
  const b = $('#term-b');
  if (!b) return;
  const L = S.logs[t.id] || [];
  const cur = S.logCur[t.id] || 0;
  const curEl = b.querySelector('.cursor');
  if (curEl) curEl.parentElement.parentElement.remove();
  if (cur > L.length) b.innerHTML = L.map(termLine).join('');
  else if (cur < L.length) b.insertAdjacentHTML('beforeend', L.slice(cur).map(termLine).join(''));
  S.logCur[t.id] = L.length;
  if (t.status === 'running') b.insertAdjacentHTML('beforeend', cursorLine());
  b.scrollTop = b.scrollHeight;
}
function liveUpdate() {
  if (S.view === 'scan' && $('#live-prog')) {
    const t = curTask();
    const pct = Math.round((t.prog / SIM_PLAN.length) * 100);
    const p = $('#live-prog');
    p.firstElementChild.style.width = pct + '%';
    p.setAttribute('aria-valuenow', pct);
    $('#live-done').textContent = t.prog + '/' + SIM_PLAN.length;
    $('#live-dur').textContent = fmtDur(t.dur);
    ['c', 's', 'u'].forEach((k) => {
      const el = $('#tally-' + k);
      const v = String(t[k]);
      if (el.textContent !== v) {
        el.textContent = v;
        const box = el.parentElement;
        box.classList.remove('bump');
        void box.offsetWidth;
        box.classList.add('bump');
      }
    });
    $('#res-list').innerHTML = resListHtml(t);
    appendTerm(t);
    updateChrome();
    return;
  }
  const typing = document.activeElement && document.activeElement.tagName === 'INPUT' && $('#view').contains(document.activeElement);
  if (S.view === 'overview' || !typing) render(true);
}
function finishSim() {
  const s = S.sim;
  const t = s.t;
  clearInterval(s.timer);
  S.sim = null;
  t.status = 'done';
  t.dur = s.elapsed;
  t.prog = SIM_PLAN.length;
  pushLog(t, 'I', '扫描完成 · 耗时 ' + fmtDur(t.dur) + ' · 命中 ' + t.c + ' / 待定 ' + t.u + ' / 安全 ' + t.s);
  setMood('done', t.c ? '收工！' + t.c + ' 条命中，报告已经备好。' : '收工！没有命中，放心。');
  toast('扫描完成', shortTarget(t.target) + ' · 命中 ' + t.c + ' / 待定 ' + t.u);
  if (S.modal && S.modal.autoreport) S.exports.unshift({ id: t.id, fmt: 'html', size: 40 + t.c * 9 + ' KB', at: t.date + ' ' + t.start.slice(0, 5) });
  clearTimeout(S.doneTimer);
  S.doneTimer = setTimeout(() => { if (!S.sim && S.mood === 'done') setMood('idle', '', true); }, 9000);
  render(true);
}
function stopSim() {
  const s = S.sim;
  if (!s) return;
  clearInterval(s.timer);
  S.sim = null;
  s.t.status = 'cancelled';
  pushLog(s.t, 'E', '已手动停止');
  setMood('idle', '停了。随时可以再来。', true);
  toast('已停止', shortTarget(s.t.target));
  render(true);
}
function injectHit() {
  const t = S.sim ? S.sim.t : curTask();
  const used = new Set(findingsOf(t.id).map((f) => f.name));
  const name = POOL.CONFIRMED.find((n) => !used.has(n)) || POOL.CONFIRMED[0];
  t.c++;
  const f = mkFinding(t, name, 'CONFIRMED');
  FINDINGS.push(f);
  if (S.logs[t.id]) pushLog(t, 'C', '✖ 命中 ' + f.path + ' · 证据已存档');
  setMood('confirmed', '命中！' + name + '。证据已存好。');
  toast('注入命中', name + ' → ' + shortTarget(t.target));
  clearTimeout(S.hitTimer);
  S.hitTimer = setTimeout(() => { if (!S.sim && S.mood === 'confirmed') setMood('idle', '', true); }, 6000);
  if (S.view === 'scan' && $('#live-prog')) liveUpdate(); else render(true);
}
function toggleEngine() {
  S.engine = !S.engine;
  if (!S.engine) {
    if (S.sim) {
      const s = S.sim;
      clearInterval(s.timer);
      S.sim = null;
      s.t.status = 'interrupted';
      pushLog(s.t, 'E', '引擎连接中断');
    }
    setMood('offline', pick(MOODS.offline.lines));
    toast('引擎离线', '已模拟后端断线：看板与状态同步降级');
  } else {
    setMood('idle', '引擎回来了，继续待命。', true);
    toast('引擎恢复', 'WebSocket 已重新连接');
  }
  render(true);
}
function toggleTheme() {
  S.theme = S.theme === 'day' ? 'night' : 'day';
  applyLook();
  savePrefs();
  updateChrome();
  toast('主题', S.theme === 'day' ? '描边波普（日间）' : '墨色霓虹（夜间）');
  Snd.play('tap');
}
function toggleSound() {
  S.sound = !S.sound;
  savePrefs();
  updateChrome();
  if (S.sound) Snd.play('tap');
  toast('音效', S.sound ? '已开启' : '已关闭');
}

/* ---------- 报告 / 计划 ---------- */
function reportText(t, fmt) {
  const fs = sortFindings(findingsOf(t.id));
  const L = ['Ruoyi-Scan 安全扫描报告（' + fmt.toUpperCase() + ' 摘要）', '任务 #' + t.id + ' · ' + t.date + ' ' + t.start, '目标：' + t.target, '模式：' + MODE[t.mode].name, '指纹：' + (t.cms ? 'ruoyi ' + t.ver : '未识别') + ' · WAF：' + t.waf, '判定：命中 ' + t.c + ' / 安全 ' + t.s + ' / 待定 ' + t.u, ''];
  fs.forEach((f) => {
    L.push('[' + f.verdict + '] ' + f.sev + ' · ' + f.name);
    L.push('  路径：' + f.path);
    if (S.report.evidence) L.push('  证据：' + (f.ev[0] || '').replace(/\s+/g, ' '));
    if (S.report.repro) L.push('  复现：' + (f.ev[1] || ''));
    if (S.report.fix && f.fix) L.push('  修复：' + f.fix);
    L.push('');
  });
  return L.join('\n');
}
function genReport(fmts) {
  const t = TASKS.find((x) => x.id === S.report.task) || TASKS[0];
  const list = fmts && fmts.length ? fmts : S.report.fmts.length ? S.report.fmts : ['html'];
  const at = WEEK[WEEK.length - 1] + ' ' + hhmmss(new Date()).slice(0, 5);
  list.forEach((f) => {
    S.exports.unshift({ id: t.id, fmt: f, size: 40 + t.c * 9 + t.u * 4 + Math.floor(Math.random() * 30) + ' KB', at });
    download('ruoyi-scan-' + t.id + '.' + f + '.txt', reportText(t, f));
  });
  toast('已生成 ' + list.length + ' 份报告', '原型导出为文本摘要，正式版按所选格式生成文件');
  Snd.play('done');
  if (S.view === 'reports') render(true);
}
const validTarget = (s) => /^https?:\/\/[^\s/]+/i.test(s);
function submitScan() {
  const m = S.modal;
  const raw = String(m.target || '').trim().split(/\s+/)[0];
  if (!validTarget(raw)) {
    m.err = '请输入 http:// 或 https:// 开头的目标地址';
    renderLayer();
    focusId('ns-target');
    Snd.play('down');
    return;
  }
  closeOverlay();
  startSim(raw, m.mode);
}
function submitSch() {
  const m = S.modal;
  const raw = String(m.target || '').trim();
  if (!validTarget(raw)) { m.err = '请输入 http:// 或 https:// 开头的目标地址'; renderLayer(); focusId('sch-target'); Snd.play('down'); return; }
  if (!String(m.cron || '').trim()) { m.err = '请填写 cron 表达式，或点一个预设'; renderLayer(); focusId('sch-cron'); Snd.play('down'); return; }
  S.sched.push({ id: 'j' + Date.now(), cron: m.cron.trim(), label: cronLabel(m.cron.trim()), target: raw, mode: m.mode, state: 'active', last: '—', next: '待引擎计算' });
  closeOverlay();
  toast('计划已创建', cronLabel(m.cron.trim()) + ' · ' + shortTarget(raw));
  S.view = 'schedules';
  render();
  Snd.play('done');
}

/* ---------- 事件委托 ---------- */
document.addEventListener('click', (e) => {
  const el = e.target.closest('[data-act]');
  if (!el) return;
  const d = el.dataset;
  switch (d.act) {
    case 'backdrop': if (e.target === el) closeOverlay(); break;
    case 'close': closeOverlay(); break;
    case 'nav': go(d.view); break;
    case 'open-task': openTask(d.id); break;
    case 'finding': openFinding(d.id); break;
    case 'plugin': openPlugin(d.name); break;
    case 'copy': copy(d.text); break;
    case 'cmd': case 'tool-cmd': openCmd(); break;
    case 'cmd-item': { const it = S.cmd.items[+d.i]; closeOverlay(true); if (it) it.run(); break; }
    case 'tool-theme': toggleTheme(); break;
    case 'tool-sound': toggleSound(); break;
    case 'new-scan': openNewScan(); break;
    case 'ns-mode': S.modal.mode = d.mode; renderLayer(); refocus('[data-act="ns-mode"][data-mode="' + d.mode + '"]'); break;
    case 'ns-conc': S.modal.conc = +d.val; renderLayer(); refocus('[data-act="ns-conc"][data-val="' + d.val + '"]'); break;
    case 'ns-fmt': toggleIn(S.modal.fmts, d.fmt); renderLayer(); refocus('[data-act="ns-fmt"][data-fmt="' + d.fmt + '"]'); break;
    case 'ns-opt': S.modal[d.key] = !S.modal[d.key]; renderLayer(); refocus('[data-act="ns-opt"][data-key="' + d.key + '"]'); break;
    case 'ns-submit': submitScan(); break;
    case 'stop-scan': stopSim(); break;
    case 'demo-scan': startSim('http://127.0.0.1:8080', 'u'); break;
    case 'demo-hit': injectHit(); break;
    case 'demo-engine': toggleEngine(); break;
    case 'vdb-pkg': S.vdb.pkg = d.pkg; render(true); refocus('[data-act="vdb-pkg"][data-pkg="' + d.pkg + '"]'); break;
    case 'vdb-sev': S.vdb.sev = d.sev; render(true); refocus('[data-act="vdb-sev"][data-sev="' + d.sev + '"]'); break;
    case 'vdb-jump': S.vdb = { pkg: 'all', sev: 'all', q: d.q }; S.view = 'vulndb'; render(); focusId('vdb-q'); break;
    case 'vdb-scan': closeOverlay(); startSim('http://127.0.0.1:8080', 'p'); break;
    case 'asset-scan': startSim(d.target, 'u'); break;
    case 'asset-report': S.report.task = d.id; S.view = 'reports'; render(); break;
    case 'rep-fmt': toggleIn(S.report.fmts, d.fmt); if (!S.report.fmts.length) S.report.fmts.push(d.fmt); render(true); refocus('[data-act="rep-fmt"][data-fmt="' + d.fmt + '"]'); break;
    case 'rep-opt': S.report[d.key] = !S.report[d.key]; render(true); refocus('[data-act="rep-opt"][data-key="' + d.key + '"]'); break;
    case 'rep-gen': genReport(); break;
    case 'rep-dl': { const x = S.exports[+d.i]; const t = x && TASKS.find((y) => y.id === x.id); if (t) { download('ruoyi-scan-' + x.id + '.' + x.fmt + '.txt', reportText(t, x.fmt)); toast('已下载', 'ruoyi-scan-' + x.id + '.' + x.fmt + '.txt'); } break; }
    case 'rep-del': S.exports.splice(+d.i, 1); toast('已删除记录', '已下载的文件不受影响'); render(true); break;
    case 'sch-toggle': {
      const j = S.sched.find((x) => x.id === d.id);
      if (!j) break;
      if (j.state === 'active') { j.state = 'paused'; j.next = '已暂停'; j.why = '手动暂停'; toast('已暂停', j.label + ' · ' + shortTarget(j.target)); }
      else { j.state = 'active'; j.why = ''; j.next = j.cron.indexOf('every:') === 0 ? '10 分钟后' : '明天 ' + (j.cron.split(' ')[1] || '09:00'); toast('已恢复', j.label + ' · 下次 ' + j.next); }
      Snd.play('tap');
      render(true);
      break;
    }
    case 'sch-run': { const j = S.sched.find((x) => x.id === d.id); if (j) startSim(j.target, j.mode); break; }
    case 'sch-del': {
      if (S.armed !== d.id) {
        S.armed = d.id;
        render(true);
        refocus('[data-act="sch-del"][data-id="' + d.id + '"]');
        setTimeout(() => { if (S.armed === d.id) { S.armed = null; if (S.view === 'schedules') render(true); } }, 3500);
      } else {
        S.sched = S.sched.filter((x) => x.id !== d.id);
        S.armed = null;
        toast('已删除计划', '删除后无法恢复，需要重新创建');
        render(true);
      }
      break;
    }
    case 'sch-new': openSch(); break;
    case 'sch-preset': S.modal.cron = d.cron; renderLayer(); focusId('sch-cron'); break;
    case 'sch-submit': submitSch(); break;
    case 'set-tab': S.setTab = d.tab; render(); break;
    case 'set-theme': S.theme = d.theme; applyLook(); savePrefs(); render(true); refocus('[data-act="set-theme"][data-theme="' + d.theme + '"]'); break;
    case 'set-accent': S.accent = d.key; applyLook(); savePrefs(); render(true); refocus('[data-act="set-accent"][data-key="' + d.key + '"]'); break;
    case 'set-avatar': S.avatar = d.key; savePrefs(); render(true); refocus('[data-act="set-avatar"][data-key="' + d.key + '"]'); break;
    case 'set-scan': S.scan[d.key] = +d.val; render(true); refocus('[data-act="set-scan"][data-val="' + d.val + '"]'); break;
    case 'set-fmt': toggleIn(S.scan.fmts, d.fmt); if (!S.scan.fmts.length) S.scan.fmts.push(d.fmt); render(true); refocus('[data-act="set-fmt"][data-fmt="' + d.fmt + '"]'); break;
    case 'set-toggle': S[d.key] = !S[d.key]; applyLook(); savePrefs(); if (d.key === 'sound' && S.sound) Snd.play('tap'); render(true); refocus('[data-act="set-toggle"][data-key="' + d.key + '"]'); break;
    case 'check-update': toast('已是最新版本', 'v1.4.2 · ' + TOTAL_POC + ' 个 POC 插件'); Snd.play('tick'); break;
    default: break;
  }
});
document.addEventListener('input', (e) => {
  const t = e.target;
  if (t.id === 'vdb-q') { S.vdb.q = t.value; $('#vdb-body').innerHTML = vdbRows(); }
  else if (t.id === 'asset-q') { S.assetQ = t.value; $('#asset-body').innerHTML = assetRows(); }
  else if (t.id === 'cmd-q') { S.cmd.q = t.value; S.cmd.i = 0; S.cmd.items = cmdFiltered(); $('#cmd-list').innerHTML = cmdListHtml(); }
  else if (t.id === 'ns-target' || t.id === 'sch-target') { S.modal.target = t.value; const er = $('#ns-err'); if (er) er.remove(); }
  else if (t.id === 'ns-timeout') S.modal.timeout = t.value;
  else if (t.id === 'sch-cron') S.modal.cron = t.value;
  else if (t.dataset && t.dataset.set) S.scan[t.dataset.set] = t.value;
});
document.addEventListener('change', (e) => {
  if (e.target.id === 'rep-task') { S.report.task = e.target.value; render(true); focusId('rep-task'); }
});
document.addEventListener('keydown', (e) => {
  const k = e.key;
  if (e.ctrlKey || e.metaKey) {
    const low = k.toLowerCase();
    if (low === 'k') { e.preventDefault(); if (S.overlay && S.overlay.type === 'cmd') closeOverlay(); else openCmd(); }
    else if (low === 'n') { e.preventDefault(); openNewScan(); }
    else if (k === 'Enter' && S.overlay) { e.preventDefault(); if (S.overlay.type === 'modal') submitScan(); else if (S.overlay.type === 'sch') submitSch(); }
    return;
  }
  if (k === 'Escape') { if (S.overlay) { e.preventDefault(); closeOverlay(); } return; }
  if (S.overlay && S.overlay.type === 'cmd') {
    const n = S.cmd.items.length;
    if (k === 'ArrowDown' || k === 'ArrowUp') { e.preventDefault(); if (n) { S.cmd.i = (S.cmd.i + (k === 'ArrowDown' ? 1 : -1) + n) % n; $('#cmd-list').innerHTML = cmdListHtml(); } }
    else if (k === 'Enter') { e.preventDefault(); const it = S.cmd.items[S.cmd.i]; if (it) { closeOverlay(true); it.run(); } }
    return;
  }
  if (S.overlay) { if (k === 'Tab') trapTab(e); return; }
  if (k === 'Enter') { const el = document.activeElement; if (el && el.tagName === 'TR' && el.dataset.act) { e.preventDefault(); el.click(); } }
  else if (e.altKey && /^[1-7]$/.test(k)) { e.preventDefault(); go(NAV[+k - 1].key); }
});

/* ---------- 启动 ---------- */
(function boot() {
  loadPrefs();
  buildFindings();
  applyLook();
  $('#app').innerHTML = shell();
  render();
})();
