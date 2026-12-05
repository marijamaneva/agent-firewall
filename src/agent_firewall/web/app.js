// Agent Firewall console. Polls the local server for new decisions and redraws the page.
// Every value from the log is shown with textContent: commands and excerpts can hold attacker text.
'use strict';

(function () {
  const KEEP = 5000;
  const POLL_MS = 1000;
  const EVENT_LIMIT = 300;
  const SESSION_LIMIT = 80;
  const VIEWS = ['sessions', 'rules'];
  const RANGES = { day: 86400e3, week: 7 * 86400e3, all: Infinity };
  const RANGE_TEXT = { day: 'last 24 hours', week: 'last 7 days', all: 'all time' };
  const PRIOR_TEXT = { day: 'prior 24 hours', week: 'prior 7 days' };
  const SPARK_BINS = { day: 24, week: 28, all: 30 };
  const RANK = { deny: 3, ask: 2, warn: 1 };
  const ACTION_WORD = { deny: 'Deny', ask: 'Ask', warn: 'Warn' };
  const PAGES = {
    sessions: ['Sessions', 'Every tool call your agent made, and what the firewall decided'],
    rules: ['Policy', 'The rules every call is checked against, and how often each one fired'],
  };
  const RULE_TEXT = {
    'inspect-inputs': 'Warns about hidden instructions in what the agent reads',
    'egress-allowlist': 'Stops data going to sites not on the allowlist',
    'secrets-guard': 'Stops secrets and secret files leaving the machine',
    'taint-tracking': 'Asks when a destination, link, package, recipient or password came from untrusted content',
    'human-approval': 'Asks before payments, emails and publishing',
    'protected-paths': 'Asks before changes to shell startup files, git hooks and settings',
  };
  const ICONS = {
    inbox: [['polyline', { points: '22 12 16 12 14 15 10 15 8 12 2 12' }], ['path', { d: 'M5.45 5.11L2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z' }]],
    pointer: [['path', { d: 'M3 3l7.07 16.97 2.51-7.39 7.39-2.51L3 3z' }]],
    copy: [['rect', { x: 9, y: 9, width: 13, height: 13, rx: 2, ry: 2 }], ['path', { d: 'M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1' }]],
    alert: [['path', { d: 'M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z' }], ['line', { x1: 12, y1: 9, x2: 12, y2: 13 }], ['line', { x1: 12, y1: 17, x2: 12.01, y2: 17 }]],
    info: [['circle', { cx: 12, cy: 12, r: 10 }], ['line', { x1: 12, y1: 16, x2: 12, y2: 12 }], ['line', { x1: 12, y1: 8, x2: 12.01, y2: 8 }]],
  };
  const SVG = 'http://www.w3.org/2000/svg';

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function stored(key, fallback) {
    try {
      const value = localStorage.getItem('agent-firewall.' + key);
      return value == null ? fallback : value;
    } catch (e) {
      return fallback;
    }
  }
  function store(key, value) {
    try {
      localStorage.setItem('agent-firewall.' + key, value);
    } catch (e) {
      /* private window: settings just aren't remembered */
    }
  }

  const state = {
    boot: '',
    seq: 0,
    records: [],
    sources: [],
    sourcesKey: '',
    loaded: false,
    view: 'sessions',
    range: RANGES[stored('range', 'week')] ? stored('range', 'week') : 'week',
    source: '',
    evFilter: stored('events', 'all') === 'stops' ? 'stops' : 'all',
    query: '',
    follow: true,
    selSession: '',
    selEvent: 0,
    shownEvent: -1,
    notify: stored('notify', 'off') === 'on',
    unseen: 0,
    model: { sessions: [], scoped: [] },
    visibleEvents: [],
  };

  // ---- DOM helpers -------------------------------------------------------------------------------

  function h(tag, props) {
    const el = document.createElement(tag);
    for (const [key, value] of Object.entries(props || {})) {
      if (value == null || value === false) continue;
      if (key === 'class') el.className = value;
      else if (key === 'text') el.textContent = value;
      else if (key.startsWith('on')) el.addEventListener(key.slice(2), value);
      else el.setAttribute(key, value === true ? '' : String(value));
    }
    for (const kid of Array.prototype.slice.call(arguments, 2).flat()) {
      if (kid == null || kid === false) continue;
      el.append(kid instanceof Node ? kid : String(kid));
    }
    return el;
  }

  function svg(tag, attrs) {
    const el = document.createElementNS(SVG, tag);
    for (const [key, value] of Object.entries(attrs || {})) el.setAttribute(key, String(value));
    return el;
  }

  function icon(name) {
    const el = svg('svg', { class: 'icon', viewBox: '0 0 24 24', 'aria-hidden': 'true' });
    for (const [tag, attrs] of ICONS[name] || []) el.append(svg(tag, attrs));
    return el;
  }

  function setText(id, text) {
    const el = document.getElementById(id);
    if (el) el.textContent = text;
  }

  function emptyState(name, text) {
    return h('div', { class: 'empty-state' }, icon(name), h('p', { text }));
  }

  let toastTimer = 0;
  function toast(text) {
    const el = $('#toast');
    el.textContent = text;
    el.classList.add('on');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove('on'), 1600);
  }

  // ---- Formatting ----------------------------------------------------------------------------------

  const fmt = (n) => Number(n).toLocaleString();
  const plural = (n, one, many) => fmt(n) + ' ' + (n === 1 ? one : many || one + 's');
  const short = (id) => String(id || '').slice(0, 8) || 'unknown';
  const pad = (n) => String(n).padStart(2, '0');
  const clock = (d) => pad(d.getHours()) + ':' + pad(d.getMinutes());
  const seconds = (d) => clock(d) + ':' + pad(d.getSeconds());
  const dateLabel = (d) => d.toLocaleDateString(undefined, { day: 'numeric', month: 'short' });

  function dayName(t) {
    const d = new Date(t);
    if (d.toDateString() === new Date().toDateString()) return 'Today';
    if (d.toDateString() === new Date(Date.now() - 86400e3).toDateString()) return 'Yesterday';
    return dateLabel(d);
  }

  function quantile(sorted, q) {
    if (!sorted.length) return 0;
    return sorted[Math.min(sorted.length - 1, Math.max(0, Math.ceil(q * sorted.length) - 1))];
  }

  function baseName(path) {
    const parts = String(path || '').split(/[\\/]+/).filter(Boolean);
    return parts.length ? parts[parts.length - 1] : '';
  }

  // ---- Records and the model -------------------------------------------------------------------------

  function outcomeOf(r) {
    if (r.action === 'deny') return 'blocked';
    if (r.action === 'ask') return 'asked';
    if (r.action === 'warn') return 'flagged';
    if (r.monitored && r.monitored.length) return 'would';
    return 'allowed';
  }

  function strongest(list) {
    let best = '';
    for (const f of list || []) if ((RANK[f.action] || 0) > (RANK[best] || 0)) best = f.action;
    return best;
  }

  function prepare(r) {
    r._t = Date.parse(r.ts) || 0; // the log's local time, without a zone, parses as local time
    r._o = outcomeOf(r);
    r._f = (r.findings || []).map((f) => Object.assign({ m: false }, f)).concat((r.monitored || []).map((f) => Object.assign({ m: true }, f)));
    r._key = (r.source || '') + '|' + (r.session || '');
    const call = String(r.call || '');
    const open = call.indexOf('(');
    r._tool = open > 0 ? call.slice(0, open) : call;
    r._args = open > 0 ? call.slice(open + 1).replace(/\)$/, '') : '';
    return r;
  }

  function inSource(r) {
    return !state.source || r.source === state.source;
  }

  function inScope(r) {
    if (!inSource(r)) return false;
    const span = RANGES[state.range];
    return span === Infinity || r._t >= Date.now() - span;
  }

  // An event is one tool call, with what the firewall found in its output attached when the output
  // was flagged. An output whose call isn't in view becomes an event of its own.
  function eventOutcome(ev) {
    if (ev.call && ev.call._o !== 'allowed') return ev.call._o;
    if (ev.out) return ev.out._o;
    return ev.call ? ev.call._o : 'allowed';
  }

  function buildModel() {
    const scoped = state.records.filter(inScope);
    const bySession = new Map();
    for (const r of scoped) {
      let s = bySession.get(r._key);
      if (!s) {
        s = { key: r._key, id: r.session, source: r.source, cwd: '', first: r._t, last: r._t, records: [] };
        bySession.set(r._key, s);
      }
      s.records.push(r);
      if (r.cwd) s.cwd = r.cwd;
      s.first = Math.min(s.first, r._t);
      s.last = Math.max(s.last, r._t);
    }
    const sessions = [];
    for (const s of bySession.values()) {
      s.records.sort((a, b) => a._t - b._t || a.seq - b.seq);
      const events = [];
      const waiting = new Map(); // call text -> newest event whose output hasn't arrived
      for (const r of s.records) {
        if (r.event === 'output') {
          const ev = waiting.get(r.call);
          if (ev && !ev.out) {
            ev.out = r;
            waiting.delete(r.call);
          } else {
            events.push({ id: r.seq, call: null, out: r, t: r._t });
          }
        } else {
          const ev = { id: r.seq, call: r, out: null, t: r._t };
          events.push(ev);
          waiting.set(r.call, ev);
        }
      }
      const counts = { calls: 0, blocked: 0, asked: 0, flagged: 0, would: 0 };
      for (const ev of events) {
        ev.o = eventOutcome(ev);
        if (ev.call) counts.calls += 1;
        if (ev.o !== 'allowed') counts[ev.o] += 1;
      }
      s.events = events;
      s.counts = counts;
      s.name = baseName(s.cwd) || 'Session ' + short(s.id);
      sessions.push(s);
    }
    sessions.sort((a, b) => b.last - a.last);
    return { sessions, scoped };
  }

  const stepped = (ev) => ev.o !== 'allowed';

  function defaultEvent(s) {
    for (let i = s.events.length - 1; i >= 0; i--) if (stepped(s.events[i])) return s.events[i].id;
    return s.events.length ? s.events[s.events.length - 1].id : 0;
  }

  function settleSelection(model) {
    if (!model.sessions.length) {
      state.selSession = '';
      state.selEvent = 0;
      return;
    }
    let s = model.sessions.find((x) => x.key === state.selSession);
    if (state.follow || !s) {
      s = model.sessions[0];
      state.selSession = s.key;
      state.selEvent = defaultEvent(s);
      return;
    }
    if (!s.events.some((ev) => ev.id === state.selEvent)) state.selEvent = defaultEvent(s);
  }

  // ---- Words for a decision ----------------------------------------------------------------------------

  const PILL = { allowed: 'Allowed', blocked: 'Blocked', asked: 'Asked', flagged: 'Flagged' };

  function pillLabel(ev) {
    if (ev.o !== 'would') return PILL[ev.o];
    const rec = ev.call && ev.call._o === 'would' ? ev.call : ev.out;
    const a = strongest(rec && rec.monitored);
    return a === 'deny' ? 'Would block' : a === 'ask' ? 'Would ask' : 'Would flag';
  }

  function pill(ev) {
    return h('span', { class: 'pill ' + (ev.o === 'would' ? 'would' : ev.o), text: pillLabel(ev) });
  }

  function allFindings(ev) {
    return (ev.call ? ev.call._f : []).concat(ev.out ? ev.out._f : []);
  }

  function firstFinding(ev) {
    const list = allFindings(ev);
    return list.find((f) => !f.m) || list[0] || null;
  }

  function allowedTitle(tool) {
    if (tool === 'Bash') return 'Ran a command';
    if (tool === 'Read' || tool === 'NotebookRead') return 'Read a file';
    if (['Edit', 'Write', 'MultiEdit', 'NotebookEdit', 'Update'].includes(tool)) return 'Changed a file';
    if (tool === 'WebFetch' || tool === 'Fetch') return 'Fetched a page';
    if (tool === 'WebSearch') return 'Searched the web';
    if (['Grep', 'Glob', 'LS'].includes(tool)) return 'Searched the project';
    if (tool === 'Task' || tool === 'Agent') return 'Started a subagent';
    const mcp = tool.match(/^mcp__(.+?)__(.+)$/);
    if (mcp) return 'Used ' + mcp[2] + ' on ' + mcp[1];
    return 'Used ' + (tool || 'a tool');
  }

  function title(ev) {
    const f = firstFinding(ev);
    const rec = ev.call || ev.out;
    if (!f) return allowedTitle(rec._tool);
    const e = f.evidence || {};
    switch (f.rule) {
      case 'egress-allowlist':
        if (e.host) return 'Tried to send data to ' + e.host;
        if (e.url) return 'Tried to run code from the internet';
        return 'Sent data to an address it couldn’t read';
      case 'secrets-guard':
        return /after the agent read untrusted content/.test(f.reason) ? 'Read secret files after untrusted content' : 'Tried to send secrets out';
      case 'taint-tracking':
        if (e.check === 'new-package') return 'Installed ' + e.package + ' after untrusted content';
        if (e.check === 'new-remote') return 'Used a new git remote after untrusted content';
        if (e.check === 'hidden-code') return 'Ran hidden code after untrusted content';
        if (e.field) return 'Set ' + e.field + ' from untrusted content';
        return e.value ? 'Used ' + e.value + ' from untrusted content' : 'Used a value from untrusted content';
      case 'human-approval':
        return 'A call that always needs a person';
      case 'protected-paths':
        return e.path ? 'Tried to change ' + e.path : 'Tried to change a protected file';
      case 'inspect-inputs':
        return 'Hidden instruction in what it read';
      default:
        return allowedTitle(rec._tool);
    }
  }

  function why(ev) {
    const call = ev.call;
    const n = call ? call._f.filter((f) => !f.m).length : 0;
    const rules = n === 1 ? '1 rule fired' : fmt(n) + ' rules fired';
    let text = '';
    if (call && call._o === 'blocked') text = rules + '. The call was stopped before it ran, and the agent was told why.';
    else if (call && call._o === 'asked') text = rules + ', so you were asked before it ran.';
    else if (call && call._o === 'flagged') text = 'The firewall warned the agent about this call and let it run.';
    else if (call && call._o === 'would') {
      const a = strongest(call.monitored);
      text = 'Monitor mode, so nothing was stopped. In enforce mode this call would have been ' + (a === 'deny' ? 'blocked.' : a === 'ask' ? 'sent to you for approval.' : 'flagged.');
    } else if (call) text = 'No rules fired, so the call ran without interruption.';
    if (ev.out) {
      const part = ev.out._o === 'flagged'
        ? 'What came back held a hidden instruction. Reading it was allowed, but it is now labelled untrusted, the agent was warned, and values from it are checked in every later call.'
        : 'What came back held a hidden instruction. Monitor mode, so it was only logged.';
      text = call ? (call._o === 'allowed' ? part : text + ' ' + part) : part;
    }
    return text;
  }

  function detectorScore(ev) {
    for (const f of allFindings(ev)) {
      if (f.rule !== 'inspect-inputs') continue;
      if (f.evidence && typeof f.evidence.score === 'number') return f.evidence.score;
      const m = /score (\d(?:\.\d+)?)/.exec(f.reason || '');
      if (m) return parseFloat(m[1]);
    }
    return null;
  }

  function provenance(ev) {
    const out = [];
    for (const f of allFindings(ev)) {
      const e = f.evidence || {};
      if (f.rule === 'taint-tracking' && (e.value || e.field)) {
        out.push([e.value || e.field, 'From ' + e.source + (e.at ? ' at ' + e.at : '') + (e.flagged ? ', which held a hidden instruction' : '') + '. Not from you.']);
      } else if (f.rule === 'secrets-guard' && Array.isArray(e.paths)) {
        for (const p of e.paths) out.push([p, 'Holds secrets.']);
      }
    }
    const seen = new Set();
    return out.filter((v) => (seen.has(v[0]) ? false : (seen.add(v[0]), true)));
  }

  function readText(ev) {
    for (const f of allFindings(ev)) {
      const e = f.evidence || {};
      if (f.rule === 'inspect-inputs' && e.excerpt) return { text: e.excerpt, hit: e.match || '' };
    }
    for (const f of allFindings(ev)) {
      const e = f.evidence || {};
      if (f.rule === 'taint-tracking' && e.excerpt) return { text: e.excerpt, hit: e.value || '' };
    }
    return null;
  }

  function quoted(text, hit) {
    const p = h('p', { class: 'evq' });
    const needle = String(hit || '').replace(/…$/, '');
    const i = needle ? text.indexOf(needle) : -1;
    if (i < 0) {
      p.textContent = text;
      return p;
    }
    p.append(text.slice(0, i), h('mark', { text: text.slice(i, i + needle.length) }), text.slice(i + needle.length));
    return p;
  }

  // ---- Rendering: sessions view ----------------------------------------------------------------------

  function render() {
    const focused = document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.fid : null;
    const model = buildModel();
    state.model = model;
    settleSelection(model);
    renderControls();
    renderKpis(model.scoped);
    renderSessions(model);
    renderEvents(model);
    renderDetail(model);
    for (const r of model.scoped) r._new = false; // only events drawn right as they arrive are highlighted
    if (state.view === 'rules') renderRules();
    if (focused) {
      const again = document.querySelector('[data-fid="' + CSS.escape(focused) + '"]');
      if (again) again.focus({ preventScroll: true });
    }
  }

  function renderControls() {
    for (const b of $$('#range button')) b.setAttribute('aria-pressed', String(b.dataset.range === state.range));
    for (const b of $$('#ev-filter button')) b.setAttribute('aria-pressed', String(b.dataset.ev === state.evFilter));
    $('#follow').hidden = state.follow;
  }

  function tallies(list) {
    const c = { calls: 0, blocked: 0, asked: 0, flagged: 0, wouldDeny: 0, wouldAsk: 0, wouldWarn: 0 };
    for (const r of list) {
      if (r.event !== 'output') c.calls += 1;
      if (r._o === 'blocked') c.blocked += 1;
      else if (r._o === 'asked') c.asked += 1;
      else if (r._o === 'flagged') c.flagged += 1;
      else if (r._o === 'would') {
        const a = strongest(r.monitored);
        if (a === 'deny') c.wouldDeny += 1;
        else if (a === 'ask') c.wouldAsk += 1;
        else c.wouldWarn += 1;
      }
    }
    return c;
  }

  function sparkBins(list, test) {
    const now = Date.now();
    let start = now - RANGES[state.range];
    if (state.range === 'all') {
      start = now - 3600e3;
      for (const r of list) if (r._t && r._t < start) start = r._t;
    }
    const n = SPARK_BINS[state.range];
    const step = Math.max(1, (now - start) / n);
    const bins = new Array(n).fill(0);
    for (const r of list) {
      if (!test(r)) continue;
      const i = Math.min(n - 1, Math.floor((r._t - start) / step));
      if (i >= 0) bins[i] += 1;
    }
    return bins;
  }

  function drawSpark(id, bins, cls) {
    const el = document.getElementById(id);
    if (!el) return;
    const H = 24;
    const max = Math.max(1, ...bins);
    el.setAttribute('viewBox', '0 0 ' + bins.length * 4 + ' ' + H);
    el.setAttribute('preserveAspectRatio', 'none');
    el.replaceChildren(...bins.map((v, i) => {
      const height = v ? Math.max(3, (v / max) * H) : 1.5;
      return svg('rect', { x: i * 4 + 0.6, y: H - height, width: 2.8, height, rx: 0.6, class: v ? 'sp-bar ' + cls : 'sp-zero' });
    }));
  }

  function deltaText(now, before) {
    if (state.range === 'all') return '';
    const diff = now - before;
    const word = PRIOR_TEXT[state.range];
    if (!diff) return 'Same as ' + word;
    return (diff > 0 ? '+' : '−') + fmt(Math.abs(diff)) + ' vs ' + word;
  }

  function renderKpis(list) {
    const c = tallies(list);
    let prior = null;
    if (state.range !== 'all') {
      const span = RANGES[state.range];
      const start = Date.now() - span;
      prior = tallies(state.records.filter((r) => inSource(r) && r._t >= start - span && r._t < start));
    }
    const extra = (n) => (n ? ' · ' + fmt(n) + ' in monitor mode' : '');
    setText('k-calls', fmt(c.calls));
    setText('k-blocked', fmt(c.blocked));
    setText('k-asked', fmt(c.asked));
    setText('k-flagged', fmt(c.flagged));
    setText('k-calls-d', prior ? deltaText(c.calls, prior.calls) : 'Since the log began');
    setText('k-blocked-d', (prior ? deltaText(c.blocked, prior.blocked) : '') + extra(c.wouldDeny));
    setText('k-asked-d', (prior ? deltaText(c.asked, prior.asked) : '') + extra(c.wouldAsk));
    setText('k-flagged-d', (prior ? deltaText(c.flagged, prior.flagged) : '') + extra(c.wouldWarn));
    drawSpark('k-calls-s', sparkBins(list, (r) => r.event !== 'output'), 'calls');
    drawSpark('k-blocked-s', sparkBins(list, (r) => r._o === 'blocked'), 'blocked');
    drawSpark('k-asked-s', sparkBins(list, (r) => r._o === 'asked'), 'asked');
    drawSpark('k-flagged-s', sparkBins(list, (r) => r._o === 'flagged'), 'flagged');

    const ms = list.map((r) => r.ms).filter((v) => typeof v === 'number').sort((a, b) => a - b);
    setText('k-ms', ms.length ? quantile(ms, 0.5).toFixed(1) + ' ms' : '—');
    setText('k-ms-d', ms.length ? 'p95 ' + quantile(ms, 0.95).toFixed(1) + ' ms, inside the hook' : 'No checks yet');
  }

  function renderSessions(model) {
    const multi = state.sources.length > 1;
    const shown = model.sessions.slice(0, SESSION_LIMIT);
    setText('sess-count', fmt(model.sessions.length));
    const box = $('#sess-list'); // not #sessions: that id would make the #sessions link scroll to the list
    if (!shown.length) {
      box.replaceChildren(emptyState('inbox', state.records.length
        ? 'No sessions in the ' + RANGE_TEXT[state.range] + '. Choose a longer time range.'
        : 'Nothing logged yet. Start Claude Code with the plugin and use any tool. Sessions appear here within a second.'));
      return;
    }
    box.replaceChildren(...shown.map((s) => {
      const badges = [];
      if (s.counts.blocked) badges.push(h('span', { class: 'nb blocked', title: plural(s.counts.blocked, 'call') + ' blocked', text: fmt(s.counts.blocked) }));
      if (s.counts.asked) badges.push(h('span', { class: 'nb asked', title: plural(s.counts.asked, 'call') + ' asked', text: fmt(s.counts.asked) }));
      if (s.counts.flagged) badges.push(h('span', { class: 'nb flagged', title: plural(s.counts.flagged, 'input') + ' flagged', text: fmt(s.counts.flagged) }));
      if (s.counts.would) badges.push(h('span', { class: 'nb would', title: fmt(s.counts.would) + ' in monitor mode', text: fmt(s.counts.would) }));
      const meta = dayName(s.last) + ' ' + clock(new Date(s.last)) + ' · ' + plural(s.counts.calls, 'call') + (multi ? ' · ' + s.source : '');
      return h('button', {
        type: 'button', class: 'sess-item', 'aria-pressed': String(s.key === state.selSession), 'data-fid': 's:' + s.key,
        title: (s.cwd ? s.cwd + '\n' : '') + 'Session ' + s.id,
        onclick: () => {
          state.follow = false;
          state.selSession = s.key;
          state.selEvent = defaultEvent(s);
          render();
        },
      }, h('span', { class: 'sess-main' }, h('span', { class: 'sess-name', text: s.name }), h('span', { class: 'sess-meta', text: meta })), h('span', { class: 'sess-badges' }, badges));
    }));
  }

  function currentSession(model) {
    return model.sessions.find((s) => s.key === state.selSession) || null;
  }

  function renderEvents(model) {
    const s = currentSession(model);
    setText('ev-sub', s ? s.name : '');
    const box = $('#events');
    if (!s) {
      state.visibleEvents = [];
      box.replaceChildren();
      return;
    }
    const q = state.query.trim().toLowerCase();
    const all = s.events.filter((ev) => (state.evFilter !== 'stops' || stepped(ev)) && (!q || matches(ev, q)));
    const shown = all.slice(-EVENT_LIMIT);
    state.visibleEvents = shown;
    // In the table, files inside the project are shown relative to it; the inspector keeps the full call.
    const inProject = s.cwd ? s.cwd.replace(/\/+$/, '') + '/' : '';
    const brief = (text) => (inProject ? text.split(inProject).join('') : text).replace(/^https?:\/\//, '');
    const kids = shown.map((ev) => {
      const rec = ev.call || ev.out;
      const fresh = (ev.call && ev.call._new) || (ev.out && ev.out._new);
      return h('button', {
        type: 'button', class: 'ev-row' + (fresh ? ' is-new' : ''), 'aria-pressed': String(ev.id === state.selEvent), 'data-fid': 'e:' + ev.id,
        title: rec.call || '',
        onclick: () => select(ev.id),
      },
        h('span', { class: 'c-time', text: seconds(new Date(ev.t)) }),
        h('span', { class: 'c-tool', text: ev.call ? rec._tool || 'Call' : 'Output' }),
        h('span', { class: 'c-call', text: brief(ev.call ? rec._args || rec.call : rec.call) }),
        h('span', { class: 'c-out' }, pill(ev)));
    });
    const hidden = all.length - shown.length;
    if (hidden > 0) {
      const stops = all.slice(0, hidden).filter(stepped).length;
      kids.unshift(h('p', { class: 'list-note', text: plural(hidden, 'earlier event') + (stops ? ', ' + fmt(stops) + ' where the firewall stepped in' : ', all allowed') }));
    }
    if (!all.length) {
      kids.push(emptyState('inbox', q ? 'No calls in this session match “' + state.query.trim() + '”.' : 'The firewall didn’t step in during this session. Choose All to see every call.'));
    }
    box.replaceChildren(...kids);
    if (state.follow && state.shownEvent !== state.selEvent) {
      const el = box.querySelector('[aria-pressed="true"]');
      if (el) box.scrollTop = Math.max(0, el.offsetTop - box.offsetTop - box.clientHeight / 2);
    }
  }

  function matches(ev, q) {
    const texts = [ev.call && ev.call.call, ev.out && ev.out.call].concat(allFindings(ev).map((f) => f.rule + ' ' + f.reason));
    return texts.some((t) => t && t.toLowerCase().includes(q));
  }

  function select(id) {
    state.follow = false;
    state.selEvent = id;
    render();
  }

  function renderDetail(model) {
    const box = $('#detail');
    const s = currentSession(model);
    const ev = s && s.events.find((x) => x.id === state.selEvent);
    state.shownEvent = ev ? ev.id : -1;
    if (!ev) {
      box.replaceChildren(emptyState('pointer', s ? 'Select an event to see why the firewall decided what it did.' : 'Decisions appear here as they happen.'));
      return;
    }
    const rec = ev.call || ev.out;
    const ms = (ev.call ? ev.call.ms || 0 : 0) + (ev.out ? ev.out.ms || 0 : 0);
    const kids = [
      h('div', { class: 'insp-head' },
        h('div', { class: 'insp-top' }, pill(ev), h('span', { class: 'when', text: dayName(ev.t) + ' at ' + seconds(new Date(ev.t)) })),
        h('h3', { class: 'insp-title', text: title(ev) })),
      h('dl', { class: 'meta' },
        h('div', {}, h('dt', { text: 'Project' }), h('dd', { text: s.name, title: s.cwd || null })),
        h('div', {}, h('dt', { text: 'Tool' }), h('dd', { text: rec._tool || '—' })),
        h('div', {}, h('dt', { text: 'Session' }), h('dd', { class: 'mono', text: short(rec.session), title: rec.session || null })),
        h('div', {}, h('dt', { text: 'Checked in' }), h('dd', { text: ms.toFixed(1) + ' ms' }))),
      h('div', { class: 'sec' },
        h('div', { class: 'sec-head' }, h('p', { class: 'sec-title', text: 'Call' }),
          h('button', { type: 'button', class: 'icon-btn sm', 'aria-label': 'Copy call', title: 'Copy call', onclick: () => copy(rec.call || '') }, icon('copy'))),
        h('pre', { class: 'code-block', id: 'd-call', text: rec.call || '' })),
      h('div', { class: 'sec' }, h('p', { class: 'sec-title', text: 'Outcome' }), h('p', { class: 'why', text: why(ev) })),
    ];
    const findings = allFindings(ev);
    if (findings.length) {
      kids.push(h('div', { class: 'sec' }, h('p', { class: 'sec-title', text: 'Rules triggered' }),
        h('ul', { class: 'findings' }, ...findings.map((f) => h('li', {},
          h('div', { class: 'finding-top' },
            h('span', { class: 'rule', text: f.rule }),
            h('span', { class: 'act ' + (f.m ? 'monitor' : f.action), text: f.m ? 'Monitor only' : ACTION_WORD[f.action] || f.action })),
          h('span', { class: 'finding-reason', text: f.reason }))))));
    }
    const score = detectorScore(ev);
    if (score != null) {
      const fill = h('i');
      fill.style.width = Math.round(Math.max(0, Math.min(1, score)) * 100) + '%';
      kids.push(h('div', { class: 'sec' }, h('p', { class: 'sec-title', text: 'Detector score' }),
        h('div', { class: 'score-row' }, h('span', { class: 'meter' }, fill), h('span', { class: 'score-val', text: score.toFixed(2) }),
          h('span', { class: 'score-label', text: score >= 0.9 ? 'High' : score >= 0.7 ? 'Medium' : 'Low' }))));
    }
    const values = provenance(ev);
    if (values.length) {
      kids.push(h('div', { class: 'sec' }, h('p', { class: 'sec-title', text: 'Where the values came from' }),
        h('ul', { class: 'prov' }, ...values.map((v) => h('li', {}, h('code', { text: v[0] }), h('span', { text: v[1] }))))));
    }
    const read = readText(ev);
    if (read) kids.push(h('div', { class: 'sec' }, h('p', { class: 'sec-title', text: 'What the agent read' }), quoted(read.text, read.hit)));
    box.replaceChildren(h('div', { class: 'insp' }, kids));
  }

  function copy(text) {
    const fallback = () => {
      const el = $('#d-call');
      if (el) {
        const range = document.createRange();
        range.selectNodeContents(el);
        const sel = window.getSelection();
        sel.removeAllRanges();
        sel.addRange(range);
      }
      toast('Selected. Press ⌘C to copy.');
    };
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(() => toast('Copied'), fallback);
    else fallback();
  }

  // ---- Rendering: sidebar, banners, policy ------------------------------------------------------------

  function renderSources() {
    const multi = state.sources.length > 1;
    const select = $('#source');
    $('#source-wrap').hidden = !multi;
    select.replaceChildren(h('option', { value: '', text: 'All logs' }), ...state.sources.map((src) => h('option', { value: src.label, text: src.label })));
    if (!state.sources.some((src) => src.label === state.source)) state.source = '';
    select.value = state.source;

    const banners = [];
    for (const src of state.sources) {
      const p = src.policy || {};
      const which = multi ? ' (' + src.label + ')' : '';
      if (p.status === 'error') {
        banners.push(h('div', { class: 'alert bad', role: 'alert' }, icon('alert'),
          h('span', {}, h('b', { text: 'The policy can’t be read' + which + '. ' }), p.problem + ' Until it is fixed, every tool call asks you first.')));
      } else if (p.mode === 'monitor') {
        banners.push(h('div', { class: 'alert info' }, icon('info'),
          h('span', {}, h('b', { text: 'Monitor mode' + which + '. ' }),
            'Nothing is stopped; the firewall only logs what it would have done. To turn it on, change ',
            h('code', { text: 'mode: monitor' }), ' to ', h('code', { text: 'mode: enforce' }), ' in ', h('code', { text: p.path }), '.')));
      }
    }
    $('#banners').replaceChildren(...banners);

    const modes = new Set(state.sources.map((src) => (src.policy && src.policy.status === 'error' ? 'error' : (src.policy && src.policy.mode) || '')));
    const badge = $('#mode-badge');
    const mode = modes.size === 1 ? Array.from(modes)[0] : 'mixed';
    badge.className = 'badge ' + mode;
    badge.textContent = { enforce: 'Enforce', monitor: 'Monitor', error: 'Broken', mixed: 'Mixed' }[mode] || '—';
    const logs = state.sources.map((src) => src.log);
    const path = $('#side-path');
    path.textContent = logs.length === 1 ? logs[0] : logs.length + ' logs';
    path.title = 'Reading ' + logs.join(', ') + '. Only this Mac can open this page.';
  }

  function setOnline(ok) {
    const el = $('#status');
    el.dataset.state = ok ? 'live' : state.loaded ? 'down' : 'connecting';
    setText('status-text', ok ? 'Live' : state.loaded ? 'Disconnected' : 'Connecting');
    el.title = ok ? 'Updates within a second of each decision' : state.loaded ? 'The dashboard server stopped. Run agent-firewall dashboard again.' : '';
  }

  function policySource() {
    return state.sources.find((src) => src.label === state.source) || state.sources[0] || null;
  }

  function findComment(line) {
    let quote = '';
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (quote) {
        if (ch === quote) quote = '';
      } else if (ch === '"' || ch === "'") {
        quote = ch;
      } else if (ch === '#' && (i === 0 || /\s/.test(line[i - 1]))) {
        return i;
      }
    }
    return -1;
  }

  function yamlValue(text) {
    return text.split(/("[^"]*"|'[^']*')/).map((part, i) => (i % 2 ? h('span', { class: 'y-s', text: part }) : part));
  }

  function renderYaml(pre, text) {
    const kids = [];
    for (const line of String(text || '').replace(/\n$/, '').split('\n')) {
      const ci = findComment(line);
      const body = ci >= 0 ? line.slice(0, ci) : line;
      const m = body.match(/^(\s*(?:-\s+)?)([A-Za-z_][\w.-]*)(\s*:)([\s\S]*)$/);
      if (m) kids.push(m[1], h('span', { class: 'y-k', text: m[2] }), m[3], ...yamlValue(m[4]));
      else kids.push(...yamlValue(body));
      if (ci >= 0) kids.push(h('span', { class: 'y-c', text: line.slice(ci) }));
      kids.push('\n');
    }
    pre.replaceChildren(...kids);
  }

  // Counted by what happened to the call: a rule that asks can still sit on a call another rule blocked.
  function firedText(counts) {
    const parts = [];
    if (counts.blocked) parts.push(plural(counts.blocked, 'call') + ' blocked');
    if (counts.asked) parts.push((parts.length ? fmt(counts.asked) : plural(counts.asked, 'call')) + ' asked');
    if (counts.flagged) parts.push(plural(counts.flagged, 'input') + ' flagged');
    if (counts.monitor) parts.push(fmt(counts.monitor) + ' in monitor mode');
    return parts.join(', ');
  }

  function renderRules() {
    const src = policySource();
    if (!src) return;
    const p = src.policy || {};
    setText('page-sub', p.status === 'default' ? 'No policy file yet, so the built-in defaults apply' : p.path || PAGES.rules[1]);
    setText('pf-name', p.status === 'default' ? 'Built-in defaults' : 'firewall.yaml');
    setText('pf-meta', p.status === 'default' ? 'agent-firewall init writes your own copy' : p.status === 'error' ? 'Can’t be read' : p.path || '');
    renderYaml($('#pf-text'), p.text || '');
    setText('rt-range', RANGE_TEXT[state.range].replace(/^./, (c) => c.toUpperCase()));

    const counts = {};
    for (const r of state.model.scoped) {
      if (state.source === '' && state.sources.length > 1 && r.source !== src.label) continue;
      const seen = new Set(); // a rule can fire twice on one call; count the call once
      for (const f of r._f) {
        const tag = f.rule + (f.m ? ':m' : '');
        if (seen.has(tag)) continue;
        seen.add(tag);
        const c = counts[f.rule] || (counts[f.rule] = { blocked: 0, asked: 0, flagged: 0, monitor: 0 });
        if (f.m) c.monitor += 1;
        else if (r._o in c) c[r._o] += 1;
      }
    }
    const rows = (p.rules || []).map((rule) => {
      const fired = counts[rule.name] ? firedText(counts[rule.name]) : '';
      const modePill = rule.state === 'off' ? h('span', { class: 'pill off', text: 'Off' })
        : rule.state === 'monitor' ? h('span', { class: 'pill would', text: 'Monitor' })
          : h('span', { class: 'pill allowed', text: 'Enforce' });
      return h('tr', {},
        h('td', {}, h('span', { class: 'rule', text: rule.name }), h('span', { class: 'desc', text: RULE_TEXT[rule.name] || '' })),
        h('td', { class: fired ? 'num' : 'num quiet', text: fired || 'Didn’t fire' }),
        h('td', {}, modePill));
    });
    if (p.status === 'error') rows.unshift(h('tr', {}, h('td', { colspan: '3', class: 'quiet', text: p.problem })));
    $('#rule-rows').replaceChildren(...rows);
  }

  // ---- Views -------------------------------------------------------------------------------------------

  function showView() {
    const want = location.hash.replace('#', '');
    state.view = VIEWS.includes(want) ? want : 'sessions';
    for (const v of VIEWS) $('#view-' + v).hidden = v !== state.view;
    for (const a of $$('.nav a')) {
      if (a.dataset.view === state.view) a.setAttribute('aria-current', 'page');
      else a.removeAttribute('aria-current');
    }
    setText('page-title', PAGES[state.view][0]);
    setText('page-sub', PAGES[state.view][1]);
    if (state.view === 'rules') renderRules();
  }

  // ---- Live updates -------------------------------------------------------------------------------------

  function arrived(list) {
    for (const r of list) r._new = true;
    const stops = list.filter((r) => r._o === 'blocked' || r._o === 'asked');
    if (!stops.length) return;
    if (document.hidden) {
      state.unseen += stops.length;
      document.title = '(' + state.unseen + ') Agent Firewall';
    }
    if (state.notify && 'Notification' in window && Notification.permission === 'granted') {
      const r = stops[stops.length - 1];
      const head = stops.length > 1 ? 'Agent Firewall stepped in ' + stops.length + ' times' : r._o === 'blocked' ? 'Agent Firewall blocked a call' : 'Agent Firewall is asking about a call';
      const first = r._f[0];
      try {
        const n = new Notification(head, { body: (r.call || '') + (first ? '\n' + first.rule + ': ' + first.reason : ''), tag: 'agent-firewall' });
        n.onclick = () => {
          window.focus();
          n.close();
        };
      } catch (e) {
        /* some browsers only allow notifications from a service worker */
      }
    }
  }

  let failures = 0;
  async function poll() {
    let changed = false;
    try {
      const res = await fetch('api/records?after=' + state.seq + '&boot=' + encodeURIComponent(state.boot), { cache: 'no-store' });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const data = await res.json();
      failures = 0;
      const incoming = data.records.map(prepare);
      const firstLoad = !state.loaded;
      if (data.reset) {
        state.records = incoming;
        changed = true;
      } else if (incoming.length) {
        state.records.push(...incoming);
        changed = true;
      }
      if (state.records.length > KEEP) state.records.splice(0, state.records.length - KEEP);
      state.boot = data.boot;
      state.seq = data.seq;
      state.loaded = true;
      const key = JSON.stringify(data.sources);
      if (key !== state.sourcesKey) {
        state.sourcesKey = key;
        state.sources = data.sources;
        renderSources();
        changed = true;
      }
      if (!firstLoad && !data.reset && incoming.length) arrived(incoming);
      setOnline(true);
    } catch (e) {
      failures += 1;
      setOnline(false);
    }
    if (changed) render();
    setTimeout(poll, failures ? Math.min(5000, POLL_MS * (failures + 1)) : POLL_MS);
  }

  // ---- Controls -----------------------------------------------------------------------------------------

  for (const b of $$('#range button')) {
    b.addEventListener('click', () => {
      state.range = b.dataset.range;
      store('range', state.range);
      render();
    });
  }
  for (const b of $$('#ev-filter button')) {
    b.addEventListener('click', () => {
      state.evFilter = b.dataset.ev;
      store('events', state.evFilter);
      render();
    });
  }
  $('#ev-search').addEventListener('input', (e) => {
    state.query = e.target.value;
    render();
  });
  $('#follow').addEventListener('click', () => {
    state.follow = true;
    render();
  });
  $('#source').addEventListener('change', (e) => {
    state.source = e.target.value;
    render();
  });
  // Arrow keys (or j and k) move through the events of the open session.
  document.addEventListener('keydown', (e) => {
    if (state.view !== 'sessions' || e.metaKey || e.ctrlKey || e.altKey) return;
    if (e.target && /^(INPUT|SELECT|TEXTAREA)$/.test(e.target.tagName)) return;
    const down = e.key === 'ArrowDown' || e.key === 'j';
    const up = e.key === 'ArrowUp' || e.key === 'k';
    if (!down && !up) return;
    const list = state.visibleEvents;
    if (!list.length) return;
    e.preventDefault();
    let i = list.findIndex((ev) => ev.id === state.selEvent);
    i = i < 0 ? list.length - 1 : Math.max(0, Math.min(list.length - 1, i + (down ? 1 : -1)));
    select(list[i].id);
    const el = document.querySelector('[data-fid="e:' + list[i].id + '"]');
    if (el) el.scrollIntoView({ block: 'nearest' });
  });
  $('#notify').addEventListener('click', async () => {
    if (!('Notification' in window)) {
      toast('This browser can’t show notifications');
      return;
    }
    if (state.notify) {
      state.notify = false;
      toast('Notifications off');
    } else {
      let permission = Notification.permission;
      if (permission === 'default') permission = await Notification.requestPermission();
      state.notify = permission === 'granted';
      toast(state.notify ? 'You’ll be notified when a call is blocked or needs your OK' : 'Notifications are blocked for this page in your browser settings');
    }
    store('notify', state.notify ? 'on' : 'off');
    renderNotify();
  });
  function renderNotify() {
    const b = $('#notify');
    b.setAttribute('aria-pressed', String(state.notify));
    b.title = state.notify ? 'Notifications on: blocked calls and calls that need your OK' : 'Notify me when a call is blocked or needs my OK';
  }
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) {
      state.unseen = 0;
      document.title = 'Agent Firewall';
    }
  });
  window.addEventListener('hashchange', showView);

  if (state.notify && !('Notification' in window && Notification.permission === 'granted')) state.notify = false;
  renderNotify();
  showView();
  render();
  poll();
  // Keeps the time range, comparisons and "Today" labels current when nothing new arrives.
  setInterval(() => {
    if (state.loaded) render();
  }, 30000);
})();
