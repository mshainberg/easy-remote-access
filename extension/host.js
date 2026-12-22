'use strict';
const $ = (id) => document.getElementById(id);

let job = null;          // { mode, tabId, streamId?, vid?, persistent, note }
let stream = null;       // video made from the canvas that screencast frames are painted on
let curTrack = null;     // its video track
let sender = null;       // RTCRtpSender (for bitrate tuning)
let tabId = null;
let pc = null, dc = null, answerChan = null;
let sessionVid = null;   // viewer currently being served
let answered = false;
let attached = false;    // chrome.debugger attached to tabId
let vp = { w: 1280, h: 800 };
let buttons = 0;
let infoTimer = null, keepTimer = null, vpTimer = null, answerTimer = null, discTimer = null;
let stopped = false;
let room = null;
let relay = 'https://ntfy.sh';
// STUN attempts a direct connection first; TURN is used as a fallback when a
// restrictive NAT/firewall blocks the direct path. The public demo TURN service
// is best-effort and may be rate-limited; production use should supply private TURN.
const ICE_SERVERS = [
  { urls: 'stun:stun.cloudflare.com:3478' },
  { urls: 'stun:stun.l.google.com:19302' },
  // Best-effort public TURN fallback for networks that block direct ICE paths.
  { urls: 'turn:openrelay.metered.ca:80', username: 'openrelayproject', credential: 'openrelayproject' },
  { urls: 'turn:openrelay.metered.ca:443', username: 'openrelayproject', credential: 'openrelayproject' },
  { urls: 'turn:openrelay.metered.ca:443?transport=tcp', username: 'openrelayproject', credential: 'openrelayproject' },
];

// Lower resolution / frame rate / bitrate = much faster on slow connections.
const MAX_W = 1280, MAX_H = 800, MAX_FPS = 15, MAX_BITRATE = 650_000, JPEG_QUALITY = 52;
async function tuneSender(s) {
  try {
    const params = s.getParameters();
    if (!params.encodings || !params.encodings.length) params.encodings = [{}];
    params.encodings[0].maxBitrate = MAX_BITRATE;
    params.encodings[0].maxFramerate = MAX_FPS;
    params.degradationPreference = 'balanced';
    await s.setParameters(params);
  } catch { /* optional tuning */ }
}

/* ---------- helpers ---------- */
function log(msg) {
  const el = $('log');
  el.textContent += `[${new Date().toLocaleTimeString()}] ${msg}\n`;
  el.scrollTop = el.scrollHeight;
}
function setState(text, cls) { const s = $('state'); s.textContent = text; s.className = 'pill ' + (cls || ''); }
function showError(msg) { $('err').textContent = msg || ''; if (msg) log('ERROR: ' + msg); }
window.addEventListener('unhandledrejection', (e) => {
  e.preventDefault();
  log('Unhandled error: ' + ((e.reason && e.reason.message) || e.reason));
});

/* ---------- SDP <-> short string ---------- */
function toB64u(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function fromB64u(str) {
  str = str.replace(/-/g, '+').replace(/_/g, '/');
  while (str.length % 4) str += '=';
  const s = atob(str);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}
async function pack(desc) {
  const bytes = new TextEncoder().encode(JSON.stringify({ type: desc.type, sdp: desc.sdp }));
  const cs = new Blob([bytes]).stream().pipeThrough(new CompressionStream('deflate-raw'));
  return 'RA1z.' + toB64u(new Uint8Array(await new Response(cs).arrayBuffer()));
}
async function unpack(code) {
  code = code.trim();
  if (code.slice(0, 5) !== 'RA1z.') throw new Error('Unrecognised answer.');
  const ds = new Blob([fromB64u(code.slice(5))]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
  return JSON.parse(await new Response(ds).text());
}
function iceDone(conn, ms = 12000) {
  return new Promise((resolve) => {
    if (conn.iceGatheringState === 'complete') return resolve();
    const finish = () => { clearTimeout(t); conn.removeEventListener('icegatheringstatechange', h); resolve(); };
    const h = () => { if (conn.iceGatheringState === 'complete') finish(); };
    const t = setTimeout(finish, ms);
    conn.addEventListener('icegatheringstatechange', h);
  });
}

/* ---------- relay (handshake only) ---------- */
const topicUrl = () => `${relay}/lanremote-${room}`;
async function relayPublish(text, tries = 3) {
  for (let attempt = 1; ; attempt++) {
    const r = await fetch(topicUrl(), { method: 'POST', body: text });
    if (r.ok) return;
    // 429 (rate limited) and 5xx are transient on a shared public relay - back off and retry
    // instead of failing the whole session over one busy moment.
    if ((r.status === 429 || r.status >= 500) && attempt < tries) {
      await new Promise((res) => setTimeout(res, 400 * attempt));
      continue;
    }
    throw new Error('relay responded ' + r.status);
  }
}
// The relay (ntfy.sh) caps how big a single message can be. A real SDP offer/answer
// (full codec list, plus gathered ICE candidates, more of them now that STUN is on)
// easily runs past that cap and gets silently rejected or truncated - which is what
// made connecting fail outright. So long payloads are split into small chunks and
// reassembled on the other side instead of sent as one message.
const CHUNK_SIZE = 1200;
async function publishChunked(kind, v, text) {
  const total = Math.max(1, Math.ceil(text.length / CHUNK_SIZE));
  for (let i = 0; i < total; i++) {
    const part = text.slice(i * CHUNK_SIZE, (i + 1) * CHUNK_SIZE);
    await relayPublish(`${kind}:${v}:${i}:${total}:${part}`);
  }
}
function parseChunk(msg) {
  const i1 = msg.indexOf(':'); if (i1 < 0) return null;
  const i2 = msg.indexOf(':', i1 + 1); if (i2 < 0) return null;
  const i = parseInt(msg.slice(0, i1), 10), total = parseInt(msg.slice(i1 + 1, i2), 10);
  if (!Number.isFinite(i) || !Number.isFinite(total)) return null;
  return { i, total, chunk: msg.slice(i2 + 1) };
}
function makeChunkCollector() {
  let total = null, got = new Map();
  return (i, t, chunk) => {
    if (total !== t) { total = t; got = new Map(); }
    got.set(i, chunk);
    if (got.size < total) return null;
    let joined = '';
    for (let k = 0; k < total; k++) joined += got.get(k) || '';
    return joined;
  };
}
function relayWaitForAnswer(v) {
  const prefix = `A:${v}:`;
  const collect = makeChunkCollector();
  answerChan = subscribeRelay(topicUrl(), (msg) => {
    if (typeof msg === 'string' && msg.startsWith(prefix) && !answered) {
      const part = parseChunk(msg.slice(prefix.length));
      if (!part) return;
      const full = collect(part.i, part.total, part.chunk);
      if (full == null) return; // waiting on more chunks
      answered = true;                      // first full answer wins
      if (answerChan) { answerChan.close(); answerChan = null; }
      acceptAnswer(full).catch((e) => { showError(e.message || String(e)); endSession(); });
    }
  });
  return answerChan.open;
}
async function acceptAnswer(code) {
  const desc = await unpack(code);
  if (desc.type !== 'answer' || !pc) throw new Error('Bad answer.');
  await pc.setRemoteDescription(desc);
  setState('connecting…', '');
}

/* ---------- capture: Chrome DevTools screencast -> canvas -> WebRTC ----------
   The shared tab is captured with the debugger's Page.startScreencast (JPEG frames),
   painted on a canvas, and the canvas is what gets streamed. Unlike chrome.tabCapture
   this works for ANY tab at any time (tabCapture only allows tabs you just invoked the
   extension on, which is why switching tabs never worked), and the same video track
   simply keeps playing when the shared tab changes. */
const cv = $('preview');
const cctx = cv.getContext('2d', { alpha: false });
let lastBitmap = null, lastFrameAt = 0, screencasting = false, frameMeta = null;
const dbg = (method, params) => chrome.debugger.sendCommand({ tabId }, method, params);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const okUrl = (u) => /^https?:|^file:/.test(u || '');

function setupStream() {
  cv.width = MAX_W; cv.height = MAX_H;
  cctx.fillStyle = '#000'; cctx.fillRect(0, 0, cv.width, cv.height);
  stream = cv.captureStream(MAX_FPS);       // the canvas pushes frames on its own clock now
  curTrack = stream.getVideoTracks()[0];
  curTrack.contentHint = 'detail';
}
function paint(bmp) {
  if (bmp.width >= 160 && bmp.height >= 120 && (cv.width !== bmp.width || cv.height !== bmp.height)) {
    cv.width = bmp.width; cv.height = bmp.height;
  }
  cctx.drawImage(bmp, 0, 0); // captureStream(MAX_FPS) grabs this on its own; no manual push needed
}
chrome.debugger.onEvent.addListener(async (src, method, params) => {
  if (src.tabId !== tabId || method !== 'Page.screencastFrame') return;
  const t0 = performance.now();
  try {
    const m = params.metadata;
    // The frame metadata is in the same coordinate space that input events use, so clicks
    // are mapped with it (this also stays right when the tab is zoomed or resized).
    if (m && Number(m.deviceWidth) >= 160 && Number(m.deviceHeight) >= 120) {
      frameMeta = m;
      vp = { w: Number(m.deviceWidth), h: Number(m.deviceHeight) };
    }
    const bin = atob(params.data), bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const bmp = await createImageBitmap(new Blob([bytes], { type: 'image/jpeg' }));
    paint(bmp);
    if (lastBitmap) lastBitmap.close();
    lastBitmap = bmp; lastFrameAt = performance.now();
  } catch {}
  // Chrome only sends the next frame after this ack, so delaying it caps the frame rate
  // without ever dropping a frame (a dropped last frame would leave a stale picture).
  const wait = 1000 / MAX_FPS - (performance.now() - t0);
  if (wait > 0) await sleep(wait);
  try { await dbg('Page.screencastFrameAck', { sessionId: params.sessionId }); } catch {}
});
// Only a fallback for the moments before the first screencast frame has arrived (frame
// metadata is always fresher). Single-flight: overlapping callers share one DevTools query
// instead of stacking up. It is never called on the click path.
let refreshing = null;
function refreshViewport() {
  if (frameMeta) return Promise.resolve();
  if (!refreshing) {
    refreshing = (async () => {
      const r = await dbg('Page.getLayoutMetrics');
      const v = r.cssVisualViewport || r.visualViewport;
      if (v && v.clientWidth && v.clientHeight) vp = { w: v.clientWidth, h: v.clientHeight };
    })().finally(() => { refreshing = null; });
  }
  return refreshing;
}
async function attach() {
  if (attached || tabId == null) return;
  await chrome.debugger.attach({ tabId }, '1.3');
  attached = true;
  await dbg('Page.enable');
  // Makes the page behave as focused even though the host's browser window may not be,
  // so hover, focus rings and text fields react to remote input properly.
  try { await dbg('Emulation.setFocusEmulationEnabled', { enabled: true }); } catch {}
  log('Debugger attached.');
}
async function detach() {
  if (!attached) return;
  attached = false;
  try { await chrome.debugger.detach({ tabId }); } catch { /* tab already closed */ }
  log('Debugger detached.');
}
async function startScreencast() {
  frameMeta = null;
  await dbg('Page.startScreencast', { format: 'jpeg', quality: JPEG_QUALITY, maxWidth: MAX_W, maxHeight: MAX_H, everyNthFrame: 1 });
  screencasting = true; lastFrameAt = 0;
}
async function waitForFirstFrame(ms = 3500) {
  if (lastFrameAt && performance.now() - lastFrameAt < 1500) return true;
  const start = performance.now();
  while (performance.now() - start < ms) {
    if (lastFrameAt && performance.now() - lastFrameAt < 1500) return true;
    await sleep(100);
  }
  return false; // continue rather than blocking the session indefinitely
}
async function startCapture() {
  if (screencasting) return;
  await attach();
  await startScreencast();
  try { await refreshViewport(); } catch {}
  cv.hidden = false;
  // Do not block connection setup on the first JPEG frame. The WebRTC offer can
  // negotiate while Chrome delivers the first screencast frame in the background.
  // This also makes tab switching feel much faster on slower devices.
}
async function stopCapture() {
  if (attached && screencasting) { try { await dbg('Page.stopScreencast'); } catch {} }
  screencasting = false;
  await detach();
}
chrome.debugger.onDetach.addListener(async (src, reason) => {
  if (src.tabId !== tabId || !attached) return;
  attached = false; screencasting = false;
  log('Debugger detached by Chrome: ' + reason);
  if (!sessionVid || stopped) return;
  if (reason === 'target_closed') {          // shared tab was closed: follow the tab now in front
    await sleep(300);
    try { await ensureTab(true); await startCapture(); sendInfo(); log('Shared tab closed; now sharing another tab.'); return; } catch {}
  }
  showError('Sharing stopped: ' + reason);
  endSession();
});

/* ---------- which tab is shared ---------- */
async function ensureTab(preferActive) {
  const good = async (id) => { try { const t = await chrome.tabs.get(id); return okUrl(t.url) ? t : null; } catch { return null; } };
  let t = null;
  if (preferActive) {
    const [a] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    if (a && okUrl(a.url)) t = a;
  }
  if (!t && tabId != null) t = await good(tabId);
  if (!t) {
    const [a] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    t = (a && okUrl(a.url)) ? a : (await chrome.tabs.query({})).find((x) => okUrl(x.url)) || null;
  }
  if (!t) throw new Error('No shareable tab is open (chrome:// pages cannot be shared).');
  tabId = t.id;
  $('target').textContent = '→ ' + (t.title || t.url || ('tab ' + tabId));
  return t;
}
let switchChain = Promise.resolve();
function switchControlledTab(newId) {
  const run = () => doSwitch(newId);          // serialised so quick switches never interleave
  switchChain = switchChain.then(run, run);
  return switchChain;
}
function notice(msg) { try { if (dc && dc.readyState === 'open') dc.send(JSON.stringify({ t: 'notice', msg })); } catch {} showError(msg); }
async function doSwitch(newId) {
  if (!Number.isFinite(newId) || newId === tabId || stopped || !sessionVid) return;
  let t;
  try { t = await chrome.tabs.get(newId); } catch { notice('That tab is gone.'); return; }
  if (!okUrl(t.url)) { notice('Can’t share that kind of page.'); return; }
  const prev = tabId;
  try {
    ctlQueue.length = 0;
    await releaseButtons();
    await stopCapture();
    tabId = newId;
    // A hidden tab renders nothing, so bring it to the front before capturing it.
    await chrome.tabs.update(newId, { active: true });
    try { await chrome.windows.update(t.windowId, { focused: true }); } catch {}
    await startCapture();
  } catch (e) {
    notice('Could not switch tab: ' + (e.message || e));
    tabId = prev;
    try { await startCapture(); } catch {}
    return;
  }
  $('target').textContent = '→ ' + (t.title || t.url || ('tab ' + tabId));
  log('Now sharing: ' + (t.title || t.url || tabId));
  sendInfo();
}
// Follow the host's own tab switches too.
chrome.tabs.onActivated.addListener(({ tabId: newId }) => {
  if (!sessionVid || stopped || newId === tabId) return;
  chrome.tabs.get(newId).then((t) => { if (okUrl(t.url)) switchControlledTab(newId); }).catch(() => {});
});
async function listControllableTabs() {
  try {
    const tabs = await chrome.tabs.query({});
    return tabs.filter((t) => okUrl(t.url)).slice(0, 40)
      .map((t) => ({ id: t.id, title: t.title || t.url || ('Tab ' + t.id), active: t.id === tabId }));
  } catch { return []; }
}

/* ---------- input ---------- */
const num = (v, lo, hi) => Math.min(hi, Math.max(lo, Number(v) || 0));
const EDIT_CMDS = { a: 'selectAll', c: 'copy', x: 'cut', v: 'paste', z: 'undo', y: 'redo' };

// Control messages run strictly one at a time, in arrival order. Consecutive mouse-moves
// collapse to the newest so the queue never lags behind.
const ctlQueue = [];
let ctlBusy = false;
// Order is sacred (press before release, keys in sequence), but when the host is busy the
// only things that may be merged are runs of mouse-moves (keep the newest) and runs of
// wheel ticks (add them up). A click therefore never waits behind a long backlog of
// movement or scrolling: at most one merged move and one merged scroll sit ahead of it.
function enqueueControl(m) {
  const tail = ctlQueue[ctlQueue.length - 1];
  if (m.t === 'mm' && tail && tail.t === 'mm') ctlQueue[ctlQueue.length - 1] = m;
  else if (m.t === 'wh' && tail && tail.t === 'wh' && (tail.mod | 0) === (m.mod | 0)) {
    ctlQueue[ctlQueue.length - 1] = { ...m, dx: (Number(tail.dx) || 0) + (Number(m.dx) || 0), dy: (Number(tail.dy) || 0) + (Number(m.dy) || 0) };
  } else ctlQueue.push(m);
  pumpControl();
}
// Release anything still held (a button, from a press whose release never arrived).
async function releaseButtons() {
  if (!buttons || !attached) { buttons = 0; return; }
  const held = buttons; buttons = 0;
  for (const [bit, name] of [[1, 'left'], [4, 'middle'], [2, 'right']]) {
    if (held & bit) { try { await dbg('Input.dispatchMouseEvent', { type: 'mouseReleased', x: lastX, y: lastY, button: name, buttons: 0, clickCount: 1 }); } catch {} }
  }
}
async function pumpControl() {
  if (ctlBusy) return;
  ctlBusy = true;
  try {
    while (ctlQueue.length) {
      const m = ctlQueue.shift();
      try { await handleControl(m); } catch (e) { log('control error: ' + (e.message || e)); }
    }
  } finally { ctlBusy = false; }
}

// Real clicks are not instantaneous: the pointer arrives over the target (hover), then
// presses, holds a few ms, then releases. Pages (menus, custom buttons, React handlers)
// often ignore a press that comes in the same instant as the move, or a 0 ms press, which
// is what made some buttons hard to click. These gaps restore that natural timing.
const HOVER_MS = 30, HOLD_MS_MIN = 45;
let hoverSince = 0, downAt = 0, lastX = 0, lastY = 0;

async function handleControl(m) {
  switch (m.t) {
    case 'mm': case 'md': case 'mu': {
      const x = num(m.x, 0, 1) * vp.w;
      const y = num(m.y, 0, 1) * vp.h;
      const b = num(m.b, 0, 2) | 0;
      const bit = [1, 4, 2][b];
      const modifiers = num(m.mod, 0, 15) | 0;
      // "Hover" time counts from when the pointer ARRIVED at this spot, not from the last
      // move event: a resting mouse clicks with no added delay, only a pointer that just
      // jumped here (a touch tap) gets the short settle time.
      if (Math.abs(x - lastX) > 1 || Math.abs(y - lastY) > 1) hoverSince = performance.now();
      lastX = x; lastY = y;
      if (m.t === 'md') {
        const w = HOVER_MS - (performance.now() - hoverSince);
        if (w > 0) await sleep(w);
        buttons |= bit; downAt = performance.now();
      } else if (m.t === 'mu') {
        if (!(buttons & bit)) break;              // nothing was pressed: ignore a stray release
        const w = HOLD_MS_MIN - (performance.now() - downAt);
        if (w > 0) await sleep(w);
        buttons &= ~bit;                           // cleared BEFORE dispatch so a failure can't leave it stuck
      }
      const p = { x, y, modifiers, buttons };
      if (m.t === 'mm') {
        p.type = 'mouseMoved';
        p.button = buttons & 1 ? 'left' : buttons & 2 ? 'right' : buttons & 4 ? 'middle' : 'none';
      } else {
        p.type = m.t === 'md' ? 'mousePressed' : 'mouseReleased';
        p.button = ['left', 'middle', 'right'][b];
        p.clickCount = num(m.d, 1, 3) | 0 || 1;
      }
      try { await dbg('Input.dispatchMouseEvent', p); }
      catch (e) { if (m.t === 'md') buttons &= ~bit; throw e; }
      break;
    }
    case 'wh':
      await dbg('Input.dispatchMouseEvent', {
        type: 'mouseWheel',
        x: num(m.x, 0, 1) * vp.w, y: num(m.y, 0, 1) * vp.h,
        deltaX: num(m.dx, -3000, 3000), deltaY: num(m.dy, -3000, 3000),
        modifiers: num(m.mod, 0, 15) | 0,
      });
      break;
    case 'kd': case 'ku': {
      const mod = num(m.mod, 0, 15) | 0;
      const vk = num(m.vk, 0, 255) | 0;
      const key = String(m.key || '').slice(0, 32);
      const text = typeof m.text === 'string' ? m.text : '';
      const printable = m.t === 'kd' && text.length === 1 && !(mod & 6); // no ctrl/meta
      const p = {
        type: m.t === 'ku' ? 'keyUp' : (printable ? 'keyDown' : 'rawKeyDown'),
        modifiers: mod, key, code: String(m.code || '').slice(0, 32),
        windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk,
      };
      if (printable) { p.text = text; p.unmodifiedText = text; }
      if (m.t === 'kd' && (mod & 6) && EDIT_CMDS[key.toLowerCase()]) {
        const k = key.toLowerCase();
        p.commands = [k === 'z' && (mod & 8) ? 'redo' : EDIT_CMDS[k]];
      }
      await dbg('Input.dispatchKeyEvent', p);
      break;
    }
    case 'txt':
      if (typeof m.s === 'string' && m.s) await dbg('Input.insertText', { text: m.s.slice(0, 5000) });
      break;
    case 'nav': {
      let u;
      try { u = new URL(String(m.url)); } catch { u = new URL('https://' + String(m.url)); }
      if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('Only http(s) URLs allowed');
      await dbg('Page.navigate', { url: u.href });
      break;
    }
    case 'reload': await dbg('Page.reload'); break;
    case 'back': case 'fwd': {
      const h = await dbg('Page.getNavigationHistory');
      const e = h.entries[h.currentIndex + (m.t === 'back' ? -1 : 1)];
      if (e) await dbg('Page.navigateToHistoryEntry', { entryId: e.id });
      break;
    }
  }
}
function onControlMessage(ev) {
  let m;
  try { m = JSON.parse(ev.data); } catch { return; }
  if (!m || typeof m.t !== 'string') return;
  if (m.t === 'switchTab') {
    switchControlledTab(Number(m.tabId)).catch((e) => log('switch tab error: ' + (e.message || e)));
    return;
  }
  if (!$('ctl').checked || !attached) return;
  enqueueControl(m);
}
async function sendInfo() {
  if (!dc || dc.readyState !== 'open') return;
  try {
    if (attached) await refreshViewport();
    let url = '', title = '';
    if (tabId != null) {
      try { const tab = await chrome.tabs.get(tabId); url = tab.url || ''; title = tab.title || ''; } catch { return; }
    }
    dc.send(JSON.stringify({
      t: 'info', url, title, w: vp.w, h: vp.h,
      ctl: $('ctl').checked && attached,
      tabs: await listControllableTabs(),
    }));
  } catch (e) {
    log('info error: ' + (e.message || e));
  }
}

/* ---------- serving one viewer ---------- */
async function serve(v) {
  if (sessionVid || stopped || !stream) return false;
  sessionVid = v; answered = false; buttons = 0;
  await chrome.storage.session.set({ active: true });
  setState('connecting…', '');
  $('ctlCard').hidden = false;
  log('Serving viewer ' + v);
  try {
    await ensureTab(!!(job && job.persistent));   // always-on: share whatever tab is in front now
    await startCapture();
    pc = new RTCPeerConnection({ iceServers: ICE_SERVERS, iceCandidatePoolSize: 4, bundlePolicy: "max-bundle" }); // STUN lets this reach across networks, not just the same Wi-Fi
    sender = pc.addTrack(curTrack, stream);
    await tuneSender(sender);

    dc = pc.createDataChannel('ctl');             // ordered + reliable by default
    dc.onmessage = onControlMessage;
    dc.onopen = () => { log('Control channel open.'); sendInfo(); };
    pc.onconnectionstatechange = () => {
      const s = pc.connectionState;
      log('Connection: ' + s);
      if (s === 'connected') { clearTimeout(answerTimer); clearTimeout(discTimer); setState('viewer connected', 'ok'); }
      if (s === 'disconnected') {
        clearTimeout(discTimer);
        // ICE can briefly report disconnected while gathering/relay nomination completes.
        discTimer = setTimeout(() => {
          if (pc && pc.connectionState === 'disconnected') {
            log('Connection stayed disconnected; ending the session.');
            endSession();
          }
        }, 15000);
      }
      if (s === 'failed') { showError('Could not connect. One of the networks may be blocking direct connections (strict NAT/firewall) with no relay to fall back on.'); endSession(); }
      if (s === 'closed') endSession();
    };

    await pc.setLocalDescription(await pc.createOffer());
    await iceDone(pc);
    const offerCode = await pack(pc.localDescription);
    await relayWaitForAnswer(v);
    await publishChunked('O', v, offerCode);
    log('Offer sent. Waiting for the viewer…');
    answerTimer = setTimeout(() => { if (!answered) { log('Viewer never answered.'); endSession(); } }, 35000);

    clearInterval(infoTimer);
    infoTimer = setInterval(sendInfo, 2000);
    clearInterval(vpTimer);
    vpTimer = setInterval(() => { if (attached) refreshViewport().catch(() => {}); }, 400);
    // Keep-alive: a screencast only emits frames when the page changes. Re-sending the last
    // frame every second means a late-joining or stalled viewer never sits on a blank
    // picture, and if no frame has arrived for 10 s the screencast is restarted.
    clearInterval(keepTimer);
    keepTimer = setInterval(async () => {
      if (screencasting && attached && performance.now() - lastFrameAt > 10000) {
        lastFrameAt = performance.now();
        try { await dbg('Page.stopScreencast'); await startScreencast(); } catch {}
      }
    }, 1000);
    return true;
  } catch (e) {
    showError('Could not start the session: ' + (e.message || e));
    endSession();
    return false;
  }
}
async function endSession() {
  if (!sessionVid) return;
  sessionVid = null;
  clearInterval(infoTimer); clearInterval(keepTimer); clearInterval(vpTimer); clearTimeout(answerTimer); clearTimeout(discTimer);
  if (answerChan) { answerChan.close(); answerChan = null; }
  try { dc && dc.close(); } catch {}
  try { pc && pc.close(); } catch {}
  pc = null; dc = null; sender = null;
  ctlQueue.length = 0;
  await releaseButtons();
  await stopCapture();
  chrome.storage.session.remove('active').catch(() => {});
  log('Viewer session ended.');
  if (job && job.persistent && !stopped) {
    setState('ready · waiting for viewers', 'ok');
  } else {
    stopAll();
  }
}
async function stopAll() {
  if (stopped) return;
  await endSession();
  stopped = true;
  try { curTrack && curTrack.stop(); } catch {}
  chrome.storage.session.remove(['active', 'ready', 'hostTabId']).catch(() => {});
  cv.hidden = true;
  $('ctlCard').hidden = true;
  setState('stopped', 'bad');
  log('Sharing stopped. Closing this tab…');
  setTimeout(() => {
    try {
      chrome.tabs.getCurrent((tab) => {
        if (chrome.runtime.lastError) { try { window.close(); } catch {} return; }
        if (tab && tab.id != null) chrome.tabs.remove(tab.id, () => { void chrome.runtime.lastError; });
        else { try { window.close(); } catch {} }
      });
    } catch { try { window.close(); } catch {} }
  }, 700);
}

/* ---------- messages from the extension ---------- */
chrome.runtime.onMessage.addListener((m, sender, sendResponse) => {
  if (!m || sender.id !== chrome.runtime.id) return;
  if (m.type === 'serve' && /^[A-Za-z0-9]{6,16}$/.test(m.vid || '')) {
    serve(m.vid).then((ok) => sendResponse({ ok }), () => sendResponse({ ok: false }));
    return true;
  }
  if (m.type === 'stop') { stopAll().then(() => sendResponse({ ok: true })); return true; }
});

$('ctl').addEventListener('change', () => { if (!$('ctl').checked) { ctlQueue.length = 0; releaseButtons(); } sendInfo(); });
$('stop').addEventListener('click', stopAll);
window.addEventListener('beforeunload', () => {
  chrome.storage.session.remove(['active', 'ready', 'hostTabId']).catch(() => {});
  if (attached) { try { chrome.debugger.detach({ tabId }).catch(() => {}); } catch {} }
});

async function init() {
  try {
    const st = await chrome.storage.local.get(['relay', 'code']);
    room = st.code || null;
    if (st.relay) relay = String(st.relay).replace(/\/+$/, '');
  } catch {}
  const { job: j } = await chrome.storage.session.get('job');
  await chrome.storage.session.remove('job');
  if (!j) {
    setState('idle', 'bad');
    showError('Nothing to share. Open the extension popup and start from there.');
    return;
  }
  job = j; tabId = j.tabId != null ? j.tabId : null;
  try { await ensureTab(false); } catch (e) { showError(e.message || String(e)); return; }
  setupStream();
  if (job.persistent) {
    await chrome.storage.session.set({ ready: { title: $('target').textContent, ts: Date.now() } });
    try { await chrome.runtime.sendMessage({ type: 'hostReady' }); } catch {}
    $('ctlCard').hidden = false;
    setState('ready · waiting for viewers', 'ok');
    $('note').textContent = 'Tab sharing is active. Press Stop sharing when you are done.';
    log('Tab sharing is ready.');
  } else if (job.vid) {
    await serve(job.vid);
  }
}
init();
