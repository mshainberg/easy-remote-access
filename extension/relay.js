'use strict';
// Shared relay channel: EventSource for low latency, plus a periodic poll fallback
// so a missed server-sent event (a flaky Wi-Fi hiccup, a throttled background tab)
// doesn't silently lose a message the live stream dropped.
function subscribeRelay(topicUrl, onMsg, pollMs) {
  // Seed "since" at the moment we start listening, in seconds since the epoch - NOT
  // the literal string 'all'. ntfy.sh caches old messages on a topic for a while, and
  // 'all' replays every one of them. Using 'all' here used to mean that every time a
  // long-lived listener resubscribed (periodic insurance against a dead channel), it
  // would replay old connection requests from the cache as if they were new - showing
  // a spurious Accept/Decline prompt for a visitor who had long since given up.
  let last = Math.floor(Date.now() / 1000) - 2, closed = false, pollTimer = null;
  const seen = new Set();
  const mark = (id) => {
    if (!id) return true;
    if (seen.has(id)) return false;
    seen.add(id);
    if (seen.size > 200) seen.delete(seen.values().next().value);
    return true;
  };
  const handle = (o) => {
    if (!o) return;
    if (o.id && !mark(o.id)) return;
    if (o.id) last = o.id;
    if (typeof o.message === 'string') onMsg(o.message);
  };
  const es = new EventSource(topicUrl + '/sse');
  es.onmessage = (ev) => { let o; try { o = JSON.parse(ev.data); } catch { return; } handle(o); };
  es.onerror = () => {}; // the browser retries the stream on its own; the poll below covers what that retry misses
  async function poll() {
    if (closed) return;
    try {
      const r = await fetch(`${topicUrl}/json?poll=1&since=${last}`);
      if (r.ok) {
        for (const line of (await r.text()).split('\n')) {
          if (!line) continue;
          let o; try { o = JSON.parse(line); } catch { continue; }
          if (o.event === 'message') handle(o);
        }
      }
    } catch { /* offline for a moment; try again next tick */ }
    if (!closed) pollTimer = setTimeout(poll, pollMs || 3000);
  }
  pollTimer = setTimeout(poll, pollMs || 3000);
  const open = new Promise((res) => { const t = setTimeout(res, 1500); es.onopen = () => { clearTimeout(t); res(); }; });
  return { open, close() { closed = true; clearTimeout(pollTimer); try { es.close(); } catch {} } };
}
