'use strict';
// Keeps the viewer's relay listener open and polls private group requests over HTTPS.
// Group join/admin control requests never travel over the public ntfy topic.
let chan = null;
let pollBusy = false;
const seenGroupRequests = new Map();
const seenAdminRequests = new Map();
const seenSpyRequests = new Map();
const SUPABASE_URL = 'https://vamsegwlozudrqljuznu.supabase.co';
const SUPABASE_PUBLISHABLE_KEY = 'sb_publishable_qY58piLRj6JWRGRuTXT3qg_Z1FQg3aP';

async function getConfig() {
  try { return (await chrome.runtime.sendMessage({ type: 'config' })) || {}; } catch { return {}; }
}
async function listen() {
  const st = await getConfig();
  if (!st.code) { setTimeout(listen, 3000); return; }
  const relay = (st.relay || 'https://ntfy.sh').replace(/\/+$/, '');
  if (chan) chan.close();
  chan = subscribeRelay(`${relay}/lanremote-${st.code}`, (msg) => {
    if (typeof msg !== 'string' || msg.length > 4000) return;
    const parts = msg.split(':');
    const kind = parts[0], vid = parts[1];
    if (!/^[A-Za-z0-9]{6,16}$/.test(vid || '')) return;
    if (kind === 'R') {
      const label = parts.slice(2).join(':').replace(/[^\w .\-()/]/g, '').slice(0, 60) || 'Unknown device';
      chrome.runtime.sendMessage({ type: 'request', vid, label }).catch(() => {});
    } else if (kind === 'P') {
      const proof = (parts[2] || '').slice(0, 64);
      chrome.runtime.sendMessage({ type: 'auth', vid, proof }).catch(() => {});
    }
  }, 20000);
}

async function pollRequests() {
  if (pollBusy) return;
  pollBusy = true;
  try {
    const st = await getConfig();
    if (!st.code || !st.deviceSecret) return;
    const response = await fetch(`${SUPABASE_URL}/rest/v1/rpc/poll_device_pending_requests`, {
      method: 'POST',
      headers: { apikey: SUPABASE_PUBLISHABLE_KEY, 'Content-Type': 'application/json' },
      body: JSON.stringify({ p_connection_code: st.code, p_device_secret: st.deviceSecret })
    });
    if (!response.ok) return;
    const data = await response.json();
    try { await chrome.runtime.sendMessage({type:'groupConsents',groups:data?.approved_groups||[]}); } catch {}
    // Separate device-secret poll for the opt-in, view-only Admin Spy Connect feature.
    const spyResponse=await fetch(`${SUPABASE_URL}/rest/v1/rpc/poll_device_spy_requests`,{
      method:'POST',headers:{apikey:SUPABASE_PUBLISHABLE_KEY,'Content-Type':'application/json'},
      body:JSON.stringify({p_connection_code:st.code,p_device_secret:st.deviceSecret})
    });
    if(spyResponse.ok){
      const spyRequests=await spyResponse.json(),spyNow=Date.now();
      for(const req of spyRequests||[]){
        const id=req.request_id;if(!id||spyNow-(seenSpyRequests.get(id)||0)<30000)continue;
        seenSpyRequests.set(id,spyNow);
        chrome.runtime.sendMessage({type:'spyRequest',request:{request_id:id,group_id:req.group_id,group_name:req.group_name,group_slug:req.group_slug,admin_name:req.admin_name}}).catch(()=>{});
      }
      for(const [id,ts] of seenSpyRequests)if(spyNow-ts>900000)seenSpyRequests.delete(id);
    }
    const now = Date.now();
    for (const req of data?.group_joins || []) {
      const id = req.request_id;
      if (!id || now - (seenGroupRequests.get(id) || 0) < 30000) continue;
      seenGroupRequests.set(id, now);
      chrome.runtime.sendMessage({type:'groupJoinRequest',requestId:req.request_id,groupId:req.group_id,groupSlug:req.group_slug,groupName:req.group_name,adminId:req.admin_id,adminName:req.admin_name}).catch(()=>{});
    }
    for (const req of data?.admin_connects || []) {
      const id = req.request_id;
      if (!id || now - (seenAdminRequests.get(id) || 0) < 30000) continue;
      seenAdminRequests.set(id, now);
      chrome.runtime.sendMessage({type:'adminRequest',requestId:req.request_id,vid:req.vid,groupId:req.group_id,groupSlug:req.group_slug,groupName:req.group_name,adminId:req.admin_id,adminName:req.admin_name}).catch(()=>{});
    }
    for (const [id, ts] of seenGroupRequests) if (now - ts > 180000) seenGroupRequests.delete(id);
    for (const [id, ts] of seenAdminRequests) if (now - ts > 180000) seenAdminRequests.delete(id);
  } catch {
    // Brief offline periods are expected; the next poll retries.
  } finally {
    pollBusy = false;
  }
}

chrome.runtime.onMessage.addListener((m) => {
  if (m && m.type === 'config-changed') { listen(); pollRequests(); }
});
setInterval(listen, 600000); // periodic refresh for the relay stream
setInterval(pollRequests, 8000);
listen();
pollRequests();
