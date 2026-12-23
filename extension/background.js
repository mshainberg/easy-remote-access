'use strict';
const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'; // Crockford base32: no I, L, O, U
const PENDING_MS = 120000;
const AUTH_MS = 60000;
const MAX_FAILS = 5, LOCK_MS = 5 * 60000;
const DEFAULT_PASSWORD = '12345678';
const SUPABASE_URL = 'https://vamsegwlozudrqljuznu.supabase.co';
const SUPABASE_PUBLISHABLE_KEY = 'sb_publishable_qY58piLRj6JWRGRuTXT3qg_Z1FQg3aP';
const ADMIN_ID_RE = /^[A-Za-z0-9_-]{8,40}$/;
const cleanName = (s) => String(s || '').replace(/[^\w .\-()/]/g, '').slice(0, 60) || 'Unnamed admin';

const b64u = (bytes) => { let s = ''; for (const b of bytes) s += String.fromCharCode(b); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
const unb64u = (str) => { str = str.replace(/-/g, '+').replace(/_/g, '/'); while (str.length % 4) str += '='; const s = atob(str); return Uint8Array.from(s, (c) => c.charCodeAt(0)); };
const rand = (n) => crypto.getRandomValues(new Uint8Array(n));

function makeCode() { return Array.from(rand(10), (x) => ALPHABET[x & 31]).join(''); } // 50 bits
async function deriveKey(password, salt) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: new TextEncoder().encode(salt), iterations: 150000 }, base, 256);
  return b64u(new Uint8Array(bits));
}
async function relayBase() {
  const { relay } = await chrome.storage.local.get('relay');
  return (relay || 'https://ntfy.sh').replace(/\/+$/, '');
}
async function publish(text) {
  const { code } = await chrome.storage.local.get('code');
  if (!code) return;
  const url = `${await relayBase()}/lanremote-${code}`;
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const r = await fetch(url, { method: 'POST', body: text });
      if (r.ok || !(r.status === 429 || r.status >= 500)) return;
    } catch { /* offline for a moment */ }
    await new Promise((res) => setTimeout(res, 400 * attempt));
  }
}
async function ensureDefaultPassword() {
  const { pwKey } = await chrome.storage.local.get('pwKey');
  if (pwKey) return;
  const salt = b64u(rand(16));
  await chrome.storage.local.set({ pwSalt: salt, pwKey: await deriveKey(DEFAULT_PASSWORD, salt), pwIsDefault: true, pwCustom: false });
}
async function saveConnectionPassword(password) {
  if (typeof password !== 'string' || password.length < 8 || password.length > 128) throw new Error('Use a password between 8 and 128 characters.');
  const salt = b64u(rand(16));
  const key = await deriveKey(password, salt);
  await chrome.storage.local.set({ pwSalt:salt, pwKey:key, pwIsDefault:false, pwCustom:true });
}
async function boot() {
  const st = await chrome.storage.local.get(['code', 'deviceSecret']);
  const patch = {};
  if (!st.code) patch.code = makeCode();
  if (!st.deviceSecret) patch.deviceSecret = b64u(rand(32));
  if (Object.keys(patch).length) await chrome.storage.local.set(patch);
  await ensureDefaultPassword();
  // Publish this extension's code/secret so an admin can request this device
  // even before its owner has created an ERA account.
  try { const now=await chrome.storage.local.get(['code','deviceSecret']); await deviceRpc('register_device_endpoint',{p_connection_code:now.code,p_device_secret:now.deviceSecret,p_device_name:'Browser device'}); } catch {}
  const ctxs = await chrome.runtime.getContexts({ contextTypes: ['OFFSCREEN_DOCUMENT'] });
  if (!ctxs.length) {
    await chrome.offscreen.createDocument({
      url: 'offscreen.html', reasons: ['WEB_RTC'],
      justification: 'Keep a relay connection open to receive connection requests from the viewer page.',
    });
  }
  chrome.alarms.create('tick', { periodInMinutes: 1 });
  const spyState=await chrome.storage.local.get('spyGroups');
  if(Object.keys(spyState.spyGroups||{}).length) await startSpyListener();
}
async function beginJob(vid, persistent) {
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  if (!tab || !/^https?:|^file:/.test(tab.url || '')) return publish(`X:${vid}:notsharing`);
  await chrome.storage.session.set({ job: { tabId: tab.id, vid, persistent: !!persistent, ts: Date.now() } });
  await chrome.action.setBadgeText({ text: '' });
  await chrome.tabs.create({ url: chrome.runtime.getURL('host.html'), pinned: true, active: false });
}

async function clearPending(notify) {
  const { pending } = await chrome.storage.session.get('pending');
  await chrome.storage.session.remove('pending');
  await chrome.action.setBadgeText({ text: '' });
  if (pending?.adminRequestId) {
    try { await deviceRpc('respond_device_admin_connect_request', { p_connection_code: (await chrome.storage.local.get('code')).code, p_device_secret: (await chrome.storage.local.get('deviceSecret')).deviceSecret, p_request_id: pending.adminRequestId, p_approve: false }); } catch {}
  }
  if (pending && notify) await publish(`X:${pending.vid}:${notify}`);
}

/* ---- incoming connections use the selected owner authentication mode ---- */
async function notifyRequest(kind,title,message){
  try{
    const opts=await chrome.storage.local.get(['notifyConnections','notifyGroups','autoOpenPopup']);
    const enabled=kind==='group' ? opts.notifyGroups!==false : opts.notifyConnections!==false;
    if(enabled) await chrome.notifications.create('era-'+kind+'-'+Date.now(),{type:'basic',iconUrl:'icons/128.png',title,message,priority:2});
    return opts.autoOpenPopup!==false;
  }catch{return true;}
}
async function onRequest(m) {
  const st = await chrome.storage.session.get(['active', 'pending', 'ready', 'auth']);
  if (st.active) return publish(`X:${m.vid}:busy`);
  const prefs = await chrome.storage.local.get(['connectionMode','pwSalt']);
  // Password mode is always available: authenticate first, then start a one-viewer
  // host session automatically if persistent tab sharing is not already running.
  // Group-admin requests use their separate approval path and are not affected.
  if (prefs.connectionMode === 'password') {
    if (!prefs.pwSalt) return publish(`X:${m.vid}:notsharing`);
    return challenge(m.vid, st, prefs.pwSalt);
  }
  if (st.pending && Date.now() - st.pending.ts < PENDING_MS) return publish(`X:${m.vid}:busy`);
  await chrome.storage.session.set({ pending: { vid: m.vid, label: m.label, ts: Date.now() } });
  await chrome.action.setBadgeBackgroundColor({ color: '#0000ff' });
  await chrome.action.setBadgeText({ text: '1' });
  await publish(`Q:${m.vid}`);
  const autoOpen=await notifyRequest('connection','Connection request','Someone wants to connect to your browser. Open Easy Remote Access to review.');
  if(autoOpen) try { await chrome.action.openPopup(); } catch { /* badge and desktop alert remain */ }
}

async function challenge(vid, st, pwSalt) {
  const auth = st.auth || {};
  const now = Date.now();
  for (const k of Object.keys(auth)) if (now - auth[k].ts > AUTH_MS) delete auth[k];
  if (Object.keys(auth).length >= 20) return publish(`X:${vid}:busy`);
  const nonce = b64u(rand(16));
  auth[vid] = { nonce, ts: now };
  await chrome.storage.session.set({ auth });
  return publish(`C:${vid}:${pwSalt}:${nonce}`);
}

/* ---- Group control requests are read from Supabase using a per-extension secret.
   The public relay carries WebRTC signaling only; group approval and admin identity
   are never announced in a public topic. ---- */
async function deviceRpc(name, args) {
  const response = await fetch(`${SUPABASE_URL}/rest/v1/rpc/${name}`, {
    method: 'POST', headers: { apikey: SUPABASE_PUBLISHABLE_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify(args)
  });
  const raw = await response.text();
  if (!response.ok) throw new Error(raw || `Supabase RPC ${name} failed (${response.status})`);
  try { return raw ? JSON.parse(raw) : null; } catch { return raw; }
}
async function currentDeviceCredentials() {
  return await chrome.storage.local.get(['code','deviceSecret']);
}
async function respondGroupJoinRequest(requestId, approve) {
  const st = await currentDeviceCredentials();
  return deviceRpc('respond_device_group_join_request', {
    p_connection_code: st.code, p_device_secret: st.deviceSecret,
    p_request_id: requestId, p_approve: !!approve
  });
}
async function respondAdminConnectRequest(requestId, approve, grantConsent = false) {
  const st = await currentDeviceCredentials();
  const args = {p_connection_code:st.code,p_device_secret:st.deviceSecret,p_request_id:requestId};
  if (!grantConsent) args.p_approve = !!approve;
  return deviceRpc(grantConsent ? 'approve_device_group_admin_access' : 'respond_device_admin_connect_request', args);
}

/* Admin requests are discovered through the device-secret-protected Supabase poll,
   not through public relay messages. The relay only carries WebRTC signaling. */
async function startApprovedAdminSession(vid) {
  const st = await chrome.storage.session.get(['ready','hostTabId']);
  if (st.ready && st.hostTabId != null) {
    try {
      const result = await chrome.tabs.sendMessage(st.hostTabId,{type:'serve',vid});
      if (result?.ok) return;
    } catch {}
    await chrome.storage.session.remove(['ready','hostTabId']);
  }
  return beginJob(vid,false);
}
async function onAdminRequest(m) {
  if (!/^[A-Za-z0-9]{6,16}$/.test(m.vid || '') || !/^[a-f0-9-]{36}$/i.test(m.requestId || '') || !/^[a-f0-9-]{36}$/i.test(m.groupId || '') || !ADMIN_ID_RE.test(m.adminId || '')) return;
  const st = await chrome.storage.session.get(['active','pending','pendingGroupJoin']);
  if (st.pending?.adminRequestId === m.requestId) return;
  if (st.active || st.pending || st.pendingGroupJoin) {
    try { await respondAdminConnectRequest(m.requestId, false); } catch {}
    return publish(`X:${m.vid}:busy`);
  }
  // Ask Supabase whether this account/group has a current consent record. The
  // local popup list is display-only and is never trusted for authorization.
  try {
    const ok = await respondAdminConnectRequest(m.requestId, true, false);
    if (ok === true) return startApprovedAdminSession(m.vid);
  } catch { return publish(`X:${m.vid}:admindenied`); }
  const name = cleanName(m.adminName);
  await chrome.storage.session.set({ pending: { vid:m.vid, label:name, ts:Date.now(), admin:true, adminId:m.adminId, adminRequestId:m.requestId, groupId:m.groupId, groupSlug:m.groupSlug, groupName:m.groupName } });
  await chrome.action.setBadgeBackgroundColor({ color:'#0000ff' });
  await chrome.action.setBadgeText({ text:'1' });
  await publish(`Q:${m.vid}`);
  const autoOpen=await notifyRequest('connection','Group admin connection',`${name} from ${m.groupName||'your group'} wants to connect. Review the request.`);
  if(autoOpen) try { await chrome.action.openPopup(); } catch {}
}
async function onGroupJoinRequest(m) {
  if (!/^[a-f0-9-]{36}$/i.test(m.requestId || '') || !/^[a-f0-9-]{36}$/i.test(m.groupId || '') || !ADMIN_ID_RE.test(m.adminId || '')) return;
  const st = await chrome.storage.session.get(['pendingGroupJoin','pending','active']);
  if (st.pendingGroupJoin?.requestId === m.requestId) return;
  if (st.active || st.pending || st.pendingGroupJoin) {
    try { await respondGroupJoinRequest(m.requestId, false); } catch {}
    return;
  }
  const pendingGroupJoin = { requestId:m.requestId, groupId:m.groupId, groupSlug:String(m.groupSlug||'').slice(0,40), groupName:String(m.groupName||m.groupSlug||'Group').slice(0,60), adminId:m.adminId, adminName:cleanName(m.adminName), ts:Date.now() };
  await chrome.storage.session.set({ pendingGroupJoin });
  await chrome.action.setBadgeBackgroundColor({ color:'#0000ff' });
  await chrome.action.setBadgeText({ text:'G' });
  const autoOpen=await notifyRequest('group','Group invitation',`${pendingGroupJoin.adminName} invited this device to ${pendingGroupJoin.groupName}. Review the request in Easy Remote Access.`);
  if(autoOpen) try { await chrome.action.openPopup(); } catch {}
}
async function onApproveGroupJoin() {
  const { pendingGroupJoin } = await chrome.storage.session.get('pendingGroupJoin');
  if (!pendingGroupJoin || Date.now()-pendingGroupJoin.ts>PENDING_MS) return;
  let result;
  try { result = await respondGroupJoinRequest(pendingGroupJoin.requestId, true); }
  catch (e) { await chrome.storage.session.remove('pendingGroupJoin'); await chrome.action.setBadgeText({text:''}); throw e; }
  if (!(result===true || result?.approved===true)) { await chrome.storage.session.remove('pendingGroupJoin'); await chrome.action.setBadgeText({text:''}); throw new Error('The group request expired or could not be approved.'); }
  const { approvedGroups } = await chrome.storage.local.get('approvedGroups');
  const next = approvedGroups || {};
  next[pendingGroupJoin.groupId] = { name:pendingGroupJoin.groupName, slug:pendingGroupJoin.groupSlug, approvedAt:Date.now() };
  await chrome.storage.local.set({ approvedGroups:next });
  await chrome.storage.session.remove('pendingGroupJoin');
  await chrome.action.setBadgeText({ text:'' });
  if(result?.needs_account && pendingGroupJoin.groupSlug){ try{await chrome.tabs.create({url:`https://easy-remote-access.pages.dev/${encodeURIComponent(pendingGroupJoin.groupSlug)}`});}catch{} }
}
async function onDeclineGroupJoin() {
  const { pendingGroupJoin } = await chrome.storage.session.get('pendingGroupJoin');
  if (!pendingGroupJoin) return;
  try { await respondGroupJoinRequest(pendingGroupJoin.requestId, false); } catch {}
  await chrome.storage.session.remove('pendingGroupJoin');
  await chrome.action.setBadgeText({ text:'' });
}

// Popup calls this after the device owner approves an unknown group admin. The
// approval is stored locally; future requests still require a fresh private DB request.
async function onApproveAdmin(m) {
  const { pending } = await chrome.storage.session.get('pending');
  if (!pending?.admin || pending.vid !== m.vid || !ADMIN_ID_RE.test(pending.adminId || '')) return;
  try {
    const ok = await respondAdminConnectRequest(pending.adminRequestId, true, true);
    if (ok !== true) {
      await chrome.storage.session.remove('pending');
      await chrome.action.setBadgeText({ text:'' });
      await publish(`X:${pending.vid}:admindenied`);
      return;
    }
  } catch {
    await chrome.storage.session.remove('pending');
    await chrome.action.setBadgeText({ text:'' });
    await publish(`X:${pending.vid}:admindenied`);
    return;
  }
  const { approvedGroups } = await chrome.storage.local.get('approvedGroups');
  const next = approvedGroups || {};
  next[pending.groupId] = { name:String(pending.groupName||pending.groupSlug||'Group'), slug:pending.groupSlug, approvedAt:Date.now() };
  await chrome.storage.local.set({ approvedGroups:next });
  await chrome.storage.session.remove('pending');
  await chrome.action.setBadgeText({ text:'' });
  await startApprovedAdminSession(pending.vid);
}

/* ---- viewer answers a password challenge (always-on sharing in "skip approval" mode) ---- */
async function expectedProof(keyB64, nonce, vid) {
  const key = await crypto.subtle.importKey('raw', unb64u(keyB64), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64u(new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`${nonce}:${vid}`))));
}
async function onAuth(m) {
  const st = await chrome.storage.session.get(['auth', 'fails', 'active', 'hostTabId']);
  const a = st.auth && st.auth[m.vid];
  if (!a || Date.now() - a.ts > AUTH_MS) return;
  delete st.auth[m.vid];
  await chrome.storage.session.set({ auth: st.auth });
  const fails = st.fails || { n: 0, until: 0 };
  if (fails.until > Date.now()) return publish(`X:${m.vid}:locked`);
  if (st.active) return publish(`X:${m.vid}:busy`);
  const { pwKey } = await chrome.storage.local.get('pwKey');
  if (!pwKey || (await expectedProof(pwKey, a.nonce, m.vid)) !== m.proof) {
    fails.n += 1;
    if (fails.n >= MAX_FAILS) { fails.until = Date.now() + LOCK_MS; fails.n = 0; }
    await chrome.storage.session.set({ fails });
    return publish(`X:${m.vid}:${fails.until > Date.now() ? 'locked' : 'badpassword'}`);
  }
  await chrome.storage.session.set({ fails: { n: 0, until: 0 } });
  // Message the exact host tab, not a broadcast: a broadcast can reach a stale leftover
  // host tab instead of (or as well as) the live one, which is what made "always-on"
  // connect on the extension's side without ever reaching the viewer.
  let ok = false;
  if (st.hostTabId != null) {
    try { ok = !!((await chrome.tabs.sendMessage(st.hostTabId, { type: 'serve', vid: m.vid })) || {}).ok; } catch {}
  }
  if (!ok) {
    await chrome.storage.session.remove(['ready', 'hostTabId']);
    // No persistent sharing session is needed in password mode. Start a temporary
    // host tab for this authenticated viewer, using the owner's currently active tab.
    await beginJob(m.vid, false);
  }
}


async function onSpyRequest(req){
 if(!req?.request_id||!req.group_id)return;
 const current=await chrome.storage.session.get('pendingSpy');
 if(current.pendingSpy?.requestId===req.request_id)return;
 const pendingSpy={requestId:req.request_id,groupId:req.group_id,groupName:String(req.group_name||req.group_slug||'Group').slice(0,60),groupSlug:String(req.group_slug||'').slice(0,40),adminName:cleanName(req.admin_name),ts:Date.now()};
 await chrome.storage.session.set({pendingSpy});
 await chrome.action.setBadgeBackgroundColor({color:'#0000ff'});await chrome.action.setBadgeText({text:'S'});
 try{await chrome.notifications.create('era-spy-'+Date.now(),{type:'basic',iconUrl:'icons/128.png',title:'Admin Spy Connect request',message:pendingSpy.adminName+' requests permission for view-only access in '+pendingSpy.groupName+'. Approve or decline in the extension.',priority:2});}catch{}
 try{await chrome.action.openPopup();}catch{}
}
async function startSpyListener(groupId,groupName,groupSlug,capture){
 const st=await chrome.storage.local.get('spyGroups');const groups=st.spyGroups||{};
 if(groupId){groups[groupId]={name:String(groupName||'Group'),slug:String(groupSlug||'')};await chrome.storage.local.set({spyGroups:groups});}
 const base=chrome.runtime.getURL('spy-host.html');
 const url=capture?.streamId?base+'?streamId='+encodeURIComponent(capture.streamId)+'&tabId='+encodeURIComponent(capture.tabId):base;
 const tabs=await chrome.tabs.query({});
 const existing=tabs.find(t=>(t.url||'').startsWith(base));
 if(existing){await chrome.tabs.update(existing.id,{url,active:false});return;}
 await chrome.tabs.create({url,pinned:true,active:false});
}
async function respondSpyRequest(approve,capture){
 const {pendingSpy}=await chrome.storage.session.get('pendingSpy');
 if(!pendingSpy||Date.now()-pendingSpy.ts>600000)throw new Error('This Spy Connect request expired.');
 const st=await currentDeviceCredentials();
 // Load the approved stream ID into the host page immediately. Chrome stream IDs
 // expire quickly, so never wait for the Supabase approval RPC before consuming it.
 if(approve)await startSpyListener(pendingSpy.groupId,pendingSpy.groupName,pendingSpy.groupSlug,capture);
 let ok=false;
 try{ok=await deviceRpc('respond_device_group_spy_request',{p_connection_code:st.code,p_device_secret:st.deviceSecret,p_request_id:pendingSpy.requestId,p_approve:!!approve});}
 catch(e){if(approve)chrome.runtime.sendMessage({type:'stopSpySession'}).catch(()=>{});throw e;}
 await chrome.storage.session.remove('pendingSpy');await chrome.action.setBadgeText({text:''});
 if(!approve||ok!==true){if(approve)chrome.runtime.sendMessage({type:'stopSpySession'}).catch(()=>{});return false;}
 return true;
}
async function revokeSpyAccess(groupId){
 const st=await currentDeviceCredentials();
 const ok=await deviceRpc('revoke_device_group_spy_access',{p_connection_code:st.code,p_device_secret:st.deviceSecret,p_group_id:groupId});
 if(ok!==true)throw new Error('Could not revoke Admin Spy Connect.');
 const data=await chrome.storage.local.get('spyGroups');const groups=data.spyGroups||{};delete groups[groupId];await chrome.storage.local.set({spyGroups:groups});
 const tabs=await chrome.tabs.query({});const host=tabs.find(t=>(t.url||'').startsWith(chrome.runtime.getURL('spy-host.html')));
 if(host&&!Object.keys(groups).length){try{await chrome.tabs.remove(host.id);}catch{}}
 if(!Object.keys(groups).length){chrome.action.setBadgeText({text:''});chrome.notifications.clear('era-spy-active');}
 return true;
}

async function syncGroupConsents(groups) {
  const next = {};
  for (const g of groups || []) if (g.group_id) next[g.group_id] = { name:String(g.group_name||g.group_slug||'Group'), slug:String(g.group_slug||''), approvedAt:Date.now() };
  await chrome.storage.local.set({approvedGroups:next});
}
async function revokeGroupAccess(groupId) {
  const st = await currentDeviceCredentials();
  const ok = await deviceRpc('revoke_device_group_consent',{p_connection_code:st.code,p_device_secret:st.deviceSecret,p_group_id:groupId});
  if (ok !== true) throw new Error('Could not revoke group access.');
  const {approvedGroups}=await chrome.storage.local.get('approvedGroups');
  const next=approvedGroups||{};delete next[groupId];await chrome.storage.local.set({approvedGroups:next});
}

chrome.storage.onChanged.addListener((c, area) => {
  if(area==='local'&&(c.code||c.deviceSecret)){chrome.storage.local.get(['code','deviceSecret']).then(st=>deviceRpc('register_device_endpoint',{p_connection_code:st.code,p_device_secret:st.deviceSecret,p_device_name:'Browser device'})).catch(()=>{});}
  if (area === 'local' && (c.code || c.relay || c.deviceSecret)) chrome.runtime.sendMessage({ type: 'config-changed' }).catch(() => {});
});
chrome.runtime.onMessage.addListener((m, sender, sendResponse) => {
  if (!m) return;
  const fromOffscreen = !!(sender.url && sender.url.endsWith('/offscreen.html'));
  if (m.type === 'config' && fromOffscreen) {
    chrome.storage.local.get(['code','relay','deviceSecret']).then((st)=>sendResponse({code:st.code,relay:st.relay,deviceSecret:st.deviceSecret}));
    return true;
  }
  if (m.type === 'request' && fromOffscreen) { onRequest(m).then(() => sendResponse({ ok: true }), () => sendResponse({ ok: false })); return true; }
  if (m.type === 'saveConnectionPassword' && !fromOffscreen) { saveConnectionPassword(m.password).then(() => sendResponse({ok:true}), e => sendResponse({ok:false,error:e?.message||'Could not save password.'})); return true; }
  if (m.type === 'setConnectionMode' && !fromOffscreen) { chrome.storage.local.get(['pwCustom']).then(st => { if (m.mode === 'password' && !st.pwCustom) { sendResponse({ok:false,error:'Set a custom connection password first.'}); return; } if (!['approval','password'].includes(m.mode)) { sendResponse({ok:false,error:'Invalid connection mode.'}); return; } chrome.storage.local.set({connectionMode:m.mode}).then(()=>sendResponse({ok:true}),()=>sendResponse({ok:false,error:'Could not save connection mode.'})); }); return true; }
  if (m.type === 'auth' && fromOffscreen) { onAuth(m).then(() => sendResponse({ ok: true }), () => sendResponse({ ok: false })); return true; }
  if (m.type === 'adminRequest' && fromOffscreen) { onAdminRequest(m).then(() => sendResponse({ ok: true }), () => sendResponse({ ok: false })); return true; }
  if (m.type === 'groupJoinRequest' && fromOffscreen) { onGroupJoinRequest(m).then(() => sendResponse({ ok: true }), () => sendResponse({ ok: false })); return true; }
  if (m.type === 'groupConsents' && fromOffscreen) { syncGroupConsents(m.groups).then(()=>sendResponse({ok:true}),()=>sendResponse({ok:false})); return true; }
  if (m.type === 'spyRequest' && fromOffscreen) { onSpyRequest(m.request).then(()=>sendResponse({ok:true}),()=>sendResponse({ok:false})); return true; }
  if (m.type === 'approveSpyRequest' && !fromOffscreen) { respondSpyRequest(true,{streamId:String(m.streamId||''),tabId:Number(m.tabId)}).then(()=>sendResponse({ok:true}),e=>sendResponse({ok:false,error:e?.message||'Could not approve Spy Connect'})); return true; }
  if (m.type === 'declineSpyRequest' && !fromOffscreen) { respondSpyRequest(false).then(()=>sendResponse({ok:true}),e=>sendResponse({ok:false,error:e?.message||'Could not decline Spy Connect'})); return true; }
  if (m.type === 'revokeSpyAccess' && !fromOffscreen) { revokeSpyAccess(m.groupId).then(()=>sendResponse({ok:true}),e=>sendResponse({ok:false,error:e?.message||'Could not revoke Spy Connect'})); return true; }
  if (m.type === 'spySessionStarted' && sender.tab) { chrome.action.setBadgeBackgroundColor({color:'#b42318'}); chrome.action.setBadgeText({text:'V'}); chrome.notifications.clear('era-spy-active'); }
  if (m.type === 'spySessionEnded') { chrome.action.setBadgeText({text:''}); chrome.notifications.clear('era-spy-active'); }

  if (m.type === 'revokeGroupAccess' && !fromOffscreen) { revokeGroupAccess(m.groupId).then(()=>sendResponse({ok:true}),e=>sendResponse({ok:false,error:e?.message||'Could not revoke access'})); return true; }
  if (m.type === 'approveGroupJoin' && !fromOffscreen) { onApproveGroupJoin().then(() => sendResponse({ok:true}), (e) => sendResponse({ok:false,error:e?.message||'Approval failed'})); return true; }
  if (m.type === 'declineGroupJoin' && !fromOffscreen) { onDeclineGroupJoin().then(() => sendResponse({ ok: true }), () => sendResponse({ ok: false })); return true; }
  if (m.type === 'groupPageDetected' && sender.tab && /^https:\/\/easy-remote-access\.pages\.dev\//.test(sender.url || '')) { chrome.storage.session.set({ groupPage: { slug: String(m.slug || '').slice(0,40), url: sender.url, ts: Date.now() } }).then(() => sendResponse({ok:true})); return true; }
  if (m.type === 'approveAdmin' && !fromOffscreen) { onApproveAdmin(m).then(() => sendResponse({ ok: true }), () => sendResponse({ ok: false })); return true; }
  if (m.type === 'decline') { clearPending('declined').then(() => sendResponse({ ok: true })); return true; }
  if (m.type === 'accepted') { chrome.action.setBadgeText({ text: '' }).then(() => sendResponse({ ok: true })); return true; }
  if (m.type === 'hostReady' && sender.tab) { chrome.storage.session.set({ hostTabId: sender.tab.id }).then(() => sendResponse({ ok: true })); return true; }
});
chrome.alarms.onAlarm.addListener(async (a) => {
  if (a.name !== 'tick') return;
  boot().catch(() => {});
  const { pending, pendingGroupJoin } = await chrome.storage.session.get(['pending', 'pendingGroupJoin']);
  if (pending && Date.now() - pending.ts > PENDING_MS) clearPending('timeout');
  if (pendingGroupJoin && Date.now() - pendingGroupJoin.ts > PENDING_MS) onDeclineGroupJoin();
});
chrome.runtime.onInstalled.addListener(() => boot().catch(() => {}));
chrome.runtime.onStartup.addListener(() => boot().catch(() => {}));
boot().catch(() => {});
