'use strict';
const $ = (id) => document.getElementById(id);
const PENDING_MS = 120000;
const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const fmt = (c) => c.slice(0, 5) + '-' + c.slice(5);
const show = (id) => { for (const s of ['idle', 'request', 'share', 'sharing', 'groupJoinRequest', 'spyRequest']) $(s).hidden = s !== id; };
const b64u = (bytes) => { let s = ''; for (const b of bytes) s += String.fromCharCode(b); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };

let current = { code: null, link: '' };

function drawQr(link) {
  const qr = qrcode(0, 'M');
  qr.addData(link);
  qr.make();
  $('qr').innerHTML = qr.createSvgTag({ cellSize: 4, margin: 0, scalable: true });
  const svg = $('qr').querySelector('svg');
  if (svg) { svg.setAttribute('width', 150); svg.setAttribute('height', 150); }
}

async function render(syncPreferences = false) {
  const st = await chrome.storage.local.get(['code','connectionMode','pwCustom']);
  const ses = await chrome.storage.session.get(['pending', 'pendingGroupJoin', 'pendingSpy', 'groupPage', 'ready', 'active']);
  if (st.code && st.code !== current.code) {
    current.code = st.code;
    current.link = `${VIEWER_BASE.replace(/\/+$/, '')}/${st.code}`;
    $('code').textContent = fmt(st.code);
    $('link').textContent = current.link.replace(/^https?:\/\//, '');
    drawQr(current.link);
  }
  if (ses.groupPage && Date.now()-ses.groupPage.ts < 3600000) { $('groupPageNotice').hidden=false; $('groupPageNotice').textContent=ses.groupPage.slug==='home'?'Easy Remote Access page detected. Open a group link or create/sign in to your account.':`Group page detected: /${ses.groupPage.slug}.`; } else $('groupPageNotice').hidden=true;
  const prefs=await chrome.storage.local.get(['notifyConnections','notifyGroups','autoOpenPopup','connectionMode','pwCustom','extensionInstallUrl']);
  if(syncPreferences) { $('connectionMode').value=prefs.connectionMode==='password'?'password':'approval'; $('passwordSettings').hidden=prefs.connectionMode!=='password';  $('passwordStatus').textContent=prefs.pwCustom?'Custom connection password saved.':'A custom password is required before enabling password connections.'; }
  $('connectionModeNote').textContent=prefs.connectionMode==='password'?'Visitors can connect any time with the saved password. Sharing starts automatically after authentication.':'New visitors must be approved before connecting.';
  if(syncPreferences) {
    $('extensionInstallUrl').value=prefs.extensionInstallUrl||'';
    $('extensionInstallUrlStatus').textContent=prefs.extensionInstallUrl?'Installation link saved.':'Add the public install link after publishing.';
  }
  if(syncPreferences) {
    $('notifyConnections').checked=prefs.notifyConnections!==false;
    $('notifyGroups').checked=prefs.notifyGroups!==false;
    $('autoOpenPopup').checked=prefs.autoOpenPopup!==false;
  }

  // A pending approval always takes priority: always-on sharing being "ready" must not
  // hide the Accept/Decline prompt for a separate request that needs a human answer.
  const groupJoin = ses.pendingGroupJoin && Date.now()-ses.pendingGroupJoin.ts < PENDING_MS ? ses.pendingGroupJoin : null;
  if (groupJoin) { $('groupJoinWho').textContent=`Group: ${groupJoin.groupName} (/${groupJoin.groupSlug}) · Requested by: ${groupJoin.adminName}`; return show('groupJoinRequest'); }
  const spyPending=ses.pendingSpy&&Date.now()-ses.pendingSpy.ts<600000?ses.pendingSpy:null;
  if(spyPending){$('spyWho').textContent='Group: '+spyPending.groupName+' · Requested by: '+spyPending.adminName;return show('spyRequest');}
  const live = ses.pending && Date.now() - ses.pending.ts < PENDING_MS ? ses.pending : null;
  if (live) {
    $('reqMsg').textContent = live.admin ? `${live.label} from ${live.groupName||'this group'} wants to connect:` : 'A device wants to connect:';
    $('who').textContent = live.label;
    $('adminWarn').hidden = !live.admin;
    return show(live.accepted ? 'share' : 'request');
  }
  if (ses.ready || ses.active) {
    $('shareMsg').textContent = ses.active ? 'A viewer is connected.' : 'Sharing is active.';
    $('shareWho').textContent = (ses.ready && ses.ready.title) || 'Shared tab';
    return show('sharing');
  }
  renderAdmins();
  renderSpyPermissions();
  return show('idle');
}

async function renderAdmins() {
  const { approvedGroups } = await chrome.storage.local.get('approvedGroups');
  const list = $('adminList');
  list.innerHTML = '';
  const ids = approvedGroups ? Object.keys(approvedGroups) : [];
  $('adminEmpty').hidden = ids.length > 0;
  $('managedBy').hidden = ids.length === 0;
  if (ids.length) $('managedByNames').textContent = ids.map((id) => approvedGroups[id].name).join(', ');
  for (const id of ids) {
    const group = approvedGroups[id];
    const row = document.createElement('div');
    row.className = 'row';
    row.style.justifyContent = 'space-between';
    const label = document.createElement('span');
    label.textContent = `${group.name}${group.slug ? ` (/${group.slug})` : ''}`;
    label.style.fontWeight = '600';
    const btn = document.createElement('button');
    btn.textContent = 'Revoke group access';
    btn.className = 'danger';
    btn.addEventListener('click', async () => {
      const result = await chrome.runtime.sendMessage({type:'revokeGroupAccess',groupId:id});
      if (!result?.ok) { $('err').textContent=result?.error||'Could not revoke group access.'; return; }
      $('err').textContent='Group access revoked.';
      renderAdmins();
    });
    row.append(label, btn);
    list.appendChild(row);
  }
}


async function renderSpyPermissions(){
 const {spyGroups}=await chrome.storage.local.get('spyGroups');const groups=spyGroups||{};
 const ids=Object.keys(groups),list=$('spyPermissionList');list.innerHTML='';$('spyPermissionEmpty').hidden=ids.length>0;
 for(const id of ids){
  const row=document.createElement('div');row.className='row';row.style.justifyContent='space-between';
  const label=document.createElement('span');label.textContent=groups[id].name||'Group';label.style.fontWeight='600';
  const btn=document.createElement('button');btn.textContent='Revoke Spy Connect';btn.className='danger';
  btn.addEventListener('click',async()=>{btn.disabled=true;const result=await chrome.runtime.sendMessage({type:'revokeSpyAccess',groupId:id});if(!result?.ok){$('err').textContent=result?.error||'Could not revoke Spy Connect.';btn.disabled=false;return;}$('err').textContent='Admin Spy Connect revoked for this group.';renderSpyPermissions();});
  row.append(label,btn);list.append(row);
 }
}

/* ---- idle ---- */
$('copy').addEventListener('click', async () => {
  try { await navigator.clipboard.writeText(current.link); $('copy').textContent = 'Copied ✓'; setTimeout(() => $('copy').textContent = 'Copy link', 1500); } catch {}
});
$('newcode').addEventListener('click', async () => {
  await chrome.storage.local.set({ code: Array.from(crypto.getRandomValues(new Uint8Array(10)), (x) => ALPHABET[x & 31]).join('') });
});
for (const id of ['notifyConnections','notifyGroups','autoOpenPopup']) {
  $(id).addEventListener('change', async()=>{
    // Write only the control the user changed. Reading and rewriting all three values
    // could race a second click and restore an older checked state.
    await chrome.storage.local.set({ [id]: $(id).checked });
  });
}

$('saveExtensionInstallUrl').addEventListener('click',async()=>{
  const value=$('extensionInstallUrl').value.trim();
  if(value){
    try{const u=new URL(value);if(!['http:','https:'].includes(u.protocol))throw new Error();}catch{$('extensionInstallUrlStatus').textContent='Enter a valid http:// or https:// URL.';return;}
  }
  await chrome.storage.local.set({extensionInstallUrl:value});
  $('extensionInstallUrlStatus').textContent=value?'Installation link saved.':'Installation link cleared.';
  $('err').textContent='';
});

/* ---- connection authentication settings ---- */
$('connectionMode').addEventListener('change', async () => {
  const mode=$('connectionMode').value;
  if(mode==='password'){
    $('passwordSettings').hidden=false;
    const prefs=await chrome.storage.local.get('pwCustom');
    if(!prefs.pwCustom){$('passwordStatus').textContent='Set and save a custom password before password mode can be enabled.';return;}
  }
  const result=await chrome.runtime.sendMessage({type:'setConnectionMode',mode});
  if(!result?.ok){$('err').textContent=result?.error||'Could not change connection method.';$('connectionMode').value='approval';$('passwordSettings').hidden=true;return;}
  $('err').textContent='';$('passwordSettings').hidden=mode!=='password';
  $('connectionModeNote').textContent=mode==='password'?'Visitors can connect any time with the saved password. Sharing starts automatically after authentication.':'New visitors must be approved before connecting.';
});
$('saveConnectionPassword').addEventListener('click',async()=>{
  const result=await chrome.runtime.sendMessage({type:'saveConnectionPassword',password:$('connectionPassword').value});
  if(!result?.ok){$('passwordStatus').textContent=result?.error||'Could not save password.';return;}
  $('connectionPassword').value='';$('passwordStatus').textContent='Connection password saved.';$('err').textContent='';
  if($('connectionMode').value==='password'){
    const modeResult=await chrome.runtime.sendMessage({type:'setConnectionMode',mode:'password'});
    if(!modeResult?.ok){$('passwordStatus').textContent=modeResult?.error||'Password saved, but password mode could not be enabled.';return;}
    $('connectionModeNote').textContent='Visitors can connect any time with the saved password. Sharing starts automatically after authentication.';
  }
});

/* ---- request / share ---- */
$('groupJoinAccept').addEventListener('click', async () => {
  $('groupJoinAccept').disabled=true;
  try { const result=await chrome.runtime.sendMessage({type:'approveGroupJoin'}); if(!result?.ok)throw new Error(result?.error||'Approval failed.'); $('err').textContent='Group request approved.'; render(); }
  catch(e) { $('err').textContent=e.message||String(e); render(); }
  finally { $('groupJoinAccept').disabled=false; }
});
$('groupJoinDecline').addEventListener('click', async () => { await chrome.runtime.sendMessage({type:'declineGroupJoin'}); render(); });
$('spyAccept').addEventListener('click',async()=>{ $('spyAccept').disabled=true;try{const [tab]=await chrome.tabs.query({active:true,lastFocusedWindow:true});if(!tab?.id)throw new Error('Select a normal website tab first.');const pageUrl=String(tab.url||tab.pendingUrl||'');if(!/^https?:\\/\\//i.test(pageUrl))throw new Error('Click once inside a regular website tab first. Chrome pages such as chrome://settings, the New Tab page, and the Chrome Web Store cannot be captured. Then reopen the extension and approve Spy Connect.');let [hostTab]=await chrome.tabs.query({url:chrome.runtime.getURL('spy-host.html')});if(!hostTab?.id)hostTab=await chrome.tabs.create({url:chrome.runtime.getURL('spy-host.html'),pinned:true,active:false});const streamId=await chrome.tabCapture.getMediaStreamId({targetTabId:tab.id,consumerTabId:hostTab.id});const result=await chrome.runtime.sendMessage({type:'approveSpyRequest',streamId,tabId:tab.id});if(!result?.ok)throw new Error(result?.error||'Could not approve Spy Connect.');$('err').textContent='View-only Spy Connect enabled. You can revoke it below at any time.';}catch(e){const message=e?.message||String(e);$('err').textContent=/activeTab|not been invoked|cannot capture/i.test(message)?'Click once inside a regular website tab first, then reopen the extension and approve Spy Connect. Chrome pages cannot be captured.':message;}$('spyAccept').disabled=false;render();renderSpyPermissions(); });
$('spyDecline').addEventListener('click',async()=>{const result=await chrome.runtime.sendMessage({type:'declineSpyRequest'});if(!result?.ok)$('err').textContent=result?.error||'Could not decline request.';render();});

$('accept').addEventListener('click', async () => {
  const { pending } = await chrome.storage.session.get('pending');
  if (!pending) return;
  if (pending.admin) {
    await chrome.runtime.sendMessage({ type: 'approveAdmin', vid: pending.vid, adminId: pending.adminId, adminName: pending.label });
    renderAdmins();
    return;
  }
  chrome.runtime.sendMessage({ type: 'accepted' });
  // Accepting shares the active tab straight away. Only if that fails (e.g. the active tab
  // is a chrome:// page) does the popup stay open on the retry screen with the reason.
  if (!(await start(false))) await chrome.storage.session.set({ pending: { ...pending, accepted: true } });
});
$('decline').addEventListener('click', () => chrome.runtime.sendMessage({ type: 'decline' }));
$('cancel').addEventListener('click', () => chrome.runtime.sendMessage({ type: 'decline' }));
$('stop').addEventListener('click', async () => {
  try { await chrome.runtime.sendMessage({ type: 'stop' }); } catch {}
  await chrome.storage.session.remove(['ready', 'active']);
});

// Only ever shares a browser tab (never the whole screen). Returns true if sharing started.
async function start(persistent) {
  $('err').textContent = '';
  try {
    let vid = null;
    if (!persistent) {
      const { pending } = await chrome.storage.session.get('pending');
      if (!pending) throw new Error('The request expired. Ask the viewer to connect again.');
      vid = pending.vid;
    }
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab) throw new Error('No active tab found.');
    if (!/^https?:|^file:/.test(tab.url || '')) {
      throw new Error('Switch to a normal web page first (chrome:// and extension pages cannot be shared or controlled), then try again.');
    }
    const job = { tabId: tab.id, vid, persistent: !!persistent, ts: Date.now() };
    await chrome.storage.session.set({ job });
    if (!persistent) await chrome.storage.session.remove('pending');
    await chrome.action.setBadgeText({ text: '' });
    // host.html starts sharing by itself the moment it loads, so keep it out of the way.
    await chrome.tabs.create({ url: chrome.runtime.getURL('host.html'), pinned: true, active: false });
    window.close();
    return true;
  } catch (e) {
    $('err').textContent = e.message || String(e);
    return false;
  }
}
$('tab').addEventListener('click', () => start(false));   // retry button, shown only if the automatic start failed

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && Object.keys(changes).every(k => ['notifyConnections','notifyGroups','autoOpenPopup','connectionMode','pwKey','pwSalt','pwCustom','spyGroups'].includes(k))) return;
  // Do not rebuild the popup when only preferences changed: this keeps focus and the
  // live checkbox state intact while the user is interacting with the settings.
  render(false);
});
render(true);
