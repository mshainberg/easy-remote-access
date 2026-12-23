'use strict';
const $=id=>document.getElementById(id);
const SUPABASE_URL='https://vamsegwlozudrqljuznu.supabase.co';
const SUPABASE_KEY='sb_publishable_qY58piLRj6JWRGRuTXT3qg_Z1FQg3aP';
const canvas=$('frame'),ctx=canvas.getContext('2d',{alpha:false});
let peer=null,activeCall=null,activeGroup=null,tabId=null,attached=false,stream=null,track=null,bitmap=null,stopped=false;
async function rpc(name,args){const r=await fetch(SUPABASE_URL+'/rest/v1/rpc/'+name,{method:'POST',headers:{apikey:SUPABASE_KEY,'Content-Type':'application/json'},body:JSON.stringify(args)});const t=await r.text();if(!r.ok)throw new Error(t||name+' failed');return t?JSON.parse(t):null;}
async function credentials(){return chrome.storage.local.get(['code','deviceSecret','spyGroups']);}
function status(s){$('status').textContent=s;}
function normalUrl(u){return /^https?:\/\//i.test(u||'');}
let hostPageTabId=null,lastContentTabId=null,switchingTab=false;
async function chooseTab(){
 const tabs=await chrome.tabs.query({active:true,lastFocusedWindow:true});
 let t=tabs.find(x=>normalUrl(x.url)&&x.id!==hostPageTabId);
 if(!t&&lastContentTabId!=null)t=await chrome.tabs.get(lastContentTabId).catch(()=>null);
 if(!t||!normalUrl(t.url))throw new Error('Switch to the browser tab you want to share, then retry.');
 lastContentTabId=t.id;return t;
}
async function attachCaptureToTab(t){
 if(!t||!normalUrl(t.url)||t.id===hostPageTabId)return false;
 if(attached&&tabId===t.id)return true;
 if(attached&&tabId!=null){
  const oldId=tabId;
  try{await chrome.debugger.sendCommand({tabId:oldId},'Page.stopScreencast');}catch{}
  try{await chrome.debugger.detach({tabId:oldId});}catch{}
 }
 attached=false;tabId=t.id;
 await chrome.debugger.attach({tabId},'1.3');attached=true;
 await chrome.debugger.sendCommand({tabId},'Page.enable');
 await chrome.debugger.sendCommand({tabId},'Page.startScreencast',{format:'jpeg',quality:48,maxWidth:1280,maxHeight:800,everyNthFrame:1});
 lastContentTabId=tabId;canvas.hidden=false;return true;
}
async function startCapture(){
 hostPageTabId=(await chrome.tabs.getCurrent())?.id??null;
 const t=await chooseTab();
 await attachCaptureToTab(t);
 stream=canvas.captureStream(15);track=stream.getVideoTracks()[0];track.contentHint='detail';
}
chrome.debugger.onEvent.addListener(async(src,method,params)=>{
 if(!attached||src.tabId!==tabId||method!=='Page.screencastFrame')return;
 try{const bin=atob(params.data),bytes=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)bytes[i]=bin.charCodeAt(i);
 const bmp=await createImageBitmap(new Blob([bytes],{type:'image/jpeg'}));
 if(bmp.width>0&&bmp.height>0&&(canvas.width!==bmp.width||canvas.height!==bmp.height)){canvas.width=bmp.width;canvas.height=bmp.height;}
 ctx.drawImage(bmp,0,0);if(bitmap)bitmap.close();bitmap=bmp;
 }catch{}finally{try{await chrome.debugger.sendCommand({tabId},'Page.screencastFrameAck',{sessionId:params.sessionId});}catch{}}
});

// Follow the device owner's active browser tab during an approved viewing session.
// The pinned extension host page itself is never captured.
chrome.tabs.onActivated.addListener(async info=>{
 if(!activeCall||switchingTab)return;
 try{
  const t=await chrome.tabs.get(info.tabId);
  if(!normalUrl(t.url)||t.id===hostPageTabId)return;
  switchingTab=true;
  $('detail').textContent='Following the currently selected browser tab. View-only session.';
  await attachCaptureToTab(t);
 }catch(e){status('Could not switch shared tab: '+(e.message||String(e)));}finally{switchingTab=false;}
});
chrome.tabs.onUpdated.addListener(async(id,change,tab)=>{
 if(!activeCall||id!==tabId||!change.url)return;
 if(!normalUrl(change.url)){await stopCapture();}
});
async function stopCapture(){
 const wasActive=!!activeCall;
 if(activeCall){try{activeCall.close();}catch{}activeCall=null;}
 if(stream){for(const t of stream.getTracks())try{t.stop();}catch{}stream=null;}
 if(attached&&tabId!=null){try{await chrome.debugger.sendCommand({tabId},'Page.stopScreencast');}catch{}try{await chrome.debugger.detach({tabId});}catch{}}
 attached=false;tabId=null;track=null;if(bitmap){bitmap.close();bitmap=null;}canvas.hidden=true;$('active').hidden=true;activeGroup=null;status('Enabled · waiting for an authorized admin');if(wasActive)chrome.runtime.sendMessage({type:'spySessionEnded'}).catch(()=>{});
}
async function acceptCall(call){
 if(activeCall){call.close();return;}
 const meta=call.metadata||{},ticket=String(meta.ticket||'');
 if(!/^[a-f0-9]{64}$/i.test(ticket)){call.close();return;}
 const st=await credentials();if(!st.code||!st.deviceSecret){call.close();return;}
 const valid=await rpc('consume_group_spy_ticket',{p_connection_code:st.code,p_device_secret:st.deviceSecret,p_ticket:ticket}).catch(()=>false);
 if(valid!==true){call.close();return;}
 try{
  await startCapture();activeCall=call;activeGroup=String(meta.groupId||'');
  call.answer(stream);$('active').hidden=false;status('ACTIVE · view-only session');
  $('detail').textContent='An authorized group admin is viewing the active browser tab. This is a view-only session.';
  $('peerStatus').textContent='Secure PeerJS media connection established.';
  chrome.runtime.sendMessage({type:'spySessionStarted',groupName:String(meta.groupName||'your group')}).catch(()=>{});
  call.on('close',()=>stopCapture());call.on('error',()=>stopCapture());
 }catch(e){call.close();await stopCapture();$('detail').textContent=e.message||String(e);}
}
async function publishPeer(id){
 const st=await credentials();for(const groupId of Object.keys(st.spyGroups||{})){
  await rpc('set_device_group_spy_peer',{p_connection_code:st.code,p_device_secret:st.deviceSecret,p_group_id:groupId,p_peer_id:id}).catch(()=>{});
 }
}
async function startPeer(){
 if(peer){try{peer.destroy();}catch{}peer=null;}
 peer=new Peer(undefined,{secure:true,debug:1,config:{iceServers:[
 {urls:'stun:stun.cloudflare.com:3478'},
 {urls:'stun:stun.l.google.com:19302'},
 {urls:['turn:openrelay.metered.ca:80','turn:openrelay.metered.ca:443','turn:openrelay.metered.ca:443?transport=tcp'],username:'openrelayproject',credential:'openrelayproject'}
]}});
 peer.on('open',async id=>{ $('peerStatus').textContent='PeerJS listener online.';status('Enabled · waiting for an authorized admin');await publishPeer(id); });
 peer.on('call',call=>acceptCall(call));
 peer.on('disconnected',()=>{ $('peerStatus').textContent='Reconnecting to PeerJS…';try{peer.reconnect();}catch{}});
 peer.on('error',e=>{ $('peerStatus').textContent='PeerJS: '+(e.type||e.message||'connection error'); });
}
async function refreshGroups(){
 const st=await credentials();const groups=st.spyGroups||{};
 if(activeGroup&&!groups[activeGroup])await stopCapture();
 if(!Object.keys(groups).length){await stopCapture();if(peer){peer.destroy();peer=null;}status('Spy Connect is not enabled on this device');$('detail').textContent='Approve a request in the extension popup to enable view-only Admin Spy Connect.';return;}
 if(!peer||peer.destroyed)await startPeer();else if(peer.open)await publishPeer(peer.id);
}
$('stop').onclick=()=>stopCapture();
$('back').onclick=async()=>{await stopCapture();if(lastContentTabId!=null)chrome.tabs.update(lastContentTabId,{active:true}).catch(()=>{});};
chrome.runtime.onMessage.addListener(m=>{if(m?.type==='spy-refresh')refreshGroups();if(m?.type==='stopSpySession')stopCapture();});
chrome.storage.onChanged.addListener((changes,area)=>{if(area==='local'&&changes.spyGroups)refreshGroups();});
window.addEventListener('beforeunload',()=>{if(activeCall)chrome.runtime.sendMessage({type:'spySessionEnded'}).catch(()=>{});try{if(peer)peer.destroy();}catch{}if(attached&&tabId!=null)chrome.debugger.detach({tabId});});
chrome.debugger.onDetach.addListener(src=>{if(attached&&src.tabId===tabId){attached=false;if(activeCall){try{activeCall.close();}catch{}activeCall=null;}stopCapture();}});
(async()=>{await refreshGroups();if(Object.keys((await credentials()).spyGroups||{}).length)status('Enabled · waiting for an authorized admin');})();
