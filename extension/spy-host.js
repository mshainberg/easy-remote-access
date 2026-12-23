'use strict';
const $=id=>document.getElementById(id);
const SUPABASE_URL='https://vamsegwlozudrqljuznu.supabase.co';
const SUPABASE_KEY='sb_publishable_qY58piLRj6JWRGRuTXT3qg_Z1FQg3aP';
const video=$('capturePreview');let peer=null,activeCall=null,activeGroup=null,tabId=null,stream=null;
async function rpc(name,args){const r=await fetch(SUPABASE_URL+'/rest/v1/rpc/'+name,{method:'POST',headers:{apikey:SUPABASE_KEY,'Content-Type':'application/json'},body:JSON.stringify(args)});const t=await r.text();if(!r.ok)throw new Error(t||name+' failed');return t?JSON.parse(t):null;}
async function credentials(){return chrome.storage.local.get(['code','deviceSecret','spyGroups']);}
function status(s){$('status').textContent=s;}
function normalUrl(u){return /^https?:\/\//i.test(u||'');}
let hostPageTabId=null,lastContentTabId=null,switchingTab=false;
async function captureTab(targetTabId,initialStreamId=null){
 const id=Number(targetTabId);if(!Number.isInteger(id))throw new Error('No approved browser tab was selected.');
 let streamId=initialStreamId;if(!streamId)streamId=await chrome.tabCapture.getMediaStreamId({targetTabId:id});
 const next=await navigator.mediaDevices.getUserMedia({audio:false,video:{mandatory:{chromeMediaSource:'tab',chromeMediaSourceId:streamId,maxWidth:1280,maxHeight:800,maxFrameRate:15}}});
 const nextTrack=next.getVideoTracks()[0];if(!nextTrack||nextTrack.readyState!=='live'){next.getTracks().forEach(t=>t.stop());throw new Error('Chrome did not provide a live video track. Click the website tab and approve Spy Connect again.');}nextTrack.contentHint='detail';
 if(activeCall?.peerConnection){const sender=activeCall.peerConnection.getSenders().find(s=>s.track?.kind==='video');if(sender)await sender.replaceTrack(nextTrack);}
 if(stream)stream.getTracks().forEach(t=>t.stop());stream=next;video.srcObject=next;video.hidden=false;await video.play().catch(()=>{});tabId=id;lastContentTabId=id;
}
async function startCapture(initialStreamId,initialTabId){
 hostPageTabId=(await chrome.tabs.getCurrent())?.id??null;
 if(!initialStreamId||!initialTabId)throw new Error('Click a regular website tab, then approve Spy Connect again from the extension popup. Chrome pages cannot be captured.');
 await captureTab(initialTabId,initialStreamId);
}
chrome.tabs.onActivated.addListener(async info=>{
 if(!stream||info.tabId===hostPageTabId)return;
 try{const t=await chrome.tabs.get(info.tabId);if(!/^https?:\/\//i.test(t.url||''))return;
 $('detail').textContent='Viewing the website tab selected when Spy Connect was approved. To share a different tab, stop this session and approve again with that tab selected.';
 }catch{}
});
chrome.tabs.onUpdated.addListener(async(id,change)=>{
 if(!activeCall||id!==tabId||!change.url)return;
 if(!/^https?:\/\//i.test(change.url||''))status('This page cannot be captured. Switch to a regular website tab.');
});
async function stopCapture(){
 const wasActive=!!activeCall||!!stream;
 if(activeCall){try{activeCall.close();}catch{}activeCall=null;}
 if(stream){for(const t of stream.getTracks())try{t.stop();}catch{}stream=null;}
 tabId=null;video.srcObject=null;video.hidden=true;$('livePill').hidden=true;$('stop').disabled=true;$('activeNotice').innerHTML='<strong>Spy Connect is enabled for this group.</strong>';$('active').hidden=false;activeGroup=null;status('Enabled · waiting for an authorized admin');if(wasActive)chrome.runtime.sendMessage({type:'spySessionEnded'}).catch(()=>{});
}
async function acceptCall(call){
 if(activeCall){$('peerStatus').textContent='A Spy Connect session is already active.';call.close();return;}
 const meta=call.metadata||{},ticket=String(meta.ticket||'');
 $('peerStatus').textContent='Incoming authorized request. Checking permission…';
 if(!/^[a-f0-9]{64}$/i.test(ticket)){$('peerStatus').textContent='Rejected: the one-time viewing ticket was missing or invalid.';call.close();return;}
 const st=await credentials();if(!st.code||!st.deviceSecret){$('peerStatus').textContent='Rejected: this extension device is missing its connection credentials.';call.close();return;}
 let valid;try{valid=await rpc('consume_group_spy_ticket',{p_connection_code:st.code,p_device_secret:st.deviceSecret,p_ticket:ticket});}catch(e){$('peerStatus').textContent='Permission check failed: '+(e.message||String(e));call.close();return;}
 if(valid!==true){$('peerStatus').textContent='Rejected: the one-time ticket is expired, revoked, or belongs to another device.';call.close();return;}
 try{
  activeCall=call;activeGroup=String(meta.groupId||'');
  const track=stream?.getVideoTracks?.()[0];
  if(!track||track.readyState!=='live')throw new Error('Tab capture returned no live video track.');
  call.answer(stream);
  $('active').hidden=false;$('livePill').hidden=false;$('stop').disabled=false;
  $('activeNotice').innerHTML='<strong>Admin Spy Connect is active — this screen is being viewed.</strong>';
  status('ACTIVE · view-only session');
  $('detail').textContent='An authorized group admin is viewing the active browser tab. This is a view-only session.';
  $('peerStatus').textContent='Video track active. Establishing secure media connection…';
  track.onended=()=>{$('peerStatus').textContent='The captured tab stopped sharing. Select a regular website tab to resume.';};
  chrome.runtime.sendMessage({type:'spySessionStarted',groupName:String(meta.groupName||'your group')}).catch(()=>{});
  call.on('stream',()=>{$('peerStatus').textContent='Secure PeerJS media connection established.';});
  call.on('close',()=>stopCapture());call.on('error',e=>{$('peerStatus').textContent='PeerJS call error: '+(e.message||'unknown error');stopCapture();});
 }catch(e){call.close();await stopCapture();$('detail').textContent=e.message||String(e);$('peerStatus').textContent='Spy Connect failed: '+(e.message||String(e));}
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
 peer.on('open',async id=>{ $('peerStatus').textContent='PeerJS listener online.';status(stream?'Capture ready · waiting for admin':'Enabled · waiting for an authorized admin');await publishPeer(id); });
 peer.on('call',call=>{ $('peerStatus').textContent='PeerJS call received.';acceptCall(call);});
 peer.on('disconnected',()=>{ $('peerStatus').textContent='Reconnecting to PeerJS…';try{peer.reconnect();}catch{}});
 peer.on('error',e=>{ $('peerStatus').textContent='PeerJS: '+(e.type||e.message||'connection error'); });
}
setInterval(()=>{if(peer?.open)publishPeer(peer.id).catch(()=>{});},3000);
async function refreshGroups(){
 const st=await credentials();const groups=st.spyGroups||{};
 if(activeGroup&&!groups[activeGroup])await stopCapture();
 if(!Object.keys(groups).length){await stopCapture();if(peer){peer.destroy();peer=null;}$('active').hidden=true;status('Spy Connect is not enabled on this device');$('detail').textContent='Approve a request in the extension popup to enable view-only Admin Spy Connect.';return;}
 if(!peer||peer.destroyed)await startPeer();else if(peer.open)await publishPeer(peer.id);
}
$('stop').onclick=()=>stopCapture();
$('back').onclick=async()=>{await stopCapture();if(lastContentTabId!=null)chrome.tabs.update(lastContentTabId,{active:true}).catch(()=>{});};
chrome.runtime.onMessage.addListener(m=>{if(m?.type==='spy-refresh')refreshGroups();if(m?.type==='stopSpySession')stopCapture();});
chrome.storage.onChanged.addListener((changes,area)=>{if(area==='local'&&changes.spyGroups)refreshGroups();});
window.addEventListener('beforeunload',()=>{if(activeCall||stream)chrome.runtime.sendMessage({type:'spySessionEnded'}).catch(()=>{});try{if(peer)peer.destroy();}catch{}});

(async()=>{
 const params=new URLSearchParams(location.search);
 if(params.get('streamId')&&params.get('tabId')){
  try{
   await startCapture(params.get('tabId'),params.get('streamId'));
   $('active').hidden=false;$('stop').disabled=false;
   $('activeNotice').innerHTML='<strong>Capture is ready. Waiting for the authorized admin to connect.</strong>';
   status('Capture ready · waiting for admin');
  }catch(e){$('peerStatus').textContent='Could not start tab capture: '+(e.message||String(e));$('detail').textContent=e.message||String(e);}
 }
 await refreshGroups();
 if(Object.keys((await credentials()).spyGroups||{}).length&&!activeCall)status(stream?'Capture ready · waiting for admin':'Enabled · waiting for an authorized admin');
})();
