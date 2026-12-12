'use strict';
(async function(){
  const site='https://easy-remote-access.pages.dev';
  let lastPath='', lastSentAt=0;
  async function detect(){
    if(location.origin!==site)return;
    const parts=location.pathname.split('/').filter(Boolean);
    let slug='';
    if(parts.length===1){try{slug=decodeURIComponent(parts[0]);}catch{slug=parts[0];}}
    else if(parts.length>1)return;
    if(slug&&(/^[0-9A-HJKMNP-TV-Z]{10}$/i.test(slug)||/^(index|index\.html|api)$/i.test(slug)))return;
    const stamp=location.pathname;
    if(stamp!==lastPath){lastPath=stamp;lastSentAt=0;}
    if(Date.now()-lastSentAt<5000)return;
    try{
      const {code,deviceSecret}=await chrome.storage.local.get(['code','deviceSecret']);
      if(!code||!deviceSecret)return;
      window.postMessage({source:'ERA_EXTENSION_BRIDGE',type:'DEVICE_INFO',code,deviceSecret},location.origin);
      chrome.runtime.sendMessage({type:'groupPageDetected',slug:slug||'home'}).catch(()=>{});
      lastSentAt=Date.now();
    }catch{}
  }
  detect();addEventListener('popstate',detect);addEventListener('hashchange',detect);
  const originalPush=history.pushState;history.pushState=function(){const r=originalPush.apply(this,arguments);setTimeout(detect,0);return r;};
  setInterval(detect,1500);
})();
