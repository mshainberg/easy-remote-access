'use strict';
(async function(){
  if(location.origin!=='https://easy-remote-access.pages.dev')return;
  try{
    const {extensionInstallUrl=''}=await chrome.storage.local.get('extensionInstallUrl');
    window.postMessage({
      source:'ERA_EXTENSION_BRIDGE',
      type:'INSTALL_INFO',
      installUrl:extensionInstallUrl
    },location.origin);
  }catch{}
})();
