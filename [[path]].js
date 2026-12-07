const JSON_HEADERS = { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" };
const encoder = new TextEncoder();
const json = (data, status=200) => new Response(JSON.stringify(data), {status, headers: JSON_HEADERS});
const clean = (s, max=48) => String(s || "").trim().replace(/[^a-zA-Z0-9_-]/g,"").slice(0,max);
const slugOk = s => /^[a-z0-9](?:[a-z0-9-]{1,28}[a-z0-9])?$/.test(s);
const userOk = s => /^[a-zA-Z0-9_]{3,24}$/.test(s);
const b64u = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
const unb64u = s => Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")+"=".repeat((4-s.length%4)%4)),c=>c.charCodeAt(0));
const random = n => b64u(crypto.getRandomValues(new Uint8Array(n)));
async function hashPassword(password, salt) {
  const base = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({name:"PBKDF2",hash:"SHA-256",salt:encoder.encode(salt),iterations:310000},base,256);
  return b64u(bits);
}
async function readBody(req) { try { return await req.json(); } catch { return {}; } }
async function getSession(req, env) {
  const token = (req.headers.get("authorization") || "").replace(/^Bearer\s+/i,"");
  if (!token || token.length > 100) return null;
  const raw = await env.ORG_KV.get("session:"+token);
  if (!raw) return null;
  const s = JSON.parse(raw);
  if (s.expires < Date.now()) { await env.ORG_KV.delete("session:"+token); return null; }
  return s;
}
async function requireOrg(req, env, role) {
  const s = await getSession(req,env);
  if (!s) return {error:json({error:"Sign in again."},401)};
  const raw = await env.ORG_KV.get("org:"+s.slug);
  if (!raw) return {error:json({error:"Organization not found."},404)};
  const org = JSON.parse(raw), member = org.members[s.username];
  if (!member || (role==="admin" && member.role!=="admin")) return {error:json({error:"You do not have permission for that action."},403)};
  return {s,org,member};
}
async function newSession(env, slug, username, role) {
  const token = random(32);
  await env.ORG_KV.put("session:"+token,JSON.stringify({slug,username,role,expires:Date.now()+7*86400000}),{expirationTtl:604800});
  return token;
}
export async function onRequest({request,env}) {
  if (!env.ORG_KV) return json({error:"Cloudflare KV binding ORG_KV is missing."},500);
  const path = new URL(request.url).pathname.replace(/^\/api\/?/,"").replace(/\/+$/,"");
  const method=request.method.toUpperCase();
  if (method==="GET" && path==="health") return json({ok:true,service:"easy-remote-access-organizations",kv:!!env.ORG_KV});
  if (method==="OPTIONS") return new Response(null,{status:204,headers:{"access-control-allow-origin":new URL(request.url).origin,"access-control-allow-methods":"GET,POST,DELETE,OPTIONS","access-control-allow-headers":"content-type,authorization"}});
  if (method==="POST" && path==="org/create") {
    const b=await readBody(request), slug=clean(b.slug,30).toLowerCase(), username=clean(b.username,24), password=String(b.password||"");
    if (!slugOk(slug) || !userOk(username) || password.length<10 || password.length>128) return json({error:"Choose an organization URL (3–30 letters/numbers/hyphens), username (3–24 characters), and password (10+ characters)."},400);
    if (await env.ORG_KV.get("org:"+slug)) return json({error:"That organization URL is already taken."},409);
    const salt=random(16), hash=await hashPassword(password,salt), org={slug,createdAt:Date.now(),members:{[username]:{username,role:"admin",salt,hash,joinedAt:Date.now()}},invites:{}};
    await env.ORG_KV.put("org:"+slug,JSON.stringify(org));
    const token=await newSession(env,slug,username,"admin");
    return json({token,organization:{slug,members:[{username,role:"admin"}]},role:"admin"});
  }
  if (method==="POST" && path==="org/login") {
    const b=await readBody(request),slug=clean(b.slug,30).toLowerCase(),username=clean(b.username,24),password=String(b.password||"");
    const raw=await env.ORG_KV.get("org:"+slug); if(!raw) return json({error:"Organization or login not found."},401);
    const org=JSON.parse(raw),m=org.members[username];
    if(!m || (await hashPassword(password,m.salt))!==m.hash) return json({error:"Organization or login not found."},401);
    const token=await newSession(env,slug,username,m.role);
    return json({token,organization:{slug,members:Object.values(org.members).map(x=>({username:x.username,role:x.role}))},role:m.role});
  }
  if (method==="POST" && path==="org/join") {
    const b=await readBody(request),slug=clean(b.slug,30).toLowerCase(),invite=clean(b.invite,48),username=clean(b.username,24),password=String(b.password||"");
    if(!slugOk(slug)||!userOk(username)||password.length<10) return json({error:"Enter a valid username and a password of at least 10 characters."},400);
    const raw=await env.ORG_KV.get("org:"+slug); if(!raw) return json({error:"Organization not found."},404);
    const org=JSON.parse(raw),inv=org.invites[invite];
    if(!inv || inv.expires<Date.now() || inv.used) return json({error:"That invitation is invalid or expired."},400);
    if(org.members[username]) return json({error:"That username is already taken in this organization."},409);
    const salt=random(16);org.members[username]={username,role:"member",salt,hash:await hashPassword(password,salt),joinedAt:Date.now(),acceptedInvite:true};
    inv.used=true;org.invites[invite]=inv;
    await env.ORG_KV.put("org:"+slug,JSON.stringify(org));
    const token=await newSession(env,slug,username,"member");
    return json({token,organization:{slug,members:Object.values(org.members).map(x=>({username:x.username,role:x.role}))},role:"member"});
  }
  if (path==="org/me" && method==="GET") {
    const a=await requireOrg(request,env);if(a.error)return a.error;
    return json({organization:{slug:a.org.slug,members:Object.values(a.org.members).map(x=>({username:x.username,role:x.role,joinedAt:x.joinedAt}))},username:a.s.username,role:a.member.role});
  }
  if (path==="org/invite" && method==="POST") {
    const a=await requireOrg(request,env,"admin");if(a.error)return a.error;
    const code=random(12);a.org.invites[code]={createdBy:a.s.username,createdAt:Date.now(),expires:Date.now()+7*86400000,used:false};
    await env.ORG_KV.put("org:"+a.s.slug,JSON.stringify(a.org));
    return json({invite:code,expiresInDays:7,joinUrl:`/${a.s.slug}?invite=${code}`});
  }
  if (path==="org/role" && method==="POST") {
    const a=await requireOrg(request,env,"admin");if(a.error)return a.error;
    const b=await readBody(request),username=clean(b.username,24),role=b.role;
    if(!a.org.members[username] || username===a.s.username || !["admin","member"].includes(role)) return json({error:"Invalid member or role change."},400);
    a.org.members[username].role=role;await env.ORG_KV.put("org:"+a.s.slug,JSON.stringify(a.org));return json({ok:true});
  }
  if (path==="org/remove" && method==="POST") {
    const a=await requireOrg(request,env,"admin");if(a.error)return a.error;
    const b=await readBody(request),username=clean(b.username,24);
    if(!a.org.members[username] || username===a.s.username) return json({error:"Cannot remove that member."},400);
    delete a.org.members[username];await env.ORG_KV.put("org:"+a.s.slug,JSON.stringify(a.org));
    const dr=await env.ORG_KV.get("devices:"+a.s.slug),devices=dr?JSON.parse(dr):{};
    for(const [id,d] of Object.entries(devices))if(d.username===username)delete devices[id];
    await env.ORG_KV.put("devices:"+a.s.slug,JSON.stringify(devices));return json({ok:true});
  }

  if (path==="org/devices" && method==="GET") {
    const a=await requireOrg(request,env);if(a.error)return a.error;
    const raw=await env.ORG_KV.get("devices:"+a.s.slug);
    const all=raw?JSON.parse(raw):{};
    return json({devices:Object.entries(all).map(([id,d])=>({id,username:d.username,label:d.label,code:d.code,addedAt:d.addedAt,allowAdminAccess:!!d.allowAdminAccess}))});
  }
  if (path==="org/devices" && method==="POST") {
    const a=await requireOrg(request,env);
    if(a.error)return a.error;
    const b=await readBody(request),label=String(b.label||"").trim().slice(0,40),code=String(b.code||"").toUpperCase().replace(/[^0-9A-HJKMNP-TV-Z]/g,"");
    if(!label || !/^[0-9A-HJKMNP-TV-Z]{10}$/.test(code)) return json({error:"Enter a device label and its 10-character extension code."},400);
    const raw=await env.ORG_KV.get("devices:"+a.s.slug),all=raw?JSON.parse(raw):{};
    const id=random(12);all[id]={username:a.s.username,label,code,addedAt:Date.now(),allowAdminAccess:b.allowAdminAccess===true};
    await env.ORG_KV.put("devices:"+a.s.slug,JSON.stringify(all));
    return json({ok:true,id});
  }
  if (path==="org/device-ticket" && method==="POST") {
    const a=await requireOrg(request,env,"admin");if(a.error)return a.error;
    const b=await readBody(request),deviceId=clean(b.deviceId,40),vid=clean(b.vid,16);
    if(!/^[A-Za-z0-9]{6,16}$/.test(vid)) return json({error:"Invalid connection request."},400);
    const raw=await env.ORG_KV.get("devices:"+a.s.slug),all=raw?JSON.parse(raw):{},d=all[deviceId];
    if(!d || !d.allowAdminAccess) return json({error:"This device has not enabled organization-admin unattended access."},403);
    const ticket=random(32);
    await env.ORG_KV.put("ticket:"+ticket,JSON.stringify({slug:a.s.slug,admin:a.s.username,deviceId,code:d.code,vid,expires:Date.now()+90000,used:false}),{expirationTtl:90});
    return json({ticket});
  }
  if (path==="org/device-ticket/verify" && method==="POST") {
    const b=await readBody(request),ticket=String(b.ticket||""),code=String(b.code||"").toUpperCase();
    if(!/^[A-Za-z0-9_-]{40,60}$/.test(ticket) || !/^[0-9A-HJKMNP-TV-Z]{10}$/.test(code)) return json({ok:false},403);
    const raw=await env.ORG_KV.get("ticket:"+ticket);if(!raw)return json({ok:false},403);
    const t=JSON.parse(raw);
    if(t.used || t.expires<Date.now() || t.code!==code)return json({ok:false},403);
    const orgRaw=await env.ORG_KV.get("org:"+t.slug),devRaw=await env.ORG_KV.get("devices:"+t.slug);
    if(!orgRaw || !devRaw)return json({ok:false},403);
    const org=JSON.parse(orgRaw),devices=JSON.parse(devRaw),member=org.members[t.admin],device=devices[t.deviceId];
    if(!member || member.role!=="admin" || !device || device.code!==code || !device.allowAdminAccess)return json({ok:false},403);
    t.used=true;await env.ORG_KV.put("ticket:"+ticket,JSON.stringify(t),{expirationTtl:30});
    return json({ok:true,vid:t.vid});
  }

  if (path.startsWith("org/devices/") && path.endsWith("/consent") && method==="POST") {
    const a=await requireOrg(request,env);if(a.error)return a.error;
    const parts=path.split("/");const id=parts[parts.length-2];
    const raw=await env.ORG_KV.get("devices:"+a.s.slug),all=raw?JSON.parse(raw):{},d=all[id];
    if(!d)return json({error:"Device not found."},404);
    if(d.username!==a.s.username)return json({error:"Only the device owner can change its unattended-access permission."},403);
    const b=await readBody(request);d.allowAdminAccess=b.allowAdminAccess===true;all[id]=d;
    await env.ORG_KV.put("devices:"+a.s.slug,JSON.stringify(all));return json({ok:true,allowAdminAccess:d.allowAdminAccess});
  }
  if (path.startsWith("org/devices/") && method==="DELETE") {
    const a=await requireOrg(request,env);if(a.error)return a.error;
    const id=path.split("/").pop(),raw=await env.ORG_KV.get("devices:"+a.s.slug),all=raw?JSON.parse(raw):{};
    const d=all[id];if(!d)return json({error:"Device not found."},404);
    if(d.username!==a.s.username && a.member.role!=="admin")return json({error:"Only the device owner or an organization admin can remove it."},403);
    delete all[id];await env.ORG_KV.put("devices:"+a.s.slug,JSON.stringify(all));return json({ok:true});
  }
  if (path==="org/logout" && method==="POST") {
    const token=(request.headers.get("authorization")||"").replace(/^Bearer\s+/i,"");if(token)await env.ORG_KV.delete("session:"+token);return json({ok:true});
  }
  return json({error:"Not found."},404);
}
