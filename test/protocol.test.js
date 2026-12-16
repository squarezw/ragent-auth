import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createServer} from 'node:http';
import {generateKeyPairSync,randomBytes,createHash} from 'node:crypto';
import {createIdentityServer} from '../src/provider.js';
import {postgresAdapter} from '../src/postgres-adapter.js';
import {readConfig} from '../src/config.js';
import {jwtVerify,importJWK} from 'jose';
class MemoryAdapter {
  static records=new Map();
  constructor(name){this.name=name;}
  async upsert(id,payload,ttl){MemoryAdapter.records.set(this.name+id,{payload:structuredClone(payload),exp:Date.now()+ttl*1000,ttl});}
  async find(id){const r=MemoryAdapter.records.get(this.name+id);return r&&r.exp>Date.now()?structuredClone(r.payload):undefined;}
  async findMcpGrants(subject,resource,binding){
    return [...MemoryAdapter.records].filter(([k,r])=>k.startsWith('Grant') && r.exp>Date.now() && r.payload.accountId===subject && r.payload.resources?.[resource] && r.payload.resources[binding]).map(([k,r])=>({id:k.slice(5),payload:r.payload}));
  }
  async findByUid(uid){for(const [k,v] of MemoryAdapter.records)if(k.startsWith(this.name)&&v.payload.uid===uid&&v.exp>Date.now())return structuredClone(v.payload);}
  async consume(id){const r=MemoryAdapter.records.get(this.name+id);if(!r||r.payload.consumed)throw Error('consumed');r.payload.consumed=Math.floor(Date.now()/1000);}
  async destroy(id){MemoryAdapter.records.delete(this.name+id);}
  async revokeByGrantId(id){for(const [k,v] of MemoryAdapter.records)if(k.startsWith(this.name)&&v.payload.grantId===id)MemoryAdapter.records.delete(k);}
}
const listen=server=>new Promise(resolve=>server.listen(0,'127.0.0.1',()=>resolve(`http://127.0.0.1:${server.address().port}`)));
const close=server=>new Promise(resolve=>server.close(resolve));
const sub='e5d30bde-df31-42c1-8cee-bbde94160fab';
function jarFetch(onCookie=()=>{}){const cookies=new Map();return async(url,options={})=>{const r=await fetch(url,{...options,redirect:'manual',headers:{...options.headers,cookie:[...cookies].map(([k,v])=>`${k}=${v}`).join('; ')}});for(const s of r.headers.getSetCookie()){onCookie(s);const [pair]=s.split(';');const i=pair.indexOf('=');cookies.set(pair.slice(0,i),pair.slice(i+1));}return r;};}
test('configuration defaults closed and enforces exact confidential code clients',()=>{
 assert.equal(readConfig({}),null);
 assert.throws(()=>readConfig({IDENTITY_ENABLED:'true'}));
});
for (const testTtl of [undefined, 1]) test(`real OIDC protocol; ${testTtl ? 'short test override' : 'default ten-minute tokens'}`,async(t)=>{
 MemoryAdapter.records.clear();
 let disabled=false,passwordLogins=0,phoneLogins=0;
 const switchedSub='bcdf17a0-c93e-4ff7-9797-a0fedb0c6183';
 let selectedSub=sub;
 const serviceToken='bridge-service-token-for-fixtures-only-123456';
 const backend=createServer(async(req,res)=>{
  assert.equal(req.headers.authorization,`Bearer ${serviceToken}`);
  res.setHeader('content-type','application/json');
  let raw='';for await(const chunk of req)raw+=chunk;
  const body=raw?JSON.parse(raw):{};
  if(req.url.endsWith('/methods')) return res.end(JSON.stringify({methods:{emailRegistration:true,emailLogin:true,phoneRegistration:true,phoneLogin:true}}));
  if(req.url.endsWith('/email-code')){
    assert.deepEqual(body,{email:'alice@example.test'});
    return res.end(JSON.stringify({sent:true}));
  }
  if(req.url.endsWith('/workspaces')) return res.end(JSON.stringify({workspaces:[{id:7,name:'Example'}]}));
  if(disabled){res.writeHead(403);return res.end('{}');}
  if(req.url.endsWith('authenticate-password')){passwordLogins++;if(!['alice','square'].includes(body.username)||body.password!=='valid-password'){res.writeHead(401);return res.end('{}');}selectedSub=body.username==='square'?switchedSub:sub;}
  else if(req.url.endsWith('/authenticate-email') || req.url.endsWith('/register-email')){
    assert.equal(body.email,'alice@example.test');
    assert.equal(body.password,'valid-password');
    if(req.url.endsWith('/register-email')) assert.equal(body.code,'901234');
    else assert.equal(body.code,undefined);
  }
  else if(req.url.endsWith('authenticate-phone')){phoneLogins++;if(body.access_token!=='verified-phone'){res.writeHead(401);return res.end('{}');}}
  else if(req.url.endsWith('register-phone')){if(body.username!=='new_user'||body.password!=='123456'||body.access_token!=='verified-phone'){res.writeHead(400);return res.end('{}');}}
  else if(![sub,switchedSub].some(id=>req.url===`/api/v1/identity/accounts/${id}`)){res.writeHead(404);return res.end('{}');}
  const responseSub=req.url.includes('/accounts/')?req.url.split('/').pop():selectedSub;
  res.end(JSON.stringify({sub:responseSub,ragent_user_id:42,cloudbase_uid:'trusted-cloud',cloudbase_env:'test-env',username:'alice',phone:'+8613800000000',email:null,tenant_status:'pending'}));
 });
 const bridge=await listen(backend);t.after(()=>close(backend));
 const {privateKey,publicKey}=generateKeyPairSync('rsa',{modulusLength:2048});
 const key={...privateKey.export({format:'jwk'}),kid:'fixture-key',alg:'RS256',use:'sig'};
 const reserve=createServer();const issuer=await listen(reserve);await close(reserve);
 const clients=['review','convert'].map(id=>({client_id:id,client_secret:`${id}-fixture-secret-012345678901234567890`,redirect_uris:[`https://${id}.example/callback`],grant_types:['authorization_code'],response_types:['code'],token_endpoint_auth_method:'client_secret_basic'}));
 const resource = 'http://127.0.0.1:8010/mcp';
 clients.push({client_id:'external',redirect_uris:['https://review.example/mcp'],grant_types:['authorization_code','refresh_token'],response_types:['code'],token_endpoint_auth_method:'none'});
 const storage=process.env.IDENTITY_TEST_DATABASE_URL?await postgresAdapter(process.env.IDENTITY_TEST_DATABASE_URL):null;
 if(storage)t.after(()=>storage.close());
 const newServer=()=>createIdentityServer({mcpClientIds:['external'],mcpResource:resource,issuer,bridge,serviceToken,cookieKeys:['cookie-key-fixture-independent-01234567890123456789'],jwks:{keys:[key]},clients,production:false},{Adapter:storage?.Adapter || MemoryAdapter,testTtl});
 let {server}=newServer();
 // The restart test replaces the listener at the same address.
 server.maxRequestsPerSocket=1;
 // Each issuer instance owns its connections, including across same-port restarts.
 const listenIssuer = server => {
  server.maxRequestsPerSocket = 1;
  return new Promise(resolve=>server.listen(new URL(issuer).port,'127.0.0.1',resolve));
 };
 await listenIssuer(server);t.after(()=>close(server));
 const sessionCookies=[];
 const browser=jarFetch(cookie=>sessionCookies.push(cookie));
 const verifier=randomBytes(32).toString('base64url');const challenge=createHash('sha256').update(verifier).digest('base64url');
 function authUrl(client='review',extra={}){return issuer+'/auth?'+new URLSearchParams({client_id:client,redirect_uri:`https://${client}.example/callback`,response_type:'code',scope:'openid profile phone',state:'fixture-state',nonce:'fixture-nonce',code_challenge:challenge,code_challenge_method:'S256',...extra});}
 async function authorize(browser,client='review',credentials={username:'alice',password:'valid-password'},extra={}){
  let url=authUrl(client,extra);let logins=0;
  for(let i=0;i<12;i++){
   const r=await browser(url);
   const location=r.headers.get('location');
   if(location){if(location.startsWith('https://')){const u=new URL(location);assert.equal(u.searchParams.get('state'),'fixture-state');assert.ok(u.searchParams.get('code'),location);return {code:u.searchParams.get('code'),logins};}url=new URL(location,issuer).href;continue;}
   const html=await r.text();assert.equal(r.status,200,url+' '+html);
   if (html.includes('<title>Submitting Callback</title>')) {
    const script=/<script>([\s\S]*?)<\/script>/.exec(html)?.[1];
    assert.ok(script);
    const digest=createHash('sha256').update(script).digest('base64');
    const csp=r.headers.get('content-security-policy');
    assert.ok(csp?.includes("'sha256-"+digest+"'"),'account switch auto-submit must be allowed by an exact CSP hash');
    assert.ok(!csp.includes("'unsafe-inline'"));
    assert.match(csp,/default-src 'none'/);
    assert.match(csp,/form-action 'self'/);
    const formSources=csp.split(';').find(value=>value.trim().startsWith('form-action')).trim().split(/\s+/).slice(1);
    assert.deepEqual(new Set(formSources),new Set(["'self'",'https://review.example','https://convert.example']));
    assert.ok(!formSources.includes('*'));
    assert.ok(!formSources.includes('https://evil.example'));
    const action=/<form method="post" action="([^"]+)"/.exec(html)[1];
    const fields=[...html.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)"/g)].map(m=>[m[1],m[2]]);
    const logout=await browser(new URL(action,issuer),{method:'POST',headers:{origin:issuer,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams(fields)});
    assert.equal(logout.status,303,await logout.clone().text());
    url=new URL(logout.headers.get('location'),issuer).href;continue;
   }
   const csrf=/name="csrf" value="([^"]+)"/.exec(html)?.[1];assert.ok(csrf,html);
   const post=await browser(url,{method:'POST',headers:{origin:issuer,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({csrf,...credentials})});
   assert.equal(post.status,303,await post.clone().text());logins++;url=new URL(post.headers.get('location'),issuer).href;
  }throw Error('too many redirects');
 }
 async function token(code,client='review',codeVerifier=verifier){return fetch(issuer+'/token',{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded',authorization:'Basic '+Buffer.from(`${client}:${clients.find(c=>c.client_id===client).client_secret}`).toString('base64')},body:new URLSearchParams({grant_type:'authorization_code',code,redirect_uri:`https://${client}.example/callback`,code_verifier:codeVerifier})});}
 const discovery=await fetch(issuer+'/.well-known/openid-configuration').then(r=>r.json());
 assert.deepEqual(discovery.response_types_supported,['code']);assert.equal(discovery.registration_endpoint,issuer+'/reg');assert.deepEqual(discovery.code_challenge_methods_supported,['S256']);
 const first=await authorize(browser);assert.equal(first.logins,1);assert.equal(passwordLogins,1);
 if (!testTtl) {
  const redirect='https://review.example/mcp';
  let url=authUrl('external',{scope:'openid offline_access mcp:employees',resource,redirect_uri:redirect});
  async function advance() {
   for(let i=0;i<8;i++) {
    const r=await browser(url), location=r.headers.get('location');
    if (!location) {assert.equal(r.status,200);return r.text();}
    url=new URL(location,issuer).href;
    if(url.startsWith(redirect)) return '';
   }
   assert.fail('MCP redirect loop');
  }
  const discover=await fetch(issuer+'/.well-known/oauth-authorization-server').then(r=>r.json());
  assert.equal(discover.issuer,issuer);
  const deniedUrl=url;
  const badResource=await browser(authUrl('external',{scope:'openid mcp:employees',resource:'https://unregistered.example/mcp',redirect_uri:redirect}));
  assert.ok(badResource.status===400 || new URL(badResource.headers.get('location'),issuer).searchParams.has('error'));
  const html=await advance();assert.match(html,/同意授权/);assert.match(html,/允许离线访问/);
  const csrf=/name="csrf" value="([^"]+)"/.exec(html)[1];
  assert.equal((await browser(url)).headers.get('referrer-policy'),'strict-origin');
  const decide=workspace=>browser(url,{method:'POST',headers:{origin:issuer,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({csrf,decision:'allow',workspace})});
  assert.equal((await decide('123')).status,403);
  const approved=await decide('7');assert.equal(approved.status,303,await approved.clone().text());
  url=new URL(approved.headers.get('location'),issuer).href;
  await advance();const code=new URL(url).searchParams.get('code');assert.ok(code,url);
  const exchange=await fetch(issuer+'/token',{method:'POST',body:new URLSearchParams({client_id:'external',grant_type:'authorization_code',code,code_verifier:verifier,redirect_uri:redirect,resource})});
  const credentials=await exchange.json();assert.equal(exchange.status,200,JSON.stringify(credentials));
  assert.ok(credentials.refresh_token);
  const refresh=(refresh_token,extra={})=>fetch(issuer+'/token',{method:'POST',body:new URLSearchParams({client_id:'external',grant_type:'refresh_token',refresh_token,resource,...extra})});
  const alien=await refresh(credentials.refresh_token,{client_id:'review'});
  assert.equal((await alien.json()).error,'invalid_client');
  const rotatedResponse=await refresh(credentials.refresh_token);
  const rotated=await rotatedResponse.json();assert.equal(rotatedResponse.status,200,JSON.stringify(rotated));
  assert.ok(rotated.refresh_token);assert.notEqual(rotated.refresh_token,credentials.refresh_token);
  const check=async(value,auth=serviceToken)=>fetch(issuer+'/mcp/introspect',{method:'POST',headers:{Authorization:'Bearer '+auth,'Content-Type':'application/json'},body:JSON.stringify({token:value})});
  assert.equal((await check(credentials.access_token,'bad')).status,401);
  const info=await (await check(credentials.access_token)).json();assert.equal(info.active,true,JSON.stringify(info));
  const manage=(subject,id='',auth=serviceToken)=>fetch(issuer+'/mcp/connections'+(id?'/'+id:'')+'?subject='+subject,{method:id?'DELETE':'GET',headers:{Authorization:'Bearer '+auth}});
  assert.equal((await manage(sub,'','bad')).status,401);
  assert.equal((await manage('broken')).status,400);
  assert.deepEqual(await (await manage(switchedSub)).json(),{connections:[]});
  assert.equal((await manage(switchedSub,info.grant_id)).status,404);
  const list=await (await manage(sub)).json();
  assert.equal(list.connections.length,1,JSON.stringify(list));
  const entry=list.connections[0];
  assert.equal(entry.id,info.grant_id);assert.equal(entry.workspace_id,7);assert.equal(entry.client_id,'external');
  assert.deepEqual(entry.scopes,['mcp:employees','offline_access']);
  assert.ok(Date.parse(entry.expires_at)>Date.parse(entry.created_at));
  const rotatedInfo=await (await check(rotated.access_token)).json();
  assert.equal(rotatedInfo.grant_id,info.grant_id);assert.equal(rotatedInfo.workspace_id,7);
  assert.equal(info.workspace_id,7);assert.equal(info.ragent_user_id,42);assert.equal(info.aud,resource);assert.equal(info.scope,'mcp:employees');
  assert.deepEqual(await (await check(credentials.id_token)).json(),{active:false});
  url=deniedUrl;
  const declineHtml=await advance();
  const declineCsrf=/name="csrf" value="([^"]+)"/.exec(declineHtml)[1];
  const declined=await browser(url,{method:'POST',headers:{origin:issuer,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({csrf:declineCsrf,decision:'deny'})});
  url=new URL(declined.headers.get('location'),issuer).href;
  await advance();
  assert.equal(new URL(url).searchParams.get('error'),'access_denied');
  // A separately approved offline session can disconnect via the public revocation endpoint.
  url=deniedUrl;
  const secondHtml=await advance();
  const secondCsrf=/name="csrf" value="([^"]+)"/.exec(secondHtml)[1];
  const secondApproval=await browser(url,{method:'POST',headers:{origin:issuer,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({csrf:secondCsrf,decision:'allow',workspace:'7'})});
  url=new URL(secondApproval.headers.get('location'),issuer).href;
  await advance();
  const secondCode=new URL(url).searchParams.get('code');
  const second=await (await fetch(issuer+'/token',{method:'POST',body:new URLSearchParams({client_id:'external',grant_type:'authorization_code',code:secondCode,code_verifier:verifier,redirect_uri:redirect,resource})})).json();
  assert.ok(second.refresh_token);
  const revoked=await fetch(discover.revocation_endpoint,{method:'POST',body:new URLSearchParams({client_id:'external',token:second.refresh_token,token_type_hint:'refresh_token'})});
  assert.equal(revoked.status,200);
  assert.deepEqual(await (await check(second.access_token)).json(),{active:false});
  assert.equal((await (await refresh(second.refresh_token)).json()).error,'invalid_grant');
  url=deniedUrl;
  const thirdHtml=await advance();
  const thirdCsrf=/name="csrf" value="([^"]+)"/.exec(thirdHtml)[1];
  const thirdApproval=await browser(url,{method:'POST',headers:{origin:issuer,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({csrf:thirdCsrf,decision:'allow',workspace:'7'})});
  url=new URL(thirdApproval.headers.get('location'),issuer).href;await advance();
  const third=await (await fetch(issuer+'/token',{method:'POST',body:new URLSearchParams({client_id:'external',grant_type:'authorization_code',code:new URL(url).searchParams.get('code'),code_verifier:verifier,redirect_uri:redirect,resource})})).json();
  const thirdInfo=await (await check(third.access_token)).json();
  assert.equal((await manage(sub,thirdInfo.grant_id)).status,204);
  assert.deepEqual(await (await check(third.access_token)).json(),{active:false});
  assert.equal((await (await refresh(third.refresh_token)).json()).error,'invalid_grant');
  assert.equal((await (await manage(sub)).json()).connections.length,1);
  const replay=await refresh(credentials.refresh_token);
  assert.equal((await replay.json()).error,'invalid_grant');
  assert.equal((await (await refresh(rotated.refresh_token)).json()).error,'invalid_grant');
  assert.deepEqual(await (await check(rotated.access_token)).json(),{active:false});
  assert.deepEqual(await (await check(credentials.access_token)).json(),{active:false});
  for (const cloud of [false,true]) {
  const redirect=cloud ? 'https://tenant.workbuddy.cn/mcp/oauth/callback' : 'http://127.0.0.1:41239/mcp/oauth/callback';
  const proposed={redirect_uris:[redirect],client_name:cloud?'WorkBuddy Connector':'WorkBuddy (ragent)',token_endpoint_auth_method:cloud?'client_secret_post':'none',grant_types:['authorization_code','refresh_token'],response_types:['code'],application_type:'native'};
  const registrationResponse=await fetch(discover.registration_endpoint,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(proposed)});
  const registered=await registrationResponse.json();assert.equal(registrationResponse.status,201,JSON.stringify(registered));
  assert.match(registered.client_id,/^mcp-[A-Za-z0-9_-]{32}$/);assert.deepEqual(registered.redirect_uris,[redirect]);assert.equal(registered.token_endpoint_auth_method,proposed.token_endpoint_auth_method);
  const badRedirect=await fetch(discover.registration_endpoint,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({...proposed,redirect_uris:['https://untrusted.example/callback']})});
  assert.equal(badRedirect.status,400);
  assert.equal((await badRedirect.json()).error,'invalid_redirect_uri');
  const badAuth=await fetch(discover.registration_endpoint,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({...proposed,token_endpoint_auth_method:'private_key_jwt'})});
  assert.equal(badAuth.status,400);
  let dcrUrl=authUrl(registered.client_id,{scope:'openid offline_access mcp:employees',resource,redirect_uri:redirect});
  let dcrHtml='';
  for(let i=0;i<8;i++){
   const r=await browser(dcrUrl),loc=r.headers.get('location');
   if(!loc){assert.equal(r.status,200);dcrHtml=await r.text();break;}
   dcrUrl=new URL(loc,issuer).href;
   if(dcrUrl.startsWith(redirect))break;
  }
  assert.match(dcrHtml,/同意授权/);
  const consentPage=await browser(dcrUrl);
  assert.ok(consentPage.headers.get('content-security-policy').includes(new URL(redirect).origin));
  const pageHtml=await consentPage.text();
  const scriptNonce=/<script nonce="([^"]+)">/.exec(pageHtml)[1];
  assert.ok(consentPage.headers.get('content-security-policy').includes("script-src 'nonce-"+scriptNonce+"'"));
  assert.match(pageHtml,/请返回发起连接的客户端查看结果/);
  const approvedDcr=await browser(dcrUrl,{method:'POST',headers:{origin:issuer,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({decision:'allow',workspace:'7',csrf:/name="csrf" value="([^"]+)"/.exec(dcrHtml)[1]})});
  const resume=await browser(new URL(approvedDcr.headers.get('location'),issuer));
  const stale=await browser(dcrUrl,{headers:{accept:'text/html'}});
  assert.equal(stale.status,410);
  assert.match(await stale.text(),/链接已使用或已过期/);
  const callback=new URL(resume.headers.get('location'));
  assert.equal(callback.origin+callback.pathname,redirect);
  const exchanged=await fetch(issuer+'/token',{method:'POST',body:new URLSearchParams({client_id:registered.client_id,...(cloud?{client_secret:registered.client_secret}:{}),grant_type:'authorization_code',code:callback.searchParams.get('code'),code_verifier:verifier,redirect_uri:redirect,resource})});
  assert.equal(exchanged.status,200);
  const dcrTokens=await exchanged.json();
  assert.equal((await (await check(dcrTokens.access_token)).json()).workspace_id,7);
  if (!testTtl) {
   await close(server);
   ({server}=newServer());
   await listenIssuer(server);
   const persisted=await (await check(dcrTokens.access_token)).json();
   assert.equal(persisted.active,true);
   const continued=await fetch(issuer+'/token',{method:'POST',body:new URLSearchParams({client_id:registered.client_id,...(cloud?{client_secret:registered.client_secret}:{}),grant_type:'refresh_token',refresh_token:dcrTokens.refresh_token,resource})});
   assert.equal(continued.status,200);
   const renewed=await (await check((await continued.json()).access_token)).json();
   assert.equal(renewed.grant_id,persisted.grant_id);
   assert.equal(renewed.workspace_id,7);
  }
  const repeat=await fetch(discover.registration_endpoint,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(proposed)});
  assert.equal(repeat.status,201);
  assert.notEqual((await repeat.json()).client_id,registered.client_id);
  }
 }
 const tr=await token(first.code);const tokens=await tr.json();assert.equal(tr.status,200,JSON.stringify(tokens));
 const verified=await jwtVerify(tokens.id_token,await importJWK(publicKey.export({format:'jwk'}),'RS256'),{issuer,audience:'review'});assert.equal(verified.payload.sub,sub);assert.equal(verified.payload.nonce,'fixture-nonce');
 assert.equal(tokens.expires_in,testTtl || 600);
 assert.equal(verified.payload.exp-verified.payload.iat,600,'ID token lifetime stays ten minutes with or without access-token test override');
 if (!storage) {
  const session=[...MemoryAdapter.records].find(([key,value])=>key.startsWith('Session')&&value.payload.accountId===sub);
  const grant=[...MemoryAdapter.records].find(([key,value])=>key.startsWith('Grant')&&value.payload.clientId==='review');
  assert.ok(session);assert.ok(grant);
  assert.equal(session[1].ttl,604800,'server session is persisted for seven days');
  assert.equal(grant[1].ttl,604800,'server grant is persisted for seven days');
  assert.equal(session[1].payload.transient,undefined,'central login survives browser restarts');
 }
 const longCookies=sessionCookies.filter(cookie=>/^_session(?:\.sig)?=/.test(cookie)&&!cookie.includes('expires=Thu, 01 Jan 1970'));
 assert.ok(longCookies.length>=2,'session and signature cookies are issued');
 for (const cookie of longCookies) {
  const expiry=/expires=([^;]+)/i.exec(cookie)?.[1];assert.ok(expiry,'persistent cookie has explicit expiry');
  const remaining=Date.parse(expiry)-Date.now();
  assert.ok(remaining>604790000&&remaining<=604800000,'actual cookie expires in seven days: '+cookie);
  assert.match(cookie,/httponly/i);assert.match(cookie,/samesite=lax/i);
 }
 const realNow=Date.now;
 try {
  Date.now=()=>realNow()+8*3600*1000;
  const afterHour=await browser(authUrl('review',{prompt:'none'}));
  assert.ok(afterHour.headers.get('location')?.includes('code='),'central SSO remains usable after eight hours overnight');
  const renewedResponse=await token(new URL(afterHour.headers.get('location')).searchParams.get('code'));
  assert.equal(renewedResponse.status,200);
  const renewed=await renewedResponse.json();assert.equal(renewed.expires_in,testTtl || 600);
  const renewedId=await jwtVerify(renewed.id_token,await importJWK(publicKey.export({format:'jwk'}),'RS256'),{issuer,audience:'review'});
  assert.equal(renewedId.payload.sub,sub);assert.equal(renewedId.payload.exp-renewedId.payload.iat,600);
 } finally { Date.now=realNow; }

 const info=await fetch(issuer+'/me',{headers:{authorization:`Bearer ${tokens.access_token}`}});assert.equal(info.status,200);const infoClaims=await info.json();assert.equal(infoClaims.sub,sub);assert.equal(infoClaims.ragent_user_id,42);assert.equal(infoClaims.cloudbase_uid,'trusted-cloud');
 const silent=await browser(authUrl('review',{prompt:'none'}));assert.ok(silent.headers.get('location')?.includes('code='),'prompt none reuses existing authenticated grant: '+silent.status+' '+silent.headers.get('location'));
 const noSilent=await jarFetch()(authUrl('review',{prompt:'none'}));assert.ok(noSilent.headers.get('location')?.includes('error=login_required'),'prompt none requires existing center session');
 // Token expiry must not end central SSO; a separately expired grant must be re-established for the same first-party account.
 await new Promise(resolve=>setTimeout(resolve,1150));
 const afterExpiry=await browser(authUrl('review',{prompt:'none'}));
 assert.ok(afterExpiry.headers.get('location')?.includes('code='),'central SSO survives access-token expiry');
 const staleGrant=[...MemoryAdapter.records].find(([key,value])=>key.startsWith('Grant')&&value.payload.clientId==='review');
 if (!storage) {
  assert.ok(staleGrant);staleGrant[1].exp=Date.now()-1;
  const afterGrantExpiry=await browser(authUrl('review',{prompt:'none'}));
  assert.ok(afterGrantExpiry.headers.get('location')?.includes('code='),'first-party silent renewal replaces an expired grant while central session remains valid: '+afterGrantExpiry.headers.get('location'));
  const renewedResponse=await token(new URL(afterGrantExpiry.headers.get('location')).searchParams.get('code'));
  assert.equal(renewedResponse.status,200);
  const renewed=await renewedResponse.json();
  const renewedId=await jwtVerify(renewed.id_token,await importJWK(publicKey.export({format:'jwk'}),'RS256'),{issuer,audience:'review'});
  assert.equal(renewedId.payload.sub,sub);
  assert.equal(renewed.scope,'openid profile phone');
  const currentGrant=[...MemoryAdapter.records].find(([key,value])=>key.startsWith('Grant')&&value.payload.clientId==='review'&&value.exp>Date.now());
  assert.ok(currentGrant);assert.equal(currentGrant[1].payload.accountId,sub);
  assert.equal(currentGrant[1].payload.openid.scope,'openid profile email phone');
  MemoryAdapter.records.delete(currentGrant[0]);
  const afterMissingGrant=await browser(authUrl('review',{prompt:'none'}));
  assert.ok(afterMissingGrant.headers.get('location')?.includes('code='),'missing grant is also re-established');
  const unknownClient=await browser(authUrl('unregistered',{prompt:'none',redirect_uri:'https://evil.example/callback'}));
  assert.notEqual(unknownClient.status,302);assert.equal(unknownClient.headers.get('location'),null);

 }
 const second=await authorize(browser,'convert');assert.equal(second.logins,0);assert.equal(passwordLogins,1,'center session reused by second client');assert.equal((await token(second.code,'convert')).status,200);
 assert.equal((await token(first.code)).status,400,'code is single use');
 const cross=await authorize(browser);assert.equal((await token(cross.code,'convert')).status,400,'code cannot be redeemed by another client');
 const pkce=await authorize(browser);assert.equal((await token(pkce.code,'review','x'.repeat(43))).status,400);
 const redirect=await browser(authUrl('review',{redirect_uri:'https://evil.example/callback'}));assert.notEqual(redirect.status,302);assert.equal(redirect.headers.get('location'),null);
 const plain=await browser(authUrl('review',{code_challenge_method:'plain'}));assert.equal(plain.status,400);
 const noChallenge=await browser(authUrl('review',{code_challenge:'',code_challenge_method:''}));assert.equal(noChallenge.status,400);
 const fresh=jarFetch();let start=await fresh(authUrl());const loginUrl=new URL(start.headers.get('location'),issuer).href;const loginPage=await fresh(loginUrl);const loginHtml=await loginPage.text();const csrf=/name="csrf" value="([^"]+)"/.exec(loginHtml)[1];
 const wrongOrigin=await fresh(loginUrl,{method:'POST',headers:{origin:'https://evil.example','content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({csrf,username:'alice',password:'valid-password'})});assert.equal(wrongOrigin.status,403);
 const wrongCsrf=await fresh(loginUrl,{method:'POST',headers:{origin:issuer,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({csrf:'invalid',username:'alice',password:'valid-password'})});assert.equal(wrongCsrf.status,403);
 const wrongPassword=await fresh(loginUrl,{method:'POST',headers:{origin:issuer,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({csrf,username:'alice',password:'bad-password',accountId:sub})});assert.equal(wrongPassword.status,401,'client accountId cannot authenticate');
 const phone=await authorize(jarFetch(),'review',{access_token:'verified-phone',accountId:'attacker'});assert.equal(phone.logins,1);assert.equal(phoneLogins,1);const phoneResponse=await token(phone.code);assert.equal(phoneResponse.status,200);const phoneTokens=await phoneResponse.json();
 const registrationBrowser=jarFetch();
 const registrationStart=await registrationBrowser(authUrl());
 const registrationUrl=new URL(registrationStart.headers.get('location'),issuer).href;
 const staleContext=await fetch(registrationUrl+'/context',{headers:{accept:'application/json'}});
 assert.equal(staleContext.status,410);
 assert.equal((await staleContext.json()).errorCode,'INTERACTION_EXPIRED');
 const contextResponse=await registrationBrowser(registrationUrl+'/context');
 assert.equal(contextResponse.status,200);
 const context=await contextResponse.json();assert.ok(context.csrf);
 assert.equal(context.methods.emailLogin,true);
 const emailForm = (url, fields) => registrationBrowser(url,{method:'POST',headers:{origin:issuer,accept:'application/json','content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({csrf:context.csrf,...fields})});
 const sent=await emailForm(registrationUrl+'/email-code',{email:'alice@example.test'});
 assert.equal(sent.status,200);
 assert.deepEqual(await sent.json(),{sent:true});
 const emailLogin=await authorize(jarFetch(),'review',{email:'alice@example.test',password:'valid-password'});
 assert.equal(emailLogin.logins,1);
 const emailJar=jarFetch();
 const emailStart=await emailJar(authUrl());
 const emailUrl=new URL(emailStart.headers.get('location'),issuer);
 const emailContext=await (await emailJar(emailUrl+'/context')).json();
 const created=await emailJar(emailUrl+'/register',{method:'POST',headers:{origin:issuer,accept:'application/json','content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({csrf:emailContext.csrf,email:'alice@example.test',username:'alice',code:'901234',password:'valid-password'})});
 assert.equal(created.status,200);
 assert.ok((await created.json()).redirectTo);
 const invalidRegistration=await registrationBrowser(registrationUrl+'/register',{method:'POST',headers:{origin:issuer,accept:'application/json','content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({csrf:context.csrf,username:'new_user',password:'bad',access_token:'verified-phone'})});
 assert.equal(invalidRegistration.status,401);assert.equal((await invalidRegistration.json()).errorCode,'AUTH_UNAVAILABLE');
 const registration=await registrationBrowser(registrationUrl+'/register',{method:'POST',headers:{origin:issuer,accept:'application/json','content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({csrf:context.csrf,username:'new_user',password:'123456',access_token:'verified-phone'})});
 assert.equal(registration.status,200,await registration.clone().text());
 const registrationBody=await registration.json();assert.ok(registrationBody.redirectTo);assert.deepEqual(Object.keys(registrationBody),['redirectTo']);
 let resume=await registrationBrowser(new URL(registrationBody.redirectTo,issuer));
 for(let i=0;i<5&&resume.headers.get('location')&&!resume.headers.get('location').startsWith('https://');i++)resume=await registrationBrowser(new URL(resume.headers.get('location'),issuer));
 assert.ok(resume.headers.get('location')?.includes('code='));
 const beforeSwitch=await authorize(browser);
 const beforeSwitchResponse=await token(beforeSwitch.code);assert.equal(beforeSwitchResponse.status,200);
 const beforeSwitchTokens=await beforeSwitchResponse.json();
 const switched=await authorize(browser,'review',{username:'square',password:'valid-password'},{prompt:'login'});
 assert.equal(switched.logins,1);
 const revokedOldInfo=await fetch(issuer+'/me',{headers:{authorization:`Bearer ${beforeSwitchTokens.access_token}`}});assert.equal(revokedOldInfo.status,401,'switching accounts revokes old session tokens');
 const switchedTokenResponse=await token(switched.code);assert.equal(switchedTokenResponse.status,200);
 const switchedTokens=await switchedTokenResponse.json();
 const switchedId=await jwtVerify(switchedTokens.id_token,await importJWK(publicKey.export({format:'jwk'}),'RS256'),{issuer,audience:'review'});
 assert.equal(switchedId.payload.sub,switchedSub,'forced login uses new account, not previous session');
 const switchedInfo=await fetch(issuer+'/me',{headers:{authorization:`Bearer ${switchedTokens.access_token}`}});assert.equal((await switchedInfo.json()).sub,switchedSub);
 const switchedSilent=await browser(authUrl('convert',{prompt:'none'}));assert.ok(switchedSilent.headers.get('location')?.includes('code='));
 const switchedSecond=await token(new URL(switchedSilent.headers.get('location')).searchParams.get('code'),'convert');assert.equal(switchedSecond.status,200);
 const switchedSecondId=await jwtVerify((await switchedSecond.json()).id_token,await importJWK(publicKey.export({format:'jwk'}),'RS256'),{issuer,audience:'convert'});assert.equal(switchedSecondId.payload.sub,switchedSub);
 // Exercise repeated switches, same-account forced login and both first-party clients.
 for (const [username,client] of [['alice','review'],['square','convert'],['alice','convert'],['alice','review'],['square','review'],['square','convert'],['alice','review']]) {
  const expectedSub=username==='square'?switchedSub:sub;
  const next=await authorize(browser,client,{username,password:'valid-password'},{prompt:'login'});assert.equal(next.logins,1);
  const response=await token(next.code,client);assert.equal(response.status,200);
  const nextTokens=await response.json();
  const nextId=await jwtVerify(nextTokens.id_token,await importJWK(publicKey.export({format:'jwk'}),'RS256'),{issuer,audience:client});assert.equal(nextId.payload.sub,expectedSub);
  const nextInfo=await fetch(issuer+'/me',{headers:{authorization:`Bearer ${nextTokens.access_token}`}});assert.equal(nextInfo.status,200);assert.equal((await nextInfo.json()).sub,expectedSub);
  for(const otherClient of ['review','convert']) {
   const sso=await browser(authUrl(otherClient,{prompt:'none'}));assert.ok(sso.headers.get('location')?.includes('code='));
   const ssoResponse=await token(new URL(sso.headers.get('location')).searchParams.get('code'),otherClient);assert.equal(ssoResponse.status,200);
   const ssoId=await jwtVerify((await ssoResponse.json()).id_token,await importJWK(publicKey.export({format:'jwk'}),'RS256'),{issuer,audience:otherClient});assert.equal(ssoId.payload.sub,expectedSub);
  }
 }
 const disableBeforeExchange=await authorize(browser);
 disabled=true;
 if (!storage) for (const [key,value] of MemoryAdapter.records) if (key.startsWith('Grant')) value.exp=Date.now()-1;
 const disabledToken=await token(disableBeforeExchange.code);assert.equal(disabledToken.status,400,'disabled account rejected during token exchange');
 const disabledSilent=await browser(authUrl('review',{prompt:'none'}));assert.ok(!disabledSilent.headers.get('location')?.includes('code='),'disabled account cannot reuse center session with prompt none');
 const disabledInfo=await fetch(issuer+'/me',{headers:{authorization:`Bearer ${phoneTokens.access_token}`}});assert.equal(disabledInfo.status,401,'live disabled lookup rejects existing token');
 disabled=false;
 if (!testTtl) return;
 await new Promise(resolve=>setTimeout(resolve,1150));
 const expiredInfo=await fetch(issuer+'/me',{headers:{authorization:`Bearer ${tokens.access_token}`}});assert.equal(expiredInfo.status,401,'expired access token rejected');
});
