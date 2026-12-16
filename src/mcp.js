import { timingSafeEqual, randomBytes } from 'node:crypto';
import { errors } from 'oidc-provider';

const scopeLabels = {
  'mcp:employees': '查看可用数字员工',
  'mcp:ask': '向数字员工派活',
  'mcp:runs': '查看任务状态与结果',
  'mcp:cancel': '取消任务',
};
const binding = 'urn:ragent:grant:workspace';
const esc = value => String(value).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
export const mcpScopes = Object.keys(scopeLabels);

export function readMcpConfig(env, clients) {
  const resource = env.IDENTITY_MCP_RESOURCE_URL;
  if (!resource && !env.IDENTITY_MCP_CLIENTS) return {};
  const secureUrl = input => {
    const url = new URL(input);
    if (url.hash || url.username || url.password || input.includes('*') ||
        !(url.protocol === 'https:' || (url.protocol === 'http:' && ['localhost','127.0.0.1','[::1]'].includes(url.hostname)))) throw Error('Invalid MCP URL');
    return url;
  };
  if (secureUrl(resource).search) throw Error('Unexpected MCP resource query');
  const entries = JSON.parse(env.IDENTITY_MCP_CLIENTS || '[]');
  if (!Array.isArray(entries) || !entries.length) throw Error('MCP public clients required');
  const ids = new Set(clients.map(c => c.client_id));
  const mcpClientIds = [];
  for (const {client_id,redirect_uris,client_name} of entries) {
    if (typeof client_id !== 'string' || !client_id || ids.has(client_id) || !Array.isArray(redirect_uris) || !redirect_uris.length) throw Error('Invalid MCP client');
    redirect_uris.forEach(secureUrl);
    ids.add(client_id);
    mcpClientIds.push(client_id);
    clients.push({client_id,client_name:client_name || client_id,redirect_uris,grant_types:['authorization_code','refresh_token'],response_types:['code'],token_endpoint_auth_method:'none'});
  }
  return {mcpResource:resource,mcpClientIds};
}

export function mcpSupport(config, bridge, Adapter) {
  const resource = config.mcpResource;
  const registrations = new Adapter('Client');
  const configured = new Set(config.clients.map(c => c.client_id));
  const staticMcp = new Set(config.mcpClientIds);
  async function client(id) {
    if (!resource || typeof id !== 'string') return false;
    if (configured.has(id)) return staticMcp.has(id);
    // Only the restricted MCP registration endpoint writes dynamic clients here.
    const record = await registrations.find(id);
    return id.startsWith('mcp-') && record?.client_id === id;
  }
  function scopes(params) {
    const requested = String(params.scope || '').split(' ').filter(Boolean);
    if (params.resource !== resource || requested.some(s => s !== 'openid' && s !== 'offline_access' && !mcpScopes.includes(s)) || !requested.some(s => mcpScopes.includes(s))) throw new errors.InvalidTarget('Invalid MCP authorization request');
    return requested.filter(s => mcpScopes.includes(s));
  }
  async function consent({req,res,details,provider,csrf,form}) {
    const requested = scopes(details.params);
    const identityScopes = details.params.scope.split(' ').filter(s => s === 'openid' || s === 'offline_access');
    const offline = identityScopes.includes('offline_access');
    const sub = details.session.accountId;
    if (form?.get('decision') === 'deny') return provider.interactionFinished(req,res,{error:'access_denied',error_description:'User declined authorization'},{mergeWithLastSubmission:false});
    const {workspaces} = await bridge.workspaces(sub);
    if (!form) {
      const options = workspaces.map(w => `<option value="${esc(w.id)}">${esc(w.name)}</option>`).join('');
      // A native form POST needs the issuer origin; omit the interaction path.
      res.setHeader('Referrer-Policy','strict-origin');
      res.setHeader('Content-Type','text/html; charset=utf-8');
      const nonce = randomBytes(18).toString('base64');
      const policy = res.getHeader('Content-Security-Policy');
      res.setHeader('Content-Security-Policy', policy.replace("script-src 'none'", "script-src 'nonce-" + nonce + "'") + "; style-src 'nonce-" + nonce + "'");
      return res.end(`<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>授权连接 RAgent</title>
<style nonce="${nonce}">
* { box-sizing: border-box }
body { margin: 0; padding: 32px 16px; min-height: 100vh; display: grid; place-items: center; background: #f7f7fb; color: #232331; font: 15px/1.65 system-ui,sans-serif }
main { width: min(100%, 460px); min-width: 0; padding: clamp(22px, 5vw, 36px); border: 1px solid #e3e2ea; border-radius: 18px; background: white; box-shadow: 0 8px 32px rgba(35,31,58,.07) }
h1 { margin: 0; font-size: 25px; line-height: 1.35 }
p { margin: 8px 0; color: #565565 }
code { overflow-wrap: anywhere; font-size: 12px }
section { margin: 22px 0; border-block: 1px solid #e7e6ed; padding: 16px 0 }
h2,label { display: block; margin: 0; font-size: 15px; font-weight: 650 }
ul { margin: 8px 0 0; padding-left: 1.4em }
li::marker { color: #7956c9 }
aside { margin-top: 12px; border-radius: 8px; background: #f5f2fc; padding: 10px 12px; color: #534468; font-size: 14px }
select,button { font: inherit; border: 1px solid #ceccd7; border-radius: 8px; min-height: 42px; background: white; color: inherit }
select { width: 100%; margin-top: 6px; padding: 6px 10px }
footer { margin-top: 24px; display: flex; justify-content: flex-end; gap: 10px }
button { cursor: pointer; padding: 6px 18px }
button[value=allow] { background: #7049c6; border-color: #7049c6; color: white }
button:hover { filter: brightness(.95) }
button:disabled { opacity: .5; cursor: default }
:focus-visible { outline: 3px solid #9b80d1; outline-offset: 2px }
</style></head><body><main>
<h1>授权连接 RAgent</h1>
<p>请求连接的客户端<br><code>${esc(details.params.client_id)}</code></p>
<form method="post"><input type="hidden" name="csrf" value="${csrf}">
<section><h2>此客户端将能以你的身份</h2>
<ul>${requested.map(s => '<li>'+scopeLabels[s]+'</li>').join('')}</ul>
${offline ? '<aside><strong>允许离线访问</strong><br>你离开后，客户端仍可在所选工作区使用以上权限，最长七天。</aside>' : ''}
</section>
<label for="workspace">授权工作区</label>
<select id="workspace" name="workspace" ${options ? '' : 'disabled'}>${options || '<option>暂无可授权的工作区</option>'}</select>
<footer><button name="decision" value="deny">拒绝</button><button name="decision" value="allow" ${options ? '' : 'disabled'}>同意授权</button></footer>
</form>
<p role="status" hidden></p>
<script nonce="${nonce}">
const form = document.querySelector('form');
const notice = document.querySelector('[role=status]');
function returnToClient() {
  notice.textContent = '请返回发起连接的客户端查看结果。如果仍未连接，请从客户端重新发起授权。';
}
form.addEventListener('submit', event => {
  if (form.hidden) {
    event.preventDefault();
    return;
  }
  // Keep the submitter enabled so the native POST includes its decision.
  form.hidden = true;
  notice.hidden = false;
  notice.textContent = '正在提交，请勿重复操作…';
  setTimeout(returnToClient, 3000);
});
window.addEventListener('pageshow', event => {
  if (event.persisted && form.hidden) returnToClient();
});
</script></main></body></html>`);

    }
    const workspace = workspaces.find(w => String(w.id) === form.get('workspace') && Number.isSafeInteger(w.id) && w.id > 0);
    if (!workspace || form.get('decision') !== 'allow') {res.writeHead(403);return res.end('Invalid workspace or decision');}
    const grant = new provider.Grant({accountId:sub,clientId:details.params.client_id});
    grant.addOIDCScope(identityScopes);
    grant.addResourceScope(resource, requested);
    grant.addResourceScope(binding,String(workspace.id));
    const grantId = await grant.save();
    return provider.interactionFinished(req,res,{consent:{grantId}},{mergeWithLastSubmission:true});
  }
  function privateRequest(req, res) {
    res.setHeader('Content-Type','application/json');
    const actual = Buffer.from(req.headers.authorization || '');
    const expected = Buffer.from('Bearer '+config.serviceToken);
    if (actual.length === expected.length && timingSafeEqual(actual,expected)) return true;
    res.writeHead(401);
    res.end('{}');
    return false;
  }

  async function connections(req, res, provider, id) {
    if (!privateRequest(req,res)) return;
    const subjects = new URL(req.url, config.issuer).searchParams.getAll('subject');
    const subject = subjects[0];
    if (subjects.length !== 1 || !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(subject)) {
      res.writeHead(400);return res.end('{}');
    }
    if (id && req.method === 'DELETE') {
      const grant = await provider.Grant.find(id);
      if (!grant || grant.accountId !== subject || !grant.getResourceScope(resource) || !grant.getResourceScope(binding)) {
        res.writeHead(404);return res.end('{}');
      }
      // Delete the authority first: introspection and refresh both consult this grant.
      await grant.destroy();
      await Promise.all([provider.AccessToken,provider.RefreshToken,provider.AuthorizationCode].map(model => model.adapter.revokeByGrantId(id)));
      res.writeHead(204);return res.end();
    }
    if (id || req.method !== 'GET') {res.writeHead(405);return res.end('{}');}
    const rows = await provider.Grant.adapter.findMcpGrants(subject,resource,binding);
    const connections = await Promise.all(rows.map(async ({id,payload}) => {
      const grant = provider.Grant.instantiate(payload);
      const configuredClient = config.clients.find(c => c.client_id === grant.clientId);
      const metadata = configuredClient || await registrations.find(grant.clientId);
      const scopes = grant.getResourceScope(resource).split(' ').filter(s => mcpScopes.includes(s));
      if (grant.getOIDCScope().split(' ').includes('offline_access')) scopes.push('offline_access');
      return {id,client_id:grant.clientId,client_name:metadata?.client_name || grant.clientId,
        workspace_id:Number(grant.getResourceScope(binding)),scopes,
        created_at:new Date(grant.iat*1000).toISOString(),expires_at:new Date(grant.exp*1000).toISOString()};
    }));
    return res.end(JSON.stringify({connections}));
  }

  async function introspect(req,res,provider) {
    if (!privateRequest(req,res)) return;
    if (req.method !== 'POST') {res.writeHead(405);return res.end('{}');}
    let raw='';
    for await (const chunk of req) {raw+=chunk;if (Buffer.byteLength(raw)>8192) {res.writeHead(413);return res.end('{}');}}
    let token;
    try {token=JSON.parse(raw).token;} catch {res.writeHead(400);return res.end('{}');}
    const inactive = () => res.end('{"active":false}');
    if (typeof token !== 'string' || !token) return inactive();
    const at=await provider.AccessToken.find(token);
    if (!at || at.aud !== resource || !(await client(at.clientId))) return inactive();
    const grant=await provider.Grant.find(at.grantId);
    if (!grant || grant.clientId !== at.clientId || grant.accountId !== at.accountId) return inactive();
    const workspaceId=Number(grant.getResourceScope(binding));
    if (!Number.isSafeInteger(workspaceId) || workspaceId<1) return inactive();
    let account, membership;
    try {[account,membership]=await Promise.all([bridge.account(at.accountId),bridge.workspaces(at.accountId)]);}
    catch (error) {if ([403,404].includes(error.status)) return inactive();throw error;}
    if (account.sub!==at.accountId || !membership.workspaces.some(w=>w.id===workspaceId)) return inactive();
    const scope = (at.scope || '').split(' ').filter(s=>mcpScopes.includes(s) && grant.getResourceScope(resource).split(' ').includes(s)).join(' ');
    if (!scope) return inactive();
    return res.end(JSON.stringify({active:true,iss:config.issuer,aud:resource,sub:at.accountId,ragent_user_id:account.ragent_user_id,workspace_id:workspaceId,grant_id:at.grantId,client_id:at.clientId,scope,exp:at.exp}));
  }
  return {client,scopes,consent,introspect,connections,indicators:{enabled:true,useGrantedResource:async ctx=>client(ctx.oidc.client?.clientId),getResourceServerInfo:async (_ctx, indicator, c)=>{
    if (!(await client(c.clientId)) || indicator !== resource) throw new errors.InvalidTarget('Unknown resource');
    return {scope:mcpScopes.join(' '),audience:resource,accessTokenFormat:'opaque',accessTokenTTL:600};
  }}};
}

const registrationTtl = 604800;
const loopbackHosts = ['localhost','127.0.0.1','[::1]'];
export function mcpRegistration(Adapter) {
  const adapter = new Adapter('Client');
  const reject = (res, error = 'invalid_client_metadata') => {res.writeHead(400);return res.end(JSON.stringify({error}));};
  return async function register(req,res) {
    res.setHeader('Content-Type','application/json');
    if (req.method !== 'POST') {res.writeHead(405);return res.end('{}');}
    let raw='';
    for await (const chunk of req) {raw+=chunk;if (Buffer.byteLength(raw)>8192) {res.writeHead(413);return res.end('{}');}}
    let body;
    try {body=JSON.parse(raw);} catch {return reject(res);}
    const uris = body?.redirect_uris;
    if (!Array.isArray(uris) || !uris.length || uris.length>4 || uris.some(u=>typeof u!=='string')) return reject(res, 'invalid_redirect_uri');
    let urls;
    try {urls=uris.map(u=>new URL(u));} catch {return reject(res, 'invalid_redirect_uri');}
    if (urls.some(u=>u.hash || u.username || u.password || u.href.includes('*'))) return reject(res, 'invalid_redirect_uri');
    const desktop = urls.every(u=>u.protocol==='http:' && loopbackHosts.includes(u.hostname) && !u.search);
    const cloud = ['CodeBuddy','WorkBuddy Connector'].includes(body.client_name) && urls.every(u=>
      u.protocol==='https:' && !u.port && (
        ['copilot.tencent.com','staging-codebuddy.tencent.com'].includes(u.hostname) ||
        ['.workbuddy.cn','.codebuddy.cn','.workbuddy.ai'].some(suffix=>u.hostname.endsWith(suffix))
      )
    );
    if (!desktop && !cloud) return reject(res, 'invalid_redirect_uri');
    const method = body.token_endpoint_auth_method ?? (cloud ? 'client_secret_basic' : undefined);
    if (!(cloud ? ['none','client_secret_basic','client_secret_post'].includes(method) : method==='none') ||
        (body.grant_types && (!Array.isArray(body.grant_types) || body.grant_types.some(g=>!['authorization_code','refresh_token'].includes(g)))) ||
        (body.response_types && (!Array.isArray(body.response_types) || body.response_types.some(r=>r!=='code')))) return reject(res);
    const clientId = 'mcp-'+randomBytes(24).toString('base64url');
    const metadata = {
      client_id:clientId,
      client_name:String(body.client_name || 'MCP client').slice(0,128),
      redirect_uris:uris,
      grant_types:['authorization_code','refresh_token'],
      response_types:['code'],
      token_endpoint_auth_method:method,
      application_type:cloud || body.application_type === 'web' ? 'web' : 'native',
      client_id_issued_at:Math.floor(Date.now()/1000),
    };
    if (method!=='none') {
      metadata.client_secret=randomBytes(32).toString('base64url');
      metadata.client_secret_expires_at=metadata.client_id_issued_at+registrationTtl;
    }
    res.setHeader('Cache-Control','no-store');
    await adapter.upsert(clientId,metadata,registrationTtl);
    res.writeHead(201);
    return res.end(JSON.stringify(metadata));
  };
}
