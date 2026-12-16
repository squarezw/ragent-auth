import { mcpSupport, mcpRegistration } from './mcp.js';
import { createServer } from 'node:http';
import { randomBytes, createHmac, timingSafeEqual } from 'node:crypto';
import Provider, { errors } from 'oidc-provider';
import { accountBridge } from './bridge.js';
const escape = value => String(value).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
export function createIdentityServer(config, { Adapter, testTtl } = {}) {
  if (!config || !Adapter) throw new Error('Enabled configuration and persistent adapter required');
  if (config.production && testTtl) throw new Error('Test TTL override forbidden in production');
  const bridge = accountBridge(config);
  const mcp = mcpSupport(config, bridge, Adapter);
  const firstParty = new Set(config.clients.filter(c => !config.mcpClientIds?.includes(c.client_id)).map(c => c.client_id));
  const registration = config.mcpResource ? mcpRegistration(Adapter) : null;
  // Browsers apply form-action to the logout/resume redirect chain, including the client callback.
  const callbackOrigins = [...new Set(config.clients.flatMap(client => [...(client.redirect_uris || []), ...(client.post_logout_redirect_uris || [])]).map(uri => new URL(uri)).filter(url => ['http:','https:'].includes(url.protocol)).map(url => url.origin))];
  const formAction = ["'self'", ...callbackOrigins].join(' ');
  const provider = new Provider(config.issuer, {
    adapter: Adapter, jwks: config.jwks, clients: config.clients,
    responseTypes: ['code'], scopes: ['openid','profile','email','phone',...(config.mcpResource ? ['offline_access'] : [])],
    claims: { openid: ['sub'], profile: ['preferred_username','tenant_status','ragent_user_id','cloudbase_uid','cloudbase_env'], email: ['email'], phone: ['phone_number'] },
    cookies: { keys: config.cookieKeys, long: {httpOnly:true, sameSite:'lax', secure:config.production}, short: {httpOnly:true, sameSite:'lax', secure:config.production} },
    pkce: { required: () => true },
    features: { ...(config.mcpResource ? {resourceIndicators:mcp.indicators,revocation:{enabled:true,allowedPolicy:async (_ctx,client,token) => client.clientId === token.clientId}} : {}), devInteractions: {enabled:false}, registration: {enabled:!!config.mcpResource}, requestObjects: {enabled:false}, userinfo: {enabled:true} },
    ...(config.mcpResource ? {
      rotateRefreshToken:true,
    } : {}),
    ttl: { RefreshToken:604800, AccessToken: testTtl || 600, IdToken: 600, AuthorizationCode: 60, Interaction: 300, Session: 604800, Grant: 604800 },
    interactions: { url: (_ctx, interaction) => `/interaction/${interaction.uid}` },
    async renderError(ctx, out, error) {
      // Emit only fixed vocabulary: errors can otherwise contain credentials or identifiers.
      const classes = new Set(['Error','TypeError','SessionNotFound','InvalidRequest','InvalidClient','AccessDenied','LoginRequired','ConsentRequired']);
      const codes = new Set(['server_error','invalid_request','invalid_client','access_denied','login_required','consent_required']);
      const routes = new Set(['authorization','resume','end_session','end_session_confirm','token','userinfo']);
      const reasons = new Map([
        ['authorization request has expired','resume_cookie_missing'],
        ['interaction session not found','interaction_missing'],
        ['authorization session and cookie identifier mismatch','resume_cookie_mismatch'],
        ['interaction session and authentication session mismatch','session_mismatch'],
        ['accountId mismatch','grant_account_mismatch'],
        ['clientId mismatch','grant_client_mismatch'],
        ['could not find logout details','logout_state_missing'],
        ['xsrf token invalid','logout_csrf_invalid'],
        ['Account verification failed','account_bridge_rejected'],
        ['Invalid account response','account_bridge_invalid_response'],
        ['fetch failed','account_bridge_unreachable'],
      ]);
      console.error(JSON.stringify({event:'identity_protocol_error',errorClass:classes.has(error?.constructor?.name)?error.constructor.name:'other',code:codes.has(out?.error)?out.error:'other',route:routes.has(ctx.oidc?.route)?ctx.oidc.route:'other',reason:reasons.get(error?.error_description)||reasons.get(error?.message)||'other'}));
      ctx.type = 'text'; ctx.body = 'Identity request could not be completed';
    },
    async findAccount(_ctx, sub) {
      let account;
      try { account = await bridge.account(sub); } catch { return undefined; }
      return { accountId: account.sub, async claims() { return {sub:account.sub, preferred_username:account.username, ragent_user_id:account.ragent_user_id, cloudbase_uid:account.cloudbase_uid, cloudbase_env:account.cloudbase_env, email:account.email, phone_number:account.phone, tenant_status:account.tenant_status}; } };
    },
    async loadExistingGrant(ctx) {
      if (await mcp.client(ctx.oidc.client.clientId)) {
        mcp.scopes(ctx.oidc.params);
        const current = ctx.oidc.result?.consent?.grantId;
        return current ? provider.Grant.find(current) : undefined;
      }
      if (!firstParty.has(ctx.oidc.client.clientId)) throw new errors.InvalidClient();
      const id = ctx.oidc.result?.consent?.grantId || ctx.oidc.session.grantIdFor(ctx.oidc.client.clientId);
      if (id) {
        const existing = await provider.Grant.find(id);
        if (existing) return existing;
      }
      if (ctx.oidc.session.accountId) {
        // Only explicitly configured first-party clients receive pre-authorized basic identity claims.
        await bridge.account(ctx.oidc.session.accountId);
        const grant = new provider.Grant({accountId:ctx.oidc.session.accountId,clientId:ctx.oidc.client.clientId});
        grant.addOIDCScope('openid profile email phone'); await grant.save(); return grant;
      }
      return undefined;
    },
  });
  provider.proxy = config.production;
  // Reject legacy/plain PKCE even if future provider defaults broaden.
  provider.use(async (ctx, next) => {
    if (ctx.path === '/auth' && ctx.method === 'GET' && await mcp.client(ctx.query.client_id) && typeof ctx.query.scope === 'string' && ctx.query.scope.split(' ').includes('offline_access') && !ctx.query.prompt) {
      // Some MCP clients omit prompt. Ensure offline access always triggers the consent screen.
      ctx.query = {...ctx.query,prompt:'consent'};
    }
    if (ctx.path === '/auth' && ctx.query.code_challenge_method !== 'S256') { ctx.status=400; ctx.body={error:'invalid_request',error_description:'S256 PKCE required'}; return; }
    await next();
  });
  const protocol = provider.callback();
  const csrf = uid => createHmac('sha256',config.cookieKeys[0]).update(`interaction:${uid}`).digest('base64url');
  const server = createServer(async (req,res) => {
    res.setHeader('Cache-Control','no-store');
    res.setHeader('Referrer-Policy','no-referrer');
    res.setHeader('X-Content-Type-Options','nosniff');
    // oidc-provider appends an exact script hash only when script-src is present.
    const setFormAction = origins => res.setHeader('Content-Security-Policy',`default-src 'none'; script-src 'none'; form-action ${origins}; frame-ancestors 'none'; base-uri 'none'`);
    setFormAction(formAction);
    const path = new URL(req.url,config.issuer).pathname;
    const connection = /^\/mcp\/connections(?:\/([A-Za-z0-9_-]{1,256}))?$/.exec(path);
    if (config.mcpResource && connection) {
      try {return await mcp.connections(req,res,provider,connection[1]);} catch {res.writeHead(503);return res.end('{}');}
    }
    if (config.mcpResource && path === '/mcp/introspect') {
      try {return await mcp.introspect(req,res,provider);} catch {res.writeHead(503);return res.end('{}');}
    }
    if (registration && (path === '/reg' || path === '/register')) {
      try {return await registration(req,res);} catch {res.writeHead(503);return res.end('{}');}
    }
    if (config.mcpResource && path === '/.well-known/oauth-authorization-server') req.url='/.well-known/openid-configuration';
    const match = /^\/interaction\/([^/]+)(?:\/(context|register|email-code))?$/.exec(path);
    if (!match) return protocol(req,res);
    const expired = () => {
      if (!match[2] && req.headers.accept?.includes('text/html') && !req.headers.accept.includes('application/json')) {
        res.writeHead(410, {'Content-Type':'text/html; charset=utf-8'});
        return res.end('<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>链接已使用或已过期</title><h1>链接已使用或已过期</h1><p>请返回发起请求的客户端查看结果。如未完成，请从客户端重新发起请求。</p></html>');
      }
      res.writeHead(410, {'Content-Type':'application/json'});
      return res.end(JSON.stringify({errorCode:'INTERACTION_EXPIRED'}));
    };
    try {
      const details = await provider.interactionDetails(req,res);
      if (details.uid !== match[1]) return expired();
      if (details.prompt.name === 'consent' && await mcp.client(details.params.client_id)) {
        // The issuer already validated this redirect before creating the interaction.
        const callback = new URL(details.params.redirect_uri);
        setFormAction("'self' " + callback.origin);
      }
      if (req.method === 'GET' && match[2] === 'context') {
        if (details.prompt.name !== 'login') {res.writeHead(400);return res.end('Invalid interaction');}
        res.setHeader('Content-Type','application/json');
        const methods = await bridge.methods();
        return res.end(JSON.stringify({csrf:csrf(details.uid),cloudbaseEnvId:config.cloudbaseEnvId || null,methods}));
      }
      if (req.method === 'GET' && details.prompt.name === 'consent') {
        if (await mcp.client(details.params.client_id)) return await mcp.consent({req,res,details,provider,csrf:csrf(details.uid)});
        if (!firstParty.has(details.params.client_id)) throw new errors.InvalidClient();
        await bridge.account(details.session.accountId);
        const grant = details.grantId ? await provider.Grant.find(details.grantId) : new provider.Grant({accountId:details.session.accountId,clientId:details.params.client_id});
        grant.addOIDCScope('openid profile email phone');
        const grantId = await grant.save();
        return provider.interactionFinished(req,res,{consent:{grantId}},{mergeWithLastSubmission:true});
      }
      if (req.method === 'GET') {
        if (config.interactionUiPath) {
          res.writeHead(303,{Location:config.interactionUiPath+'?uid='+encodeURIComponent(details.uid)});
          return res.end();
        }
        const nonce = csrf(details.uid);
        res.setHeader('Content-Type','text/html; charset=utf-8');
        return res.end(`<!doctype html><html lang="en"><title>RAgent Identity — test slice</title><main><h1>Sign in to RAgent</h1><p>Identity center protocol preview</p><form method="post"><input type="hidden" name="csrf" value="${nonce}"><label>Username or phone<input name="username" autocomplete="username" required></label><label>Password<input name="password" type="password" autocomplete="current-password" required></label><button>Sign in</button></form><form method="post"><input type="hidden" name="csrf" value="${nonce}"><label>Verified CloudBase access token<input name="access_token" type="password" required></label><button>Verify phone identity</button></form></main></html>`);
      }
      if (req.method !== 'POST') {res.writeHead(405);return res.end();}
      if (req.headers.origin !== new URL(config.issuer).origin || !(req.headers['content-type'] || '').startsWith('application/x-www-form-urlencoded')) {res.writeHead(403);return res.end('Invalid request origin');}
      let raw=''; for await (const chunk of req) { raw+=chunk; if (Buffer.byteLength(raw)>16384) {res.writeHead(413);return res.end();} }
      const form = new URLSearchParams(raw); const actual = Buffer.from(form.get('csrf') || '');const expected=Buffer.from(csrf(details.uid));
      if (actual.length!==expected.length || !timingSafeEqual(actual,expected)) {res.writeHead(403);return res.end('Invalid interaction');}
      if (!match[2] && details.prompt.name === 'consent' && await mcp.client(details.params.client_id)) return await mcp.consent({req,res,details,provider,form});
      if (details.prompt.name !== 'login') {res.writeHead(403);return res.end('Invalid interaction');}
      if (match[2] === 'email-code') {
        await bridge.emailCode({email:form.get('email')});
        res.writeHead(200, {'Content-Type':'application/json'});
        return res.end(JSON.stringify({sent:true}));
      }
      let account;
      let amr = 'pwd';
      if (form.has('email')) {
        const credentials = {email:form.get('email'),password:form.get('password')};
        account = match[2] === 'register'
          ? await bridge.registerEmail({...credentials,code:form.get('code'),username:form.get('username')})
          : await bridge.email(credentials);
      } else if (match[2] === 'register' || form.has('access_token')) {
        amr = 'sms';
        const proof = {access_token:form.get('access_token')};
        account = match[2] === 'register'
          ? await bridge.register({...proof,username:form.get('username'),password:form.get('password')})
          : await bridge.phone(proof);
      } else {
        account = await bridge.password({username:form.get('username'),password:form.get('password')});
      }
      // Browser-supplied account IDs are never read.
      const result = {login:{accountId:account.sub,amr:[amr]}};
      if ((req.headers.accept || '').includes('application/json')) {
        const redirectTo = await provider.interactionResult(req,res,result,{mergeWithLastSubmission:false});
        res.setHeader('Content-Type','application/json');return res.end(JSON.stringify({redirectTo}));
      }
      await provider.interactionFinished(req,res,result,{mergeWithLastSubmission:false});
    } catch (error) {
      if (error instanceof errors.SessionNotFound) return expired();
      const json = (req.headers.accept || '').includes('application/json');
      const responseStatus = error.status === 429 ? 429 :
        error.code && [400,403,409,503].includes(error.status) ? error.status : 401;
      if (!res.headersSent) res.writeHead(responseStatus, {'Content-Type':json?'application/json':'text/plain'});
      res.end(json ? JSON.stringify({errorCode:error.code || 'AUTH_UNAVAILABLE'}) : 'Sign-in unavailable or credentials invalid');
    }
  });
  return {server,provider};
}
