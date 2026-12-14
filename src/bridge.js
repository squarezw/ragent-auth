export function accountBridge(config) {
  async function call(path, body) {
    const response = await fetch(`${config.bridge}/api/v1/identity${path}`, {
      method: body ? 'POST' : 'GET', redirect: 'error', signal: AbortSignal.timeout(path === '/email-code' ? 25000 : 5000),
      headers: { authorization: `Bearer ${config.serviceToken}`, ...(body ? {'content-type': 'application/json'} : {}) },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    if (!response.ok) { const error = new Error('Account verification failed'); error.status = response.status; const data = await response.json().catch(()=>null); const allowed = ['INVALID_CREDENTIALS','PHONE_NOT_REGISTERED','PHONE_ALREADY_REGISTERED','PHONE_IDENTITY_CONFLICT','ACCOUNT_DISABLED','RATE_LIMITED','INVALID_REGISTRATION','AUTH_METHOD_DISABLED','REGISTRATION_CONFLICT','INVALID_EMAIL_CODE','IDENTITY_UNAVAILABLE','USE_EMAIL_LOGIN']; if (allowed.includes(data?.detail?.errorCode)) error.code = data.detail.errorCode; throw error; }
    return response.status === 204 ? null : response.json();
  }
  async function accountCall(path, body) {
    const account = await call(path, body);
    if (typeof account.sub !== 'string' || !/^[0-9a-f-]{36}$/i.test(account.sub) || typeof account.username !== 'string' || !['pending','assigned'].includes(account.tenant_status)) throw new Error('Invalid account response');
    return account;
  }
  return {
    async methods() {
      const response = await call('/methods');
      const methods = {};
      for (const name of ['phoneRegistration', 'phoneLogin', 'emailRegistration', 'emailLogin']) {
        if (typeof response?.methods?.[name] !== 'boolean') throw new Error('Invalid sign-in methods');
        methods[name] = response.methods[name];
      }
      return methods;
    },
    emailCode: body => call('/email-code', body),
    email: body => accountCall('/authenticate-email', body),
    registerEmail: body => accountCall('/register-email', body),
    password: body => accountCall('/authenticate-password', body),
    phone: body => accountCall('/authenticate-phone', body),
    register: body => accountCall('/register-phone', body),
    workspaces: sub => call(`/accounts/${encodeURIComponent(sub)}/workspaces`),
    account: sub => accountCall(`/accounts/${encodeURIComponent(sub)}`),
  };
}
