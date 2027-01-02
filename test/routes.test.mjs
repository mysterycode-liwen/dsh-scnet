import test from 'node:test';
import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { apply, ROUTE_PREFIX } from '../lib/index.js';

const CREDENTIAL_KEY = 'dsh-scnet/auth';
const OWNER = { principal: { kind: 'owner' } };
const USER = { userId: 'u1', userName: 'Alice', mobile: '138****0000' };

function seededState(overrides = {}) {
  return {
    username: 'alice',
    session: {
      cookies: { 'scnet.sid': 'sid-seed' },
      savedAt: '2027-01-01T00:00:00.000Z',
      user: USER,
    },
    apiKey: 'sk-seed',
    baseUrl: 'https://api.scnet.cn/v1',
    apiKeyAt: '2027-01-01T00:00:00.000Z',
    autoClaim: true,
    ...overrides,
  };
}

function baseDependencies(overrides = {}) {
  let claimed = false;
  return {
    beginPasswordLogin: async () => ({ jar: {}, needCaptcha: false }),
    submitPasswordLogin: async () => ({ jar: { 'scnet.sid': 'sid-login' }, user: USER }),
    currentUserInfo: async () => ({ ok: true, user: USER }),
    ensureModelApiKey: async () => ({ apiKey: 'sk-test', baseUrl: 'https://api.scnet.cn/v1' }),
    logoutPlatform: async () => {},
    refreshBenefits: async () => ({
      ok: true,
      activities: [{
        id: 'daily',
        title: '每日 Token 福利',
        eligible: true,
        hasResource: true,
        claimed,
      }],
      credits: { balance: 10, totalBalance: 20 },
      fetchedAt: new Date().toISOString(),
    }),
    claimActivity: async () => {
      claimed = true;
      return { ok: true, outcome: 'claimed' };
    },
    fetchFlowRecords: async () => ({
      ok: true,
      flows: [{ flowId: 'f1', tradeTime: '2027-01-02 10:00:00', tradeType: '福利', amount: 10 }],
      fetchedAt: new Date().toISOString(),
    }),
    setInterval: () => 1,
    clearInterval: () => {},
    setTimeout: () => 2,
    clearTimeout: () => {},
    ...overrides,
  };
}

function makeResponse() {
  let settle;
  const done = new Promise((resolve) => { settle = resolve; });
  const res = {
    writableEnded: false,
    destroyed: false,
    headersSent: false,
    raw: '',
    writeHead(status, headers) {
      this.status = status;
      this.headers = headers;
      this.headersSent = true;
      return this;
    },
    end(chunk) {
      if (this.writableEnded) return;
      this.writableEnded = true;
      if (chunk) this.raw += String(chunk);
      settle();
    },
  };
  return { res, done };
}

async function createHarness({ state = null, dependencies = {}, admit = () => true } = {}) {
  const vault = new Map();
  if (state) vault.set(CREDENTIAL_KEY, { kind: 'grant', payload: { v: 1, ...state } });
  const routes = new Map();
  const cleanups = [];
  const credentials = {
    async readRecord(key) {
      return vault.get(key);
    },
    async modifyRecord(key, updater) {
      const next = await updater(vault.get(key));
      if (next !== undefined) vault.set(key, next);
      return vault.get(key);
    },
  };
  const effect = (fn) => {
    const dispose = fn();
    if (typeof dispose === 'function') cleanups.push(dispose);
  };
  const ctx = {
    logger: { info() {}, warn() {}, error() {} },
    get(name) {
      return name === 'credentials' ? credentials : undefined;
    },
    llm: {
      registerAdapter() {
        return () => {};
      },
    },
    effect,
    inject(_names, callback) {
      callback({
        effect,
        connection: admit ? { admit } : { requestRejection: () => undefined },
        webServer: {
          register(route) {
            routes.set(route.path, route);
            return () => {
              if (routes.get(route.path) === route) routes.delete(route.path);
            };
          },
        },
      });
    },
  };

  await apply(ctx, { dependencies: baseDependencies(dependencies) });

  async function call(path, { method = 'POST', body, peer = OWNER } = {}) {
    const route = routes.get(`${ROUTE_PREFIX}${path}`);
    assert.ok(route, `route ${path} should be registered`);
    const req = Readable.from(body === undefined ? [] : [Buffer.from(JSON.stringify(body))]);
    req.method = method;
    const { res, done } = makeResponse();
    await route.handler(req, res, peer);
    await done;
    return {
      status: res.status,
      headers: res.headers,
      body: res.raw ? JSON.parse(res.raw) : undefined,
    };
  }

  return {
    call,
    routes,
    payload: () => vault.get(CREDENTIAL_KEY)?.payload,
    async cleanup() {
      for (const dispose of cleanups.reverse()) {
        try { dispose(); } catch { /* already disposed */ }
      }
    },
  };
}

test('settings routes enforce owner access and declared HTTP methods', async () => {
  const h = await createHarness();
  assert.equal((await h.call('/status', { method: 'GET', peer: null })).status, 503);
  assert.equal((await h.call('/status', { method: 'GET', peer: { principal: { kind: 'guest' } } })).status, 403);
  assert.equal((await h.call('/status', { method: 'GET' })).status, 200);
  assert.equal((await h.call('/login', { method: 'GET' })).status, 405);
  await h.cleanup();
});

test('status exposes account metadata but never cookie, password, or API key values', async () => {
  const h = await createHarness({ state: seededState() });
  const response = await h.call('/status', { method: 'GET' });
  assert.equal(response.status, 200);
  assert.equal(response.body.authenticated, true);
  assert.equal(response.body.apiKeyConfigured, true);
  assert.equal(response.body.rememberPassword, false);
  assert.equal(response.body.hasSavedPassword, false);
  assert.equal(response.body.account.userName, 'Alice');
  const raw = JSON.stringify(response.body);
  assert.ok(!raw.includes('sk-seed'));
  assert.ok(!raw.includes('sid-seed'));
  await h.cleanup();
});

test('login exchanges the session for a key and claims benefits without persisting the password', async () => {
  let beginCalls = 0;
  let submitArgs;
  let claimed = false;
  const h = await createHarness({
    dependencies: {
      beginPasswordLogin: async () => {
        beginCalls += 1;
        return { jar: {}, needCaptcha: true, captchaImage: 'data:image/png;base64,AA==' };
      },
      submitPasswordLogin: async (attempt, credentials) => {
        submitArgs = { attempt, credentials };
        return { jar: { 'scnet.sid': 'sid-login' }, user: USER };
      },
      ensureModelApiKey: async () => ({ apiKey: 'sk-test-route', baseUrl: 'https://api.scnet.cn/v1' }),
      refreshBenefits: async () => ({
        ok: true,
        activities: [{
          id: 'daily',
          title: '每日 Token 福利',
          eligible: true,
          hasResource: true,
          claimed,
        }],
        credits: { balance: 10, totalBalance: 20 },
        fetchedAt: new Date().toISOString(),
      }),
      claimActivity: async () => {
        claimed = true;
        return { ok: true, outcome: 'claimed' };
      },
    },
  });

  const prepared = await h.call('/login/prepare', { body: {} });
  assert.equal(prepared.body.ok, true);
  assert.equal(prepared.body.needCaptcha, true);
  assert.equal(beginCalls, 1);

  const response = await h.call('/login', {
    body: {
      attemptId: prepared.body.attemptId,
      username: ' alice ',
      password: 'secret-password',
      captcha: '1234',
    },
  });
  assert.equal(response.status, 200);
  assert.equal(response.body.ok, true);
  assert.equal(response.body.keyReady, true);
  assert.equal(response.body.claim.outcome, 'claimed');
  assert.equal(response.body.claim.claimedCount, 1);
  assert.equal(submitArgs.credentials.username, 'alice');
  assert.equal(submitArgs.credentials.password, 'secret-password');
  assert.equal(submitArgs.credentials.captcha, '1234');

  const payload = h.payload();
  assert.equal(payload.username, 'alice');
  assert.equal(payload.session.cookies['scnet.sid'], 'sid-login');
  assert.equal(payload.apiKey, 'sk-test-route');
  assert.ok(!Object.hasOwn(payload, 'password'));
  assert.ok(!Object.hasOwn(payload, 'rememberPassword'));
  assert.ok(!JSON.stringify(payload).includes('secret-password'));

  const replay = await h.call('/login', {
    body: { attemptId: prepared.body.attemptId, username: 'alice', password: 'secret-password' },
  });
  assert.equal(replay.body.ok, false);
  assert.equal(replay.body.code, 'attempt_expired');
  await h.cleanup();
});

test('concurrent key refreshes share one single-flight exchange', async () => {
  let userCalls = 0;
  let keyCalls = 0;
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  const h = await createHarness({
    state: seededState(),
    dependencies: {
      currentUserInfo: async () => {
        userCalls += 1;
        await gate;
        return { ok: true, user: USER };
      },
      ensureModelApiKey: async () => {
        keyCalls += 1;
        return { apiKey: 'sk-rotated', baseUrl: 'https://api.scnet.cn/v1' };
      },
    },
  });

  const first = h.call('/key/refresh', { body: {} });
  const second = h.call('/key/refresh', { body: {} });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(userCalls, 1);
  release();
  const [a, b] = await Promise.all([first, second]);
  assert.equal(a.body.ok, true);
  assert.equal(b.body.ok, true);
  assert.equal(a.body.status.apiKeyConfigured, true);
  assert.equal(b.body.status.apiKeyConfigured, true);
  assert.equal(userCalls, 1);
  assert.equal(keyCalls, 1);
  assert.equal(h.payload().apiKey, 'sk-rotated');
  await h.cleanup();
});

test('session refresh validates the account and clears an expired session', async () => {
  let userCalls = 0;
  const h = await createHarness({
    state: seededState({ apiKey: '' }),
    dependencies: {
      currentUserInfo: async () => {
        userCalls += 1;
        return { ok: true, user: { ...USER, userName: 'Alice New' } };
      },
    },
  });
  const ok = await h.call('/session/refresh', { body: {} });
  assert.equal(ok.body.ok, true);
  assert.equal(ok.body.keyReady, true);
  assert.equal(userCalls, 2);
  assert.equal(h.payload().session.user.userName, 'Alice New');
  assert.equal(h.payload().apiKey, 'sk-test');
  await h.cleanup();

  const expired = await createHarness({
    state: seededState(),
    dependencies: {
      currentUserInfo: async () => ({ ok: false, reason: 'expired' }),
    },
  });
  const response = await expired.call('/session/refresh', { body: {} });
  assert.equal(response.body.ok, false);
  assert.equal(response.body.code, 'session_expired');
  assert.equal(response.body.status.authenticated, false);
  assert.equal(expired.payload().session, null);
  assert.equal(expired.payload().apiKey, '');
  await expired.cleanup();
});

test('concurrent benefits refresh requests share one fetch and fresh bypasses the cache', async () => {
  let refreshCalls = 0;
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  const h = await createHarness({
    state: seededState(),
    dependencies: {
      refreshBenefits: async () => {
        refreshCalls += 1;
        await gate;
        return {
          ok: true,
          activities: [],
          credits: { balance: 10, totalBalance: 20 },
          fetchedAt: new Date().toISOString(),
        };
      },
    },
  });

  const first = h.call('/benefits/refresh', { body: {} });
  const second = h.call('/benefits/refresh', { body: {} });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(refreshCalls, 1);
  release();
  const [a, b] = await Promise.all([first, second]);
  assert.equal(a.body.ok, true);
  assert.equal(b.body.ok, true);
  assert.equal(a.body.cached, false);
  assert.equal(b.body.cached, false);
  assert.equal(refreshCalls, 1);

  const cached = await h.call('/benefits/refresh', { body: {} });
  assert.equal(cached.body.ok, true);
  assert.equal(cached.body.cached, true);
  assert.equal(refreshCalls, 1);

  const fresh = await h.call('/benefits/refresh', { body: { fresh: true } });
  assert.equal(fresh.body.ok, true);
  assert.equal(fresh.body.cached, false);
  assert.equal(refreshCalls, 2);
  await h.cleanup();
});

test('flow history caches by day, supports forced refresh, and handles an expired session', async () => {
  let flowCalls = 0;
  let flowResult = {
    ok: true,
    flows: [{ flowId: 'f1', tradeTime: '2027-01-02 10:00:00', tradeType: '福利', amount: 10 }],
    fetchedAt: new Date().toISOString(),
  };
  const h = await createHarness({
    state: seededState(),
    dependencies: {
      fetchFlowRecords: async () => {
        flowCalls += 1;
        return flowResult;
      },
    },
  });

  const first = await h.call('/benefits/flow', { body: {} });
  assert.equal(first.body.ok, true);
  assert.equal(first.body.flows[0].flowId, 'f1');
  assert.equal(flowCalls, 1);

  const cached = await h.call('/benefits/flow', { body: {} });
  assert.equal(cached.body.ok, true);
  assert.equal(cached.body.cached, true);
  assert.equal(flowCalls, 1);

  const fresh = await h.call('/benefits/flow', { body: { fresh: true } });
  assert.equal(fresh.body.ok, true);
  assert.equal(flowCalls, 2);

  flowResult = { ok: false, reason: 'expired', error: 'SCNet 登录会话已过期' };
  const expired = await h.call('/benefits/flow', { body: { fresh: true } });
  assert.equal(expired.body.ok, false);
  assert.equal(expired.body.code, 'expired');
  assert.equal(expired.body.status.authenticated, false);
  assert.equal(h.payload().session, null);
  assert.equal(h.payload().apiKey, '');
  await h.cleanup();
});

test('manual claims share one single-flight operation across concurrent clicks', async () => {
  let claimed = false;
  let refreshCalls = 0;
  let claimCalls = 0;
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  const h = await createHarness({
    state: seededState(),
    dependencies: {
      refreshBenefits: async () => {
        refreshCalls += 1;
        await gate;
        return {
          ok: true,
          activities: [{
            id: 'daily',
            title: '每日 Token 福利',
            eligible: true,
            hasResource: true,
            claimed,
          }],
          credits: { balance: 10, totalBalance: 20 },
          fetchedAt: new Date().toISOString(),
        };
      },
      claimActivity: async () => {
        claimCalls += 1;
        claimed = true;
        return { ok: true, outcome: 'claimed' };
      },
    },
  });

  const first = h.call('/benefits/claim', { body: {} });
  const second = h.call('/benefits/claim', { body: {} });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(refreshCalls, 1);
  release();
  const [a, b] = await Promise.all([first, second]);
  assert.equal(a.body.ok, true);
  assert.equal(b.body.ok, true);
  assert.equal(a.body.outcome, 'claimed');
  assert.equal(b.body.outcome, 'claimed');
  assert.equal(claimCalls, 1);
  assert.equal(refreshCalls, 2);
  await h.cleanup();
});

test('auto-claim toggle persists, claims once, and validates the enabled field', async () => {
  const h = await createHarness({
    state: seededState({ autoClaim: false }),
  });

  const enabled = await h.call('/benefits/auto-claim', { body: { enabled: true } });
  assert.equal(enabled.body.ok, true);
  assert.equal(enabled.body.claim.outcome, 'claimed');
  assert.equal(h.payload().autoClaim, true);
  assert.equal(h.payload().lastAutoDate, enabled.body.status.today);
  assert.equal(h.payload().lastAutoOutcome, 'claimed');
  assert.equal(h.payload().autoAttempts, 0);

  const disabled = await h.call('/benefits/auto-claim', { body: { enabled: false } });
  assert.equal(disabled.body.ok, true);
  assert.equal(disabled.body.claim, null);
  assert.equal(h.payload().autoClaim, false);

  const invalid = await h.call('/benefits/auto-claim', { body: { enabled: 'yes' } });
  assert.equal(invalid.body.ok, false);
  assert.equal(invalid.body.code, 'invalid_request');
  await h.cleanup();
});

test('logout revokes the remote session and removes local credentials', async () => {
  let logoutJar;
  const h = await createHarness({
    state: seededState(),
    dependencies: {
      logoutPlatform: async (jar) => { logoutJar = jar; },
    },
  });
  const response = await h.call('/logout', { body: {} });
  assert.equal(response.body.ok, true);
  assert.deepEqual(logoutJar, { 'scnet.sid': 'sid-seed' });
  assert.equal(h.payload().session, null);
  assert.equal(h.payload().apiKey, '');
  assert.equal(h.payload().username, '');
  assert.equal(response.body.status.authenticated, false);
  await h.cleanup();
});
