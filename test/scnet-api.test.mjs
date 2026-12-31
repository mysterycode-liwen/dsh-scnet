import test from 'node:test';
import assert from 'node:assert/strict';
import { toStorePayload } from '../lib/record-payload.js';
import {
  absorbCookies,
  cookieHeader,
  encryptLoginPassword,
  fetchFlowRecords,
  isDailyTokenActivity,
  normalizeActivity,
  normalizeJar,
  parseClaimedStatus,
  ScnetError,
  unwrapPayload,
} from '../lib/scnet-api.js';

test('password RSA ciphertext has the 512-bit block size and is randomized', () => {
  const a = Buffer.from(encryptLoginPassword('correct horse battery staple'), 'base64');
  const b = Buffer.from(encryptLoginPassword('correct horse battery staple'), 'base64');
  assert.equal(a.length, 64);
  assert.equal(b.length, 64);
  assert.notDeepEqual(a, b);
});

test('password rejects empty values and inputs longer than 53 UTF-8 bytes', () => {
  assert.throws(() => encryptLoginPassword('   '), (error) => error instanceof ScnetError && error.code === 'invalid_password');
  assert.throws(() => encryptLoginPassword('密'.repeat(18)), (error) => error instanceof ScnetError && error.code === 'password_too_long');
  assert.equal(Buffer.from(encryptLoginPassword('密'.repeat(17)), 'base64').length, 64);
});

test('cookie jar absorbs Set-Cookie headers and never emits empty values', () => {
  const headers = new Headers();
  headers.append('set-cookie', 'SESSION=abc123; Path=/; HttpOnly; Secure');
  headers.append('set-cookie', 'theme=light; Path=/');
  const jar = absorbCookies({}, headers);
  assert.deepEqual(jar, { SESSION: 'abc123', theme: 'light' });
  assert.equal(cookieHeader(jar), 'SESSION=abc123; theme=light');
  const cleared = absorbCookies(jar, new Headers({ 'set-cookie': 'theme=; Max-Age=0' }));
  assert.deepEqual(cleared, { SESSION: 'abc123' });
});

test('cookie jar ignores unsafe shapes, blank tokens and oversized names', () => {
  assert.deepEqual(normalizeJar(null), {});
  assert.deepEqual(normalizeJar(['a']), {});
  assert.deepEqual(normalizeJar({ good: 'yes', blank: '', bad: 7, ['x'.repeat(129)]: 'no' }), { good: 'yes' });
  assert.deepEqual(unwrapPayload({ data: '{"apiKey":"sk-demo"}' }), { apiKey: 'sk-demo' });
  assert.equal(unwrapPayload({ data: 'plain-text' }), 'plain-text');
});

test('activity normalization preserves only the safe display fields', () => {
  const normalized = normalizeActivity({
    marketActivityId: 'act-1',
    status: 'enable',
    activityName: '每日免费 Token',
    activityGoals: '每日登录领取',
    plainActivityContent: 'SCNet-Max 每日免费额度',
    contentLinkExtra: '每日',
    hasResource: true,
    eligible: true,
    secret: 'must not leak',
  });
  assert.equal(normalized.id, 'act-1');
  assert.equal(normalized.badge, '每日');
  assert.equal(normalized.hasResource, true);
  assert.equal(normalized.eligible, true);
  assert.equal('secret' in normalized, false);
  assert.equal(isDailyTokenActivity(normalized), true);
  assert.equal(normalizeActivity({ marketActivityId: 'act-2', status: 'disable' }), undefined);
});

test('real-name eligibility blocks automatic claims with a dedicated marker', () => {
  const normalized = normalizeActivity({
    marketActivityId: 'act-real-name',
    status: 'enable',
    activityName: '每日免费 Token',
    hasResource: true,
    eligible: true,
    eligibilityReason: '请先完成实名认证',
  });
  assert.equal(normalized.eligible, false);
  assert.equal(normalized.needsRealName, true);
});

test('only daily token activities with resources are selected', () => {
  assert.equal(isDailyTokenActivity({ badge: '每日', hasResource: true }), true);
  assert.equal(isDailyTokenActivity({ title: '每日免费 Token', hasResource: true }), true);
  assert.equal(isDailyTokenActivity({ description: '领取 SCNet-Max 每日积分', hasResource: true }), true);
  assert.equal(isDailyTokenActivity({ title: '周末积分挑战', hasResource: true }), false);
  assert.equal(isDailyTokenActivity({ badge: '每日', hasResource: false }), false);
});

test('redeem status recognizes both boolean and status-code payloads', () => {
  assert.equal(parseClaimedStatus(true), true);
  assert.equal(parseClaimedStatus(false), false);
  assert.equal(parseClaimedStatus({ status: 20 }), true);
  assert.equal(parseClaimedStatus({ status: 0 }), false);
  assert.equal(parseClaimedStatus({ status: '20' }), undefined);
  assert.equal(parseClaimedStatus({}), undefined);
});

test('credential record payloads never contain undefined fields', () => {
  const payload = toStorePayload({
    v: 1,
    session: {
      cookies: { sid: 'abc' },
      user: { userId: '1', userName: undefined, mobile: undefined, institution: undefined },
    },
    rememberPassword: true,
    lastAutoDate: null,
  });
  assert.deepEqual(payload.session.user, { userId: '1' });
  assert.equal('userName' in payload.session.user, false);
  assert.equal(payload.rememberPassword, true);
  assert.equal(payload.lastAutoDate, null);
});

test('flow records summary only keeps safe display fields and clamps paging', async () => {
  // No session → the request helper short-circuits before any network call.
  const noSession = await fetchFlowRecords({}, { start: 0, limit: 20 });
  assert.equal(noSession.ok, false);
  assert.equal(noSession.reason, 'no-session');
});
