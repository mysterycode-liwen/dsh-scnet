import test from 'node:test';
import assert from 'node:assert/strict';
import {
  AUTO_RETRY_DELAYS_MS,
  MAX_AUTO_ATTEMPTS_PER_DAY,
  autoRetryDelayMs,
  autoAttemptsToday,
  planAutoAttempt,
  planAutoOutcome,
} from '../lib/claim-policy.js';
import { BENEFITS_CACHE_TTL_MS, isBenefitsCacheFresh, sameCookies } from '../lib/cache-policy.js';

const TODAY = '2027-01-02';
const NOW = Date.parse('2027-01-02T04:00:00.000Z');

test('auto claim first attempt of the day is allowed and reserved before network work', () => {
  const plan = planAutoAttempt({}, TODAY, { now: NOW });
  assert.equal(plan.allowed, true);
  assert.equal(plan.attempts, 1);
  assert.equal(plan.reservation.lastAutoAttemptDate, TODAY);
  assert.equal(plan.reservation.autoAttempts, 1);
  assert.equal(plan.reservation.lastAutoAttemptAt, new Date(NOW).toISOString());
});

test('auto claim does not repeat after a definitive outcome on the same Beijing day', () => {
  const state = { lastAutoDate: TODAY, lastAutoAttemptDate: TODAY, autoAttempts: 0 };
  assert.deepEqual(planAutoAttempt(state, TODAY, { now: NOW }), {
    allowed: false,
    reason: 'already-attempted-today',
  });
  assert.equal(planAutoAttempt(state, '2027-01-03', { now: NOW }).allowed, true);
});

test('retryable failure backs off 5/15/30 minutes and stops after four attempts', () => {
  assert.deepEqual(AUTO_RETRY_DELAYS_MS, [5 * 60_000, 15 * 60_000, 30 * 60_000]);
  assert.equal(autoRetryDelayMs(1), 5 * 60_000);
  assert.equal(autoRetryDelayMs(2), 15 * 60_000);
  assert.equal(autoRetryDelayMs(3), 30 * 60_000);
  assert.equal(autoRetryDelayMs(4), null);

  const afterFirst = planAutoOutcome({ today: TODAY, outcome: 'failed', message: '网络抖动', attempts: 1, now: NOW });
  assert.equal(afterFirst.autoRetryAt, new Date(NOW + 5 * 60_000).toISOString());
  assert.equal(afterFirst.lastAutoDate, undefined, 'a failed attempt must not mark the day complete');
  assert.equal(planAutoAttempt({ ...afterFirst, lastAutoAttemptDate: TODAY }, TODAY, { now: NOW + 60_000 }).reason, 'retry-backoff');
  assert.equal(planAutoAttempt({ ...afterFirst, lastAutoAttemptDate: TODAY }, TODAY, { now: NOW + 5 * 60_000 }).allowed, true);

  const exhausted = planAutoOutcome({ today: TODAY, outcome: 'failed', message: '仍失败', attempts: MAX_AUTO_ATTEMPTS_PER_DAY, now: NOW });
  assert.equal(exhausted.autoRetryAt, null);
  assert.equal(exhausted.autoAttempts, MAX_AUTO_ATTEMPTS_PER_DAY);
  assert.deepEqual(planAutoAttempt({ ...exhausted, lastAutoAttemptDate: TODAY }, TODAY, { now: NOW + 24 * 60 * 60 * 1000 }), {
    allowed: false,
    reason: 'daily-retry-limit',
  });
});

test('definitive outcomes complete the day; claimed and real-name outcomes are not retried', () => {
  for (const outcome of ['claimed', 'already', 'nothing', 'real-name-required', 'session-expired', 'login-required']) {
    const patch = planAutoOutcome({ today: TODAY, outcome, message: 'done', attempts: 2, now: NOW });
    assert.equal(patch.lastAutoDate, TODAY, outcome);
    assert.equal(patch.autoRetryAt, null, outcome);
    assert.equal(patch.autoAttempts, 0, outcome);
  }
});

test('attempts are counted only for the current Beijing day', () => {
  assert.equal(autoAttemptsToday({ lastAutoAttemptDate: TODAY, autoAttempts: 3 }, TODAY), 3);
  assert.equal(autoAttemptsToday({ lastAutoAttemptDate: '2027-01-01', autoAttempts: 3 }, TODAY), 0);
  assert.equal(autoAttemptsToday(null, TODAY), 0);
});

test('benefits cache is fresh only for the same user/day within TTL', () => {
  const cache = { userId: 'u1', date: TODAY, cachedAt: NOW, fetchedAt: new Date(NOW).toISOString() };
  assert.equal(isBenefitsCacheFresh(cache, { userId: 'u1', today: TODAY, now: NOW + 1_000 }), true);
  assert.equal(isBenefitsCacheFresh(cache, { userId: 'u1', today: TODAY, now: NOW + BENEFITS_CACHE_TTL_MS }), false);
  assert.equal(isBenefitsCacheFresh(cache, { userId: 'u2', today: TODAY, now: NOW + 1_000 }), false);
  assert.equal(isBenefitsCacheFresh(cache, { userId: 'u1', today: '2027-01-03', now: NOW + 1_000 }), false);
  assert.equal(isBenefitsCacheFresh({ ...cache, cachedAt: undefined }, { userId: 'u1', today: TODAY, now: NOW + 1_000 }), true);
  assert.equal(isBenefitsCacheFresh({ ...cache, cachedAt: 'nope' }, { userId: 'u1', today: TODAY, now: NOW }), true, 'legacy entries fall back to fetchedAt');
  assert.equal(isBenefitsCacheFresh({ ...cache, cachedAt: 'nope', fetchedAt: 'also-nope' }, { userId: 'u1', today: TODAY, now: NOW }), false);
});

test('cookie equality compares normalized cookie maps without object identity', () => {
  assert.equal(sameCookies({ a: '1', b: '2' }, { b: '2', a: '1' }), true);
  assert.equal(sameCookies({ a: '1' }, { a: '2' }), false);
  assert.equal(sameCookies({ a: '1' }, { a: '1', b: '2' }), false);
  assert.equal(sameCookies(null, {}), true);
});
