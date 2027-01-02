import test from 'node:test';
import assert from 'node:assert/strict';
import { isAuthFailure, retryStreamOnceOnAuth } from '../lib/stream-retry.js';

const usage = { type: 'usage', usage: { inputTokens: 1, outputTokens: 0 } };
const text = { type: 'text-delta', index: 0, text: 'ok' };
const finishOk = { type: 'finish', reason: { kind: 'stop' } };
const finishAuth = (status = 401) => ({
  type: 'finish',
  reason: { kind: 'error', failure: { message: 'unauthorized', code: 'AUTH', status } },
});

async function collect(iterable) {
  const out = [];
  for await (const chunk of iterable) out.push(chunk);
  return out;
}

test('isAuthFailure recognizes AUTH codes and 401/403 statuses, not quoted proxy errors', () => {
  assert.equal(isAuthFailure({ code: 'AUTH' }), true);
  assert.equal(isAuthFailure({ status: 401 }), true);
  assert.equal(isAuthFailure({ failure: { status: 403 } }), true);
  assert.equal(isAuthFailure(new Error('API error (401): invalid key')), true);
  assert.equal(isAuthFailure(new Error('500: gateway quoted an upstream 401')), false);
  assert.equal(isAuthFailure({ code: 'RATE_LIMIT', status: 429 }), false);
});

test('AUTH finish before content refreshes the key and emits only the retried stream', async () => {
  let calls = 0;
  let refreshes = 0;
  const output = await collect(retryStreamOnceOnAuth(
    () => {
      calls += 1;
      return calls === 1
        ? (async function* () { yield usage; yield finishAuth(401); })()
        : (async function* () { yield usage; yield text; yield finishOk; })();
    },
    { refresh: async () => { refreshes += 1; return true; } },
  ));
  assert.equal(calls, 2);
  assert.equal(refreshes, 1);
  assert.deepEqual(output, [usage, text, finishOk]);
});

test('failed refresh keeps the original AUTH finish and does not retry', async () => {
  let calls = 0;
  const output = await collect(retryStreamOnceOnAuth(
    () => {
      calls += 1;
      return (async function* () { yield usage; yield finishAuth(403); })();
    },
    { refresh: async () => false },
  ));
  assert.equal(calls, 1);
  assert.deepEqual(output, [usage, finishAuth(403)]);
});

test('a second AUTH failure after retry is surfaced without looping', async () => {
  let calls = 0;
  const output = await collect(retryStreamOnceOnAuth(
    () => {
      calls += 1;
      return (async function* () { yield usage; yield finishAuth(401); })();
    },
    { refresh: async () => true },
  ));
  assert.equal(calls, 2);
  assert.deepEqual(output, [usage, finishAuth(401)]);
});

test('does not retry after content was already emitted or for unrelated failures', async () => {
  let refreshes = 0;
  const authAfterText = await collect(retryStreamOnceOnAuth(
    () => (async function* () { yield text; yield finishAuth(401); })(),
    { refresh: async () => { refreshes += 1; return true; } },
  ));
  assert.deepEqual(authAfterText, [text, finishAuth(401)]);

  const serverFailure = await collect(retryStreamOnceOnAuth(
    () => (async function* () {
      yield usage;
      yield { type: 'finish', reason: { kind: 'error', failure: { code: 'SERVER', status: 500 } } };
    })(),
    { refresh: async () => { refreshes += 1; return true; } },
  ));
  assert.equal(serverFailure.length, 2);
  assert.equal(refreshes, 0);
});

test('AUTH thrown before any chunk also refreshes and retries exactly once', async () => {
  let calls = 0;
  const output = await collect(retryStreamOnceOnAuth(
    () => {
      calls += 1;
      if (calls === 1) return (async function* () { throw Object.assign(new Error('unauthorized'), { code: 'AUTH' }); })();
      return (async function* () { yield text; yield finishOk; })();
    },
    { refresh: async () => true },
  ));
  assert.equal(calls, 2);
  assert.deepEqual(output, [text, finishOk]);
});
