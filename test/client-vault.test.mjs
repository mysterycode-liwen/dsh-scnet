// Offline tests for the credential-vault integration in lib/client.js.
// No real vault data, browser, or network is touched: a fake vault bridge
// implements the same ECDH + AES-GCM protocol with Node's WebCrypto.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { webcrypto } from 'node:crypto';
import { assembleClientSource, buildClientSource, renderBridgeBlock } from '../scripts/build-client.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const clientSource = fs.readFileSync(path.join(root, 'lib', 'client.js'), 'utf8');
const bridgeSource = fs.readFileSync(path.join(root, 'lib', 'vault-bridge.js'), 'utf8');

const BRIDGE_KEY = '@mysterycode-liwen/dsh-credential-vault/bridge/v1';
const REGISTRY_KEY = '@mysterycode-liwen/dsh-credential-vault/registry/v1';

function extractBridgeFactory() {
  const start = clientSource.indexOf('    /* @vault-bridge:start */');
  const end = clientSource.indexOf('    /* @vault-bridge:end */', start);
  assert.ok(start >= 0 && end > start, 'vault-bridge markers not found in lib/client.js');
  const source = clientSource.slice(start, end);
  assert.equal(source.includes('module.exports'), false, 'embedded bridge must not overwrite module.exports');
  // Evaluating the embedded block returns the createVaultV1Client factory.
  return new Function(`${source}\nreturn createVaultV1Client;`)();
}

test('lib/client.js embeds the exact bridge source from lib/vault-bridge.js', () => {
  const expected = renderBridgeBlock(bridgeSource);
  const start = clientSource.indexOf('    /* @vault-bridge:start */\n');
  const end = clientSource.indexOf('\n    /* @vault-bridge:end */');
  assert.ok(start >= 0 && end > start, 'vault-bridge markers not found in lib/client.js');
  const actual = clientSource.slice(start + '    /* @vault-bridge:start */\n'.length, end);
  assert.equal(actual, expected, 'run `npm run build` after editing lib/vault-bridge.js');
  assert.equal(buildClientSource(clientSource, bridgeSource), clientSource);
});

test('lib/client.js matches the ordered lib/client-parts source fragments', () => {
  const partsDir = path.join(root, 'lib', 'client-parts');
  const parts = fs.readdirSync(partsDir)
    .filter((name) => name.endsWith('.js'))
    .sort()
    .map((name) => fs.readFileSync(path.join(partsDir, name), 'utf8').replace(/\s+$/, ''));
  assert.ok(parts.length >= 6, 'client source should stay split into ordered fragments');
  const assembled = assembleClientSource(parts, bridgeSource);
  assert.equal(assembled, clientSource, 'run `npm run build` after editing lib/client-parts');
});

// Mirror the vault's own discovery rules (dsh-credential-vault/index.js).
function stripJsComments(src) {
  return src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');
}

function discoverBridgeIdentities(src) {
  const clean = stripJsComments(src);
  const declRe = /createVaultV1Client\s*\(\s*\{([\s\S]*?)\}\s*\)/g;
  const callerRe = /callerId\s*:\s*['"]([^'"]+)['"]/;
  const labelRe = /label\s*:\s*['"]([^'"]+)['"]/;
  const out = [];
  let match;
  while ((match = declRe.exec(clean))) {
    const caller = match[1].match(callerRe);
    if (!caller) continue;
    const label = match[1].match(labelRe);
    out.push({ id: caller[1], label: label ? label[1] : '' });
  }
  return out;
}

function b64uToBytes(value) {
  return new Uint8Array(Buffer.from(value.replace(/-/g, '+').replace(/_/g, '/'), 'base64'));
}

function bytesToB64u(bytes) {
  return Buffer.from(bytes).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

// Fake vault side of the bridge protocol. It enforces the same rule as the
// real vault: only entries whose accessPlugins include the caller are returned.
function createFakeVaultBridge(entries) {
  const subtle = webcrypto.subtle;
  const state = { helloCount: 0, criteria: null };
  return {
    state,
    version: 1,
    async hello() {
      state.helloCount += 1;
      const pair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
      this._privateKey = pair.privateKey;
      this._sessionId = `session-${state.helloCount}`;
      return { sessionId: this._sessionId, publicKeyJwk: await subtle.exportKey('jwk', pair.publicKey) };
    },
    async query(request) {
      if (!request || request.sessionId !== this._sessionId) return { error: 'UNKNOWN_SESSION' };
      this._sessionId = '';
      const peer = await subtle.importKey('jwk', request.publicKeyJwk, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
      const bits = await subtle.deriveBits({ name: 'ECDH', public: peer }, this._privateKey, 256);
      const aesKey = await subtle.importKey('raw', bits, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
      const criteria = JSON.parse(new TextDecoder().decode(await subtle.decrypt({ name: 'AES-GCM', iv: b64uToBytes(request.iv) }, aesKey, b64uToBytes(request.ciphertext))));
      state.criteria = criteria;
      const caller = String(criteria.callerId || '').split('/').pop();
      const visible = caller
        ? entries.filter((entry) => Array.isArray(entry.accessPlugins) && entry.accessPlugins.some((id) => String(id).split('/').pop() === caller))
        : [];
      const iv = webcrypto.getRandomValues(new Uint8Array(12));
      const ciphertext = await subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, new TextEncoder().encode(JSON.stringify({ entries: visible })));
      return { iv: bytesToB64u(iv), ciphertext: bytesToB64u(new Uint8Array(ciphertext)) };
    },
  };
}

const SAMPLE_ENTRIES = [
  { id: 'e1', title: 'SCNet 主账号', category: 'account', username: '13800000000', password: 'pw-1', accessPlugins: ['dsh-scnet'] },
  { id: 'e2', title: 'SCNet 密钥', category: 'apikey', apiKey: 'sk-2', accessPlugins: ['@mysterycode-liwen/dsh-scnet'] },
  { id: 'e3', title: '其他账号', category: 'account', username: 'other', password: 'pw-3', accessPlugins: ['dsh-mail'] },
  { id: 'e4', title: '未授权', category: 'account', username: 'none', password: 'pw-4', accessPlugins: [] },
];

test('vault discovery finds SCNet as an authorizable target in lib/client.js', () => {
  assert.deepEqual(discoverBridgeIdentities(clientSource), [{ id: 'dsh-scnet', label: 'SCNet' }]);
});

test('bridge client announces itself and degrades cleanly without the vault', async () => {
  const createVaultV1Client = extractBridgeFactory();
  const win = { crypto: webcrypto, btoa, atob };
  const client = createVaultV1Client({ callerId: 'dsh-scnet', label: 'SCNet', window: win });
  assert.equal(client.isAvailable(), false);
  assert.deepEqual(win[REGISTRY_KEY].plugins.map((p) => ({ id: p.id, label: p.label })), [{ id: 'dsh-scnet', label: 'SCNet' }]);
  await assert.rejects(client.query({ category: 'all' }), /NOT_INSTALLED/);
  assert.equal(client.secretOf(null), '');
  assert.equal(client.secretOf({ password: 'a', apiKey: 'b' }), 'a');
  assert.equal(client.secretOf({ apiKey: 'b' }), 'b');
});

test('query returns only entries authorized for dsh-scnet over the encrypted bridge', async () => {
  const createVaultV1Client = extractBridgeFactory();
  const bridge = createFakeVaultBridge(SAMPLE_ENTRIES);
  const win = { crypto: webcrypto, btoa, atob, [BRIDGE_KEY]: bridge };
  const client = createVaultV1Client({ callerId: 'dsh-scnet', label: 'SCNet', window: win });
  assert.equal(client.isAvailable(), true);
  const entries = await client.query({ category: 'all', limit: 100 });
  assert.deepEqual(entries.map((e) => e.id), ['e1', 'e2']);
  assert.equal(client.secretOf(entries[0]), 'pw-1');
  assert.equal(client.secretOf(entries[1]), 'sk-2');
  assert.equal(entries[0].username, '13800000000');
  assert.equal(bridge.state.helloCount, 1);
  assert.deepEqual(bridge.state.criteria, { category: 'all', title: '', limit: 100, callerId: 'dsh-scnet' });
  // Each query performs a fresh hello handshake instead of reusing a session.
  await client.query({ category: 'all' });
  assert.equal(bridge.state.helloCount, 2);
});

test('a caller without identity receives no vault entries', async () => {
  const createVaultV1Client = extractBridgeFactory();
  const bridge = createFakeVaultBridge(SAMPLE_ENTRIES);
  const win = { crypto: webcrypto, btoa, atob, [BRIDGE_KEY]: bridge };
  const client = createVaultV1Client({ window: win, label: 'No Identity' });
  const entries = await client.query({ category: 'all' });
  assert.deepEqual(entries, []);
  assert.equal(bridge.state.criteria.callerId, '');
});
