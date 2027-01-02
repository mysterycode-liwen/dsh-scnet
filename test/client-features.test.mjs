import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const root = new URL('../', import.meta.url);
const clientSource = readFileSync(new URL('lib/client.js', root), 'utf8');
const serverSource = readFileSync(new URL('lib/index.js', root), 'utf8');

test('composer dock matches the SCNet provider rather than one fixed model', () => {
  const activeLine = clientSource.match(/const active = Boolean\([^;]+?\);/g) || [];
  assert.ok(activeLine.length > 0, 'dock active check should exist');
  assert.ok(activeLine.every((line) => !line.includes('selection.model')), 'dock must not pin a single model id');
  assert.ok(activeLine.some((line) => line.includes('selection.provider === PROVIDER_ID')));
});

test('composer dock throttles polling, retries errors and warns on low balance', () => {
  assert.match(clientSource, /DOCK_REFRESH_INTERVAL_MS = 60_000/);
  assert.match(clientSource, /DOCK_MIN_REFRESH_GAP_MS = 30_000/);
  assert.match(clientSource, /DOCK_RETRY_DELAY_MS = 30_000/);
  assert.match(clientSource, /DOCK_LOW_BALANCE_THRESHOLD = 1_000_000/);
  assert.match(clientSource, /dsh-scnet-credits-pill-low/);
});

test('settings page loads today flow ledger and can force a fresh query', () => {
  assert.match(clientSource, /benefitsFlow:\s*'\/plugins\/dsh-scnet\/benefits\/flow'/);
  assert.match(clientSource, /function FlowSection\(/);
  assert.match(clientSource, /fresh:\s*reloadTick > 0/);
  assert.match(serverSource, /route\('\/benefits\/flow'/);
  assert.match(serverSource, /requestBody\.fresh === true/);
});

test('daily auto-claim switch turns green when checked', () => {
  assert.match(
    clientSource,
    /\.dsh-scnet-switch-input:checked \+ \.dsh-scnet-switch-track\s*\{\s*background-color:\s*#16a34a\s*!important;/,
  );
});

test('settings page no longer collects or stores a remembered password', () => {
  assert.doesNotMatch(clientSource, /rememberPassword|记住密码|hasSavedPassword/);
  assert.doesNotMatch(serverSource, /rememberPassword:\s*remember|password:\s*remember\s*\?/);
  assert.match(serverSource, /scrubLegacyPassword/);
  assert.match(serverSource, /const \{ password: _legacyPassword, rememberPassword: _legacyRemember, \.\.\.rest \} = base;/);
});

test('benefits refresh uses the cache unless the caller explicitly forces a refresh', () => {
  assert.match(clientSource, /api\(API\.benefitsRefresh, \{ fresh: Boolean\(force\) \}\)/);
  assert.match(clientSource, /runAction\('refresh', API\.benefitsRefresh, \{ fresh: true \}/);
  assert.match(serverSource, /isBenefitsCacheFresh\(benefitsCache/);
  assert.match(serverSource, /benefitsRefreshInflight/);
  assert.match(serverSource, /persistCookies/);
});

test('settings polling pauses while the tab is hidden', () => {
  assert.match(clientSource, /document\.visibilityState === 'hidden'\) return;\s*void loadStatus\(true\)/);
  assert.match(clientSource, /addEventListener\('visibilitychange', onVisibility\)/);
  assert.match(clientSource, /removeEventListener\('visibilitychange', onVisibility\)/);
});

test('host auto-claim retries failures with a reservation and daily cap', () => {
  assert.match(serverSource, /planAutoAttempt\(state, today, \{ force \}\)/);
  assert.match(serverSource, /planAutoOutcome\(\{ today, outcome, message, attempts: plan\.attempts \}\)/);
  assert.match(serverSource, /savePatch\(\(cur\) => cur\.session\?\.user\?\.userId === userId \? plan\.reservation : \{\}\)/);
  assert.match(serverSource, /maxAttempts: MAX_AUTO_ATTEMPTS_PER_DAY/);
  assert.match(serverSource, /let sessionExpired = false;/);
  assert.match(serverSource, /outcome = 'session-expired'/);
});

test('a key refresh that finishes after logout cannot write an API key back', () => {
  assert.match(serverSource, /if \(!cur\.session \|\| \(userId && cur\.session\.user\?\.userId !== userId\)\) return \{\};/);
  assert.match(serverSource, /if \(!committed\) \{\s*return \{ ok: false, code: 'not_logged_in'/);
});

test('manual and automatic claims share one single-flight lock', () => {
  assert.match(serverSource, /function withClaimLock\(operation\)/);
  assert.match(serverSource, /if \(claimInflight\) return claimInflight;/);
  assert.match(serverSource, /return withClaimLock\(\(\) => runClaimUnlocked\(kind\)\);/);
  assert.match(serverSource, /const task = withClaimLock\(async \(\) => \{/);
  assert.match(serverSource, /result = await runClaimUnlocked\('auto'\);/);
  assert.match(serverSource, /autoClaimInflight = task\.finally\(\(\) => \{\s*autoClaimInflight = undefined;/);
});

test('model streams refresh an expired key once after an auth failure', () => {
  assert.match(serverSource, /class ScnetPiAiAdapter extends PiAiAdapter/);
  assert.match(serverSource, /retryStreamOnceOnAuth\(/);
  assert.match(serverSource, /refreshAfterAuthFailure/);
  assert.match(serverSource, /模型服务 Key 已因 401\/403 自动刷新/);
});

test('CI verifies built client output and package contents before release', () => {
  const workflow = readFileSync(new URL('.github/workflows/test.yml', root), 'utf8');
  assert.match(workflow, /npm run build/);
  assert.match(workflow, /git diff --exit-code -- lib\/client\.js/);
  assert.match(workflow, /npm pack --dry-run/);
});
