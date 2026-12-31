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
