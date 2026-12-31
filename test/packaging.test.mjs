import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const root = new URL('../', import.meta.url);
const pkg = JSON.parse(readFileSync(new URL('package.json', root), 'utf8'));
const clientSource = readFileSync(new URL('lib/client.js', root), 'utf8');
const bundlePatch = readFileSync(new URL('cordis.patch.yml', root), 'utf8');

test('client bundle registers under the published package name', () => {
  const match = clientSource.match(/__ModuleLoader__\.load\(\{\s*id:\s*'([^']+)'/);
  assert.ok(match, 'client bundle must declare a module id');
  assert.equal(match[1], pkg.name, 'boot graph id is the package name; a stale short id leaves the client unloaded');
});

test('bundle patch mounts the client package by its published name', () => {
  const escaped = pkg.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  assert.match(bundlePatch, new RegExp(`name:\\s*'${escaped}'`), 'loader row name must resolve to this package.json');
  assert.match(pkg.name, /^@[^/]+\//, 'published package is scoped');
});

test('client still declares dsh.client settings-general and web platform', () => {
  assert.equal(pkg.dsh.client.platform, 'web');
  assert.ok(pkg.dsh.client.inject.includes('@deepseek-ai/dsh-client-ui-settings-general'));
});
