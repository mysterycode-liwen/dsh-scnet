// Inlines the credential-vault bridge source into lib/client.js.
// lib/client.js is loaded as a single browser module by DSH, so it cannot
// import sibling files at runtime; lib/vault-bridge.js stays the source of truth.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const bridgePath = path.join(root, 'lib', 'vault-bridge.js');
const clientPath = path.join(root, 'lib', 'client.js');
const START = '    /* @vault-bridge:start */';
const END = '    /* @vault-bridge:end */';

export function renderBridgeBlock(bridgeSource) {
  const lines = bridgeSource.replace(/\r\n/g, '\n').split('\n');
  const startIdx = lines.findIndex((line) => line.startsWith('export function createVaultV1Client'));
  if (startIdx < 0) throw new Error('createVaultV1Client export not found in lib/vault-bridge.js');
  // Drop the module header comment; keep only the function definition and body.
  const body = lines.slice(startIdx).join('\n').replace(/\s+$/, '').replace(/^export (function createVaultV1Client)/, '$1');
  return body.split('\n').map((line) => (line.length ? `    ${line}` : '')).join('\n');
}

export function buildClientSource(clientSource, bridgeSource) {
  const start = clientSource.indexOf(START);
  const end = clientSource.indexOf(END);
  if (start < 0 || end < 0 || end < start) throw new Error('vault-bridge markers not found in lib/client.js');
  const block = renderBridgeBlock(bridgeSource);
  return `${clientSource.slice(0, start)}${START}\n${block}\n${clientSource.slice(end)}`;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const bridgeSource = fs.readFileSync(bridgePath, 'utf8');
  const clientSource = fs.readFileSync(clientPath, 'utf8');
  const next = buildClientSource(clientSource, bridgeSource);
  if (next !== clientSource) {
    fs.writeFileSync(clientPath, next);
    console.log('[build-client] inlined lib/vault-bridge.js into lib/client.js');
  } else {
    console.log('[build-client] lib/client.js is up to date');
  }
}
