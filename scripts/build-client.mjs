// Assembles the single-file browser client from lib/client-parts and inlines
// the credential-vault bridge. lib/client.js is loaded as one module by DSH,
// so it cannot import sibling files at runtime.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const bridgePath = path.join(root, 'lib', 'vault-bridge.js');
const clientPath = path.join(root, 'lib', 'client.js');
const partsDir = path.join(root, 'lib', 'client-parts');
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

export function listClientParts(dir = partsDir) {
  return fs.readdirSync(dir)
    .filter((name) => name.endsWith('.js'))
    .sort();
}

export function assembleClientSource(parts, bridgeSource) {
  if (!Array.isArray(parts) || parts.length === 0) {
    throw new Error('no client source parts found in lib/client-parts');
  }
  const assembled = buildClientSource(parts.join('\n'), bridgeSource);
  return assembled.endsWith('\n') ? assembled : `${assembled}\n`;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const bridgeSource = fs.readFileSync(bridgePath, 'utf8');
  const parts = listClientParts().map((name) => fs.readFileSync(path.join(partsDir, name), 'utf8').replace(/\s+$/, ''));
  if (parts.length === 0) throw new Error('no client source parts found in lib/client-parts');
  const next = assembleClientSource(parts, bridgeSource);
  const current = fs.existsSync(clientPath) ? fs.readFileSync(clientPath, 'utf8') : '';
  if (next !== current) {
    fs.writeFileSync(clientPath, next);
    console.log('[build-client] assembled lib/client-parts and inlined lib/vault-bridge.js into lib/client.js');
  } else {
    console.log('[build-client] lib/client.js is up to date');
  }
}
