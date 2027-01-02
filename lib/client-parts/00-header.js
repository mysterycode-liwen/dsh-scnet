// Single-file browser client: the module wrapper and vault slot.
// All files in lib/client-parts are concatenated by scripts/build-client.mjs;
// lib/client.js remains the generated file loaded by DSH at runtime.
window.__ModuleLoader__.load({
  id: '@mysterycode-liwen/dsh-scnet',
  factory: (require) => {
    const module = { exports: {} };
    const exports = module.exports;
    Object.defineProperty(exports, Symbol.toStringTag, { value: 'Module' });
    const react = require('react');
    const h = react.createElement;
    const { useCallback, useEffect, useRef, useState, useSyncExternalStore } = react;

    /* @vault-bridge:start */
    /* @vault-bridge:end */
