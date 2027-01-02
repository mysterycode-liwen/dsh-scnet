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
    function createVaultV1Client(options) {
      options = options || {};
      // Identity declared by the calling plugin. The vault only returns credentials
      // whose "accessible plugins" list includes this id. Without it, nothing is returned.
      var callerId = typeof options.callerId === 'string' && options.callerId.trim() ? options.callerId.trim() : '';
      var win = options.window || (typeof window !== 'undefined' ? window : null);
      var BRIDGE_KEY = '@mysterycode-liwen/dsh-credential-vault/bridge/v1';
      var REGISTRY_KEY = '@mysterycode-liwen/dsh-credential-vault/registry/v1';
      // Announce this plugin to the vault's authorizable-target picker. This is
      // plain global bookkeeping, independent of whether the vault is installed,
      // so a plugin author only has to create the client as usual -- no extra step
      // and no vault release when a new plugin appears.
      function selfRegister() {
        try {
          if (!win) return;
          var g = win[REGISTRY_KEY];
          if (!g || !Array.isArray(g.plugins)) { g = { version: 1, plugins: [] }; win[REGISTRY_KEY] = g; }
          if (!callerId) return;
          var label = (typeof options.label === 'string' && options.label.trim()) ? options.label.trim() : callerId;
          for (var i = 0; i < g.plugins.length; i++) {
            if (g.plugins[i] && g.plugins[i].id === callerId) return;
          }
          g.plugins.push({ id: callerId, label: label });
        } catch (e) {}
      }

      function cryptoObj() {
        return (win && win.crypto) || (typeof globalThis !== 'undefined' && globalThis.crypto) || null;
      }
      function subtle() {
        var c = cryptoObj();
        return c && c.subtle ? c.subtle : null;
      }
      function randomFill(bytes) {
        var c = cryptoObj();
        if (!c || !c.getRandomValues) throw new Error('NO_CRYPTO');
        c.getRandomValues(bytes);
        return bytes;
      }
      function toB64u(bytes) {
        var s = '';
        for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
        var btoaFn = options.btoa || (typeof btoa === 'function' ? btoa : (win && win.btoa));
        return btoaFn(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
      }
      function fromB64u(str) {
        var s = String(str).replace(/-/g, '+').replace(/_/g, '/');
        while (s.length % 4) s += '=';
        var atobFn = options.atob || (typeof atob === 'function' ? atob : (win && win.atob));
        var bin = atobFn(s), out = new Uint8Array(bin.length);
        for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
        return out;
      }
      function enc(str) { return new TextEncoder().encode(str); }
      function dec(bytes) { return new TextDecoder().decode(bytes); }

      function bridge() {
        if (!win || !win[BRIDGE_KEY]) return null;
        var b = win[BRIDGE_KEY];
        return b && b.version === 1 && typeof b.hello === 'function' && typeof b.query === 'function' ? b : null;
      }

      function generatePair(s) {
        return s.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
      }
      function deriveKey(s, priv, peerJwk) {
        return s.importKey('jwk', peerJwk, { name: 'ECDH', namedCurve: 'P-256' }, false, [])
          .then(function (pub) { return s.deriveBits({ name: 'ECDH', public: pub }, priv, 256); })
          .then(function (bits) { return s.importKey('raw', bits, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']); });
      }
      function seal(s, key, obj) {
        var iv = randomFill(new Uint8Array(12));
        return s.encrypt({ name: 'AES-GCM', iv: iv }, key, enc(JSON.stringify(obj)))
          .then(function (ct) { return { iv: toB64u(iv), ciphertext: toB64u(new Uint8Array(ct)) }; });
      }
      function open(s, key, payload) {
        if (!payload || typeof payload.iv !== 'string' || typeof payload.ciphertext !== 'string') {
          return Promise.reject(new Error('BAD_CIPHERTEXT'));
        }
        return s.decrypt({ name: 'AES-GCM', iv: fromB64u(payload.iv) }, key, fromB64u(payload.ciphertext))
          .then(function (plain) { return JSON.parse(dec(new Uint8Array(plain))); });
      }

      function isAvailable() { return !!bridge(); }

      function query(criteria) {
        criteria = criteria || {};
        var b = bridge();
        if (!b) return Promise.reject(new Error('NOT_INSTALLED'));
        var s = subtle();
        if (!s) return Promise.reject(new Error('NO_CRYPTO'));
        var vaultPub, sessionId, priv, aes;
        return Promise.resolve(b.hello())
          .then(function (hello) {
            if (!hello || !hello.sessionId || !hello.publicKeyJwk) throw new Error('BAD_HELLO');
            sessionId = hello.sessionId;
            vaultPub = hello.publicKeyJwk;
            return generatePair(s);
          })
          .then(function (kp) {
            priv = kp.privateKey;
            return s.exportKey('jwk', kp.publicKey);
          })
          .then(function (pubJwk) {
            return deriveKey(s, priv, vaultPub).then(function (key) {
              aes = key;
              return seal(s, aes, {
                category: criteria.category || 'all',
                title: criteria.title || '',
                limit: criteria.limit || 100,
                callerId: callerId
              }).then(function (sealed) {
                return b.query({
                  sessionId: sessionId,
                  publicKeyJwk: pubJwk,
                  iv: sealed.iv,
                  ciphertext: sealed.ciphertext
                });
              });
            });
          })
          .then(function (result) {
            if (!result) throw new Error('NO_RESPONSE');
            if (result.error) throw new Error(result.error);
            return open(s, aes, result);
          })
          .then(function (plain) { return plain && Array.isArray(plain.entries) ? plain.entries : []; });
      }

      function secretOf(entry) {
        if (!entry) return '';
        var keys = ['password', 'keyValue', 'apiKey', 'content', 'appSecret', 'token', 'encodingAesKey', 'uploadKey'];
        for (var i = 0; i < keys.length; i++) {
          if (typeof entry[keys[i]] === 'string' && entry[keys[i]]) return entry[keys[i]];
        }
        return '';
      }

      selfRegister();
      return {
        version: 1,
        isAvailable: isAvailable,
        query: query,
        secretOf: secretOf,
        _debug: { toB64u: toB64u, fromB64u: fromB64u, deriveKey: deriveKey, seal: seal, open: open }
      };
    }
    /* @vault-bridge:end */
    const SECTION_ID = 'scnet-password';
    const SETTINGS_LABEL = 'SCNet';
    const STYLE_ELEMENT_ID = 'dsh-scnet-ui-styles';
    const PROVIDER_ID = 'scnet-password';
    const STATUS_EVENT = 'dsh-scnet:status';
    const DOCK_REFRESH_INTERVAL_MS = 60_000;
    const DOCK_MIN_REFRESH_GAP_MS = 30_000;
    const DOCK_RETRY_DELAY_MS = 30_000;
    const DOCK_LOW_BALANCE_THRESHOLD = 1_000_000;
    const API = {
      status: '/plugins/dsh-scnet/status',
      prepare: '/plugins/dsh-scnet/login/prepare',
      login: '/plugins/dsh-scnet/login',
      logout: '/plugins/dsh-scnet/logout',
      sessionRefresh: '/plugins/dsh-scnet/session/refresh',
      keyRefresh: '/plugins/dsh-scnet/key/refresh',
      benefitsRefresh: '/plugins/dsh-scnet/benefits/refresh',
      benefitsClaim: '/plugins/dsh-scnet/benefits/claim',
      benefitsFlow: '/plugins/dsh-scnet/benefits/flow',
      autoClaim: '/plugins/dsh-scnet/benefits/auto-claim',
    };
    const REAL_NAME_VERIFY_URL = 'https://www.scnet.cn/ui/console/index.html#/personal/system-safe?entry=identity';

    function announceStatus(status) {
      if (!status || typeof window === 'undefined' || typeof window.dispatchEvent !== 'function') return;
      try {
        window.dispatchEvent(new CustomEvent(STATUS_EVENT, { detail: status }));
      } catch {
        // CustomEvent is unavailable only in very old runtimes; polling still works.
      }
    }

    const SCOPED_CSS = `
.dsh-scnet-root { -webkit-font-smoothing: antialiased; }
.dsh-scnet-btn { transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease, transform 100ms ease, opacity 140ms ease; }
.dsh-scnet-btn:hover:not(:disabled) { background-color: rgba(128,128,128,0.12) !important; border-color: rgba(128,128,128,0.42) !important; }
.dsh-scnet-btn:active:not(:disabled) { transform: scale(0.98); }
.dsh-scnet-btn-primary { transition: background-color 140ms ease, border-color 140ms ease, transform 100ms ease, opacity 140ms ease; }
.dsh-scnet-btn-primary:hover:not(:disabled) { background-color: rgba(56,114,246,0.22) !important; border-color: rgba(56,114,246,0.85) !important; }
.dsh-scnet-btn-primary:active:not(:disabled) { transform: scale(0.98); }
.dsh-scnet-btn-danger:hover:not(:disabled) { background-color: rgba(220,38,38,0.1) !important; border-color: rgba(220,38,38,0.45) !important; color: #dc2626 !important; }
.dsh-scnet-btn:focus-visible, .dsh-scnet-btn-primary:focus-visible, .dsh-scnet-link:focus-visible, .dsh-scnet-switch-input:focus-visible + .dsh-scnet-switch-track, .dsh-scnet-input:focus-visible { outline: 2px solid rgba(56,114,246,0.55); outline-offset: 1px; }
.dsh-scnet-btn:disabled, .dsh-scnet-btn-primary:disabled { opacity: 0.45; cursor: default; }
.dsh-scnet-input { appearance: none; box-sizing: border-box; color: inherit; outline: none; transition: border-color 140ms ease, background-color 140ms ease; }
.dsh-scnet-input:hover { border-color: rgba(128,128,128,0.46) !important; }
.dsh-scnet-input:focus { border-color: rgba(56,114,246,0.68) !important; background: rgba(56,114,246,0.04) !important; }
.dsh-scnet-input::placeholder { color: inherit; opacity: 0.38; }
.dsh-scnet-switch-input { position: absolute; opacity: 0; width: 1px; height: 1px; pointer-events: none; }
.dsh-scnet-switch-track { transition: background-color 160ms ease; }
.dsh-scnet-switch-thumb { transition: transform 160ms ease; }
.dsh-scnet-switch-input:checked + .dsh-scnet-switch-track { background-color: #16a34a !important; }
.dsh-scnet-switch-input:checked + .dsh-scnet-switch-track .dsh-scnet-switch-thumb { transform: translateX(16px); }
.dsh-scnet-link { color: #3872f6; text-decoration: none; font-weight: 500; }
.dsh-scnet-link:hover { text-decoration: underline; }
.dsh-scnet-vault-option:hover:not(:disabled) { border-color: var(--dsw-alias-brand-primary, #3872f6) !important; background: var(--dsw-alias-bg-layer-1, rgba(128,128,128,0.06)) !important; }
.dsh-scnet-modal-backdrop { animation: dsh-scnet-fade-in 140ms ease-out; }
.dsh-scnet-modal-panel { animation: dsh-scnet-modal-in 170ms cubic-bezier(0.2, 0.9, 0.3, 1); }
.dsh-scnet-modal-btn { transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease, transform 100ms ease, opacity 140ms ease; }
.dsh-scnet-modal-btn:active:not(:disabled) { transform: scale(0.98); }
.dsh-scnet-modal-btn:focus-visible { outline: 2px solid rgba(56,114,246,0.55); outline-offset: 2px; }
.dsh-scnet-modal-btn:disabled { opacity: 0.55; cursor: default; }
.dsh-scnet-modal-cancel:hover:not(:disabled) { background-color: var(--dsw-alias-interactive-bg-hover, rgba(128,128,128,0.1)) !important; border-color: var(--dsw-alias-border-l2, rgba(128,128,128,0.3)) !important; }
.dsh-scnet-modal-danger:hover:not(:disabled) { background-color: #b91c1c !important; border-color: #b91c1c !important; }
.dsh-scnet-credits-pill { background: transparent; color: var(--dsw-alias-label-tertiary, rgba(128,128,128,0.85)); cursor: pointer; }
.dsh-scnet-credits-pill:hover:not(:disabled) { background: var(--dsw-alias-interactive-bg-hover, rgba(128,128,128,0.1)) !important; color: var(--dsw-alias-label-secondary, inherit) !important; }
.dsh-scnet-credits-pill-low, .dsh-scnet-credits-pill-low:hover:not(:disabled) { color: #d97706 !important; font-weight: 600; }
.dsh-scnet-credits-pill:focus-visible { outline: 2px solid rgba(56,114,246,0.55); outline-offset: 1px; }
.dsh-scnet-credits-pill:disabled { cursor: default; opacity: 0.72; }
.dsh-scnet-credits-pulse { width: 5px; height: 5px; flex: 0 0 auto; border-radius: 50%; background: currentColor; animation: dsh-scnet-pulse 1.1s ease-in-out infinite; }
@keyframes dsh-scnet-fade-in { from { opacity: 0; } to { opacity: 1; } }
@keyframes dsh-scnet-modal-in { from { opacity: 0; transform: translateY(6px) scale(0.985); } to { opacity: 1; transform: translateY(0) scale(1); } }
@keyframes dsh-scnet-pulse { 0%, 100% { opacity: 0.25; } 50% { opacity: 0.9; } }
@media (max-width: 520px) { .dsh-scnet-credits-sep, .dsh-scnet-credits-sub { display: none; } }
@media (prefers-reduced-motion: reduce) {
  .dsh-scnet-modal-backdrop, .dsh-scnet-modal-panel, .dsh-scnet-credits-pulse { animation: none !important; }
  .dsh-scnet-modal-btn, .dsh-scnet-credits-pill { transition: none !important; }
}
`;

    function ensureInjectedStyles() {
      if (typeof document === 'undefined') return;
      let element = document.getElementById(STYLE_ELEMENT_ID);
      if (!element) {
        element = document.createElement('style');
        element.id = STYLE_ELEMENT_ID;
        document.head.appendChild(element);
      }
      if (element.textContent === SCOPED_CSS) return;
      element.textContent = SCOPED_CSS;
    }

    const styles = {
      root: { display: 'flex', flexDirection: 'column', gap: '12px', fontSize: '13px', lineHeight: 1.5 },
      header: { display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: '12px', flexWrap: 'wrap' },
      headerMain: { minWidth: 0, flex: '1 1 260px' },
      title: { margin: 0, fontSize: '16px', fontWeight: 650, letterSpacing: '-0.015em', lineHeight: 1.3 },
      subtitle: { margin: '4px 0 0', opacity: 0.64, fontSize: '12px', lineHeight: 1.55 },
      badges: { display: 'flex', gap: '6px', flexWrap: 'wrap', alignItems: 'center', marginTop: '8px' },
      badge: { display: 'inline-flex', alignItems: 'center', gap: '5px', whiteSpace: 'nowrap', flexShrink: 0, fontSize: '11px', fontWeight: 500, lineHeight: '16px', padding: '1px 7px', borderRadius: '999px', border: '1px solid rgba(128,128,128,0.24)', background: 'rgba(128,128,128,0.06)', opacity: 0.92 },
      badgeSuccess: { color: '#229954', borderColor: 'rgba(34,153,84,0.34)', background: 'rgba(34,153,84,0.09)', opacity: 0.98 },
      badgeAmber: { color: '#d97706', borderColor: 'rgba(217,119,6,0.38)', background: 'rgba(217,119,6,0.1)', opacity: 0.98 },
      badgePrimary: { color: '#3872f6', borderColor: 'rgba(56,114,246,0.38)', background: 'rgba(56,114,246,0.1)', opacity: 0.98 },
      badgeDanger: { color: '#dc2626', borderColor: 'rgba(220,38,38,0.36)', background: 'rgba(220,38,38,0.09)', opacity: 0.98 },
      statusDot: { width: '6px', height: '6px', borderRadius: '50%', flex: '0 0 auto', background: 'currentColor' },
      group: { border: '1px solid rgba(128,128,128,0.18)', background: 'rgba(128,128,128,0.032)', borderRadius: '12px', padding: '14px 16px', display: 'flex', flexDirection: 'column', gap: '10px' },
      groupHeader: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px', flexWrap: 'wrap' },
      groupTitle: { fontSize: '13px', fontWeight: 600, opacity: 0.9, letterSpacing: '0.01em', display: 'flex', alignItems: 'center', gap: '6px' },
      row: { display: 'flex', gap: '10px', alignItems: 'baseline' },
      key: { minWidth: '78px', opacity: 0.58, fontSize: '12px', flex: '0 0 auto' },
      value: { wordBreak: 'break-word', minWidth: 0, flex: '1 1 auto' },
      mono: { fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace', fontSize: '12px' },
      actionRow: { display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap', justifyContent: 'flex-end' },
      button: { appearance: 'none', border: '1px solid rgba(128,128,128,0.28)', background: 'rgba(128,128,128,0.04)', color: 'inherit', borderRadius: '8px', padding: '5px 12px', fontSize: '12px', fontWeight: 500, lineHeight: 1.4, cursor: 'pointer', flex: '0 0 auto', display: 'inline-flex', alignItems: 'center', justifyContent: 'center', gap: '4px', fontFamily: 'inherit' },
      buttonPrimary: { appearance: 'none', border: '1px solid rgba(56,114,246,0.6)', background: 'rgba(56,114,246,0.14)', color: '#3872f6', borderRadius: '8px', padding: '5px 12px', fontSize: '12px', fontWeight: 600, lineHeight: 1.4, cursor: 'pointer', flex: '0 0 auto', display: 'inline-flex', alignItems: 'center', justifyContent: 'center', gap: '4px', fontFamily: 'inherit' },
      buttonDanger: { color: '#dc2626' },
      buttonWide: { padding: '7px 16px', fontSize: '13px' },
      infoBox: { border: '1px solid rgba(56,114,246,0.32)', background: 'rgba(56,114,246,0.07)', borderRadius: '9px', padding: '9px 12px', fontSize: '12px', lineHeight: 1.55 },
      warnBox: { border: '1px solid rgba(217,119,6,0.38)', background: 'rgba(217,119,6,0.08)', borderRadius: '9px', padding: '9px 12px', color: '#c26a06', fontSize: '12px', lineHeight: 1.55 },
      successBox: { border: '1px solid rgba(34,153,84,0.36)', background: 'rgba(34,153,84,0.08)', borderRadius: '9px', padding: '9px 12px', color: '#229954', fontSize: '12px', lineHeight: 1.5 },
      errorBox: { border: '1px solid rgba(220,38,38,0.38)', background: 'rgba(220,38,38,0.07)', borderRadius: '9px', padding: '9px 12px', color: '#dc2626', fontSize: '12px', lineHeight: 1.55 },
      formPanel: { border: '1px solid rgba(128,128,128,0.16)', background: 'rgba(128,128,128,0.035)', borderRadius: '10px', padding: '12px', display: 'flex', flexDirection: 'column', gap: '10px' },
      form: { display: 'flex', flexDirection: 'column', gap: '9px' },
      field: { display: 'flex', flexDirection: 'column', gap: '3px' },
      label: { fontSize: '11.5px', opacity: 0.68, fontWeight: 500 },
      input: { border: '1px solid rgba(128,128,128,0.3)', background: 'rgba(128,128,128,0.04)', color: 'inherit', borderRadius: '8px', padding: '6px 10px', fontSize: '12.5px', fontFamily: 'inherit', minWidth: 0, alignSelf: 'stretch', flex: '0 0 auto', height: '34px', boxSizing: 'border-box' },
      formRow: { display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' },
      captchaRow: { display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' },
      captchaInput: { flex: '1 1 140px' },
      captcha: { width: '112px', height: '34px', borderRadius: '7px', border: '1px solid rgba(128,128,128,0.24)', cursor: 'pointer', objectFit: 'cover', flex: '0 0 auto', background: 'rgba(128,128,128,0.06)' },
      checkboxRow: { display: 'flex', alignItems: 'flex-start', gap: '7px', fontSize: '12px', cursor: 'pointer' },
      checkbox: { marginTop: '2px', accentColor: '#3872f6', cursor: 'pointer' },
      hint: { fontSize: '11.5px', opacity: 0.62, lineHeight: 1.55 },
      footer: { fontSize: '11.5px', opacity: 0.52, lineHeight: 1.5, paddingLeft: '2px' },
      switchRow: { position: 'relative', display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px', padding: '9px 10px', borderRadius: '9px', border: '1px solid rgba(128,128,128,0.14)', background: 'rgba(128,128,128,0.03)', cursor: 'pointer' },
      switchText: { display: 'flex', flexDirection: 'column', gap: '1px', minWidth: 0, flex: '1 1 auto' },
      switchTitle: { fontSize: '12.5px', fontWeight: 550, lineHeight: 1.4 },
      switchDesc: { fontSize: '11.5px', opacity: 0.6, lineHeight: 1.45 },
      switchTrack: { width: '34px', height: '18px', borderRadius: '999px', background: 'rgba(128,128,128,0.32)', position: 'relative', flex: '0 0 auto' },
      switchThumb: { position: 'absolute', top: '2px', left: '2px', width: '14px', height: '14px', borderRadius: '50%', background: '#ffffff', boxShadow: '0 1px 2px rgba(0,0,0,0.22)' },
      benefitItem: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px', padding: '10px 12px', borderRadius: '9px', border: '1px solid rgba(128,128,128,0.15)', background: 'rgba(128,128,128,0.025)' },
      benefitItemClaimed: { borderColor: 'rgba(34,153,84,0.3)', background: 'rgba(34,153,84,0.04)' },
      benefitInfo: { display: 'flex', flexDirection: 'column', gap: '3px', minWidth: 0, flex: '1 1 auto' },
      benefitTitleRow: { display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap', fontWeight: 600, fontSize: '12.5px' },
      benefitDesc: { fontSize: '11.5px', opacity: 0.62, lineHeight: 1.5, wordBreak: 'break-word' },
      benefitMeta: { display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap', fontSize: '11px', opacity: 0.58 },
      list: { display: 'flex', flexDirection: 'column', gap: '7px' },
      empty: { fontSize: '12px', opacity: 0.62, padding: '4px 2px' },
      metricGrid: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))', gap: '8px' },
      metricCard: { border: '1px solid rgba(128,128,128,0.15)', background: 'rgba(128,128,128,0.035)', borderRadius: '9px', padding: '10px 12px', display: 'flex', flexDirection: 'column', gap: '2px', minWidth: 0 },
      metricLabel: { fontSize: '11px', opacity: 0.6, fontWeight: 500 },
      metricValue: { fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace', fontSize: '17px', fontWeight: 650, letterSpacing: '-0.02em', lineHeight: 1.3 },
      metricSub: { fontSize: '11px', opacity: 0.56 },
      flowRow: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '10px', padding: '7px 10px', borderRadius: '8px', border: '1px solid rgba(128,128,128,0.14)', background: 'rgba(128,128,128,0.025)', fontSize: '12px' },
      flowMain: { display: 'flex', flexDirection: 'column', gap: '2px', minWidth: 0, flex: '1 1 auto' },
      flowTitle: { fontWeight: 550, fontSize: '12px', wordBreak: 'break-word' },
      flowMeta: { fontSize: '11px', opacity: 0.58, display: 'flex', gap: '8px', flexWrap: 'wrap' },
      flowAmount: { fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace', fontSize: '12.5px', fontWeight: 650, flex: '0 0 auto', textAlign: 'right', whiteSpace: 'nowrap' },
      flowAmountIn: { color: '#229954' },
      flowAmountOut: { color: '#dc2626' },
      flowBalance: { display: 'block', fontSize: '10.5px', fontWeight: 400, opacity: 0.55, marginTop: '1px' },
      vaultModalBackdrop: { position: 'fixed', inset: 0, zIndex: 60, background: 'rgba(0,0,0,0.5)', display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '20px' },
      vaultModal: { width: '100%', maxWidth: '480px', maxHeight: '80vh', overflow: 'auto', background: 'var(--dsw-alias-bg-layer-1, Canvas)', border: '1px solid var(--dsw-alias-border-l2, rgba(128,128,128,0.3))', borderRadius: '14px', boxShadow: '0 16px 48px rgba(0,0,0,0.35)', color: 'var(--dsw-alias-label-primary, CanvasText)', fontSize: '13px', lineHeight: 1.5 },
      vaultModalHead: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px', padding: '16px 18px', borderBottom: '1px solid var(--dsw-alias-border-l1, rgba(128,128,128,0.2))', fontWeight: 700 },
      vaultModalBody: { padding: '14px 18px 18px', display: 'flex', flexDirection: 'column', gap: '8px' },
      vaultOption: { display: 'flex', flexDirection: 'column', alignItems: 'flex-start', gap: '2px', width: '100%', textAlign: 'left', padding: '10px 12px', border: '1px solid var(--dsw-alias-border-l2, rgba(128,128,128,0.28))', borderRadius: '9px', background: 'var(--dsw-alias-bg-layer-2, rgba(128,128,128,0.04))', color: 'inherit', cursor: 'pointer', marginTop: '8px', fontFamily: 'inherit', fontSize: '12.5px', boxSizing: 'border-box' },
      modalBackdrop: { position: 'fixed', inset: 0, zIndex: 70, background: 'rgba(0,0,0,0.5)', backdropFilter: 'blur(2px)', display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '20px' },
      modalPanel: { width: '100%', maxWidth: '420px', boxSizing: 'border-box', background: 'var(--dsw-alias-bg-layer-1, Canvas)', border: '1px solid var(--dsw-alias-border-l2, rgba(128,128,128,0.3))', borderRadius: '16px', boxShadow: '0 20px 56px rgba(0,0,0,0.38)', color: 'var(--dsw-alias-label-primary, CanvasText)', padding: '22px 22px 18px', display: 'flex', flexDirection: 'column', gap: '14px', outline: 'none' },
      logoutIcon: { width: '40px', height: '40px', flex: '0 0 auto', borderRadius: '12px', display: 'flex', alignItems: 'center', justifyContent: 'center', background: 'rgba(220,38,38,0.1)', border: '1px solid rgba(220,38,38,0.24)', color: '#dc2626' },
      logoutHeading: { display: 'flex', alignItems: 'flex-start', gap: '12px' },
      logoutTitle: { margin: 0, fontSize: '16px', fontWeight: 650, letterSpacing: '-0.01em', lineHeight: 1.35 },
      logoutText: { margin: '5px 0 0', fontSize: '13px', lineHeight: 1.65, color: 'var(--dsw-alias-label-secondary, inherit)', opacity: 0.86 },
      logoutNote: { borderRadius: '10px', padding: '10px 12px', background: 'rgba(128,128,128,0.06)', border: '1px solid rgba(128,128,128,0.16)', fontSize: '12px', lineHeight: 1.6, color: 'var(--dsw-alias-label-secondary, inherit)', opacity: 0.78 },
      modalActions: { display: 'flex', justifyContent: 'flex-end', alignItems: 'center', gap: '8px', marginTop: '4px', flexWrap: 'wrap' },
      modalButton: { appearance: 'none', borderRadius: '9px', padding: '8px 16px', fontSize: '13px', fontWeight: 550, lineHeight: 1.4, cursor: 'pointer', fontFamily: 'inherit', minWidth: '82px', boxSizing: 'border-box' },
      modalButtonCancel: { border: '1px solid var(--dsw-alias-border-l2, rgba(128,128,128,0.3))', background: 'transparent', color: 'inherit' },
      modalButtonDanger: { border: '1px solid #dc2626', background: '#dc2626', color: '#ffffff', fontWeight: 600, boxShadow: '0 1px 2px rgba(0,0,0,0.12)' },
      creditsRoot: { display: 'inline-flex', alignItems: 'center', minWidth: 0, fontSize: 'calc(var(--dsh-content-font-size-secondary, 13px) - 1px)', lineHeight: 'calc(20px + var(--dsh-content-font-delta-secondary, 0px))' },
      creditsPill: { display: 'inline-flex', alignItems: 'center', gap: '6px', boxSizing: 'border-box', maxWidth: '100%', padding: '1px 8px', border: 'none', borderRadius: 'var(--dsw-radius-sm, 6px)', font: 'inherit', fontVariantNumeric: 'tabular-nums', lineHeight: 'inherit', whiteSpace: 'nowrap' },
      creditsIcon: { width: '14px', height: '14px', flex: '0 0 auto' },
      creditsLabel: { minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis' },
      creditsValue: { fontWeight: 600, fontVariantNumeric: 'tabular-nums' },
      creditsSep: { opacity: 0.45, margin: '0 1px' },
      creditsSub: { opacity: 0.75 },
    };

    const OUTCOME_LABEL = {
      claimed: '已领取',
      already: '今日已领取',
      nothing: '暂无可领取活动',
      failed: '领取失败',
      'real-name-required': '需要实名认证',
      'login-required': '未登录',
      'session-expired': '登录已过期',
      expired: '登录已过期',
      rejected: '平台拒绝',
      unconfirmed: '结果待确认',
    };

    function labelOutcome(value) {
      return OUTCOME_LABEL[value] || value || '未知';
    }

    function formatTime(value) {
      if (!value) return '—';
      const date = new Date(value);
      if (Number.isNaN(date.getTime())) return String(value);
      return date.toLocaleString('zh-CN', { hour12: false });
    }

    // SCNet 的「积分」即模型服务的 Tokens 额度，统一以「万」为单位换算展示。
    function formatPoints(value) {
      const numeric = typeof value === 'number'
        ? value
        : (typeof value === 'string' && value.trim() ? Number(value.replace(/,/g, '').trim()) : NaN);
      if (!Number.isFinite(numeric)) return '—';
      if (numeric === 0) return '0';
      const wan = numeric / 10000;
      const abs = Math.abs(wan);
      // ≥1000 万保留整数；≥100 万保留 1 位小数；<100 万保留 2 位有效精度。
      const digits = abs >= 1000 ? 0 : (abs >= 100 ? 1 : 2);
      const rounded = Number(wan.toFixed(digits));
      return `${rounded.toLocaleString('zh-CN', { maximumFractionDigits: digits })} 万`;
    }

    function formatFlowAmount(value) {
      if (typeof value !== 'number' || !Number.isFinite(value)) return '—';
      const abs = Math.abs(value);
      const text = abs.toLocaleString('zh-CN', { minimumFractionDigits: 0, maximumFractionDigits: 2 });
      if (value > 0) return `+${text}`;
      if (value < 0) return `-${text}`;
      return '0';
    }

    function creditsSnapshotFromStatus(status) {
      if (!status) return null;
      if (!status.authenticated) {
        return { phase: 'unauthenticated', balance: null, totalBalance: null, updatedAt: status.updatedAt || '', error: '' };
      }
      const benefits = status.benefits;
      const rawCredits = benefits && benefits.credits;
      const hasBalance = rawCredits
        && ((typeof rawCredits.balance === 'number' && Number.isFinite(rawCredits.balance))
          || (typeof rawCredits.balance === 'string' && rawCredits.balance.trim() !== ''));
      if (hasBalance) {
        return {
          phase: 'ready',
          balance: rawCredits.balance,
          totalBalance: typeof rawCredits.totalBalance === 'number' && Number.isFinite(rawCredits.totalBalance) ? rawCredits.totalBalance : null,
          updatedAt: (benefits && benefits.fetchedAt) || status.updatedAt || '',
          error: '',
        };
      }
      return {
        phase: 'error',
        balance: null,
        totalBalance: null,
        updatedAt: (benefits && benefits.fetchedAt) || status.updatedAt || '',
        error: (benefits && benefits.creditsError) || '积分余额暂不可用',
      };
    }
    function ScnetCreditsDock({ directory }) {
      if (!directory) return null;
      return h(ScnetCreditsDockInner, { directory });
    }

    // 仅在当前会话选中本插件提供的 provider（其下任意模型）时显示 SCNet 积分。
    // 复用 model-selection 的 per-session ModelDirectory，模型切换时由 store 立即触发重渲染。
    function ScnetCreditsDockInner({ directory }) {
      const selection = useSyncExternalStore(
        (listener) => directory.subscribe(listener),
        () => directory.getSnapshot().current,
      );
      const active = Boolean(selection && selection.provider === PROVIDER_ID);
      const [credits, setCredits] = useState({ phase: 'idle', balance: null, totalBalance: null, updatedAt: '', error: '', refreshing: false });
      const aliveRef = useRef(true);
      const activeRef = useRef(active);
      activeRef.current = active;
      const lastFetchRef = useRef(0);
      const inflightRef = useRef(null);
      const retryTimerRef = useRef(null);

      // 失败后 30s 自动重试一次，避免网络抖动后一直卡在错误态。
      const clearRetryTimer = (timer) => {
        if (timer) clearTimeout(timer);
        return null;
      };
      const scheduleRetry = useCallback(() => {
        if (!aliveRef.current) return;
        retryTimerRef.current = clearRetryTimer(retryTimerRef.current);
        retryTimerRef.current = setTimeout(() => {
          retryTimerRef.current = null;
          if (aliveRef.current && activeRef.current) void refreshCredits(false);
        }, DOCK_RETRY_DELAY_MS);
      }, []);

      useEffect(() => {
        ensureInjectedStyles();
        aliveRef.current = true;
        const onStatus = (event) => {
          if (!activeRef.current) return;
          const next = creditsSnapshotFromStatus(event && event.detail);
          if (!next) return;
          setCredits({ ...next, refreshing: false });
          lastFetchRef.current = Date.now();
        };
        if (typeof window !== 'undefined') window.addEventListener(STATUS_EVENT, onStatus);
        return () => {
          aliveRef.current = false;
          if (typeof window !== 'undefined') window.removeEventListener(STATUS_EVENT, onStatus);
        };
      }, []);

      const refreshCredits = useCallback((force) => {
        if (!aliveRef.current || !activeRef.current) return Promise.resolve();
        const now = Date.now();
        if (!force && now - lastFetchRef.current < DOCK_MIN_REFRESH_GAP_MS) return Promise.resolve();
        if (inflightRef.current) return inflightRef.current;
        lastFetchRef.current = now;
        setCredits((prev) => prev.phase === 'ready'
          ? { ...prev, refreshing: true, error: '' }
          : { phase: 'loading', balance: null, totalBalance: null, updatedAt: '', error: '', refreshing: true });
        const job = (async () => {
          try {
            const response = await api(API.benefitsRefresh, { fresh: Boolean(force) });
            if (!aliveRef.current || !activeRef.current) return;
            if (response && response.status) {
              const next = creditsSnapshotFromStatus(response.status);
              if (next) {
                setCredits({ ...next, refreshing: false });
                lastFetchRef.current = Date.now();
                retryTimerRef.current = clearRetryTimer(retryTimerRef.current);
                announceStatus(response.status);
              }
              return;
            }
            const message = (response && (response.message || response.error)) || 'Tokens 刷新失败';
            scheduleRetry();
            setCredits((prev) => ({
              ...prev,
              phase: prev.phase === 'ready' ? 'ready' : 'error',
              error: message,
              refreshing: false,
            }));
          } catch (error) {
            if (!aliveRef.current || !activeRef.current) return;
            const message = error instanceof Error ? error.message : String(error);
            scheduleRetry();
            setCredits((prev) => ({
              ...prev,
              phase: prev.phase === 'ready' ? 'ready' : 'error',
              error: message || 'Tokens 刷新失败',
              refreshing: false,
            }));
          } finally {
            inflightRef.current = null;
          }
        })();
        inflightRef.current = job;
        return job;
      }, []);

      useEffect(() => {
        if (!active) return undefined;
        void refreshCredits(true);
        const tick = () => {
          if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
          void refreshCredits(false);
        };
        const timer = setInterval(tick, DOCK_REFRESH_INTERVAL_MS);
        const onVisibility = () => {
          if (typeof document === 'undefined' || document.visibilityState === 'visible') void refreshCredits(false);
        };
        const onFocus = () => { void refreshCredits(false); };
        if (typeof document !== 'undefined') document.addEventListener('visibilitychange', onVisibility);
        if (typeof window !== 'undefined') window.addEventListener('focus', onFocus);
        return () => {
          clearInterval(timer);
          retryTimerRef.current = clearRetryTimer(retryTimerRef.current);
          if (typeof document !== 'undefined') document.removeEventListener('visibilitychange', onVisibility);
          if (typeof window !== 'undefined') window.removeEventListener('focus', onFocus);
        };
      }, [active, refreshCredits]);

      if (!active) return null;
      const ready = credits.phase === 'ready';
      let valueText;
      if (ready) valueText = formatPoints(credits.balance);
      else if (credits.phase === 'unauthenticated') valueText = '未登录';
      else if (credits.phase === 'error') valueText = '暂不可用';
      else valueText = '加载中…';
      const numericBalance = typeof credits.balance === 'number'
        ? credits.balance
        : (typeof credits.balance === 'string' && credits.balance.trim() ? Number(credits.balance.replace(/,/g, '').trim()) : NaN);
      const lowBalance = ready && Number.isFinite(numericBalance) && numericBalance < DOCK_LOW_BALANCE_THRESHOLD;
      const tooltipParts = [`SCNet Tokens ${valueText}`];
      if (ready && credits.totalBalance !== null) tooltipParts.push(`累计 ${formatPoints(credits.totalBalance)}`);
      if (ready && credits.updatedAt) tooltipParts.push(`更新于 ${formatTime(credits.updatedAt)}`);
      if (credits.error) tooltipParts.push(credits.error);
      if (lowBalance) tooltipParts.push('余额偏低，建议及时领取福利');
      tooltipParts.push(credits.phase === 'unauthenticated'
        ? '请先在「设置 → SCNet」登录账号'
        : (credits.refreshing ? '正在刷新…' : '点击刷新 Tokens'));
      const title = tooltipParts.join(' · ');
      const canRefresh = credits.phase !== 'unauthenticated';
      return h(
        'span',
        { style: styles.creditsRoot, 'data-composer-stat': 'scnet-credits' },
        h(
          'button',
          {
            type: 'button',
            className: lowBalance ? 'dsh-scnet-credits-pill dsh-scnet-credits-pill-low' : 'dsh-scnet-credits-pill',
            style: lowBalance ? { ...styles.creditsPill, color: '#d97706', fontWeight: 600 } : styles.creditsPill,
            onClick: () => { if (canRefresh) void refreshCredits(true); },
            disabled: !canRefresh,
            title,
            'aria-label': title,
            'aria-busy': credits.refreshing ? 'true' : undefined,
          },
          h(
            'svg',
            { style: styles.creditsIcon, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', strokeWidth: 1.8, strokeLinecap: 'round', strokeLinejoin: 'round', 'aria-hidden': true },
            h('path', { d: 'M12 3.2l1.85 4.95L18.8 10l-4.95 1.85L12 16.8l-1.85-4.95L5.2 10l4.95-1.85L12 3.2z' }),
            h('path', { d: 'M18.5 15.2l.75 2.05 2.05.75-2.05.75-.75 2.05-.75-2.05-2.05-.75 2.05-.75.75-2.05z' }),
          ),
          h('span', { style: styles.creditsLabel }, 'SCNet Tokens '),
          h('span', { style: styles.creditsValue }, valueText),
          ready && credits.totalBalance !== null
            ? h(
                react.Fragment,
                null,
                h('span', { className: 'dsh-scnet-credits-sep', style: styles.creditsSep, 'aria-hidden': true }, '·'),
                h('span', { className: 'dsh-scnet-credits-sub', style: styles.creditsSub }, `累计 ${formatPoints(credits.totalBalance)}`),
              )
            : null,
          credits.refreshing ? h('span', { className: 'dsh-scnet-credits-pulse', 'aria-hidden': true }) : null,
        ),
      );
    }
    const VAULT_ERROR_LABEL = {
      NOT_INSTALLED: '未检测到凭据保险箱插件',
      NO_CRYPTO: '当前页面环境不支持加密，无法读取凭据保险箱',
      SESSION_EXPIRED: '保险箱读取会话已过期，请重新打开列表',
      UNKNOWN_SESSION: '保险箱读取会话已失效，请重新打开列表',
      SESSION_USED: '保险箱读取会话已使用，请重新打开列表',
      BAD_HELLO: '凭据保险箱握手失败，请重试',
      BAD_CIPHERTEXT: '凭据保险箱返回的数据校验失败，请重试',
      DECRYPT_FAILED: '凭据保险箱解密失败，请重试',
      NO_RESPONSE: '凭据保险箱没有返回数据，请重试',
    };

    function vaultErrorText(code) {
      return VAULT_ERROR_LABEL[code] || code || '未知错误';
    }

    const VAULT_CATEGORY_LABEL = {
      account: '账号',
      apikey: 'API Key',
      secretKey: '密钥',
      other: '其他',
      wechatMp: '微信公众号',
      wechatMini: '微信小程序',
    };

    function vaultEntryMeta(entry) {
      const parts = [];
      if (entry && typeof entry.username === 'string' && entry.username.trim()) parts.push(entry.username.trim());
      if (entry && typeof entry.provider === 'string' && entry.provider.trim()) parts.push(entry.provider.trim());
      const category = entry && VAULT_CATEGORY_LABEL[entry.category];
      if (category) parts.push(category);
      return parts.join(' · ') || '未填写账号信息';
    }

    function captchaSource(value) {
      if (!value) return '';
      if (/^(data:|https?:\/\/|blob:)/i.test(value)) return value;
      return `data:image/jpeg;base64,${value}`;
    }

    async function api(path, body) {
      let response;
      try {
        response = await fetch(path, {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body || {}),
        });
      } catch {
        return { ok: false, code: 'network', message: '无法连接 DSH 插件服务，请确认 DSH 正在运行' };
      }
      let data;
      let raw = '';
      try {
        raw = await response.text();
        data = raw ? JSON.parse(raw) : {};
      } catch {
        data = { ok: false, message: `插件服务返回异常（HTTP ${response.status}）` };
      }
      if (response.status === 401 || response.status === 403) {
        return { ok: false, code: 'forbidden', message: '当前页面无权访问该插件设置，请从 DSH 设置页打开', status: data && data.status };
      }
      if (response.status === 404) {
        return { ok: false, code: 'not_found', message: '插件路由未加载，请确认插件已启用并重载 DSH', status: data && data.status };
      }
      if (!response.ok && data && typeof data === 'object' && data.ok !== true && !data.message) {
        const detail = typeof data.error === 'string'
          ? data.error
          : data.error && typeof data.error === 'object' && typeof data.error.message === 'string'
            ? data.error.message
            : '';
        data = { ...data, message: detail ? `插件服务返回错误（HTTP ${response.status}）：${detail}` : `插件服务返回异常（HTTP ${response.status}）` };
      }
      return data;
    }

    function Notice({ notice }) {
      if (!notice || !notice.text) return null;
      const style = notice.kind === 'error' ? styles.errorBox : notice.kind === 'success' ? styles.successBox : notice.kind === 'warn' ? styles.warnBox : styles.infoBox;
      return h('div', { style, role: notice.kind === 'error' ? 'alert' : 'status' }, notice.text);
    }

    function StatusBadges({ status }) {
      return h(
        'div',
        { style: styles.badges },
        status.authenticated
          ? h('span', { style: { ...styles.badge, ...styles.badgeSuccess } }, h('span', { style: styles.statusDot }), '已登录')
          : h('span', { style: { ...styles.badge, ...styles.badgeAmber } }, h('span', { style: styles.statusDot }), '未登录'),
        status.apiKeyConfigured
          ? h('span', { style: { ...styles.badge, ...styles.badgePrimary } }, '模型 Key 已就绪')
          : h('span', { style: styles.badge }, '模型 Key 未就绪'),
        status.autoClaim
          ? h('span', { style: { ...styles.badge, ...styles.badgeSuccess } }, '自动领取已开启')
          : h('span', { style: styles.badge }, '自动领取已关闭'),
      );
    }

    function AccountSection({ status, busy, onValidate, onRefreshKey, onLogout }) {
      const account = status.account || {};
      return h(
        'div',
        { style: styles.group },
        h(
          'div',
          { style: styles.groupHeader },
          h('div', { style: styles.groupTitle }, 'SCNet 账号'),
          h(
            'div',
            { style: styles.actionRow },
            h(
              'button',
              { type: 'button', className: 'dsh-scnet-btn', style: styles.button, disabled: Boolean(busy), onClick: onValidate, title: '向 SCNet 验证当前登录会话，并检查模型服务 Key' },
              busy === 'validate' ? '验证中…' : '验证登录',
            ),
            h(
              'button',
              { type: 'button', className: 'dsh-scnet-btn', style: styles.button, disabled: Boolean(busy), onClick: onRefreshKey, title: '使用当前 SCNet 登录会话重新换取模型服务 Key' },
              busy === 'key' ? '刷新中…' : '刷新模型 Key',
            ),
            h(
              'button',
              { type: 'button', className: 'dsh-scnet-btn dsh-scnet-btn-danger', style: { ...styles.button, ...styles.buttonDanger }, disabled: Boolean(busy), onClick: onLogout, title: '退出 SCNet 并清除本插件在本机 DSH 凭据存储中的账号、会话与 Key' },
              busy === 'logout' ? '退出中…' : '退出登录',
            ),
          ),
        ),
        h(
          'div',
          { style: { display: 'flex', flexDirection: 'column', gap: '4px' } },
          h('div', { style: styles.row }, h('span', { style: styles.key }, '账号'), h('span', { style: styles.value }, account.userName || status.username || '—')),
          account.userId ? h('div', { style: styles.row }, h('span', { style: styles.key }, '用户 ID'), h('span', { ...styles.value, ...styles.mono }, account.userId)) : null,
          account.mobile ? h('div', { style: styles.row }, h('span', { style: styles.key }, '手机号'), h('span', { ...styles.value, ...styles.mono }, account.mobile)) : null,
          account.institution ? h('div', { style: styles.row }, h('span', { style: styles.key }, '机构'), h('span', { style: styles.value }, account.institution)) : null,
          h('div', { style: styles.row }, h('span', { style: styles.key }, '登录时间'), h('span', { style: styles.value }, formatTime(status.sessionSavedAt))),
        ),
        h('div', { style: styles.hint }, '仅保存 SCNet 登录会话与模型 Key，不保存密码；会话过期后需要重新输入密码。'),
        status.lastKeyError ? h('div', { style: styles.warnBox }, `最近一次模型 Key 问题：${status.lastKeyError}`) : null,
      );
    }

    function LoginForm({ status, prepared, busy, username, setUsername, password, setPassword, captcha, setCaptcha, prepBusy, onPrepare, onSubmit, onDismissNotice, vaultAvailable, onOpenVault }) {
      const needCaptcha = Boolean(prepared && prepared.needCaptcha);
      return h(
        'div',
        { style: styles.formPanel },
        h('div', { style: styles.groupTitle }, '使用 SCNet 账号和密码登录'),
        status.lastLoginError ? h('div', { style: styles.warnBox }, `上次登录未成功：${status.lastLoginError}`) : null,
        status.lastKeyError && !status.lastLoginError ? h('div', { style: styles.warnBox }, `模型 Key 未就绪：${status.lastKeyError}`) : null,
        h(
          'form',
          { style: styles.form, onSubmit, autoComplete: 'on' },
          h(
            'label',
            { style: styles.field },
            h('span', { style: styles.label }, 'SCNet 账号'),
            h('input', {
              className: 'dsh-scnet-input',
              style: styles.input,
              type: 'text',
              name: 'username',
              autoComplete: 'username',
              placeholder: '手机号 / 邮箱 / 用户名',
              value: username,
              onChange: (event) => { setUsername(event.target.value); onDismissNotice(); },
              disabled: busy === 'login',
              spellCheck: false,
              autoCapitalize: 'off',
              maxLength: 256,
            }),
          ),
          h(
            'label',
            { style: styles.field },
            h('span', { style: styles.label }, 'SCNet 密码'),
            h('input', {
              className: 'dsh-scnet-input',
              style: styles.input,
              type: 'password',
              name: 'password',
              autoComplete: 'current-password',
              placeholder: '输入 SCNet 登录密码',
              value: password,
              onChange: (event) => { setPassword(event.target.value); onDismissNotice(); },
              disabled: busy === 'login',
              maxLength: 512,
            }),
          ),
          vaultAvailable
            ? h(
                'div',
                { style: styles.formRow },
                h(
                  'button',
                  {
                    type: 'button',
                    className: 'dsh-scnet-btn',
                    style: styles.button,
                    disabled: busy === 'login',
                    onClick: onOpenVault,
                    title: '从侧边栏「凭据保险箱」选择一条已授权给 SCNet（dsh-scnet）的凭据并填入表单；不会自动提交登录',
                  },
                  '从凭据保险箱填入',
                ),
                h('span', { style: styles.hint }, '仅列出授权给本插件（SCNet）的凭据，密码只留在当前页面内存'),
              )
            : null,
          needCaptcha
            ? h(
                'div',
                { style: styles.field },
                h('span', { style: styles.label }, '图形验证码（SCNet 要求）'),
                h(
                  'div',
                  { style: styles.captchaRow },
                  h('input', {
                    className: 'dsh-scnet-input',
                    style: { ...styles.input, ...styles.captchaInput },
                    type: 'text',
                    name: 'captcha',
                    autoComplete: 'off',
                    placeholder: '输入右侧图中字符',
                    value: captcha,
                    onChange: (event) => { setCaptcha(event.target.value); onDismissNotice(); },
                    disabled: busy === 'login',
                    maxLength: 32,
                    spellCheck: false,
                  }),
                  prepared.captchaImage
                    ? h('img', {
                        src: captchaSource(prepared.captchaImage),
                        alt: 'SCNet 图形验证码，点击刷新',
                        title: '看不清楚？点击刷新验证码',
                        style: styles.captcha,
                        onClick: () => { if (!busy) onPrepare(); },
                      })
                    : h('button', { type: 'button', className: 'dsh-scnet-btn', style: styles.button, disabled: Boolean(busy) || prepBusy, onClick: onPrepare }, '获取验证码'),
                  h('button', { type: 'button', className: 'dsh-scnet-btn', style: styles.button, disabled: Boolean(busy) || prepBusy, onClick: onPrepare, title: '重新获取登录表单与验证码' }, prepBusy ? '刷新中…' : '刷新'),
                ),
              )
            : null,
          h(
            'div',
            { style: styles.formRow },
            h(
              'button',
              { type: 'submit', className: 'dsh-scnet-btn-primary', style: { ...styles.buttonPrimary, ...styles.buttonWide, ...(busy === 'login' ? { opacity: 0.6, cursor: 'default' } : {}) }, disabled: Boolean(busy) || prepBusy || !prepared },
              busy === 'login' ? '正在登录并领取福利…' : prepBusy ? '正在准备登录…' : '登录并自动领取福利',
            ),
            h('span', { style: styles.hint }, status.username ? `账号 ${status.username} 已预填，请输入密码重新登录。` : '登录成功后会自动换取模型 Key，并检查今日可领取福利。'),
          ),
        ),
        h('div', { style: styles.hint }, '密码只提交给本机 DSH 插件并发送至 SCNet 登录接口，不会保存在本机凭据存储中，也不会写入日志或状态接口。未在官方网页完成登录的第三方验证码，可在出现验证码时按提示输入。'),
      );
    }

    function BenefitsSection({ status, busy, onRefresh, onClaim, onToggleAuto }) {
      const benefits = status.benefits;
      const activities = benefits && Array.isArray(benefits.activities) ? benefits.activities : null;
      const lastAuto = status.lastAutoClaim || {};
      const lastManual = status.lastManualClaim || {};
      const credits = benefits && benefits.credits;
      const autoBusy = busy === 'auto';
      const autoBase = lastAuto.at
        ? `${formatTime(lastAuto.at)} · ${labelOutcome(lastAuto.outcome)}${lastAuto.message ? ` — ${lastAuto.message}` : ''}`
        : (lastAuto.attemptAt ? `${formatTime(lastAuto.attemptAt)} · 已提交检查${lastAuto.message ? ` — ${lastAuto.message}` : ''}` : '尚未执行');
      let autoSuffix = '';
      if (lastAuto.retryAt) autoSuffix = `；下次重试 ${formatTime(lastAuto.retryAt)}`;
      else if (lastAuto.attemptAt && !lastAuto.completedToday
        && Number(lastAuto.retryCount) >= Number(lastAuto.maxAttempts)) autoSuffix = '；今日重试次数已达上限，明日再试';
      return h(
        'div',
        { style: styles.group },
        h(
          'div',
          { style: styles.groupHeader },
          h('div', { style: styles.groupTitle }, '每日积分与免费额度'),
          h(
            'div',
            { style: styles.actionRow },
            h(
              'button',
              { type: 'button', className: 'dsh-scnet-btn', style: styles.button, disabled: Boolean(busy), onClick: onRefresh, title: '向 SCNet 重新获取今日福利领取状态与积分余额' },
              busy === 'refresh' ? '刷新中…' : '刷新福利',
            ),
            h(
              'button',
              { type: 'button', className: 'dsh-scnet-btn-primary', style: { ...styles.buttonPrimary, ...(busy ? { opacity: 0.5, cursor: 'default' } : {}) }, disabled: Boolean(busy), onClick: onClaim, title: '立即领取当前可领取的每日福利；领取结果以 SCNet 返回并复查的状态为准' },
              busy === 'claim' ? '领取中…' : '立即领取',
            ),
          ),
        ),
        h(
          'label',
          { style: styles.switchRow, title: '开启后：登录成功时检查一次，之后 DSH 启动时与运行期间也会检查；每个北京时间自然日最多尝试 4 次，失败按 5 / 15 / 30 分钟退避重试。' },
          h(
            'div',
            { style: styles.switchText },
            h('span', { style: styles.switchTitle }, '每日自动领取'),
            h('span', { style: styles.switchDesc }, '登录后自动检查；失败按 5 / 15 / 30 分钟退避重试，每天最多 4 次，已领取的不会重复领。'),
          ),
          h('input', {
            type: 'checkbox',
            className: 'dsh-scnet-switch-input',
            checked: Boolean(status.autoClaim),
            disabled: Boolean(busy) || !status.authenticated,
            onChange: (event) => onToggleAuto(event.target.checked),
            'aria-label': '每日自动领取',
          }),
          h('span', { className: 'dsh-scnet-switch-track', style: styles.switchTrack }, h('span', { className: 'dsh-scnet-switch-thumb', style: styles.switchThumb })),
        ),
        !status.authenticated
          ? h('div', { style: styles.empty }, '登录 SCNet 后可查看并手动领取每日福利。')
          : h(
              react.Fragment,
              null,
              h(
                'div',
                { style: { display: 'flex', flexDirection: 'column', gap: '4px' } },
                  h(
                    'div',
                    { style: styles.hint },
                  `自动领取：${autoBase}${autoSuffix}`,
                  ),
                lastManual.at
                  ? h('div', { style: styles.hint }, `手动领取：${formatTime(lastManual.at)} · ${labelOutcome(lastManual.outcome)}${lastManual.message ? ` — ${lastManual.message}` : ''}`)
                  : null,
              ),
              credits
                ? h(
                    'div',
                    { style: styles.metricGrid },
                    h(
                      'div',
                      { style: styles.metricCard },
                      h('span', { style: styles.metricLabel }, 'Tokens 余额'),
                      h('span', { style: styles.metricValue }, formatPoints(credits.balance)),
                      typeof credits.totalBalance === 'number' ? h('span', { style: styles.metricSub }, `累计 ${formatPoints(credits.totalBalance)}`) : null,
                    ),
                  )
                : benefits && benefits.creditsError
                  ? h('div', { style: styles.hint }, `积分余额暂未取到：${benefits.creditsError}`)
                  : null,
              !benefits
                ? h('div', { style: styles.empty }, '还没有获取今日福利列表。点击「刷新福利」或「立即领取」向 SCNet 查询。')
                : activities == null
                  ? h('div', { style: styles.empty }, '福利列表为空或暂不可用。')
                  : activities.length === 0
                    ? h('div', { style: styles.empty }, 'SCNet 当前没有返回福利活动。')
                    : h(
                        'div',
                        { style: styles.list },
                        activities.map((activity) => {
                          let badgeText;
                          let badgeStyle;
                          if (activity.claimed === true) {
                            badgeText = '已领取';
                            badgeStyle = { ...styles.badge, ...styles.badgeSuccess };
                          } else if (activity.needsRealName) {
                            badgeText = '需实名认证';
                            badgeStyle = { ...styles.badge, ...styles.badgeAmber };
                          } else if (activity.claimed === undefined) {
                            badgeText = '状态未知';
                            badgeStyle = { ...styles.badge, ...styles.badgeAmber };
                          } else if (activity.eligible) {
                            badgeText = '可领取';
                            badgeStyle = { ...styles.badge, ...styles.badgePrimary };
                          } else {
                            badgeText = '不可领取';
                            badgeStyle = styles.badge;
                          }
                          return h(
                            'div',
                            { key: activity.id, style: activity.claimed === true ? { ...styles.benefitItem, ...styles.benefitItemClaimed } : styles.benefitItem },
                            h(
                              'div',
                              { style: styles.benefitInfo },
                              h(
                                'div',
                                { style: styles.benefitTitleRow },
                                h('span', null, activity.title || activity.name || activity.id),
                                activity.badge ? h('span', { style: badgeStyle }, activity.badge) : null,
                              ),
                              activity.description ? h('div', { style: styles.benefitDesc }, activity.description) : null,
                              h(
                                'div',
                                { style: styles.benefitMeta },
                                activity.endTime ? h('span', null, `结束：${activity.endTime}`) : null,
                                activity.claimed === undefined && activity.statusError ? h('span', null, activity.statusError) : null,
                                activity.claimed === false && !activity.eligible && !activity.needsRealName && activity.eligibilityReason ? h('span', null, activity.eligibilityReason) : null,
                                activity.needsRealName && activity.claimed !== true
                                  ? h('a', { className: 'dsh-scnet-link', href: REAL_NAME_VERIFY_URL, target: '_blank', rel: 'noopener noreferrer' }, '去 SCNet 完成实名认证')
                                  : null,
                              ),
                            ),
                            h('span', { style: badgeStyle }, badgeText),
                          );
                        }),
                      ),
            ),
        !status.authenticated ? null : h('div', { style: styles.hint }, '自动领取只处理 SCNet 标记为「可领取」的每日免费额度 / 积分活动；平台要求实名认证时会提示先完成认证。'),
        h('div', { style: styles.hint }, '积分与额度由 SCNet 平台发放，本插件不保证到账数量或活动长期存在。'),
      );
    }

    function FlowSection({ authenticated, version }) {
      const [state, setState] = useState({ loading: false, flows: [], fetchedAt: '', error: '', cached: false });
      const [reloadTick, setReloadTick] = useState(0);

      useEffect(() => {
        if (!authenticated) return undefined;
        let cancelled = false;
        setState((prev) => ({ ...prev, loading: true, error: '' }));
        (async () => {
          const response = await api(API.benefitsFlow, { fresh: reloadTick > 0 });
          if (cancelled) return;
          if (response && response.ok) {
            setState({
              loading: false,
              flows: Array.isArray(response.flows) ? response.flows : [],
              fetchedAt: typeof response.fetchedAt === 'string' ? response.fetchedAt : '',
              error: '',
              cached: Boolean(response.cached),
            });
          } else {
            setState((prev) => ({
              ...prev,
              loading: false,
              error: (response && (response.message || response.error)) || '查询今日收支记录失败',
            }));
          }
        })().catch((error) => {
          if (cancelled) return;
          setState((prev) => ({
            ...prev,
            loading: false,
            error: error instanceof Error ? error.message : String(error),
          }));
        });
        return () => { cancelled = true; };
      }, [authenticated, version, reloadTick]);

      if (!authenticated) return null;
      const flows = Array.isArray(state.flows) ? state.flows : [];
      const meta = [];
      if (state.fetchedAt) meta.push(`更新于 ${formatTime(state.fetchedAt)}`);
      meta.push('北京时间今日，最多显示最近 100 条');

      return h(
        'div',
        { style: styles.group },
        h(
          'div',
          { style: styles.groupHeader },
          h('div', { style: styles.groupTitle }, '今日收支明细'),
          h(
            'div',
            { style: styles.actionRow },
            h(
              'button',
              {
                type: 'button',
                className: 'dsh-scnet-btn',
                style: { ...styles.button, ...(state.loading ? { opacity: 0.5, cursor: 'default' } : {}) },
                disabled: state.loading,
                onClick: () => setReloadTick((tick) => tick + 1),
                title: '重新向 SCNet 查询今日收支明细',
              },
              state.loading ? '查询中…' : '刷新明细',
            ),
          ),
        ),
        h('div', { style: styles.hint }, '数据来自 SCNet 控制台「收支明细」，含今日领取的积分/额度与模型调用消耗；负值表示消耗，正值表示入账。'),
        state.error ? h('div', { style: styles.warnBox }, `今日收支明细暂不可用：${state.error}`) : null,
        state.loading && flows.length === 0
          ? h('div', { style: styles.empty }, '正在查询今日收支明细…')
          : flows.length === 0 && !state.error
            ? h('div', { style: styles.empty }, '今日暂无收支记录。')
            : flows.length > 0
              ? h(
                  'div',
                  { style: styles.list },
                  flows.map((flow, index) => {
                    const amount = flow && flow.amount;
                    const title = [flow && flow.tradeType, flow && flow.subTradeType].filter(Boolean).join(' · ') || (flow && flow.remark) || '收支记录';
                    const amountStyle = typeof amount === 'number'
                      ? (amount > 0 ? { ...styles.flowAmount, ...styles.flowAmountIn } : (amount < 0 ? { ...styles.flowAmount, ...styles.flowAmountOut } : styles.flowAmount))
                      : styles.flowAmount;
                    return h(
                      'div',
                      { key: (flow && flow.flowId) || `flow-${index}`, style: styles.flowRow },
                      h(
                        'div',
                        { style: styles.flowMain },
                        h('span', { style: styles.flowTitle }, title),
                        h(
                          'span',
                          { style: styles.flowMeta },
                          flow && flow.tradeTime ? h('span', null, flow.tradeTime) : null,
                          flow && flow.paymentType ? h('span', null, flow.paymentType) : null,
                          flow && flow.remark && flow.remark !== title ? h('span', null, flow.remark) : null,
                        ),
                      ),
                      h(
                        'span',
                        { style: amountStyle },
                        formatFlowAmount(amount),
                        typeof (flow && flow.balance) === 'number'
                          ? h('span', { style: styles.flowBalance }, `余额 ${formatFlowAmount(flow.balance)}`)
                          : null,
                      ),
                    );
                  }),
                )
              : null,
        h('div', { style: styles.hint }, meta.join(' · ')),
      );
    }
    function describeClaim(result) {
      if (!result) return '';
      if (result.skipped) return '未执行自动领取';
      if (result.message) return result.message;
      if (result.error) return result.error;
      if (result.outcome) return `自动领取：${labelOutcome(result.outcome)}`;
      return '自动领取已完成';
    }

    function ScnetPasswordCard() {
      const [status, setStatus] = useState(null);
      const [loadError, setLoadError] = useState('');
      const [notice, setNotice] = useState(null);
      const [busy, setBusy] = useState(null);
      const [prepared, setPrepared] = useState(null);
      const [prepBusy, setPrepBusy] = useState(false);
      const [username, setUsername] = useState('');
      const [password, setPassword] = useState('');
      const [captcha, setCaptcha] = useState('');
      const initialized = useRef(false);
      const preparedOnce = useRef(false);
      const alive = useRef(true);
      const [logoutOpen, setLogoutOpen] = useState(false);
      const logoutDialogRef = useRef(null);
      const logoutCancelRef = useRef(null);
      const logoutBusyRef = useRef(false);
      logoutBusyRef.current = busy === 'logout';
      // 凭据保险箱加密桥：未安装保险箱时 isAvailable() 为 false，入口自动隐藏。
      const vaultClientRef = useRef(null);
      if (!vaultClientRef.current) vaultClientRef.current = createVaultV1Client({ callerId: 'dsh-scnet', label: 'SCNet' });
      const [vaultOpen, setVaultOpen] = useState(false);
      const [vaultEntries, setVaultEntries] = useState(null);
      const [vaultBusy, setVaultBusy] = useState(false);
      const [vaultError, setVaultError] = useState('');
      // 凭据保险箱的桥由保险箱客户端工厂挂载，加载时机与顺序因设备/网速而异；
      // 这里在挂载后的短时间内轮询就绪状态，避免「保险箱脚本晚到」被判死。
      const [vaultReady, setVaultReady] = useState(false);
      useEffect(() => {
        const client = vaultClientRef.current;
        if (!client) return undefined;
        const started = Date.now();
        const timer = setInterval(() => {
          if (client.isAvailable()) {
            setVaultReady(true);
            clearInterval(timer);
            return;
          }
          if (Date.now() - started > 10000) clearInterval(timer);
        }, 500);
        return () => clearInterval(timer);
      }, []);

      useEffect(() => {
        ensureInjectedStyles();
        alive.current = true;
        return () => { alive.current = false; };
      }, []);

      useEffect(() => {
        if (!logoutOpen) return undefined;
        const previous = typeof document !== 'undefined' ? document.activeElement : null;
        const focusTimer = setTimeout(() => {
          try { logoutCancelRef.current?.focus(); } catch { /* dialog already closed */ }
        }, 0);
        const onKeyDown = (event) => {
          if (event.key === 'Escape') {
            event.preventDefault();
            event.stopPropagation();
            if (!logoutBusyRef.current) setLogoutOpen(false);
          }
        };
        document.addEventListener('keydown', onKeyDown, true);
        return () => {
          clearTimeout(focusTimer);
          document.removeEventListener('keydown', onKeyDown, true);
          if (previous && typeof previous.focus === 'function') {
            try { previous.focus(); } catch { /* trigger no longer mounted */ }
          }
        };
      }, [logoutOpen]);

      useEffect(() => {
        if (typeof window === 'undefined') return undefined;
        const onStatus = (event) => {
          const next = event && event.detail;
          if (next && alive.current) setStatus(next);
        };
        window.addEventListener(STATUS_EVENT, onStatus);
        return () => window.removeEventListener(STATUS_EVENT, onStatus);
      }, []);

      const applyStatus = useCallback((next) => {
        if (!alive.current) return;
        if (next) {
          setStatus(next);
          announceStatus(next);
        }
      }, []);

      const loadStatus = useCallback(async (silent) => {
        try {
          const response = await fetch(API.status, { credentials: 'same-origin', cache: 'no-store' });
          if (!response.ok) {
            let message = `读取插件状态失败（HTTP ${response.status}）`;
            if (response.status === 401 || response.status === 403) message = '当前页面无权读取 SCNet 插件状态，请从 DSH 设置页打开';
            if (!silent) { setLoadError(message); }
            return null;
          }
          const data = await response.json();
          if (!alive.current) return null;
          setStatus(data);
          setLoadError('');
          announceStatus(data);
          return data;
        } catch (error) {
          if (!silent) setLoadError(error instanceof Error ? error.message : String(error));
          return null;
        }
      }, []);

      const prepareLogin = useCallback(async () => {
        setPrepBusy(true);
        try {
          const response = await api(API.prepare, {});
          if (!alive.current) return;
          if (response.ok) {
            setPrepared(response);
            setCaptcha('');
          } else {
            setPrepared(null);
            setNotice({ kind: 'error', text: response.message || '准备 SCNet 登录失败，请稍后重试' });
          }
        } finally {
          if (alive.current) setPrepBusy(false);
        }
      }, []);

      useEffect(() => {
        let cancelled = false;
        (async () => {
          const data = await loadStatus(false);
          if (cancelled || !data) return;
          if (!initialized.current) {
            initialized.current = true;
            setUsername(data.username || '');
          }
          if (!data.authenticated && !preparedOnce.current) {
            preparedOnce.current = true;
            void prepareLogin();
          }
          if (data.authenticated && data.autoClaim && !data.benefits) {
            // The host may have just started its automatic check; show it shortly.
          }
        })();
        return () => { cancelled = true; };
      }, [loadStatus, prepareLogin]);

      useEffect(() => {
        const timer = setInterval(() => {
          if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
          void loadStatus(true);
        }, 15_000);
        const onVisibility = () => {
          if (typeof document !== 'undefined' && document.visibilityState === 'visible') void loadStatus(true);
        };
        if (typeof document !== 'undefined') document.addEventListener('visibilitychange', onVisibility);
        return () => {
          clearInterval(timer);
          if (typeof document !== 'undefined') document.removeEventListener('visibilitychange', onVisibility);
        };
      }, [loadStatus]);

      const clearNotice = useCallback(() => {
        setNotice((current) => (current && current.kind === 'error' ? null : current));
      }, []);

      const closeVaultPicker = useCallback(() => {
        setVaultOpen(false);
        setVaultEntries(null);
        setVaultError('');
        setVaultBusy(false);
      }, []);

      const openVaultPicker = useCallback(async () => {
        const client = vaultClientRef.current;
        if (!client || !client.isAvailable()) {
          setNotice({ kind: 'warn', text: '未检测到侧边栏凭据保险箱插件，可继续手动输入账号和密码' });
          return;
        }
        setVaultOpen(true);
        setVaultEntries(null);
        setVaultError('');
        setVaultBusy(true);
        try {
          // 读取全部分类：保险箱只返回「可访问插件」包含 dsh-scnet 的条目，放宽分类不会越权。
          const list = await client.query({ category: 'all', limit: 100 });
          if (!alive.current) return;
          const usable = (Array.isArray(list) ? list : []).filter((entry) => Boolean(client.secretOf(entry)));
          setVaultEntries(usable);
        } catch (error) {
          if (!alive.current) return;
          setVaultEntries([]);
          setVaultError(`读取凭据保险箱失败：${vaultErrorText(error && error.message ? error.message : String(error))}`);
        } finally {
          if (alive.current) setVaultBusy(false);
        }
      }, []);

      const pickVaultEntry = useCallback((entry) => {
        const client = vaultClientRef.current;
        const secret = client ? client.secretOf(entry) : '';
        if (!secret) {
          setVaultError('该凭据没有可填入的密码或密钥字段');
          return;
        }
        const nextUsername = entry && typeof entry.username === 'string' ? entry.username.trim() : '';
        if (nextUsername) setUsername(nextUsername);
        setPassword(secret);
        setVaultOpen(false);
        setVaultEntries(null);
        setVaultError('');
        setVaultBusy(false);
        setNotice({ kind: 'info', text: `已从凭据保险箱填入${nextUsername ? `账号 ${nextUsername} 和` : ''}密码；凭据只保留在当前页面内存中，点击「登录并自动领取福利」才会提交。` });
      }, []);

      const handleLogin = useCallback(async (event) => {
        event.preventDefault();
        if (busy) return;
        if (!username.trim()) { setNotice({ kind: 'error', text: '请输入 SCNet 账号' }); return; }
        if (!password) { setNotice({ kind: 'error', text: '请输入 SCNet 密码' }); return; }
        if (!prepared || !prepared.attemptId) { setNotice({ kind: 'error', text: '登录表单尚未准备好，请点击「刷新」后重试' }); return; }
        if (prepared.needCaptcha && !captcha.trim()) { setNotice({ kind: 'error', text: '请输入图形验证码' }); return; }
        setBusy('login');
        setNotice({ kind: 'info', text: '正在安全登录 SCNet，并检查今日福利与模型服务 Key，请稍候…' });
        const response = await api(API.login, {
          attemptId: prepared.attemptId,
          username,
          password,
          captcha: captcha.trim(),
        });
        if (!alive.current) return;
        setBusy(null);
        if (response.status) applyStatus(response.status);
        if (!response.ok) {
          if (response.code === 'captcha_invalid' || response.code === 'captcha_expired' || response.code === 'attempt_expired' || response.code === 'captcha_required') {
            setPrepared(null);
            setCaptcha('');
            void prepareLogin();
          }
          setNotice({ kind: 'error', text: response.message || 'SCNet 登录失败，请检查账号和密码' });
          return;
        }
        setPassword('');
        setCaptcha('');
        setPrepared(null);
        const parts = ['SCNet 登录成功'];
        parts.push(response.keyReady ? '模型服务 Key 已就绪，可在对话的模型选择器中选择 SCNet-Max' : `模型 Key 暂未就绪：${response.keyError || '请稍后点击「刷新模型 Key」'}`);
        if (response.claim) parts.push(`自动领取：${describeClaim(response.claim)}`);
        setNotice({ kind: response.keyReady && (!response.claim || response.claim.ok || response.claim.skipped) ? 'success' : 'warn', text: parts.join('；') });
      }, [applyStatus, busy, captcha, password, prepared, prepareLogin, username]);

      const runAction = useCallback(async (key, path, body, describeSuccess, onUpdated) => {
        if (busy) return;
        setBusy(key);
        setNotice(null);
        const response = await api(path, body);
        if (!alive.current) return;
        if (response.status) applyStatus(response.status);
        if (onUpdated) await onUpdated(response);
        const ok = response.ok === true;
        const text = ok ? (typeof describeSuccess === 'function' ? describeSuccess(response) : describeSuccess) : (response.message || response.error || '操作失败，请稍后重试');
        const kind = ok
          ? (response.claim && response.claim.ok === false ? 'warn' : 'success')
          : (response.outcome === 'real-name-required' || response.code === 'captcha_required' ? 'warn' : 'error');
        setNotice({ kind, text });
        setBusy(null);
      }, [applyStatus, busy]);

      const handleValidate = useCallback(() => runAction(
        'validate', API.sessionRefresh, {},
        (response) => response.keyReady ? 'SCNet 登录会话有效，模型 Key 已就绪' : `SCNet 登录会话有效，但模型 Key 未就绪：${response.keyError || '请稍后重试'}`,
      ), [runAction]);

      const handleKeyRefresh = useCallback(() => runAction('key', API.keyRefresh, {}, (response) => response.message || '模型服务 Key 已更新'), [runAction]);

      const handleBenefitsRefresh = useCallback(() => runAction('refresh', API.benefitsRefresh, { fresh: true }, '已刷新 SCNet 每日福利与积分余额'), [runAction]);

      const handleBenefitsClaim = useCallback(() => runAction(
        'claim', API.benefitsClaim, {},
        (response) => response.message || '领取完成',
      ), [runAction]);

      const handleToggleAuto = useCallback((enabled) => {
        void runAction(
          'auto', API.autoClaim, { enabled },
          (response) => {
            if (!enabled) return '每日自动领取已关闭';
            if (response.claim && !response.claim.skipped) return `每日自动领取已开启；${describeClaim(response.claim)}`;
            return '每日自动领取已开启';
          },
        );
      }, [runAction]);

      const requestLogout = useCallback(() => {
        if (busy) return;
        setLogoutOpen(true);
      }, [busy]);

      const closeLogout = useCallback(() => {
        if (logoutBusyRef.current) return;
        setLogoutOpen(false);
      }, []);

      const handleLogoutDialogKeyDown = useCallback((event) => {
        if (event.key !== 'Tab') return;
        const focusable = Array.prototype.slice.call(event.currentTarget.querySelectorAll('button:not([disabled])'));
        if (focusable.length === 0) {
          event.preventDefault();
          return;
        }
        const first = focusable[0];
        const last = focusable[focusable.length - 1];
        const activeEl = typeof document !== 'undefined' ? document.activeElement : null;
        if (event.shiftKey && activeEl === first) {
          event.preventDefault();
          last.focus();
        } else if (!event.shiftKey && activeEl === last) {
          event.preventDefault();
          first.focus();
        }
      }, []);

      const handleLogout = useCallback(async () => {
        if (busy) return;
        setBusy('logout');
        setNotice(null);
        const response = await api(API.logout, {});
        if (!alive.current) return;
        if (response.status) applyStatus(response.status);
        setPassword('');
        setCaptcha('');
        setPrepared(null);
        if (!response.ok) {
          setNotice({ kind: 'error', text: response.message || '退出登录失败，请稍后重试' });
        } else {
          setNotice({ kind: 'info', text: '已退出 SCNet，并清除本插件保存的登录凭据' });
          preparedOnce.current = true;
          void prepareLogin();
        }
        setBusy(null);
        setLogoutOpen(false);
      }, [applyStatus, busy, prepareLogin]);

      let body;
      if (!status && !loadError) {
        body = h('div', { style: { ...styles.formPanel, ...styles.hint } }, '正在读取 SCNet 插件状态…');
      } else {
        body = h(
          react.Fragment,
          null,
          status && status.registered === false
            ? h('div', { style: styles.errorBox }, `模型 provider 未成功注册：${status.registrationError || '未知原因'}。设置页仍可使用，但对话中可能无法选择 SCNet 模型。`)
            : null,
          status && status.stateError
            ? h('div', { style: styles.errorBox }, `读取本机登录凭据失败：${status.stateError}`)
            : null,
          loadError ? h('div', { style: styles.errorBox }, loadError) : null,
          notice ? h(Notice, { notice }) : null,
          status && !status.authenticated
            ? h(
                LoginForm,
                {
                  status,
                  prepared,
                  busy,
                  username,
                  setUsername,
                  password,
                  setPassword,
                  captcha,
                  setCaptcha,
                  prepBusy,
                  onPrepare: prepareLogin,
                  onSubmit: handleLogin,
                  onDismissNotice: clearNotice,
                  vaultAvailable: vaultReady,
                  onOpenVault: openVaultPicker,
                },
              )
            : null,
          status && status.authenticated
            ? h(AccountSection, {
                status,
                busy,
                onValidate: handleValidate,
                onRefreshKey: handleKeyRefresh,
                onLogout: requestLogout,
              })
            : null,
          status && status.authenticated
            ? h(BenefitsSection, {
                status,
                busy,
                onRefresh: handleBenefitsRefresh,
                onClaim: handleBenefitsClaim,
                onToggleAuto: handleToggleAuto,
              })
            : null,
          status && status.authenticated
            ? h(FlowSection, {
                authenticated: true,
                version: [
                  (status.benefits && status.benefits.fetchedAt) || '',
                  (status.lastManualClaim && status.lastManualClaim.at) || '',
                  (status.lastAutoClaim && (status.lastAutoClaim.at || status.lastAutoClaim.attemptAt)) || '',
                ].join('|'),
              })
            : null,
        );
      }

      return h(
        'div',
        { className: 'dsh-scnet-root', style: styles.root },
        h(
          'div',
          { style: styles.header },
          h(
            'div',
            { style: styles.headerMain },
            h('h3', { style: styles.title }, 'SCNet'),
            h('p', { style: styles.subtitle }, '使用 SCNet 账号密码登录，自动换取模型服务 Key 并接入 SCNet-Max；登录后自动检查并领取每日积分与免费额度。'),
            status ? h(StatusBadges, { status }) : null,
          ),
          h(
            'div',
            { style: styles.actionRow },
            h(
              'button',
              { type: 'button', className: 'dsh-scnet-btn', style: styles.button, disabled: Boolean(busy), onClick: () => { void loadStatus(false); }, title: '重新读取本插件的登录与福利状态' },
              '刷新状态',
            ),
          ),
        ),
        body,
        !(status && status.authenticated) && vaultOpen
          ? h(
              'div',
              { style: styles.vaultModalBackdrop, onClick: closeVaultPicker, onKeyDown: (event) => { if (event.key === 'Escape') closeVaultPicker(); } },
              h(
                'div',
                { style: styles.vaultModal, role: 'dialog', 'aria-modal': 'true', 'aria-label': '从凭据保险箱选择 SCNet 凭据', onClick: (event) => event.stopPropagation() },
                h(
                  'div',
                  { style: styles.vaultModalHead },
                  h('span', null, '从凭据保险箱选择'),
                  h('button', { type: 'button', className: 'dsh-scnet-btn', style: styles.button, onClick: closeVaultPicker }, '取消'),
                ),
                h(
                  'div',
                  { style: styles.vaultModalBody },
                  h('div', { style: styles.hint }, '选择一条已授权给「SCNet」的凭据，将其账号与密码/密钥填入登录表单。若列表为空，请到侧边栏「凭据保险箱」编辑该凭据 →「可访问插件」中勾选 SCNet（或填写 dsh-scnet）并保存，然后重新打开此列表。'),
                  h('div', { style: styles.hint }, '凭据经加密桥一次性读取，只留在当前页面内存，不显示在列表、日志或状态接口中，也不会自动提交。'),
                  vaultError ? h('div', { style: styles.warnBox }, vaultError) : null,
                  vaultBusy
                    ? h('div', { style: styles.empty }, '正在读取凭据保险箱…')
                    : !vaultEntries
                      ? null
                      : vaultEntries.length === 0
                        ? (vaultError ? null : h('div', { style: styles.warnBox }, '保险箱里没有已授权给 SCNet 且包含密码或密钥的凭据。请先在保险箱中编辑凭据 →「可访问插件」→ 选择 SCNet 并保存。'))
                        : h(
                            'div',
                            null,
                            vaultEntries.map((entry, index) =>
                              h(
                                'button',
                                {
                                  key: entry.id || `vault-${index}`,
                                  type: 'button',
                                  className: 'dsh-scnet-vault-option',
                                  style: styles.vaultOption,
                                  onClick: () => pickVaultEntry(entry),
                                  title: '点击填入该凭据的账号与密码',
                                },
                                h('span', { style: { fontWeight: 650 } }, entry.title || '（未命名凭据）'),
                                h('span', { style: styles.hint }, vaultEntryMeta(entry)),
                              ),
                            ),
                          ),
                ),
              ),
            )
          : null,
        logoutOpen && status && status.authenticated
          ? h(
              'div',
              { style: styles.modalBackdrop, className: 'dsh-scnet-modal-backdrop', onClick: closeLogout },
              h(
                'div',
                {
                  ref: logoutDialogRef,
                  style: styles.modalPanel,
                  className: 'dsh-scnet-modal-panel',
                  role: 'alertdialog',
                  'aria-modal': 'true',
                  'aria-labelledby': 'dsh-scnet-logout-title',
                  'aria-describedby': 'dsh-scnet-logout-desc',
                  'aria-busy': busy === 'logout' ? 'true' : undefined,
                  tabIndex: -1,
                  onClick: (event) => event.stopPropagation(),
                  onKeyDown: handleLogoutDialogKeyDown,
                },
                h(
                  'div',
                  { style: styles.logoutHeading },
                  h(
                    'div',
                    { style: styles.logoutIcon, 'aria-hidden': true },
                    h(
                      'svg',
                      { width: 20, height: 20, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', strokeWidth: 1.8, strokeLinecap: 'round', strokeLinejoin: 'round' },
                      h('path', { d: 'M12 9v4' }),
                      h('path', { d: 'M12 17h.01' }),
                      h('path', { d: 'M10.3 3.9 2.4 17.5A2 2 0 0 0 4.1 20.5h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z' }),
                    ),
                  ),
                  h(
                    'div',
                    { style: { minWidth: 0 } },
                    h('h3', { id: 'dsh-scnet-logout-title', style: styles.logoutTitle }, '退出 SCNet 账号？'),
                    h('p', { id: 'dsh-scnet-logout-desc', style: styles.logoutText }, '退出后将清除本机保存的 SCNet 账号、登录会话与模型服务 Key，需要重新登录才能继续使用 SCNet-Max。'),
                  ),
                ),
                h('div', { style: styles.logoutNote }, '已领取的积分与免费额度仍保留在 SCNet 账号中，不会因退出本机登录而丢失。'),
                h(
                  'div',
                  { style: styles.modalActions },
                  h(
                    'button',
                    {
                      ref: logoutCancelRef,
                      type: 'button',
                      className: 'dsh-scnet-modal-btn dsh-scnet-modal-cancel',
                      style: { ...styles.modalButton, ...styles.modalButtonCancel },
                      disabled: busy === 'logout',
                      onClick: closeLogout,
                    },
                    '取消',
                  ),
                  h(
                    'button',
                    {
                      type: 'button',
                      className: 'dsh-scnet-modal-btn dsh-scnet-modal-danger',
                      style: { ...styles.modalButton, ...styles.modalButtonDanger },
                      disabled: busy === 'logout',
                      'aria-busy': busy === 'logout' ? 'true' : undefined,
                      onClick: () => { void handleLogout(); },
                    },
                    busy === 'logout' ? '正在退出…' : '退出登录',
                  ),
                ),
              ),
            )
          : null,
        h(
          'div',
          { style: styles.footer },
          status && status.updatedAt ? `状态更新于 ${formatTime(status.updatedAt)}。` : null,
          status
            ? `模型路由：${status.providerId} · ${status.modelId}。插件只在本机 DSH 凭据存储保存登录会话与模型 Key，不保存密码；密码仅在登录请求时提交给 SCNet。`
            : '',
        ),
      );
    }
    function apply(ctx) {
      try {
        ctx.inject(['slots', 'modelDirectories'], (scope) => {
          try {
            scope.slots.inject('conversation.composer.dock', () =>
              scope.slots.register(
                {
                  name: 'conversation.composer.dock',
                  id: 'scnet-credits',
                  order: 3,
                  inject: (sessionId) => {
                    try {
                      return { directory: scope.modelDirectories.directoryFor(sessionId).store };
                    } catch (error) {
                      console.error('[dsh-scnet] 解析会话模型目录失败：', error);
                      return { directory: null };
                    }
                  },
                },
                ScnetCreditsDock,
              ),
            );
          } catch (error) {
            console.error('[dsh-scnet] 输入框积分组件注册失败：', error);
          }
        });
      } catch (error) {
        console.error('[dsh-scnet] 无法注入模型目录服务：', error);
      }
      ctx.effect(() => {
        const disposers = [];
        const keep = (dispose) => { if (typeof dispose === 'function') disposers.push(dispose); };
        try {
          keep(
            ctx.slots.inject('settings.section', () =>
              ctx.slots.register(
                {
                  name: 'settings.section',
                  id: SECTION_ID,
                  order: 71,
                  label: () => SETTINGS_LABEL,
                  inject: () => ({ surface: 'settings' }),
                },
                ScnetPasswordCard,
              ),
            ),
          );
        } catch (error) {
          console.error('[dsh-scnet] 设置页注册失败：', error);
        }
        return () => {
          for (const dispose of disposers) {
            try { dispose(); } catch { /* slot already released */ }
          }
        };
      }, 'dsh-scnet: settings section');
    }

    exports.apply = apply;
    exports.inject = ['slots'];
    exports.name = '@mysterycode-liwen/dsh-scnet';
    return module.exports;
  },
});
