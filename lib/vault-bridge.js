/* Credential-vault ECDH + AES-GCM bridge client, extracted from lib/client.js.
 * Source of truth for the bridge; run `npm run build` to inline it into lib/client.js.
 * No secrets are stored here; entries are read once into page memory via the vault bridge.
 */
/* ------------------------------------------------------------------
 * 凭据保险箱加密桥客户端（来自 @mysterycode-liwen/dsh-credential-vault）。
 * 真实凭据只在浏览器内存中经 ECDH + AES-GCM 一次性会话读取，
 * 不写入日志、localStorage 或插件状态接口；保险箱未安装时自动不可用。
 * ------------------------------------------------------------------ */
export function createVaultV1Client(options) {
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
