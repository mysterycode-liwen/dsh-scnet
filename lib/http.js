/** Small, dependency-free helpers for owner-only plugin settings routes. */
export const MAX_JSON_BODY_BYTES = 64 * 1024;

export function createSettingsRoute(connection, path, handler, { methods = ['POST'], onError = () => {} } = {}) {
  return {
    kind: 'exact',
    path,
    auth: 'required',
    handler: async (req, res, peer) => {
      const head = req.method === 'HEAD';
      if (typeof connection.admit === 'function') {
        if (!peer || peer.principal?.kind !== 'owner') {
          sendJson(res, peer ? 403 : 503, { error: '请求未通过 DSH owner 访问校验' }, { head });
          return;
        }
      } else if (typeof connection.requestRejection === 'function') {
        const rejection = connection.requestRejection(req);
        if (rejection !== undefined) {
          sendJson(res, rejection, { error: '请求未通过 DSH 访问校验' }, { head });
          return;
        }
      } else {
        sendJson(res, 503, { error: 'DSH 访问校验服务不可用' }, { head });
        return;
      }
      if (!methods.includes(req.method)) {
        sendJson(res, 405, { error: 'method not allowed' }, { head });
        return;
      }
      try {
        await handler(req, res);
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        onError(message);
        sendJson(res, 500, { error: message }, { head });
      }
    },
  };
}

export function sendJson(res, status, body, options = {}) {
  if (res.writableEnded || res.destroyed || res.headersSent) return false;
  const payload = `${JSON.stringify(body, null, 2)}\n`;
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'content-length': Buffer.byteLength(payload),
  });
  if (options.head) {
    res.end();
    return true;
  }
  res.end(payload);
  return true;
}

/**
 * Read a bounded JSON body. Returns null when the body exceeds the limit and
 * drains the rest so a 413 response can still reach the client.
 */
export function readJsonBody(req, options = {}) {
  const limit = typeof options.limit === 'number' && options.limit > 0 ? options.limit : MAX_JSON_BODY_BYTES;
  return new Promise((resolve) => {
    const chunks = [];
    let size = 0;
    let settled = false;
    const cleanup = () => {
      req.off?.('data', onData);
      req.off?.('end', onEnd);
      req.off?.('error', onError);
      req.off?.('aborted', onAborted);
    };
    const finish = (value, { drain = false } = {}) => {
      if (settled) return;
      settled = true;
      cleanup();
      if (drain) req.resume?.();
      resolve(value);
    };
    const onData = (chunk) => {
      if (settled) return;
      size += chunk.length;
      if (size > limit) {
        finish(null, { drain: true });
        return;
      }
      chunks.push(chunk);
    };
    const onEnd = () => {
      if (settled) return;
      const text = Buffer.concat(chunks).toString('utf8').trim();
      if (!text) {
        finish({});
        return;
      }
      try {
        const parsed = JSON.parse(text);
        finish(parsed && typeof parsed === 'object' ? parsed : {});
      } catch {
        finish({});
      }
    };
    const onError = () => finish({});
    const onAborted = () => finish({});
    req.on('data', onData);
    req.on('end', onEnd);
    req.on('error', onError);
    req.on('aborted', onAborted);
  });
}
