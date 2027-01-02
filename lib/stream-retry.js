/**
 * Retry a model stream once when SCNet rejects the current model key.
 *
 * DSH's PiAiAdapter resolves the credential once per stream and freezes it for
 * that call. If SCNet invalidates an earlier key, the request ends with an
 * AUTH failure chunk and the adapter never asks for the refreshed key. This
 * wrapper retries only when the failure arrives before any content chunk was
 * emitted, so the caller never sees duplicated text or tool calls.
 */

export function isAuthFailure(value) {
  const code = value?.code ?? value?.failure?.code;
  const status = value?.status ?? value?.failure?.status;
  if (code === 'AUTH' || status === 401 || status === 403) return true;
  const message = typeof value?.message === 'string' ? value.message : '';
  // Some pi-ai providers surface a bare error without a classified failure.
  // Only inspect a leading HTTP status so a proxy 500 quoting an upstream
  // 401/403 is not mistaken for an authentication failure.
  return /^(?:[A-Za-z][\w-]*\s+)?(?:API error\s*)?\(?\s*(?:401|403)\b/.test(message);
}

/**
 * @param {() => AsyncIterable<any>} createStream
 * @param {{ refresh: () => Promise<boolean> | boolean }} options
 */
export async function* retryStreamOnceOnAuth(createStream, { refresh }) {
  let retried = false;
  while (true) {
    let pendingUsage = [];
    let started = false;
    let retry = false;
    try {
      for await (const chunk of createStream()) {
        const isErrorFinish = chunk?.type === 'finish' && chunk.reason?.kind === 'error';
        if (isErrorFinish && !started && !retried && isAuthFailure(chunk.reason.failure ?? chunk.reason)) {
          let refreshed = false;
          try {
            refreshed = Boolean(await refresh());
          } catch {
            refreshed = false;
          }
          if (refreshed) {
            retried = true;
            retry = true;
            break;
          }
        }
        if (!started && chunk?.type === 'usage') {
          pendingUsage.push(chunk);
          continue;
        }
        if (!started) {
          started = true;
          for (const pending of pendingUsage) yield pending;
          pendingUsage = [];
        }
        yield chunk;
        if (chunk?.type === 'finish') return;
      }
      if (retry) continue;
      return;
    } catch (error) {
      if (!started && !retried && isAuthFailure(error)) {
        let refreshed = false;
        try {
          refreshed = Boolean(await refresh());
        } catch {
          refreshed = false;
        }
        if (refreshed) {
          retried = true;
          continue;
        }
      }
      throw error;
    }
  }
}
