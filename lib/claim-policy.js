/**
 * Pure scheduling policy for the daily automatic claim.
 *
 * Only outcomes that prove today's check reached a stable state count as the
 * day's completion. Retryable failures keep retrying with bounded backoff until
 * MAX_AUTO_ATTEMPTS_PER_DAY is reached, then stop until the next Beijing day.
 */
export const MAX_AUTO_ATTEMPTS_PER_DAY = 4;
export const AUTO_RETRY_DELAYS_MS = Object.freeze([5 * 60_000, 15 * 60_000, 30 * 60_000]);

const DEFINITIVE_OUTCOMES = new Set([
  'claimed',
  'already',
  'nothing',
  'real-name-required',
  'session-expired',
  'login-required',
]);

export function autoAttemptsToday(state, today) {
  if (!state || state.lastAutoAttemptDate !== today) return 0;
  const count = Number(state.autoAttempts);
  return Number.isFinite(count) && count > 0 ? Math.floor(count) : 0;
}

export function autoRetryDelayMs(attempts) {
  const n = Math.max(1, Math.floor(Number(attempts) || 1));
  if (n >= MAX_AUTO_ATTEMPTS_PER_DAY) return null;
  return AUTO_RETRY_DELAYS_MS[Math.min(n - 1, AUTO_RETRY_DELAYS_MS.length - 1)];
}

export function planAutoAttempt(state, today, { force = false, now = Date.now() } = {}) {
  const attempts = autoAttemptsToday(state, today);
  if (!force) {
    if (state?.lastAutoDate === today) {
      return { allowed: false, reason: 'already-attempted-today' };
    }
    if (attempts >= MAX_AUTO_ATTEMPTS_PER_DAY) {
      return { allowed: false, reason: 'daily-retry-limit' };
    }
    const retryAt = state?.autoRetryAt ? Date.parse(state.autoRetryAt) : NaN;
    if (attempts > 0 && Number.isFinite(retryAt) && retryAt > now) {
      return { allowed: false, reason: 'retry-backoff', retryAt: state.autoRetryAt };
    }
  }
  const nextAttempts = attempts + 1;
  return {
    allowed: true,
    attempts: nextAttempts,
    reservation: {
      lastAutoAttemptDate: today,
      lastAutoAttemptAt: new Date(now).toISOString(),
      autoAttempts: nextAttempts,
    },
  };
}

export function planAutoOutcome({ today, outcome, message = '', attempts = 1, now = Date.now() }) {
  const at = new Date(now).toISOString();
  if (DEFINITIVE_OUTCOMES.has(outcome)) {
    return {
      lastAutoDate: today,
      lastAutoAt: at,
      lastAutoOutcome: outcome,
      lastAutoMessage: message,
      autoRetryAt: null,
      autoAttempts: 0,
    };
  }
  const delay = autoRetryDelayMs(attempts);
  return {
    lastAutoAt: at,
    lastAutoOutcome: outcome,
    lastAutoMessage: message,
    autoRetryAt: delay === null ? null : new Date(now + delay).toISOString(),
    autoAttempts: Math.max(1, Math.floor(Number(attempts) || 1)),
  };
}
