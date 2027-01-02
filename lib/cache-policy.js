/** Pure cache helpers shared by the host routes (kept dependency-free for tests). */

export const BENEFITS_CACHE_TTL_MS = 45_000;

export function isBenefitsCacheFresh(cache, { userId, today, now = Date.now(), ttlMs = BENEFITS_CACHE_TTL_MS }) {
  if (!cache || !userId || cache.userId !== userId || cache.date !== today) return false;
  const cachedAt = Number.isFinite(cache.cachedAt) ? cache.cachedAt : Date.parse(cache.fetchedAt);
  if (!Number.isFinite(cachedAt)) return false;
  const age = now - cachedAt;
  return age >= 0 && age < ttlMs;
}

export function sameCookies(a, b) {
  const left = a && typeof a === 'object' ? a : {};
  const right = b && typeof b === 'object' ? b : {};
  const leftKeys = Object.keys(left);
  const rightKeys = Object.keys(right);
  if (leftKeys.length !== rightKeys.length) return false;
  return leftKeys.every((key) => Object.prototype.hasOwnProperty.call(right, key) && left[key] === right[key]);
}
