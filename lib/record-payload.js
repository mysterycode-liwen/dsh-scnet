/**
 * DSH's local credential store only accepts JSON-representable values.
 * Optional SCNet profile fields (mobile / institution / userName) may be
 * undefined; they must be stripped before a record is persisted.
 */
export function toStorePayload(state) {
  return JSON.parse(JSON.stringify(state));
}
