/**
 * SCNet account/password protocol, model-service key exchange and daily benefits.
 *
 * This module intentionally depends only on Node built-ins. It never prints or
 * returns the full password, session cookies or model API key to callers that
 * only need status information.
 */
import { constants, createPublicKey, publicEncrypt } from 'node:crypto';

export const PLATFORM_BASE = 'https://www.scnet.cn';
export const MODEL_BASE_URL = 'https://api.scnet.cn/api/llm/v1';
export const LOGIN_ORIGINAL_URL = 'https://www.scnet.cn/ui/acm/index.html#/upcoming';
export const REAL_NAME_VERIFY_URL =
  'https://www.scnet.cn/ui/console/index.html#/personal/system-safe?entry=identity';
export const SERVICE_URL = `${PLATFORM_BASE}/ac/api/auth/loginSsoRedirect.action`;
export const REQUEST_TIMEOUT_MS = 20_000;

const USER_AGENT =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const SSO_REFERER = `${PLATFORM_BASE}/ui/acm/index.html#/login`;
const SC_FONT_REFERER = `${PLATFORM_BASE}/ui/acm/index.html#/upcoming`;

// Public key used by the SCNet login page's rsa-encry chunk. This is a public
// key only; no private key or password material lives in this source file.
const LOGIN_PUBLIC_KEY_SPKI =
  'MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBALaXEnbjI6fjy+t9W9AiO/KS0q+b/OZFS+7ykinLbiriUx9P8BcuuHnVbXNiZp5jW70eVGBtX4DhGUPzJa1YT/8CAwEAAQ==';

export class ScnetError extends Error {
  constructor(code, message, options = {}) {
    super(message);
    this.name = 'ScnetError';
    this.code = code;
    if (options.cause !== undefined) this.cause = options.cause;
    if (options.detail !== undefined) this.detail = options.detail;
  }
}

function cleanText(value) {
  if (typeof value !== 'string') return undefined;
  const t = value.trim();
  return t ? t : undefined;
}

function normalizeNumber(value) {
  if (typeof value === 'number' && Number.isFinite(value) && value >= 0) return value;
  if (typeof value === 'string' && value.trim() !== '') {
    const n = Number(value);
    if (Number.isFinite(n) && n >= 0) return n;
  }
  return undefined;
}

/** Read a platform response that wraps data as JSON, an object, or a JSON string. */
export function unwrapPayload(body) {
  let data = body?.data;
  if (typeof data === 'string') {
    try {
      const parsed = JSON.parse(data);
      if (parsed && typeof parsed === 'object') data = parsed;
    } catch {
      // Not JSON: some endpoints return a plain string in data.
    }
  }
  return data ?? body;
}

function firstCookieHeaders(headers) {
  if (typeof headers.getSetCookie === 'function') return headers.getSetCookie();
  const single = headers.get('set-cookie');
  return single ? [single] : [];
}

/** Merge Set-Cookie pairs into a plain name → value jar. */
export function absorbCookies(jar, headers) {
  for (const header of firstCookieHeaders(headers)) {
    const first = String(header).split(';', 1)[0] ?? '';
    const eq = first.indexOf('=');
    if (eq <= 0) continue;
    const name = first.slice(0, eq).trim();
    const value = first.slice(eq + 1).trim();
    if (!name || name.length > 128) continue;
    if (!value) delete jar[name];
    else jar[name] = value;
  }
  return jar;
}

export function cookieHeader(jar) {
  return Object.entries(jar)
    .filter(([name, value]) => typeof name === 'string' && name && typeof value === 'string' && value)
    .map(([name, value]) => `${name}=${value}`)
    .join('; ');
}

export function normalizeJar(value) {
  const jar = {};
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    for (const [name, v] of Object.entries(value)) {
      if (typeof v === 'string' && v && name.length <= 128) jar[name] = v;
    }
  }
  return jar;
}

/**
 * Fetch with a manual redirect loop and a host allowlist. Cookies are only sent
 * to scnet.cn hosts, so a redirected request cannot exfiltrate the session.
 */
export async function requestWithJar(jar, url, options = {}) {
  let current = new URL(url);
  let method = (options.method || 'GET').toUpperCase();
  let body = options.body;
  let headers = { ...(options.headers || {}) };
  const maxRedirects = options.maxRedirects ?? 5;
  const timeoutMs = options.timeoutMs ?? REQUEST_TIMEOUT_MS;

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    if (!/^https?:$/.test(current.protocol) || !(current.hostname === 'scnet.cn' || current.hostname.endsWith('.scnet.cn'))) {
      throw new ScnetError('unexpected_redirect', '平台返回了非 SCNet 地址，已拒绝携带登录信息跳转');
    }
    const requestHeaders = {
      'user-agent': USER_AGENT,
      accept: 'application/json, text/plain, */*',
      ...headers,
    };
    const cookie = cookieHeader(jar);
    if (cookie) requestHeaders.cookie = cookie;
    let response;
    try {
      response = await fetch(current, {
        method,
        headers: requestHeaders,
        body: method === 'GET' || method === 'HEAD' ? undefined : body,
        redirect: 'manual',
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (error) {
      const aborted = error?.name === 'TimeoutError' || error?.name === 'AbortError';
      throw new ScnetError('network', aborted ? '连接 SCNet 超时，请稍后重试' : '无法连接 SCNet，请检查网络后重试', {
        cause: error,
      });
    }
    absorbCookies(jar, response.headers);
    const location = response.headers.get('location');
    if ([301, 302, 303, 307, 308].includes(response.status) && location) {
      if (hop === maxRedirects) {
        throw new ScnetError('too_many_redirects', 'SCNet 登录跳转次数过多，请稍后重试');
      }
      const next = new URL(location, current);
      if (response.status === 303 || ((response.status === 301 || response.status === 302) && method === 'POST')) {
        method = 'GET';
        body = undefined;
        headers = { ...headers };
        delete headers['content-type'];
        delete headers['content-length'];
      }
      if (method === 'GET') headers = { ...headers, referer: current.toString() };
      current = next;
      continue;
    }
    const bytes = Buffer.from(await response.arrayBuffer());
    return {
      status: response.status,
      headers: response.headers,
      url: current.toString(),
      bytes,
      text: bytes.toString('utf8'),
    };
  }
  throw new ScnetError('too_many_redirects', 'SCNet 请求重定向次数过多');
}

function parseJson(text) {
  if (!text) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

function platformErrorMessage(body, fallback) {
  if (body && typeof body === 'object') {
    return cleanText(body.msg) || cleanText(body.message) || cleanText(body.error) || fallback;
  }
  return fallback;
}

/** JSON `/acx/...` request with normalized `{ status, body }`. */
export async function platformRequest(jar, path, options = {}) {
  const method = (options.method || (options.body !== undefined ? 'POST' : 'GET')).toUpperCase();
  const headers = {
    accept: 'application/json, text/plain, */*',
    origin: PLATFORM_BASE,
    referer: SC_FONT_REFERER,
  };
  let body;
  if (options.body !== undefined) {
    headers['content-type'] = 'application/json;charset=UTF-8';
    body = JSON.stringify(options.body);
  }
  const url = /^https?:/i.test(path) ? path : `${PLATFORM_BASE}${path.startsWith('/') ? path : `/${path}`}`;
  const response = await requestWithJar(jar, url, {
    method,
    headers,
    body,
    timeoutMs: options.timeoutMs ?? REQUEST_TIMEOUT_MS,
  });
  return {
    status: response.status,
    headers: response.headers,
    body: parseJson(response.text),
    text: response.text,
    cookies: jar,
  };
}

function ssoHeaders(extra = {}) {
  return {
    accept: 'application/json, text/plain, */*',
    origin: PLATFORM_BASE,
    referer: SSO_REFERER,
    ...extra,
  };
}

/**
 * Mirrors the SCNet page's RSA encryptLong helper for the 512-bit login key.
 * JSEncrypt emits one base64 ciphertext block (up to 53 UTF-8 bytes of input).
 */
export function encryptLoginPassword(password) {
  if (typeof password !== 'string' || !password.trim()) {
    throw new ScnetError('invalid_password', '请输入 SCNet 密码');
  }
  const plain = Buffer.from(password.trim(), 'utf8');
  if (plain.length > 53) {
    throw new ScnetError('password_too_long', '密码超过 SCNet 登录页 RSA 加密支持的 53 字节，请缩短后重试');
  }
  try {
    const key = createPublicKey({
      key: Buffer.from(LOGIN_PUBLIC_KEY_SPKI, 'base64'),
      format: 'der',
      type: 'spki',
    });
    const encrypted = publicEncrypt(
      { key, padding: constants.RSA_PKCS1_PADDING },
      plain,
    );
    return encrypted.toString('base64');
  } catch (error) {
    throw new ScnetError('encrypt_failed', '无法对登录密码做本地加密，请检查插件运行环境', { cause: error });
  }
}

/**
 * Start a password login. The returned jar is retained by the host until the
 * user submits the form; this is required when a graphical captcha is bound
 * to the session cookie.
 */
export async function beginPasswordLogin() {
  const jar = normalizeJar({});
  const need = await requestWithJar(jar, `${PLATFORM_BASE}/sso/needCaptcha.action`, {
    method: 'GET',
    headers: ssoHeaders(),
  });
  const needBody = parseJson(need.text);
  const needCaptcha =
    needBody === true ||
    needBody === 'true' ||
    needBody?.data === true ||
    needBody?.data === 'true';
  let captchaImage;
  if (needCaptcha) {
    const captcha = await requestWithJar(jar, `${PLATFORM_BASE}/sso/captcha.action`, {
      method: 'POST',
      headers: ssoHeaders({ 'content-type': 'application/x-www-form-urlencoded; charset=UTF-8' }),
      body: '',
    });
    const contentType = captcha.headers.get('content-type') || '';
    if (contentType.includes('application/json')) {
      const parsed = parseJson(captcha.text);
      const data = parsed?.data ?? parsed?.img ?? parsed?.image ?? parsed;
      if (typeof data === 'string' && data.length > 32) {
        captchaImage = /^data:image\//i.test(data) || /^https?:\/\//i.test(data)
          ? data
          : `data:image/png;base64,${data.replace(/^base64,/, '')}`;
      }
    } else if (contentType.startsWith('image/')) {
      captchaImage = `data:${contentType.split(';')[0]};base64,${captcha.bytes.toString('base64')}`;
    }
    if (!captchaImage) {
      throw new ScnetError('captcha_unavailable', 'SCNet 要求图形验证码，但验证码图片获取失败，请稍后重试');
    }
  }
  return { jar, needCaptcha, captchaImage };
}

export async function currentUserInfo(jar) {
  const result = await platformRequest(
    jar,
    '/acx/user/users/current-user-info?includeToken=true&refresh=true',
    { method: 'GET' },
  );
  const data = unwrapPayload(result.body);
  const id = data && typeof data === 'object' ? data.id ?? data.accountId ?? data.userId : undefined;
  if (result.status === 401 || result.status === 403 || !id) return { ok: false, reason: 'expired' };
  return {
    ok: true,
    user: {
      userId: String(id),
      userName: cleanText(data.userName) || cleanText(data.username) || cleanText(data.nickName),
      mobile: maskPhone(data.mobilephoneNum ?? data.mobile ?? data.phone),
      institution: cleanText(data.institution),
    },
  };
}

function maskPhone(value) {
  if (typeof value !== 'string') return undefined;
  const digits = value.replace(/\s+/g, '');
  if (/^\d{11}$/.test(digits)) return `${digits.slice(0, 3)}****${digits.slice(-4)}`;
  if (/\*{2,}/.test(digits)) return digits;
  return undefined;
}

/**
 * Submit credentials and follow SCNet's ticket URL inside the same cookie jar.
 * Non-'0' platform codes return a ScnetError with code login_failed.
 */
export async function submitPasswordLogin(attempt, credentials) {
  const jar = attempt.jar;
  const username = cleanText(credentials.username);
  if (!username) throw new ScnetError('invalid_username', '请输入 SCNet 账号');
  const password = typeof credentials.password === 'string' ? credentials.password.trim() : '';
  if (!password) throw new ScnetError('invalid_password', '请输入 SCNet 密码');
  const captcha = cleanText(credentials.captcha) || '';
  if (attempt.needCaptcha && !captcha) {
    throw new ScnetError('captcha_required', '请输入图形验证码');
  }
  const encryptedPassword = encryptLoginPassword(password);
  const form = new URLSearchParams({
    userName: username,
    password: encryptedPassword,
    encrypted: 'true',
    mode: '0',
    captcha: attempt.needCaptcha ? captcha : '',
    service: SERVICE_URL,
    originalUrl: LOGIN_ORIGINAL_URL,
    sensorsAnonId: '',
  });
  const result = await requestWithJar(jar, `${PLATFORM_BASE}/sso/auth/login.action`, {
    method: 'POST',
    headers: ssoHeaders({ 'content-type': 'application/x-www-form-urlencoded; charset=UTF-8' }),
    body: form.toString(),
  });
  const body = parseJson(result.text);
  if (!body || typeof body !== 'object') {
    throw new ScnetError('login_failed', 'SCNet 登录返回格式异常，请稍后重试');
  }
  if (String(body.code) !== '0') {
    const message = platformErrorMessage(body, `SCNet 登录失败（${body.code ?? '未知错误'}）`);
    throw new ScnetError('login_failed', message, { detail: body.code });
  }
  const target = typeof body.data === 'string' ? body.data.trim() : '';
  if (!/^https?:\/\//i.test(target)) {
    throw new ScnetError('login_failed', 'SCNet 登录成功但未返回跳转地址，请稍后重试');
  }
  await requestWithJar(jar, target, {
    method: 'GET',
    headers: { ...ssoHeaders(), accept: 'text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8' },
    maxRedirects: 8,
  });
  const me = await currentUserInfo(jar);
  if (!me.ok) {
    throw new ScnetError('login_failed', 'SCNet 登录票据未能换取有效会话，请重试');
  }
  return { jar, user: me.user };
}

/**
 * Exchange the account session for the activity model-service API key.
 * A brand-new account may need model service enabled once; the authorize call
 * must carry accountId in the JSON body.
 */
export async function ensureModelApiKey(jar, fallbackUser) {
  async function createOnce() {
    return platformRequest(jar, '/acx/llm/api-key/createActivityApiKey', { method: 'POST', body: {} });
  }
  let result = await createOnce();
  const firstMsg = platformErrorMessage(result.body, '');
  if (result.status === 200 && /尚未开通|not\s*(?:been\s*)?(?:opened|enabled|activated)/i.test(firstMsg)) {
    const me = await currentUserInfo(jar);
    const accountId = me.ok ? me.user.userId : fallbackUser?.userId;
    if (accountId) {
      await platformRequest(jar, '/acx/llm/account/config/authorize', {
        method: 'POST',
        body: { accountId },
      });
      result = await createOnce();
    }
  }
  if (result.status === 401 || result.status === 403) {
    throw new ScnetError('session_expired', 'SCNet 登录会话已过期，请重新登录');
  }
  if (result.status !== 200 || !result.body) {
    throw new ScnetError('key_exchange_failed', platformErrorMessage(result.body, `无法换取模型服务 Key（HTTP ${result.status}）`));
  }
  if (String(result.body.code ?? '0') !== '0') {
    const msg = platformErrorMessage(result.body, '无法换取模型服务 Key');
    throw new ScnetError(String(result.body.code) === '401' ? 'session_expired' : 'key_exchange_failed', msg);
  }
  const data = unwrapPayload(result.body);
  const key = typeof data === 'string' ? data : data?.apiKey;
  if (typeof key !== 'string' || !key.startsWith('sk-')) {
    throw new ScnetError('key_exchange_failed', firstMsg || platformErrorMessage(result.body, '平台未返回有效的模型服务 Key'));
  }
  return {
    apiKey: key,
    baseUrl: cleanText(data?.baseUrl) || MODEL_BASE_URL,
  };
}

export async function logoutPlatform(jar) {
  try {
    await platformRequest(normalizeJar(jar), '/acx/user/users/logout', { method: 'POST', timeoutMs: 8_000 });
  } catch {
    // Local credential removal is the source of truth; remote logout is best effort.
  }
}

// ---------------------------------------------------------------------------
// Daily benefits (the platform currently grants a daily free SCNet-Max token
// allowance; it is surfaced as “每日积分 / 免费额度” in the settings UI).
// ---------------------------------------------------------------------------

async function callAcx(jar, path, options = {}) {
  const cookies = normalizeJar(jar);
  if (!Object.keys(cookies).length) return { ok: false, reason: 'no-session', error: '还没有 SCNet 登录会话' };
  let result;
  try {
    result = await platformRequest(cookies, `/acx${path}`, options);
  } catch (error) {
    return { ok: false, reason: 'network', error: error instanceof Error ? error.message : String(error) };
  }
  const payload = result.body;
  if (result.status === 401 || String(payload?.code) === '401') {
    return { ok: false, reason: 'expired', error: 'SCNet 登录会话已过期，请退出后重新登录' };
  }
  if (result.status !== 200 || !payload || typeof payload !== 'object' || payload.code === undefined || payload.code === null) {
    return {
      ok: false,
      reason: 'invalid-response',
      error: platformErrorMessage(payload, `SCNet 返回异常（HTTP ${result.status}）`),
    };
  }
  if (String(payload.code) !== '0' && String(payload.code) !== '200') {
    return {
      ok: false,
      reason: 'rejected',
      code: String(payload.code),
      error: platformErrorMessage(payload, `SCNet 返回错误（code=${payload.code}）`),
    };
  }
  return { ok: true, data: payload.data };
}

function isRealNameRequiredMessage(value) {
  return typeof value === 'string' && /实名认证|实名验证|实名信息|请先实名|完成实名|未实名/i.test(value);
}

export function normalizeActivity(record) {
  if (!record || typeof record !== 'object') return undefined;
  const id = cleanText(record.marketActivityId);
  if (!id || record.status !== 'enable') return undefined;
  const eligibilityReason = cleanText(record.eligibilityReason);
  return {
    id,
    name: cleanText(record.activityName) || id,
    title: cleanText(record.activityGoals) || cleanText(record.activityName) || id,
    description: cleanText(record.plainActivityContent),
    badge: cleanText(record.contentLinkExtra),
    endTime: cleanText(record.endTime),
    activityTime: cleanText(record.activityTime),
    hasResource: record.hasResource === true,
    eligible: record.eligible === true && !isRealNameRequiredMessage(eligibilityReason),
    eligibilityReason,
    needsRealName: isRealNameRequiredMessage(eligibilityReason),
  };
}

export function isDailyTokenActivity(activity) {
  if (!activity || activity.hasResource !== true) return false;
  const badge = activity.badge || '';
  const name = activity.name || '';
  const title = activity.title || '';
  const desc = activity.description || '';
  if (badge.includes('每日')) return true;
  const heading = `${name} ${title}`;
  if (heading.includes('每日') && (/token/i.test(heading) || heading.includes('免费') || heading.includes('积分'))) return true;
  if (/scnet-max/i.test(desc) && (desc.includes('每日') || desc.includes('领取'))) return true;
  return false;
}

export function parseClaimedStatus(entry) {
  if (typeof entry === 'boolean') return entry;
  if (!entry || typeof entry !== 'object') return undefined;
  if (entry.status === 0) return false;
  if (entry.status === 20) return true;
  return undefined;
}

export async function fetchPublishedActivities(jar) {
  const all = [];
  const seen = new Set();
  for (let page = 1; page <= 10; page += 1) {
    const res = await callAcx(jar, '/operation/market/activity/published/list', {
      method: 'POST',
      body: {
        activityName: '',
        activityType: 'clientActivity',
        createBy: '',
        endTime: '',
        page,
        size: 20,
        startTime: '',
        status: 'enable',
        timeType: 'activityTime',
      },
    });
    if (!res.ok) return res;
    const data = res.data;
    if (!data || !Array.isArray(data.records)) {
      return { ok: false, reason: 'invalid-response', error: 'SCNet 活动列表数据格式异常' };
    }
    for (const raw of data.records) {
      const normalized = normalizeActivity(raw);
      if (!normalized || !isDailyTokenActivity(normalized) || seen.has(normalized.id)) continue;
      seen.add(normalized.id);
      all.push(normalized);
    }
    const pages = Number(data.pages);
    if (!Number.isFinite(pages) || pages <= 0 || page >= pages) break;
  }
  return { ok: true, activities: all };
}

export async function fetchRedeemStatus(jar, activityId) {
  const id = cleanText(activityId);
  if (!id) return { ok: false, reason: 'invalid-request', error: '缺少活动 ID' };
  const res = await callAcx(jar, '/market/coupon/redeem-status', {
    method: 'POST',
    body: { activityCode: id },
  });
  if (!res.ok) return res;
  const data = res.data;
  let entry = data;
  if (data && typeof data === 'object' && Array.isArray(data.activityStatusList)) {
    entry = data.activityStatusList.find((item) => item?.activityCode === id);
  } else if (data && typeof data === 'object' && data.activityCode && data.activityCode !== id) {
    return { ok: false, reason: 'invalid-response', error: '活动领取状态与请求活动不匹配' };
  }
  const claimed = parseClaimedStatus(entry);
  if (claimed === undefined) return { ok: false, reason: 'invalid-response', error: '无法解析活动领取状态' };
  return { ok: true, claimed };
}

export async function claimActivity(jar, activityId) {
  const id = cleanText(activityId);
  if (!id || id.length > 128) return { ok: false, outcome: 'invalid', error: '无效的活动 ID' };
  const claimRes = await callAcx(jar, '/market/coupon/claim-and-redeem', {
    method: 'POST',
    body: { activityCode: id },
  });
  const verify = await fetchRedeemStatus(jar, id);
  if (verify.ok && verify.claimed === true) return { ok: true, outcome: 'claimed', claimed: true };
  if (!claimRes.ok && claimRes.reason === 'expired') {
    return { ok: false, outcome: 'expired', error: claimRes.error };
  }
  if (isRealNameRequiredMessage(claimRes.error)) {
    return {
      ok: false,
      outcome: 'real-name-required',
      claimed: verify.ok ? verify.claimed : undefined,
      error: '平台要求先完成实名认证后才能领取每日免费额度',
    };
  }
  if (verify.ok && verify.claimed === false && !claimRes.ok && claimRes.reason === 'rejected') {
    return { ok: false, outcome: 'rejected', claimed: false, error: claimRes.error || '平台拒绝了本次领取' };
  }
  if (!claimRes.ok && claimRes.reason === 'rejected') {
    return { ok: false, outcome: 'unconfirmed', claimed: verify.ok ? verify.claimed : undefined, error: claimRes.error || '领取失败' };
  }
  return {
    ok: false,
    outcome: 'unconfirmed',
    claimed: verify.ok ? verify.claimed : undefined,
    error: claimRes.ok ? '领取请求已提交，但暂未确认到账，请稍后刷新查看' : claimRes.error || '领取结果待确认，请稍后刷新查看',
  };
}

export async function fetchCredits(jar, modelId = 'SCNet-Max') {
  const groups = await callAcx(jar, '/user/customer/group/curuser-group-list?start=0&limit=9999', { method: 'GET' });
  if (!groups.ok) return groups;
  const list = Array.isArray(groups.data) ? groups.data : [];
  const leader = list.find((g) => g && g.isGroupLeader === 'Leader') || list[0];
  const accountId = leader?.accountId !== undefined && leader?.accountId !== null ? String(leader.accountId).trim() : '';
  if (!accountId) return { ok: false, reason: 'no-account', error: '未找到可用的账号 ID' };
  const stats = await callAcx(jar, '/charge/account/llmapi/resource/list/statistics', {
    method: 'POST',
    body: { accountId },
    timeoutMs: 15_000,
  });
  if (!stats.ok) return stats;
  const data = stats.data;
  const rows = Array.isArray(data?.list) ? data.list : Array.isArray(data?.records) ? data.records : [];
  let balance = 0;
  let found = false;
  for (const row of rows) {
    if (!row || row.status !== 'enable' || String(row.resourceId || '').toLowerCase() !== modelId.toLowerCase()) continue;
    const n = normalizeNumber(row.balance);
    if (n !== undefined) {
      balance += n;
      found = true;
    }
  }
  return {
    ok: true,
    balance: found ? balance : undefined,
    totalBalance: normalizeNumber(data?.totalBalance),
  };
}

/**
 * Query the platform's "收支明细" flow ledger (mirrors the console's
 * /acx/charge/flow/page-list call). startTime/endTime use
 * 'YYYY-MM-DD HH:mm:ss' strings; paging starts at `start` with `limit` rows.
 * Returns a compact, credential-free summary suitable for the settings UI.
 */
export async function fetchFlowRecords(jar, { startTime, endTime, start = 0, limit = 50 } = {}) {
  const body = {
    startTime: startTime || '',
    endTime: endTime || '',
    orderBy: 'tradeTime',
    order: 'DESC',
    accountName: '',
    contractId: '',
    flowId: '',
    orderId: '',
    userName: '',
    tradeMap: [],
    paymentType: '',
    tradeType: '',
    subTradeType: '',
    transactionOrderId: '',
    userId: '',
    userGroupId: '',
    start: Number.isFinite(start) && start >= 0 ? Math.floor(start) : 0,
    limit: Number.isFinite(limit) && limit > 0 ? Math.min(Math.floor(limit), 200) : 50,
  };
  const res = await callAcx(jar, '/charge/flow/page-list', { method: 'POST', body, timeoutMs: 15_000 });
  if (!res.ok) return res;
  const data = res.data;
  const records = Array.isArray(data?.records) ? data.records : [];
  const flows = [];
  for (const raw of records) {
    if (!raw || typeof raw !== 'object') continue;
    const amount = normalizeNumber(raw.amount);
    flows.push({
      flowId: cleanText(raw.flowId) || '',
      tradeTime: cleanText(raw.tradeTime) || '',
      tradeType: cleanText(raw.tradeTypeZH) || cleanText(raw.tradeType) || '',
      subTradeType: cleanText(raw.subTradeTypeZH) || cleanText(raw.subTradeType) || '',
      paymentType: cleanText(raw.paymentTypeZH) || cleanText(raw.paymentType) || '',
      amount: amount ?? null,
      balance: normalizeNumber(raw.balance) ?? null,
      remark: cleanText(raw.remark) || '',
    });
  }
  return {
    ok: true,
    flows,
    lastPage: data?.lastPage === true,
    total: Number.isFinite(Number(data?.total)) ? Number(data.total) : undefined,
    fetchedAt: new Date().toISOString(),
  };
}

/**
 * Refresh all daily-claimable activities and the balance. Returns only safe,
 * serializable data (no cookies or credentials).
 */
export async function refreshBenefits(jar) {
  const activitiesRes = await fetchPublishedActivities(jar);
  if (!activitiesRes.ok) return activitiesRes;
  const activities = [];
  for (const item of activitiesRes.activities) {
    const status = await fetchRedeemStatus(jar, item.id);
    if (!status.ok && (status.reason === 'expired' || status.reason === 'network')) return status;
    activities.push({
      ...item,
      claimed: status.ok ? status.claimed : undefined,
      statusError: status.ok ? undefined : status.error,
    });
  }
  const credits = await fetchCredits(jar);
  return {
    ok: true,
    activities,
    credits: credits.ok ? { balance: credits.balance, totalBalance: credits.totalBalance } : undefined,
    creditsError: credits.ok ? undefined : credits.error,
    fetchedAt: new Date().toISOString(),
  };
}
