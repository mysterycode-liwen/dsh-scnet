/**
 * dsh-scnet — SCNet account/password provider for DeepSeek Harness.
 *
 * Host responsibilities:
 *   1. Password sign-in against SCNet (the RSA-protected login payload is built
 *      locally from the same public key as the official login page).
 *   2. Exchange the account session for a model-service key and register the
 *      OpenAI-compatible `scnet-password` provider with DSH.
 *   3. Daily benefits refresh + optional automatic claim (at most one automatic
 *      attempt per Beijing calendar day).
 *   4. Owner-only settings routes and the settings UI section.
 *
 * Secrets live only in DSH's credential vault entry `dsh-scnet/auth`.
 * Status responses contain account metadata and booleans, never a password,
 * cookie, token, or API key.
 */
import { randomUUID } from 'node:crypto';
import { PiAiAdapter } from '@deepseek-ai/dsh-llm-pi-ai';
import { resolveRetryPolicy } from '@deepseek-ai/dsh-llm';
import { createProvider } from '@earendil-works/pi-ai';
import { openAICompletionsApi } from '@earendil-works/pi-ai/api/openai-completions.lazy';
import {
  MODEL_BASE_URL,
  REAL_NAME_VERIFY_URL,
  ScnetError,
  beginPasswordLogin,
  claimActivity,
  currentUserInfo,
  ensureModelApiKey,
  fetchFlowRecords,
  logoutPlatform,
  normalizeJar,
  refreshBenefits,
  submitPasswordLogin,
} from './scnet-api.js';
import { createSettingsRoute, readJsonBody, sendJson } from './http.js';
import { toStorePayload } from './record-payload.js';

export const name = 'dsh-scnet';
export const inject = ['llm'];

export const PROVIDER_ID = 'scnet-password';
export const PROVIDER_NAME = 'SCNet 账号密码';
export const ROUTE_PREFIX = '/plugins/dsh-scnet';
const SECTION_ID = 'scnet-password';
const CREDENTIAL_KEY = 'dsh-scnet/auth';
const MODEL_ID = 'SCNet-Max';
const STREAM_IDLE_TIMEOUT_MS = 300_000;
const ATTEMPT_TTL_MS = 5 * 60_000;
const AUTO_CHECK_INTERVAL_MS = 10 * 60_000;

const INERT_AUTH = {
  credentials: {
    async read() { return undefined; },
    async list() { return []; },
    async modify() { throw new Error('dsh-scnet: this route has no pi-ai credential lifecycle'); },
    async delete() { return undefined; },
  },
  authContext: {
    async env() { return undefined; },
    async fileExists() { return false; },
  },
};

function buildModel() {
  return {
    id: MODEL_ID,
    name: 'SCNet-Max · 免费额度',
    api: 'openai-completions',
    provider: PROVIDER_ID,
    baseUrl: MODEL_BASE_URL,
    input: ['text'],
    reasoning: true,
    thinkingLevelMap: {
      off: 'none',
      minimal: 'minimal',
      low: 'low',
      medium: 'medium',
      high: 'high',
      xhigh: 'xhigh',
      max: 'max',
    },
    cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
    contextWindow: 1_048_576,
    maxTokens: 131_072,
    compat: { maxTokensField: 'max_tokens', supportsReasoningEffort: true },
  };
}

function beijingDate(now = Date.now()) {
  return new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Asia/Shanghai',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).format(new Date(now));
}

function decodeRecord(record) {
  if (!record || record.kind !== 'grant') return undefined;
  const payload = record.payload;
  if (!payload || typeof payload !== 'object' || payload.v !== 1) return undefined;
  return {
    v: 1,
    username: typeof payload.username === 'string' ? payload.username : '',
    rememberPassword: payload.rememberPassword === true,
    password: typeof payload.password === 'string' ? payload.password : '',
    session: payload.session && typeof payload.session === 'object' ? {
      cookies: normalizeJar(payload.session.cookies),
      savedAt: typeof payload.session.savedAt === 'string' ? payload.session.savedAt : null,
      user: payload.session.user && typeof payload.session.user === 'object' ? {
        userId: String(payload.session.user.userId || ''),
        userName: typeof payload.session.user.userName === 'string' ? payload.session.user.userName : undefined,
        mobile: typeof payload.session.user.mobile === 'string' ? payload.session.user.mobile : undefined,
        institution: typeof payload.session.user.institution === 'string' ? payload.session.user.institution : undefined,
      } : null,
    } : null,
    apiKey: typeof payload.apiKey === 'string' ? payload.apiKey : '',
    baseUrl: typeof payload.baseUrl === 'string' && payload.baseUrl ? payload.baseUrl : MODEL_BASE_URL,
    apiKeyAt: typeof payload.apiKeyAt === 'string' ? payload.apiKeyAt : null,
    autoClaim: payload.autoClaim !== false,
    lastAutoDate: typeof payload.lastAutoDate === 'string' ? payload.lastAutoDate : '',
    lastAutoAt: typeof payload.lastAutoAt === 'string' ? payload.lastAutoAt : null,
    lastAutoOutcome: typeof payload.lastAutoOutcome === 'string' ? payload.lastAutoOutcome : '',
    lastAutoMessage: typeof payload.lastAutoMessage === 'string' ? payload.lastAutoMessage : '',
    lastClaimAt: typeof payload.lastClaimAt === 'string' ? payload.lastClaimAt : null,
    lastClaimOutcome: typeof payload.lastClaimOutcome === 'string' ? payload.lastClaimOutcome : '',
    lastClaimMessage: typeof payload.lastClaimMessage === 'string' ? payload.lastClaimMessage : '',
    lastKeyError: typeof payload.lastKeyError === 'string' ? payload.lastKeyError : '',
    lastLoginError: typeof payload.lastLoginError === 'string' ? payload.lastLoginError : '',
  };
}

/**
 * @param {any} ctx Cordis context.
 * @param {any} _config Plugin config (all behavior is configured in the UI).
 */
export async function apply(ctx, _config) {
  const logger = {
    info: (message) => ctx.logger?.info?.(`dsh-scnet: ${message}`),
    warn: (message) => ctx.logger?.warn?.(`dsh-scnet: ${message}`),
    error: (message) => ctx.logger?.error?.(`dsh-scnet: ${message}`),
  };

  function credentials() {
    const service = typeof ctx.get === 'function' ? ctx.get('credentials') : ctx.credentials;
    if (!service || typeof service.readRecord !== 'function' || typeof service.modifyRecord !== 'function') {
      throw new ScnetError('credentials_unavailable', 'DSH 本机凭据服务不可用，无法保存登录凭据');
    }
    return service;
  }

  async function readState() {
    const record = await credentials().readRecord(CREDENTIAL_KEY);
    return decodeRecord(record);
  }

  /**
   * Merge a patch into the latest vault record. Keeping modifications narrow
   * prevents a background claim from overwriting a concurrent key refresh.
   */
  async function savePatch(patch) {
    let nextState;
    await credentials().modifyRecord(CREDENTIAL_KEY, async (current) => {
      const cur = decodeRecord(current) || {
        v: 1,
        username: '',
        rememberPassword: false,
        password: '',
        session: null,
        apiKey: '',
        baseUrl: MODEL_BASE_URL,
        apiKeyAt: null,
        autoClaim: true,
        lastAutoDate: '',
        lastAutoAt: null,
        lastAutoOutcome: '',
        lastAutoMessage: '',
        lastClaimAt: null,
        lastClaimOutcome: '',
        lastClaimMessage: '',
        lastKeyError: '',
        lastLoginError: '',
      };
      const part = typeof patch === 'function' ? await patch(cur) : patch;
      const merged = { ...cur, ...part, v: 1 };
      // DSH 本机凭据服务只接受 JSON 可表示的值；SCNet 用户资料中的可选字段
      // （mobile / institution / userName）可能是 undefined，写入前先剔除。
      nextState = toStorePayload(merged);
      return { kind: 'grant', payload: nextState };
    });
    if (!nextState) nextState = await readState();
    return nextState;
  }

  /** @type {Map<string, {attempt: any, createdAt: number}>} */
  const pendingAttempts = new Map();
  let benefitsCache = null;
  /** @type {{userId: string, date: string, flows: any[], fetchedAt: string}|null} */
  let flowCache = null;
  let disposed = false;
  let keyRefreshInflight;
  let autoClaimInflight;

  function pruneAttempts() {
    const now = Date.now();
    for (const [id, entry] of pendingAttempts) {
      if (now - entry.createdAt > ATTEMPT_TTL_MS) pendingAttempts.delete(id);
    }
    while (pendingAttempts.size > 12) {
      const oldest = pendingAttempts.keys().next().value;
      if (oldest === undefined) break;
      pendingAttempts.delete(oldest);
    }
  }

  async function beginAttempt() {
    pruneAttempts();
    const attempt = await beginPasswordLogin();
    const id = randomUUID();
    pendingAttempts.set(id, { attempt, createdAt: Date.now() });
    return { attemptId: id, needCaptcha: attempt.needCaptcha, captchaImage: attempt.captchaImage };
  }

  function accountPublic(session) {
    if (!session?.user) return null;
    return {
      userId: session.user.userId,
      userName: session.user.userName || null,
      mobile: session.user.mobile || null,
      institution: session.user.institution || null,
    };
  }

  function publicBenefits(userId) {
    if (!benefitsCache || !userId || benefitsCache.userId !== userId) return null;
    return {
      date: benefitsCache.date,
      fetchedAt: benefitsCache.fetchedAt,
      activities: benefitsCache.activities,
      credits: benefitsCache.credits || null,
      creditsError: benefitsCache.creditsError || null,
      realNameVerifyUrl: REAL_NAME_VERIFY_URL,
    };
  }

  async function buildStatus(registered = adapterRegistered, registrationError = adapterRegistrationError) {
    let state;
    let stateError;
    try {
      state = await readState();
    } catch (error) {
      stateError = error instanceof Error ? error.message : String(error);
    }
    const today = beijingDate();
    const session = state?.session;
    return {
      plugin: name,
      providerId: PROVIDER_ID,
      providerName: PROVIDER_NAME,
      modelId: MODEL_ID,
      baseUrl: MODEL_BASE_URL,
      updatedAt: new Date().toISOString(),
      today,
      registered,
      registrationError: registrationError || null,
      stateError: stateError || null,
      authenticated: Boolean(session?.user?.userId),
      account: accountPublic(session),
      sessionSavedAt: session?.savedAt || null,
      username: state?.username || '',
      rememberPassword: Boolean(state?.rememberPassword),
      hasSavedPassword: Boolean(state?.password),
      apiKeyConfigured: Boolean(state?.apiKey),
      apiKeyUpdatedAt: state?.apiKeyAt || null,
      autoClaim: state ? state.autoClaim !== false : true,
      lastAutoClaim: {
        date: state?.lastAutoDate || '',
        attemptedToday: state?.lastAutoDate === today,
        at: state?.lastAutoAt || null,
        outcome: state?.lastAutoOutcome || '',
        message: state?.lastAutoMessage || '',
      },
      lastManualClaim: {
        at: state?.lastClaimAt || null,
        outcome: state?.lastClaimOutcome || '',
        message: state?.lastClaimMessage || '',
      },
      lastKeyError: state?.lastKeyError || '',
      lastLoginError: state?.lastLoginError || '',
      benefits: publicBenefits(session?.user?.userId),
      realNameVerifyUrl: REAL_NAME_VERIFY_URL,
    };
  }

  async function refreshModelKey() {
    if (keyRefreshInflight) return keyRefreshInflight;
    keyRefreshInflight = (async () => {
      let state;
      try {
        state = await readState();
      } catch (error) {
        return { ok: false, code: 'storage_error', error: error.message };
      }
      if (!state || (!state.session && !(state.username && state.password))) {
        return { ok: false, code: 'not_logged_in', error: '请先使用 SCNet 账号和密码登录' };
      }
      try {
        let jar = state.session ? normalizeJar(state.session.cookies) : null;
        let user = state.session?.user || null;
        let valid = false;
        let sessionInvalid = false;
        if (jar && Object.keys(jar).length) {
          const me = await currentUserInfo(jar);
          valid = me.ok;
          if (me.ok) user = me.user;
          else if (me.reason === 'invalid') sessionInvalid = true;
        }
        if (!valid) {
          if (!state.password || !state.username) {
            if (sessionInvalid) {
              // A confirmed invalid session must not leave the UI claiming the
              // account is still connected. The remembered password (if any)
              // is deliberately kept so the next attempt can silently sign in.
              await savePatch((cur) => ({
                ...cur,
                session: null,
                apiKey: '',
                apiKeyAt: null,
              }));
              benefitsCache = null;
              flowCache = null;
            }
            throw new ScnetError('login_required', 'SCNet 登录会话已失效，请输入账号和密码重新登录');
          }
          const attempt = await beginPasswordLogin();
          if (attempt.needCaptcha) {
            throw new ScnetError('captcha_required', '平台要求图形验证码，请在设置页重新输入账号密码登录');
          }
          const logged = await submitPasswordLogin(attempt, { username: state.username, password: state.password });
          jar = logged.jar;
          user = logged.user;
          state = await savePatch((cur) => ({
            ...cur,
            session: { cookies: { ...jar }, savedAt: new Date().toISOString(), user },
            apiKey: '',
            apiKeyAt: null,
          }));
          benefitsCache = null;
          flowCache = null;
        } else if (state.session) {
          // Persist refreshed cookies along with the verified account metadata.
          state = await savePatch((cur) => cur.session
            ? { ...cur, session: { ...cur.session, cookies: { ...jar }, user } }
            : {});
        }
        const key = await ensureModelApiKey(jar, user);
        const now = new Date().toISOString();
        await savePatch((cur) => ({
          ...cur,
          ...(cur.session ? { session: { ...cur.session, cookies: { ...jar }, user: cur.session.user || user } } : {}),
          apiKey: key.apiKey,
          baseUrl: key.baseUrl || MODEL_BASE_URL,
          apiKeyAt: now,
          lastKeyError: '',
        }));
        logger.info('模型服务 Key 已更新，SCNet-Max 可用');
        return { ok: true, updatedAt: now };
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        const code = error instanceof ScnetError ? error.code : 'key_exchange_failed';
        logger.warn(`换取模型服务 Key 失败：${message}`);
        try {
          await savePatch({ lastKeyError: message });
        } catch {
          // The original error is more useful than a vault-write error here.
        }
        return { ok: false, code, error: message };
      } finally {
        keyRefreshInflight = undefined;
      }
    })();
    return keyRefreshInflight;
  }

  /**
   * Refresh benefits and (when needed) claim eligible daily allowance items.
   * A successful claim is only reported after redeem-status confirms it.
   */
  async function runClaim(kind) {
    let state = await readState();
    if (!state?.session?.user?.userId) {
      return { ok: false, outcome: 'login-required', error: '请先登录 SCNet', activities: [] };
    }
    const userId = state.session.user.userId;
    const jar = normalizeJar(state.session.cookies);
    const refreshed = await refreshBenefits(jar);
    if (!refreshed.ok) {
      if (refreshed.reason === 'expired') {
        await savePatch((cur) => ({ ...cur, session: null, apiKey: '', apiKeyAt: null }));
        benefitsCache = null;
        flowCache = null;
      }
      return {
        ok: false,
        outcome: refreshed.reason === 'expired' ? 'session-expired' : 'failed',
        error: refreshed.error || '刷新 SCNet 每日福利失败',
        activities: [],
      };
    }
    await savePatch((cur) => cur.session && cur.session.user?.userId === userId
      ? { ...cur, session: { ...cur.session, cookies: { ...jar } } }
      : {});
    let activities = refreshed.activities;
    let credits = refreshed.credits;
    let creditsError = refreshed.creditsError;
    const candidates = activities.filter((a) => a.eligible && a.hasResource);
    const details = [];
    let claimedCount = 0;
    let blockedRealName = false;
    let firstFailure = null;
    for (const item of candidates) {
      if (item.claimed === true) {
        details.push({ id: item.id, title: item.title, outcome: 'already' });
        continue;
      }
      if (item.claimed === undefined) {
        const message = item.statusError || '领取状态未知';
        details.push({ id: item.id, title: item.title, outcome: 'failed', error: message });
        firstFailure ||= message;
        continue;
      }
      const one = await claimActivity(jar, item.id);
      if (one.ok) {
        claimedCount += 1;
        details.push({ id: item.id, title: item.title, outcome: 'claimed' });
      } else {
        if (one.outcome === 'real-name-required') blockedRealName = true;
        details.push({ id: item.id, title: item.title, outcome: one.outcome, error: one.error || '领取失败' });
        firstFailure ||= one.error || '领取失败';
        if (one.outcome === 'expired') break;
      }
    }
    // Always re-read the platform state after any claim so the UI and daily
    // guard reflect what SCNet actually recorded rather than optimistic state.
    if (details.some((d) => d.outcome === 'claimed')) {
      const after = await refreshBenefits(jar);
      if (after.ok) {
        activities = after.activities;
        credits = after.credits;
        creditsError = after.creditsError;
      }
      await savePatch((cur) => cur.session && cur.session.user?.userId === userId
        ? { ...cur, session: { ...cur.session, cookies: { ...jar } } }
        : {});
    }
    benefitsCache = {
      userId,
      date: beijingDate(),
      fetchedAt: new Date().toISOString(),
      activities,
      credits,
      creditsError,
    };

    let outcome;
    let message;
    let ok = true;
    if (claimedCount > 0) {
      outcome = 'claimed';
      message = `已领取 ${claimedCount} 项每日福利，领取状态已确认`;
    } else if (blockedRealName) {
      outcome = 'real-name-required';
      message = '平台要求先完成实名认证后才能领取每日免费额度';
      ok = false;
    } else if (firstFailure) {
      outcome = 'failed';
      message = firstFailure;
      ok = false;
    } else if (details.some((d) => d.outcome === 'already')) {
      outcome = 'already';
      message = '今日每日福利已领取，无需重复操作';
    } else if (activities.some((a) => a.needsRealName && a.claimed !== true) && candidates.length === 0) {
      outcome = 'real-name-required';
      message = '平台要求先完成实名认证后才能领取每日免费额度';
      ok = false;
    } else {
      outcome = 'nothing';
      message = '当前没有可领取的每日积分 / 免费额度活动';
    }
    const now = new Date().toISOString();
    if (kind === 'auto') {
      await savePatch((cur) => ({
        ...cur,
        lastAutoDate: beijingDate(),
        lastAutoAt: now,
        lastAutoOutcome: outcome,
        lastAutoMessage: message,
        ...(outcome === 'claimed' ? { lastClaimAt: now, lastClaimOutcome: outcome, lastClaimMessage: message } : {}),
      }));
    } else {
      await savePatch((cur) => ({ ...cur, lastClaimAt: now, lastClaimOutcome: outcome, lastClaimMessage: message }));
    }
    return { ok, outcome, message, claimedCount, details };
  }

  async function runAutoClaim(reason, { force = false } = {}) {
    if (autoClaimInflight) return autoClaimInflight;
    autoClaimInflight = (async () => {
      try {
        const state = await readState();
        if (!state || !state.session?.user?.userId) return { skipped: true, reason: 'not-logged-in' };
        if (state.autoClaim === false) return { skipped: true, reason: 'disabled' };
        const today = beijingDate();
        if (!force && state.lastAutoDate === today) return { skipped: true, reason: 'already-attempted-today' };
        logger.info(`开始自动领取（${reason}）`);
        const result = await runClaim('auto');
        if (result.outcome === 'session-expired' || result.outcome === 'login-required' || result.outcome === 'failed') {
          const now = new Date().toISOString();
          const message = result.error || result.message || '登录会话不可用';
          await savePatch((cur) => ({
            ...cur,
            lastAutoDate: today,
            lastAutoAt: now,
            lastAutoOutcome: result.outcome,
            lastAutoMessage: message,
          }));
        }
        logger.info(`自动领取完成：${result.outcome}${result.message ? ` — ${result.message}` : ''}`);
        return result;
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        logger.warn(`自动领取异常：${message}`);
        return { ok: false, outcome: 'failed', error: message };
      } finally {
        autoClaimInflight = undefined;
      }
    })();
    return autoClaimInflight;
  }

  // ---- Model provider registration ---------------------------------------
  const models = [buildModel()];
  const provider = {
    ...createProvider({
      id: PROVIDER_ID,
      name: PROVIDER_NAME,
      auth: {
        apiKey: {
          name: 'SCNet 账号密码登录换取的活动模型服务 Key',
          async resolve() {
            let state;
            try {
              state = await readState();
            } catch (error) {
              logger.warn(`读取 SCNet 凭据失败：${error instanceof Error ? error.message : String(error)}`);
              return { auth: {}, source: 'scnet-password' };
            }
            let key = state?.apiKey || '';
            if (!key && state) {
              const refreshed = await refreshModelKey();
              key = refreshed.ok ? ((await readState())?.apiKey || '') : '';
              if (!refreshed.ok) logger.warn(`本轮请求没有可用模型凭据：${refreshed.error}`);
            }
            if (!state) logger.warn('本轮请求没有可用模型凭据：尚未登录 SCNet 账号');
            return { auth: key ? { apiKey: key } : {}, source: 'scnet-password' };
          },
        },
      },
      models,
      api: openAICompletionsApi(),
    }),
    getModels: () => models,
  };
  const profiles = new Map([
    [
      PROVIDER_ID,
      {
        provider: PROVIDER_ID,
        displayName: PROVIDER_NAME,
        streamIdleTimeoutMs: STREAM_IDLE_TIMEOUT_MS,
        retryPolicy: resolveRetryPolicy(undefined, 'dsh-scnet retryPolicy'),
        configuredMaxTokens: new Map(),
        modelErrors: new Map(),
        piProvider: provider,
      },
    ],
  ]);
  const adapter = new PiAiAdapter({
    profiles: () => profiles,
    auth: INERT_AUTH,
    resolveApiKey: async () => {
      try {
        const state = await readState();
        return state?.apiKey || undefined;
      } catch {
        return undefined;
      }
    },
  });
  let adapterRegistered = false;
  let adapterRegistrationError;
  let registration;
  try {
    registration = ctx.llm.registerAdapter([PROVIDER_ID], adapter);
    adapterRegistered = true;
    logger.info(`已注册 provider "${PROVIDER_ID}"（${PROVIDER_NAME}），模型 ${MODEL_ID}`);
  } catch (error) {
    adapterRegistrationError = error instanceof Error ? error.message : String(error);
    logger.error(`注册 provider 失败：${adapterRegistrationError}（设置页仍可使用）`);
  }

  if (typeof ctx.effect === 'function') {
    ctx.effect(() => () => {
      disposed = true;
      pendingAttempts.clear();
      benefitsCache = null;
      flowCache = null;
      try {
        if (typeof registration === 'function') registration();
      } catch {
        // Host may already have released the provider while shutting down.
      }
    }, 'dsh-scnet: provider teardown');
  }

  // ---- Automatic daily claim timer ----------------------------------------
  const autoTimer = setInterval(() => {
    if (disposed) return;
    void runAutoClaim('timer').catch((error) => logger.warn(`定时自动领取失败：${error?.message || error}`));
  }, AUTO_CHECK_INTERVAL_MS);
  autoTimer.unref?.();
  const startupTimer = setTimeout(() => {
    if (disposed) return;
    void runAutoClaim('startup').catch((error) => logger.warn(`启动自动领取失败：${error?.message || error}`));
  }, 2_500);
  startupTimer.unref?.();
  if (typeof ctx.effect === 'function') {
    ctx.effect(() => () => {
      clearInterval(autoTimer);
      clearTimeout(startupTimer);
    }, 'dsh-scnet: auto-claim timer');
  }

  // ---- Owner-only settings routes ----------------------------------------
  ctx.inject?.(['webServer', 'connection'], (child) => {
    if (typeof child.connection?.admit !== 'function' && typeof child.connection?.requestRejection !== 'function') {
      logger.warn('DSH connection 未提供准入校验能力，设置页管理路由将返回 503');
    }
    child.effect(() => {
      const disposers = [];
      function route(path, handler, { methods = ['POST'] } = {}) {
        return child.webServer.register(
          createSettingsRoute(child.connection, `${ROUTE_PREFIX}${path}`, handler, {
            methods,
            onError: (message) => logger.warn(`${path} 处理失败：${message}`),
          }),
        );
      }
      const respondWithStatus = async (res, payload) => {
        sendJson(res, 200, { ...payload, status: await buildStatus() });
      };
      const readBodyOr413 = async (req, res) => {
        const body = await readJsonBody(req);
        if (body === null) sendJson(res, 413, { ok: false, code: 'payload_too_large', error: '请求体过大' });
        return body;
      };

      disposers.push(route('/status', async (req, res) => {
        sendJson(res, 200, await buildStatus(), { head: req.method === 'HEAD' });
      }, { methods: ['GET', 'HEAD'] }));

      disposers.push(route('/login/prepare', async (req, res) => {
        const body = await readBodyOr413(req, res);
        if (body === null) return;
        try {
          const prepared = await beginAttempt();
          sendJson(res, 200, { ok: true, ...prepared });
        } catch (error) {
          sendJson(res, 200, {
            ok: false,
            code: error instanceof ScnetError ? error.code : 'prepare_failed',
            message: error instanceof Error ? error.message : String(error),
          });
        }
      }));

      disposers.push(route('/login', async (req, res) => {
        const body = await readBodyOr413(req, res);
        if (body === null) return;
        const id = typeof body.attemptId === 'string' ? body.attemptId : '';
        const entry = pendingAttempts.get(id);
        pendingAttempts.delete(id);
        if (!entry || Date.now() - entry.createdAt > ATTEMPT_TTL_MS) {
          await respondWithStatus(res, { ok: false, code: 'attempt_expired', message: '登录表单已过期，请重新输入密码并登录' });
          return;
        }
        const username = typeof body.username === 'string' ? body.username.trim() : '';
        const password = typeof body.password === 'string' ? body.password : '';
        const captcha = typeof body.captcha === 'string' ? body.captcha.trim() : '';
        const remember = body.rememberPassword === true;
        if (!username) {
          await respondWithStatus(res, { ok: false, code: 'invalid_username', message: '请输入 SCNet 账号' });
          return;
        }
        if (!password.trim()) {
          await respondWithStatus(res, { ok: false, code: 'invalid_password', message: '请输入 SCNet 密码' });
          return;
        }
        if (username.length > 256 || password.length > 512 || captcha.length > 32) {
          await respondWithStatus(res, { ok: false, code: 'invalid_input', message: '输入内容过长，请检查后重试' });
          return;
        }
        let logged;
        try {
          logged = await submitPasswordLogin(entry.attempt, { username, password, captcha });
        } catch (error) {
          const message = error instanceof Error ? error.message : String(error);
          try { await savePatch({ lastLoginError: message }); } catch { /* best effort */ }
          await respondWithStatus(res, {
            ok: false,
            code: error instanceof ScnetError ? error.code : 'login_failed',
            message,
          });
          return;
        }
        benefitsCache = null;
        flowCache = null;
        await savePatch((cur) => ({
          ...cur,
          username,
          rememberPassword: remember,
          password: remember ? password : '',
          session: { cookies: { ...logged.jar }, savedAt: new Date().toISOString(), user: logged.user },
          apiKey: '',
          apiKeyAt: null,
          lastKeyError: '',
          lastLoginError: '',
          lastAutoDate: '',
          lastAutoAt: null,
          lastAutoOutcome: '',
          lastAutoMessage: '',
          lastClaimAt: null,
          lastClaimOutcome: '',
          lastClaimMessage: '',
        }));
        const key = await refreshModelKey();
        const afterKey = await readState();
        let claim;
        if (afterKey && afterKey.autoClaim !== false) {
          claim = await runAutoClaim('login', { force: true });
        }
        await respondWithStatus(res, {
          ok: true,
          keyReady: key.ok,
          keyError: key.ok ? '' : key.error,
          claim: claim || null,
        });
      }));

      disposers.push(route('/logout', async (req, res) => {
        const state = await readState();
        if (state?.session?.cookies) await logoutPlatform(state.session.cookies);
        pendingAttempts.clear();
        benefitsCache = null;
        flowCache = null;
        await savePatch({
          username: '',
          rememberPassword: false,
          password: '',
          session: null,
          apiKey: '',
          apiKeyAt: null,
          lastAutoDate: '',
          lastAutoAt: null,
          lastAutoOutcome: '',
          lastAutoMessage: '',
          lastClaimAt: null,
          lastClaimOutcome: '',
          lastClaimMessage: '',
          lastKeyError: '',
          lastLoginError: '',
        });
        await respondWithStatus(res, { ok: true });
      }));

      disposers.push(route('/session/refresh', async (req, res) => {
        const state = await readState();
        const jar = state?.session ? normalizeJar(state.session.cookies) : null;
        if (!jar || !Object.keys(jar).length) {
          await respondWithStatus(res, { ok: false, code: 'not_logged_in', message: '尚未登录 SCNet' });
          return;
        }
        try {
          const me = await currentUserInfo(jar);
          if (!me.ok) {
            benefitsCache = null;
            flowCache = null;
            await savePatch((cur) => ({ ...cur, session: null, apiKey: '', apiKeyAt: null }));
            await respondWithStatus(res, { ok: false, code: 'session_expired', message: 'SCNet 登录会话已失效，请重新登录' });
            return;
          }
          await savePatch((cur) => cur.session
            ? { ...cur, session: { ...cur.session, cookies: { ...jar }, user: me.user, savedAt: new Date().toISOString() } }
            : {});
          const key = state.apiKey ? { ok: true } : await refreshModelKey();
          await respondWithStatus(res, { ok: true, keyReady: key.ok, keyError: key.ok ? '' : key.error });
        } catch (error) {
          await respondWithStatus(res, {
            ok: false,
            code: error instanceof ScnetError ? error.code : 'network',
            message: error instanceof Error ? error.message : String(error),
          });
        }
      }));

      disposers.push(route('/key/refresh', async (req, res) => {
        const key = await refreshModelKey();
        await respondWithStatus(res, key.ok
          ? { ok: true, message: '模型服务 Key 已更新' }
          : { ok: false, code: key.code, message: key.error || '无法更新模型服务 Key' });
      }));

      disposers.push(route('/benefits/refresh', async (req, res) => {
        const state = await readState();
        if (!state?.session?.user?.userId) {
          await respondWithStatus(res, { ok: false, code: 'not_logged_in', message: '请先登录 SCNet' });
          return;
        }
        const userId = state.session.user.userId;
        const jar = normalizeJar(state.session.cookies);
        let refreshed;
        try {
          refreshed = await refreshBenefits(jar);
        } catch (error) {
          await respondWithStatus(res, { ok: false, code: 'network', message: error instanceof Error ? error.message : String(error) });
          return;
        }
        if (!refreshed.ok) {
          if (refreshed.reason === 'expired') {
            benefitsCache = null;
            flowCache = null;
            await savePatch((cur) => ({ ...cur, session: null, apiKey: '', apiKeyAt: null }));
          }
          await respondWithStatus(res, { ok: false, code: refreshed.reason, message: refreshed.error });
          return;
        }
        benefitsCache = {
          userId,
          date: beijingDate(),
          fetchedAt: refreshed.fetchedAt,
          activities: refreshed.activities,
          credits: refreshed.credits,
          creditsError: refreshed.creditsError,
        };
        await savePatch((cur) => cur.session && cur.session.user?.userId === userId
          ? { ...cur, session: { ...cur.session, cookies: { ...jar } } }
          : {});
        await respondWithStatus(res, { ok: true });
      }));

      disposers.push(route('/benefits/flow', async (req, res) => {
        const requestBody = await readBodyOr413(req, res);
        if (requestBody === null) return;
        const state = await readState();
        if (!state?.session?.user?.userId) {
          await respondWithStatus(res, { ok: false, code: 'not_logged_in', message: '请先登录 SCNet' });
          return;
        }
        const userId = state.session.user.userId;
        const today = beijingDate();
        const force = Boolean(requestBody && requestBody.fresh === true);
        if (!force && flowCache && flowCache.userId === userId && flowCache.date === today) {
          await respondWithStatus(res, { ok: true, date: today, flows: flowCache.flows, fetchedAt: flowCache.fetchedAt, cached: true });
          return;
        }
        // The console UI queries the current Beijing day, 00:00:00–23:59:59.
        const pad = (n) => String(n).padStart(2, '0');
        const [y, m, d] = today.split('-');
        const body = await (async () => {
          const jar = normalizeJar(state.session.cookies);
          const startTime = `${y}-${m}-${d} 00:00:00`;
          const endTime = `${y}-${m}-${d} 23:59:59`;
          try {
            const result = await fetchFlowRecords(jar, { startTime, endTime, start: 0, limit: 100 });
            if (result.ok) {
              flowCache = { userId, date: today, flows: result.flows, fetchedAt: result.fetchedAt };
              await savePatch((cur) => cur.session && cur.session.user?.userId === userId
                ? { ...cur, session: { ...cur.session, cookies: { ...jar } } }
                : {});
            } else if (result.reason === 'expired') {
              benefitsCache = null;
              flowCache = null;
              await savePatch((cur) => ({ ...cur, session: null, apiKey: '', apiKeyAt: null }));
            }
            return result;
          } catch (error) {
            return { ok: false, reason: 'network', error: error instanceof Error ? error.message : String(error) };
          }
        })();
        await respondWithStatus(res, body.ok
          ? { ok: true, date: today, flows: body.flows, fetchedAt: body.fetchedAt }
          : { ok: false, code: body.reason, message: body.error || '查询收支明细失败' });
      }));

      disposers.push(route('/benefits/claim', async (req, res) => {
        let result;
        try {
          result = await runClaim('manual');
        } catch (error) {
          result = {
            ok: false,
            outcome: 'failed',
            error: error instanceof Error ? error.message : String(error),
            details: [],
          };
        }
        await respondWithStatus(res, {
          ...result,
          message: result.message || result.error || '',
          ...(result.activities ? { activities: undefined } : {}),
        });
      }));

      disposers.push(route('/benefits/auto-claim', async (req, res) => {
        const body = await readBodyOr413(req, res);
        if (body === null) return;
        if (typeof body.enabled !== 'boolean') {
          await respondWithStatus(res, { ok: false, code: 'invalid_request', message: 'enabled 必须是布尔值' });
          return;
        }
        await savePatch({ autoClaim: body.enabled });
        let claim = null;
        if (body.enabled) claim = await runAutoClaim('enabled');
        await respondWithStatus(res, { ok: true, claim });
      }));

      return () => {
        for (const dispose of disposers) {
          try {
            if (typeof dispose === 'function') dispose();
          } catch {
            // The host may already have released the route.
          }
        }
      };
    }, 'dsh-scnet: settings routes');
  });
}
