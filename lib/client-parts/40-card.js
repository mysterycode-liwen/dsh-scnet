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

