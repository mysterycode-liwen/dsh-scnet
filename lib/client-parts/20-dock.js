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

