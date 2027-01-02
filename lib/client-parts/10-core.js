    const SECTION_ID = 'scnet-password';
    const SETTINGS_LABEL = 'SCNet';
    const STYLE_ELEMENT_ID = 'dsh-scnet-ui-styles';
    const PROVIDER_ID = 'scnet-password';
    const STATUS_EVENT = 'dsh-scnet:status';
    const DOCK_REFRESH_INTERVAL_MS = 60_000;
    const DOCK_MIN_REFRESH_GAP_MS = 30_000;
    const DOCK_RETRY_DELAY_MS = 30_000;
    const DOCK_LOW_BALANCE_THRESHOLD = 1_000_000;
    const API = {
      status: '/plugins/dsh-scnet/status',
      prepare: '/plugins/dsh-scnet/login/prepare',
      login: '/plugins/dsh-scnet/login',
      logout: '/plugins/dsh-scnet/logout',
      sessionRefresh: '/plugins/dsh-scnet/session/refresh',
      keyRefresh: '/plugins/dsh-scnet/key/refresh',
      benefitsRefresh: '/plugins/dsh-scnet/benefits/refresh',
      benefitsClaim: '/plugins/dsh-scnet/benefits/claim',
      benefitsFlow: '/plugins/dsh-scnet/benefits/flow',
      autoClaim: '/plugins/dsh-scnet/benefits/auto-claim',
    };
    const REAL_NAME_VERIFY_URL = 'https://www.scnet.cn/ui/console/index.html#/personal/system-safe?entry=identity';

    function announceStatus(status) {
      if (!status || typeof window === 'undefined' || typeof window.dispatchEvent !== 'function') return;
      try {
        window.dispatchEvent(new CustomEvent(STATUS_EVENT, { detail: status }));
      } catch {
        // CustomEvent is unavailable only in very old runtimes; polling still works.
      }
    }

    const SCOPED_CSS = `
.dsh-scnet-root { -webkit-font-smoothing: antialiased; }
.dsh-scnet-btn { transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease, transform 100ms ease, opacity 140ms ease; }
.dsh-scnet-btn:hover:not(:disabled) { background-color: rgba(128,128,128,0.12) !important; border-color: rgba(128,128,128,0.42) !important; }
.dsh-scnet-btn:active:not(:disabled) { transform: scale(0.98); }
.dsh-scnet-btn-primary { transition: background-color 140ms ease, border-color 140ms ease, transform 100ms ease, opacity 140ms ease; }
.dsh-scnet-btn-primary:hover:not(:disabled) { background-color: rgba(56,114,246,0.22) !important; border-color: rgba(56,114,246,0.85) !important; }
.dsh-scnet-btn-primary:active:not(:disabled) { transform: scale(0.98); }
.dsh-scnet-btn-danger:hover:not(:disabled) { background-color: rgba(220,38,38,0.1) !important; border-color: rgba(220,38,38,0.45) !important; color: #dc2626 !important; }
.dsh-scnet-btn:focus-visible, .dsh-scnet-btn-primary:focus-visible, .dsh-scnet-link:focus-visible, .dsh-scnet-switch-input:focus-visible + .dsh-scnet-switch-track, .dsh-scnet-input:focus-visible { outline: 2px solid rgba(56,114,246,0.55); outline-offset: 1px; }
.dsh-scnet-btn:disabled, .dsh-scnet-btn-primary:disabled { opacity: 0.45; cursor: default; }
.dsh-scnet-input { appearance: none; box-sizing: border-box; color: inherit; outline: none; transition: border-color 140ms ease, background-color 140ms ease; }
.dsh-scnet-input:hover { border-color: rgba(128,128,128,0.46) !important; }
.dsh-scnet-input:focus { border-color: rgba(56,114,246,0.68) !important; background: rgba(56,114,246,0.04) !important; }
.dsh-scnet-input::placeholder { color: inherit; opacity: 0.38; }
.dsh-scnet-switch-input { position: absolute; opacity: 0; width: 1px; height: 1px; pointer-events: none; }
.dsh-scnet-switch-track { transition: background-color 160ms ease; }
.dsh-scnet-switch-thumb { transition: transform 160ms ease; }
.dsh-scnet-switch-input:checked + .dsh-scnet-switch-track { background-color: #16a34a !important; }
.dsh-scnet-switch-input:checked + .dsh-scnet-switch-track .dsh-scnet-switch-thumb { transform: translateX(16px); }
.dsh-scnet-link { color: #3872f6; text-decoration: none; font-weight: 500; }
.dsh-scnet-link:hover { text-decoration: underline; }
.dsh-scnet-vault-option:hover:not(:disabled) { border-color: var(--dsw-alias-brand-primary, #3872f6) !important; background: var(--dsw-alias-bg-layer-1, rgba(128,128,128,0.06)) !important; }
.dsh-scnet-modal-backdrop { animation: dsh-scnet-fade-in 140ms ease-out; }
.dsh-scnet-modal-panel { animation: dsh-scnet-modal-in 170ms cubic-bezier(0.2, 0.9, 0.3, 1); }
.dsh-scnet-modal-btn { transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease, transform 100ms ease, opacity 140ms ease; }
.dsh-scnet-modal-btn:active:not(:disabled) { transform: scale(0.98); }
.dsh-scnet-modal-btn:focus-visible { outline: 2px solid rgba(56,114,246,0.55); outline-offset: 2px; }
.dsh-scnet-modal-btn:disabled { opacity: 0.55; cursor: default; }
.dsh-scnet-modal-cancel:hover:not(:disabled) { background-color: var(--dsw-alias-interactive-bg-hover, rgba(128,128,128,0.1)) !important; border-color: var(--dsw-alias-border-l2, rgba(128,128,128,0.3)) !important; }
.dsh-scnet-modal-danger:hover:not(:disabled) { background-color: #b91c1c !important; border-color: #b91c1c !important; }
.dsh-scnet-credits-pill { background: transparent; color: var(--dsw-alias-label-tertiary, rgba(128,128,128,0.85)); cursor: pointer; }
.dsh-scnet-credits-pill:hover:not(:disabled) { background: var(--dsw-alias-interactive-bg-hover, rgba(128,128,128,0.1)) !important; color: var(--dsw-alias-label-secondary, inherit) !important; }
.dsh-scnet-credits-pill-low, .dsh-scnet-credits-pill-low:hover:not(:disabled) { color: #d97706 !important; font-weight: 600; }
.dsh-scnet-credits-pill:focus-visible { outline: 2px solid rgba(56,114,246,0.55); outline-offset: 1px; }
.dsh-scnet-credits-pill:disabled { cursor: default; opacity: 0.72; }
.dsh-scnet-credits-pulse { width: 5px; height: 5px; flex: 0 0 auto; border-radius: 50%; background: currentColor; animation: dsh-scnet-pulse 1.1s ease-in-out infinite; }
@keyframes dsh-scnet-fade-in { from { opacity: 0; } to { opacity: 1; } }
@keyframes dsh-scnet-modal-in { from { opacity: 0; transform: translateY(6px) scale(0.985); } to { opacity: 1; transform: translateY(0) scale(1); } }
@keyframes dsh-scnet-pulse { 0%, 100% { opacity: 0.25; } 50% { opacity: 0.9; } }
@media (max-width: 520px) { .dsh-scnet-credits-sep, .dsh-scnet-credits-sub { display: none; } }
@media (prefers-reduced-motion: reduce) {
  .dsh-scnet-modal-backdrop, .dsh-scnet-modal-panel, .dsh-scnet-credits-pulse { animation: none !important; }
  .dsh-scnet-modal-btn, .dsh-scnet-credits-pill { transition: none !important; }
}
`;

    function ensureInjectedStyles() {
      if (typeof document === 'undefined') return;
      let element = document.getElementById(STYLE_ELEMENT_ID);
      if (!element) {
        element = document.createElement('style');
        element.id = STYLE_ELEMENT_ID;
        document.head.appendChild(element);
      }
      if (element.textContent === SCOPED_CSS) return;
      element.textContent = SCOPED_CSS;
    }

    const styles = {
      root: { display: 'flex', flexDirection: 'column', gap: '12px', fontSize: '13px', lineHeight: 1.5 },
      header: { display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: '12px', flexWrap: 'wrap' },
      headerMain: { minWidth: 0, flex: '1 1 260px' },
      title: { margin: 0, fontSize: '16px', fontWeight: 650, letterSpacing: '-0.015em', lineHeight: 1.3 },
      subtitle: { margin: '4px 0 0', opacity: 0.64, fontSize: '12px', lineHeight: 1.55 },
      badges: { display: 'flex', gap: '6px', flexWrap: 'wrap', alignItems: 'center', marginTop: '8px' },
      badge: { display: 'inline-flex', alignItems: 'center', gap: '5px', whiteSpace: 'nowrap', flexShrink: 0, fontSize: '11px', fontWeight: 500, lineHeight: '16px', padding: '1px 7px', borderRadius: '999px', border: '1px solid rgba(128,128,128,0.24)', background: 'rgba(128,128,128,0.06)', opacity: 0.92 },
      badgeSuccess: { color: '#229954', borderColor: 'rgba(34,153,84,0.34)', background: 'rgba(34,153,84,0.09)', opacity: 0.98 },
      badgeAmber: { color: '#d97706', borderColor: 'rgba(217,119,6,0.38)', background: 'rgba(217,119,6,0.1)', opacity: 0.98 },
      badgePrimary: { color: '#3872f6', borderColor: 'rgba(56,114,246,0.38)', background: 'rgba(56,114,246,0.1)', opacity: 0.98 },
      badgeDanger: { color: '#dc2626', borderColor: 'rgba(220,38,38,0.36)', background: 'rgba(220,38,38,0.09)', opacity: 0.98 },
      statusDot: { width: '6px', height: '6px', borderRadius: '50%', flex: '0 0 auto', background: 'currentColor' },
      group: { border: '1px solid rgba(128,128,128,0.18)', background: 'rgba(128,128,128,0.032)', borderRadius: '12px', padding: '14px 16px', display: 'flex', flexDirection: 'column', gap: '10px' },
      groupHeader: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px', flexWrap: 'wrap' },
      groupTitle: { fontSize: '13px', fontWeight: 600, opacity: 0.9, letterSpacing: '0.01em', display: 'flex', alignItems: 'center', gap: '6px' },
      row: { display: 'flex', gap: '10px', alignItems: 'baseline' },
      key: { minWidth: '78px', opacity: 0.58, fontSize: '12px', flex: '0 0 auto' },
      value: { wordBreak: 'break-word', minWidth: 0, flex: '1 1 auto' },
      mono: { fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace', fontSize: '12px' },
      actionRow: { display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap', justifyContent: 'flex-end' },
      button: { appearance: 'none', border: '1px solid rgba(128,128,128,0.28)', background: 'rgba(128,128,128,0.04)', color: 'inherit', borderRadius: '8px', padding: '5px 12px', fontSize: '12px', fontWeight: 500, lineHeight: 1.4, cursor: 'pointer', flex: '0 0 auto', display: 'inline-flex', alignItems: 'center', justifyContent: 'center', gap: '4px', fontFamily: 'inherit' },
      buttonPrimary: { appearance: 'none', border: '1px solid rgba(56,114,246,0.6)', background: 'rgba(56,114,246,0.14)', color: '#3872f6', borderRadius: '8px', padding: '5px 12px', fontSize: '12px', fontWeight: 600, lineHeight: 1.4, cursor: 'pointer', flex: '0 0 auto', display: 'inline-flex', alignItems: 'center', justifyContent: 'center', gap: '4px', fontFamily: 'inherit' },
      buttonDanger: { color: '#dc2626' },
      buttonWide: { padding: '7px 16px', fontSize: '13px' },
      infoBox: { border: '1px solid rgba(56,114,246,0.32)', background: 'rgba(56,114,246,0.07)', borderRadius: '9px', padding: '9px 12px', fontSize: '12px', lineHeight: 1.55 },
      warnBox: { border: '1px solid rgba(217,119,6,0.38)', background: 'rgba(217,119,6,0.08)', borderRadius: '9px', padding: '9px 12px', color: '#c26a06', fontSize: '12px', lineHeight: 1.55 },
      successBox: { border: '1px solid rgba(34,153,84,0.36)', background: 'rgba(34,153,84,0.08)', borderRadius: '9px', padding: '9px 12px', color: '#229954', fontSize: '12px', lineHeight: 1.5 },
      errorBox: { border: '1px solid rgba(220,38,38,0.38)', background: 'rgba(220,38,38,0.07)', borderRadius: '9px', padding: '9px 12px', color: '#dc2626', fontSize: '12px', lineHeight: 1.55 },
      formPanel: { border: '1px solid rgba(128,128,128,0.16)', background: 'rgba(128,128,128,0.035)', borderRadius: '10px', padding: '12px', display: 'flex', flexDirection: 'column', gap: '10px' },
      form: { display: 'flex', flexDirection: 'column', gap: '9px' },
      field: { display: 'flex', flexDirection: 'column', gap: '3px' },
      label: { fontSize: '11.5px', opacity: 0.68, fontWeight: 500 },
      input: { border: '1px solid rgba(128,128,128,0.3)', background: 'rgba(128,128,128,0.04)', color: 'inherit', borderRadius: '8px', padding: '6px 10px', fontSize: '12.5px', fontFamily: 'inherit', minWidth: 0, alignSelf: 'stretch', flex: '0 0 auto', height: '34px', boxSizing: 'border-box' },
      formRow: { display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' },
      captchaRow: { display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' },
      captchaInput: { flex: '1 1 140px' },
      captcha: { width: '112px', height: '34px', borderRadius: '7px', border: '1px solid rgba(128,128,128,0.24)', cursor: 'pointer', objectFit: 'cover', flex: '0 0 auto', background: 'rgba(128,128,128,0.06)' },
      checkboxRow: { display: 'flex', alignItems: 'flex-start', gap: '7px', fontSize: '12px', cursor: 'pointer' },
      checkbox: { marginTop: '2px', accentColor: '#3872f6', cursor: 'pointer' },
      hint: { fontSize: '11.5px', opacity: 0.62, lineHeight: 1.55 },
      footer: { fontSize: '11.5px', opacity: 0.52, lineHeight: 1.5, paddingLeft: '2px' },
      switchRow: { position: 'relative', display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px', padding: '9px 10px', borderRadius: '9px', border: '1px solid rgba(128,128,128,0.14)', background: 'rgba(128,128,128,0.03)', cursor: 'pointer' },
      switchText: { display: 'flex', flexDirection: 'column', gap: '1px', minWidth: 0, flex: '1 1 auto' },
      switchTitle: { fontSize: '12.5px', fontWeight: 550, lineHeight: 1.4 },
      switchDesc: { fontSize: '11.5px', opacity: 0.6, lineHeight: 1.45 },
      switchTrack: { width: '34px', height: '18px', borderRadius: '999px', background: 'rgba(128,128,128,0.32)', position: 'relative', flex: '0 0 auto' },
      switchThumb: { position: 'absolute', top: '2px', left: '2px', width: '14px', height: '14px', borderRadius: '50%', background: '#ffffff', boxShadow: '0 1px 2px rgba(0,0,0,0.22)' },
      benefitItem: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px', padding: '10px 12px', borderRadius: '9px', border: '1px solid rgba(128,128,128,0.15)', background: 'rgba(128,128,128,0.025)' },
      benefitItemClaimed: { borderColor: 'rgba(34,153,84,0.3)', background: 'rgba(34,153,84,0.04)' },
      benefitInfo: { display: 'flex', flexDirection: 'column', gap: '3px', minWidth: 0, flex: '1 1 auto' },
      benefitTitleRow: { display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap', fontWeight: 600, fontSize: '12.5px' },
      benefitDesc: { fontSize: '11.5px', opacity: 0.62, lineHeight: 1.5, wordBreak: 'break-word' },
      benefitMeta: { display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap', fontSize: '11px', opacity: 0.58 },
      list: { display: 'flex', flexDirection: 'column', gap: '7px' },
      empty: { fontSize: '12px', opacity: 0.62, padding: '4px 2px' },
      metricGrid: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))', gap: '8px' },
      metricCard: { border: '1px solid rgba(128,128,128,0.15)', background: 'rgba(128,128,128,0.035)', borderRadius: '9px', padding: '10px 12px', display: 'flex', flexDirection: 'column', gap: '2px', minWidth: 0 },
      metricLabel: { fontSize: '11px', opacity: 0.6, fontWeight: 500 },
      metricValue: { fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace', fontSize: '17px', fontWeight: 650, letterSpacing: '-0.02em', lineHeight: 1.3 },
      metricSub: { fontSize: '11px', opacity: 0.56 },
      flowRow: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '10px', padding: '7px 10px', borderRadius: '8px', border: '1px solid rgba(128,128,128,0.14)', background: 'rgba(128,128,128,0.025)', fontSize: '12px' },
      flowMain: { display: 'flex', flexDirection: 'column', gap: '2px', minWidth: 0, flex: '1 1 auto' },
      flowTitle: { fontWeight: 550, fontSize: '12px', wordBreak: 'break-word' },
      flowMeta: { fontSize: '11px', opacity: 0.58, display: 'flex', gap: '8px', flexWrap: 'wrap' },
      flowAmount: { fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace', fontSize: '12.5px', fontWeight: 650, flex: '0 0 auto', textAlign: 'right', whiteSpace: 'nowrap' },
      flowAmountIn: { color: '#229954' },
      flowAmountOut: { color: '#dc2626' },
      flowBalance: { display: 'block', fontSize: '10.5px', fontWeight: 400, opacity: 0.55, marginTop: '1px' },
      vaultModalBackdrop: { position: 'fixed', inset: 0, zIndex: 60, background: 'rgba(0,0,0,0.5)', display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '20px' },
      vaultModal: { width: '100%', maxWidth: '480px', maxHeight: '80vh', overflow: 'auto', background: 'var(--dsw-alias-bg-layer-1, Canvas)', border: '1px solid var(--dsw-alias-border-l2, rgba(128,128,128,0.3))', borderRadius: '14px', boxShadow: '0 16px 48px rgba(0,0,0,0.35)', color: 'var(--dsw-alias-label-primary, CanvasText)', fontSize: '13px', lineHeight: 1.5 },
      vaultModalHead: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px', padding: '16px 18px', borderBottom: '1px solid var(--dsw-alias-border-l1, rgba(128,128,128,0.2))', fontWeight: 700 },
      vaultModalBody: { padding: '14px 18px 18px', display: 'flex', flexDirection: 'column', gap: '8px' },
      vaultOption: { display: 'flex', flexDirection: 'column', alignItems: 'flex-start', gap: '2px', width: '100%', textAlign: 'left', padding: '10px 12px', border: '1px solid var(--dsw-alias-border-l2, rgba(128,128,128,0.28))', borderRadius: '9px', background: 'var(--dsw-alias-bg-layer-2, rgba(128,128,128,0.04))', color: 'inherit', cursor: 'pointer', marginTop: '8px', fontFamily: 'inherit', fontSize: '12.5px', boxSizing: 'border-box' },
      modalBackdrop: { position: 'fixed', inset: 0, zIndex: 70, background: 'rgba(0,0,0,0.5)', backdropFilter: 'blur(2px)', display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '20px' },
      modalPanel: { width: '100%', maxWidth: '420px', boxSizing: 'border-box', background: 'var(--dsw-alias-bg-layer-1, Canvas)', border: '1px solid var(--dsw-alias-border-l2, rgba(128,128,128,0.3))', borderRadius: '16px', boxShadow: '0 20px 56px rgba(0,0,0,0.38)', color: 'var(--dsw-alias-label-primary, CanvasText)', padding: '22px 22px 18px', display: 'flex', flexDirection: 'column', gap: '14px', outline: 'none' },
      logoutIcon: { width: '40px', height: '40px', flex: '0 0 auto', borderRadius: '12px', display: 'flex', alignItems: 'center', justifyContent: 'center', background: 'rgba(220,38,38,0.1)', border: '1px solid rgba(220,38,38,0.24)', color: '#dc2626' },
      logoutHeading: { display: 'flex', alignItems: 'flex-start', gap: '12px' },
      logoutTitle: { margin: 0, fontSize: '16px', fontWeight: 650, letterSpacing: '-0.01em', lineHeight: 1.35 },
      logoutText: { margin: '5px 0 0', fontSize: '13px', lineHeight: 1.65, color: 'var(--dsw-alias-label-secondary, inherit)', opacity: 0.86 },
      logoutNote: { borderRadius: '10px', padding: '10px 12px', background: 'rgba(128,128,128,0.06)', border: '1px solid rgba(128,128,128,0.16)', fontSize: '12px', lineHeight: 1.6, color: 'var(--dsw-alias-label-secondary, inherit)', opacity: 0.78 },
      modalActions: { display: 'flex', justifyContent: 'flex-end', alignItems: 'center', gap: '8px', marginTop: '4px', flexWrap: 'wrap' },
      modalButton: { appearance: 'none', borderRadius: '9px', padding: '8px 16px', fontSize: '13px', fontWeight: 550, lineHeight: 1.4, cursor: 'pointer', fontFamily: 'inherit', minWidth: '82px', boxSizing: 'border-box' },
      modalButtonCancel: { border: '1px solid var(--dsw-alias-border-l2, rgba(128,128,128,0.3))', background: 'transparent', color: 'inherit' },
      modalButtonDanger: { border: '1px solid #dc2626', background: '#dc2626', color: '#ffffff', fontWeight: 600, boxShadow: '0 1px 2px rgba(0,0,0,0.12)' },
      creditsRoot: { display: 'inline-flex', alignItems: 'center', minWidth: 0, fontSize: 'calc(var(--dsh-content-font-size-secondary, 13px) - 1px)', lineHeight: 'calc(20px + var(--dsh-content-font-delta-secondary, 0px))' },
      creditsPill: { display: 'inline-flex', alignItems: 'center', gap: '6px', boxSizing: 'border-box', maxWidth: '100%', padding: '1px 8px', border: 'none', borderRadius: 'var(--dsw-radius-sm, 6px)', font: 'inherit', fontVariantNumeric: 'tabular-nums', lineHeight: 'inherit', whiteSpace: 'nowrap' },
      creditsIcon: { width: '14px', height: '14px', flex: '0 0 auto' },
      creditsLabel: { minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis' },
      creditsValue: { fontWeight: 600, fontVariantNumeric: 'tabular-nums' },
      creditsSep: { opacity: 0.45, margin: '0 1px' },
      creditsSub: { opacity: 0.75 },
    };

    const OUTCOME_LABEL = {
      claimed: '已领取',
      already: '今日已领取',
      nothing: '暂无可领取活动',
      failed: '领取失败',
      'real-name-required': '需要实名认证',
      'login-required': '未登录',
      'session-expired': '登录已过期',
      expired: '登录已过期',
      rejected: '平台拒绝',
      unconfirmed: '结果待确认',
    };

    function labelOutcome(value) {
      return OUTCOME_LABEL[value] || value || '未知';
    }

    function formatTime(value) {
      if (!value) return '—';
      const date = new Date(value);
      if (Number.isNaN(date.getTime())) return String(value);
      return date.toLocaleString('zh-CN', { hour12: false });
    }

    // SCNet 的「积分」即模型服务的 Tokens 额度，统一以「万」为单位换算展示。
    function formatPoints(value) {
      const numeric = typeof value === 'number'
        ? value
        : (typeof value === 'string' && value.trim() ? Number(value.replace(/,/g, '').trim()) : NaN);
      if (!Number.isFinite(numeric)) return '—';
      if (numeric === 0) return '0';
      const wan = numeric / 10000;
      const abs = Math.abs(wan);
      // ≥1000 万保留整数；≥100 万保留 1 位小数；<100 万保留 2 位有效精度。
      const digits = abs >= 1000 ? 0 : (abs >= 100 ? 1 : 2);
      const rounded = Number(wan.toFixed(digits));
      return `${rounded.toLocaleString('zh-CN', { maximumFractionDigits: digits })} 万`;
    }

    function formatFlowAmount(value) {
      if (typeof value !== 'number' || !Number.isFinite(value)) return '—';
      const abs = Math.abs(value);
      const text = abs.toLocaleString('zh-CN', { minimumFractionDigits: 0, maximumFractionDigits: 2 });
      if (value > 0) return `+${text}`;
      if (value < 0) return `-${text}`;
      return '0';
    }

    function creditsSnapshotFromStatus(status) {
      if (!status) return null;
      if (!status.authenticated) {
        return { phase: 'unauthenticated', balance: null, totalBalance: null, updatedAt: status.updatedAt || '', error: '' };
      }
      const benefits = status.benefits;
      const rawCredits = benefits && benefits.credits;
      const hasBalance = rawCredits
        && ((typeof rawCredits.balance === 'number' && Number.isFinite(rawCredits.balance))
          || (typeof rawCredits.balance === 'string' && rawCredits.balance.trim() !== ''));
      if (hasBalance) {
        return {
          phase: 'ready',
          balance: rawCredits.balance,
          totalBalance: typeof rawCredits.totalBalance === 'number' && Number.isFinite(rawCredits.totalBalance) ? rawCredits.totalBalance : null,
          updatedAt: (benefits && benefits.fetchedAt) || status.updatedAt || '',
          error: '',
        };
      }
      return {
        phase: 'error',
        balance: null,
        totalBalance: null,
        updatedAt: (benefits && benefits.fetchedAt) || status.updatedAt || '',
        error: (benefits && benefits.creditsError) || '积分余额暂不可用',
      };
    }

