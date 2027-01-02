    const VAULT_ERROR_LABEL = {
      NOT_INSTALLED: '未检测到凭据保险箱插件',
      NO_CRYPTO: '当前页面环境不支持加密，无法读取凭据保险箱',
      SESSION_EXPIRED: '保险箱读取会话已过期，请重新打开列表',
      UNKNOWN_SESSION: '保险箱读取会话已失效，请重新打开列表',
      SESSION_USED: '保险箱读取会话已使用，请重新打开列表',
      BAD_HELLO: '凭据保险箱握手失败，请重试',
      BAD_CIPHERTEXT: '凭据保险箱返回的数据校验失败，请重试',
      DECRYPT_FAILED: '凭据保险箱解密失败，请重试',
      NO_RESPONSE: '凭据保险箱没有返回数据，请重试',
    };

    function vaultErrorText(code) {
      return VAULT_ERROR_LABEL[code] || code || '未知错误';
    }

    const VAULT_CATEGORY_LABEL = {
      account: '账号',
      apikey: 'API Key',
      secretKey: '密钥',
      other: '其他',
      wechatMp: '微信公众号',
      wechatMini: '微信小程序',
    };

    function vaultEntryMeta(entry) {
      const parts = [];
      if (entry && typeof entry.username === 'string' && entry.username.trim()) parts.push(entry.username.trim());
      if (entry && typeof entry.provider === 'string' && entry.provider.trim()) parts.push(entry.provider.trim());
      const category = entry && VAULT_CATEGORY_LABEL[entry.category];
      if (category) parts.push(category);
      return parts.join(' · ') || '未填写账号信息';
    }

    function captchaSource(value) {
      if (!value) return '';
      if (/^(data:|https?:\/\/|blob:)/i.test(value)) return value;
      return `data:image/jpeg;base64,${value}`;
    }

    async function api(path, body) {
      let response;
      try {
        response = await fetch(path, {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body || {}),
        });
      } catch {
        return { ok: false, code: 'network', message: '无法连接 DSH 插件服务，请确认 DSH 正在运行' };
      }
      let data;
      let raw = '';
      try {
        raw = await response.text();
        data = raw ? JSON.parse(raw) : {};
      } catch {
        data = { ok: false, message: `插件服务返回异常（HTTP ${response.status}）` };
      }
      if (response.status === 401 || response.status === 403) {
        return { ok: false, code: 'forbidden', message: '当前页面无权访问该插件设置，请从 DSH 设置页打开', status: data && data.status };
      }
      if (response.status === 404) {
        return { ok: false, code: 'not_found', message: '插件路由未加载，请确认插件已启用并重载 DSH', status: data && data.status };
      }
      if (!response.ok && data && typeof data === 'object' && data.ok !== true && !data.message) {
        const detail = typeof data.error === 'string'
          ? data.error
          : data.error && typeof data.error === 'object' && typeof data.error.message === 'string'
            ? data.error.message
            : '';
        data = { ...data, message: detail ? `插件服务返回错误（HTTP ${response.status}）：${detail}` : `插件服务返回异常（HTTP ${response.status}）` };
      }
      return data;
    }

    function Notice({ notice }) {
      if (!notice || !notice.text) return null;
      const style = notice.kind === 'error' ? styles.errorBox : notice.kind === 'success' ? styles.successBox : notice.kind === 'warn' ? styles.warnBox : styles.infoBox;
      return h('div', { style, role: notice.kind === 'error' ? 'alert' : 'status' }, notice.text);
    }

    function StatusBadges({ status }) {
      return h(
        'div',
        { style: styles.badges },
        status.authenticated
          ? h('span', { style: { ...styles.badge, ...styles.badgeSuccess } }, h('span', { style: styles.statusDot }), '已登录')
          : h('span', { style: { ...styles.badge, ...styles.badgeAmber } }, h('span', { style: styles.statusDot }), '未登录'),
        status.apiKeyConfigured
          ? h('span', { style: { ...styles.badge, ...styles.badgePrimary } }, '模型 Key 已就绪')
          : h('span', { style: styles.badge }, '模型 Key 未就绪'),
        status.autoClaim
          ? h('span', { style: { ...styles.badge, ...styles.badgeSuccess } }, '自动领取已开启')
          : h('span', { style: styles.badge }, '自动领取已关闭'),
      );
    }

    function AccountSection({ status, busy, onValidate, onRefreshKey, onLogout }) {
      const account = status.account || {};
      return h(
        'div',
        { style: styles.group },
        h(
          'div',
          { style: styles.groupHeader },
          h('div', { style: styles.groupTitle }, 'SCNet 账号'),
          h(
            'div',
            { style: styles.actionRow },
            h(
              'button',
              { type: 'button', className: 'dsh-scnet-btn', style: styles.button, disabled: Boolean(busy), onClick: onValidate, title: '向 SCNet 验证当前登录会话，并检查模型服务 Key' },
              busy === 'validate' ? '验证中…' : '验证登录',
            ),
            h(
              'button',
              { type: 'button', className: 'dsh-scnet-btn', style: styles.button, disabled: Boolean(busy), onClick: onRefreshKey, title: '使用当前 SCNet 登录会话重新换取模型服务 Key' },
              busy === 'key' ? '刷新中…' : '刷新模型 Key',
            ),
            h(
              'button',
              { type: 'button', className: 'dsh-scnet-btn dsh-scnet-btn-danger', style: { ...styles.button, ...styles.buttonDanger }, disabled: Boolean(busy), onClick: onLogout, title: '退出 SCNet 并清除本插件在本机 DSH 凭据存储中的账号、会话与 Key' },
              busy === 'logout' ? '退出中…' : '退出登录',
            ),
          ),
        ),
        h(
          'div',
          { style: { display: 'flex', flexDirection: 'column', gap: '4px' } },
          h('div', { style: styles.row }, h('span', { style: styles.key }, '账号'), h('span', { style: styles.value }, account.userName || status.username || '—')),
          account.userId ? h('div', { style: styles.row }, h('span', { style: styles.key }, '用户 ID'), h('span', { ...styles.value, ...styles.mono }, account.userId)) : null,
          account.mobile ? h('div', { style: styles.row }, h('span', { style: styles.key }, '手机号'), h('span', { ...styles.value, ...styles.mono }, account.mobile)) : null,
          account.institution ? h('div', { style: styles.row }, h('span', { style: styles.key }, '机构'), h('span', { style: styles.value }, account.institution)) : null,
          h('div', { style: styles.row }, h('span', { style: styles.key }, '登录时间'), h('span', { style: styles.value }, formatTime(status.sessionSavedAt))),
        ),
        h('div', { style: styles.hint }, '仅保存 SCNet 登录会话与模型 Key，不保存密码；会话过期后需要重新输入密码。'),
        status.lastKeyError ? h('div', { style: styles.warnBox }, `最近一次模型 Key 问题：${status.lastKeyError}`) : null,
      );
    }

    function LoginForm({ status, prepared, busy, username, setUsername, password, setPassword, captcha, setCaptcha, prepBusy, onPrepare, onSubmit, onDismissNotice, vaultAvailable, onOpenVault }) {
      const needCaptcha = Boolean(prepared && prepared.needCaptcha);
      return h(
        'div',
        { style: styles.formPanel },
        h('div', { style: styles.groupTitle }, '使用 SCNet 账号和密码登录'),
        status.lastLoginError ? h('div', { style: styles.warnBox }, `上次登录未成功：${status.lastLoginError}`) : null,
        status.lastKeyError && !status.lastLoginError ? h('div', { style: styles.warnBox }, `模型 Key 未就绪：${status.lastKeyError}`) : null,
        h(
          'form',
          { style: styles.form, onSubmit, autoComplete: 'on' },
          h(
            'label',
            { style: styles.field },
            h('span', { style: styles.label }, 'SCNet 账号'),
            h('input', {
              className: 'dsh-scnet-input',
              style: styles.input,
              type: 'text',
              name: 'username',
              autoComplete: 'username',
              placeholder: '手机号 / 邮箱 / 用户名',
              value: username,
              onChange: (event) => { setUsername(event.target.value); onDismissNotice(); },
              disabled: busy === 'login',
              spellCheck: false,
              autoCapitalize: 'off',
              maxLength: 256,
            }),
          ),
          h(
            'label',
            { style: styles.field },
            h('span', { style: styles.label }, 'SCNet 密码'),
            h('input', {
              className: 'dsh-scnet-input',
              style: styles.input,
              type: 'password',
              name: 'password',
              autoComplete: 'current-password',
              placeholder: '输入 SCNet 登录密码',
              value: password,
              onChange: (event) => { setPassword(event.target.value); onDismissNotice(); },
              disabled: busy === 'login',
              maxLength: 512,
            }),
          ),
          vaultAvailable
            ? h(
                'div',
                { style: styles.formRow },
                h(
                  'button',
                  {
                    type: 'button',
                    className: 'dsh-scnet-btn',
                    style: styles.button,
                    disabled: busy === 'login',
                    onClick: onOpenVault,
                    title: '从侧边栏「凭据保险箱」选择一条已授权给 SCNet（dsh-scnet）的凭据并填入表单；不会自动提交登录',
                  },
                  '从凭据保险箱填入',
                ),
                h('span', { style: styles.hint }, '仅列出授权给本插件（SCNet）的凭据，密码只留在当前页面内存'),
              )
            : null,
          needCaptcha
            ? h(
                'div',
                { style: styles.field },
                h('span', { style: styles.label }, '图形验证码（SCNet 要求）'),
                h(
                  'div',
                  { style: styles.captchaRow },
                  h('input', {
                    className: 'dsh-scnet-input',
                    style: { ...styles.input, ...styles.captchaInput },
                    type: 'text',
                    name: 'captcha',
                    autoComplete: 'off',
                    placeholder: '输入右侧图中字符',
                    value: captcha,
                    onChange: (event) => { setCaptcha(event.target.value); onDismissNotice(); },
                    disabled: busy === 'login',
                    maxLength: 32,
                    spellCheck: false,
                  }),
                  prepared.captchaImage
                    ? h('img', {
                        src: captchaSource(prepared.captchaImage),
                        alt: 'SCNet 图形验证码，点击刷新',
                        title: '看不清楚？点击刷新验证码',
                        style: styles.captcha,
                        onClick: () => { if (!busy) onPrepare(); },
                      })
                    : h('button', { type: 'button', className: 'dsh-scnet-btn', style: styles.button, disabled: Boolean(busy) || prepBusy, onClick: onPrepare }, '获取验证码'),
                  h('button', { type: 'button', className: 'dsh-scnet-btn', style: styles.button, disabled: Boolean(busy) || prepBusy, onClick: onPrepare, title: '重新获取登录表单与验证码' }, prepBusy ? '刷新中…' : '刷新'),
                ),
              )
            : null,
          h(
            'div',
            { style: styles.formRow },
            h(
              'button',
              { type: 'submit', className: 'dsh-scnet-btn-primary', style: { ...styles.buttonPrimary, ...styles.buttonWide, ...(busy === 'login' ? { opacity: 0.6, cursor: 'default' } : {}) }, disabled: Boolean(busy) || prepBusy || !prepared },
              busy === 'login' ? '正在登录并领取福利…' : prepBusy ? '正在准备登录…' : '登录并自动领取福利',
            ),
            h('span', { style: styles.hint }, status.username ? `账号 ${status.username} 已预填，请输入密码重新登录。` : '登录成功后会自动换取模型 Key，并检查今日可领取福利。'),
          ),
        ),
        h('div', { style: styles.hint }, '密码只提交给本机 DSH 插件并发送至 SCNet 登录接口，不会保存在本机凭据存储中，也不会写入日志或状态接口。未在官方网页完成登录的第三方验证码，可在出现验证码时按提示输入。'),
      );
    }

    function BenefitsSection({ status, busy, onRefresh, onClaim, onToggleAuto }) {
      const benefits = status.benefits;
      const activities = benefits && Array.isArray(benefits.activities) ? benefits.activities : null;
      const lastAuto = status.lastAutoClaim || {};
      const lastManual = status.lastManualClaim || {};
      const credits = benefits && benefits.credits;
      const autoBusy = busy === 'auto';
      const autoBase = lastAuto.at
        ? `${formatTime(lastAuto.at)} · ${labelOutcome(lastAuto.outcome)}${lastAuto.message ? ` — ${lastAuto.message}` : ''}`
        : (lastAuto.attemptAt ? `${formatTime(lastAuto.attemptAt)} · 已提交检查${lastAuto.message ? ` — ${lastAuto.message}` : ''}` : '尚未执行');
      let autoSuffix = '';
      if (lastAuto.retryAt) autoSuffix = `；下次重试 ${formatTime(lastAuto.retryAt)}`;
      else if (lastAuto.attemptAt && !lastAuto.completedToday
        && Number(lastAuto.retryCount) >= Number(lastAuto.maxAttempts)) autoSuffix = '；今日重试次数已达上限，明日再试';
      return h(
        'div',
        { style: styles.group },
        h(
          'div',
          { style: styles.groupHeader },
          h('div', { style: styles.groupTitle }, '每日积分与免费额度'),
          h(
            'div',
            { style: styles.actionRow },
            h(
              'button',
              { type: 'button', className: 'dsh-scnet-btn', style: styles.button, disabled: Boolean(busy), onClick: onRefresh, title: '向 SCNet 重新获取今日福利领取状态与积分余额' },
              busy === 'refresh' ? '刷新中…' : '刷新福利',
            ),
            h(
              'button',
              { type: 'button', className: 'dsh-scnet-btn-primary', style: { ...styles.buttonPrimary, ...(busy ? { opacity: 0.5, cursor: 'default' } : {}) }, disabled: Boolean(busy), onClick: onClaim, title: '立即领取当前可领取的每日福利；领取结果以 SCNet 返回并复查的状态为准' },
              busy === 'claim' ? '领取中…' : '立即领取',
            ),
          ),
        ),
        h(
          'label',
          { style: styles.switchRow, title: '开启后：登录成功时检查一次，之后 DSH 启动时与运行期间也会检查；每个北京时间自然日最多尝试 4 次，失败按 5 / 15 / 30 分钟退避重试。' },
          h(
            'div',
            { style: styles.switchText },
            h('span', { style: styles.switchTitle }, '每日自动领取'),
            h('span', { style: styles.switchDesc }, '登录后自动检查；失败按 5 / 15 / 30 分钟退避重试，每天最多 4 次，已领取的不会重复领。'),
          ),
          h('input', {
            type: 'checkbox',
            className: 'dsh-scnet-switch-input',
            checked: Boolean(status.autoClaim),
            disabled: Boolean(busy) || !status.authenticated,
            onChange: (event) => onToggleAuto(event.target.checked),
            'aria-label': '每日自动领取',
          }),
          h('span', { className: 'dsh-scnet-switch-track', style: styles.switchTrack }, h('span', { className: 'dsh-scnet-switch-thumb', style: styles.switchThumb })),
        ),
        !status.authenticated
          ? h('div', { style: styles.empty }, '登录 SCNet 后可查看并手动领取每日福利。')
          : h(
              react.Fragment,
              null,
              h(
                'div',
                { style: { display: 'flex', flexDirection: 'column', gap: '4px' } },
                  h(
                    'div',
                    { style: styles.hint },
                  `自动领取：${autoBase}${autoSuffix}`,
                  ),
                lastManual.at
                  ? h('div', { style: styles.hint }, `手动领取：${formatTime(lastManual.at)} · ${labelOutcome(lastManual.outcome)}${lastManual.message ? ` — ${lastManual.message}` : ''}`)
                  : null,
              ),
              credits
                ? h(
                    'div',
                    { style: styles.metricGrid },
                    h(
                      'div',
                      { style: styles.metricCard },
                      h('span', { style: styles.metricLabel }, 'Tokens 余额'),
                      h('span', { style: styles.metricValue }, formatPoints(credits.balance)),
                      typeof credits.totalBalance === 'number' ? h('span', { style: styles.metricSub }, `累计 ${formatPoints(credits.totalBalance)}`) : null,
                    ),
                  )
                : benefits && benefits.creditsError
                  ? h('div', { style: styles.hint }, `积分余额暂未取到：${benefits.creditsError}`)
                  : null,
              !benefits
                ? h('div', { style: styles.empty }, '还没有获取今日福利列表。点击「刷新福利」或「立即领取」向 SCNet 查询。')
                : activities == null
                  ? h('div', { style: styles.empty }, '福利列表为空或暂不可用。')
                  : activities.length === 0
                    ? h('div', { style: styles.empty }, 'SCNet 当前没有返回福利活动。')
                    : h(
                        'div',
                        { style: styles.list },
                        activities.map((activity) => {
                          let badgeText;
                          let badgeStyle;
                          if (activity.claimed === true) {
                            badgeText = '已领取';
                            badgeStyle = { ...styles.badge, ...styles.badgeSuccess };
                          } else if (activity.needsRealName) {
                            badgeText = '需实名认证';
                            badgeStyle = { ...styles.badge, ...styles.badgeAmber };
                          } else if (activity.claimed === undefined) {
                            badgeText = '状态未知';
                            badgeStyle = { ...styles.badge, ...styles.badgeAmber };
                          } else if (activity.eligible) {
                            badgeText = '可领取';
                            badgeStyle = { ...styles.badge, ...styles.badgePrimary };
                          } else {
                            badgeText = '不可领取';
                            badgeStyle = styles.badge;
                          }
                          return h(
                            'div',
                            { key: activity.id, style: activity.claimed === true ? { ...styles.benefitItem, ...styles.benefitItemClaimed } : styles.benefitItem },
                            h(
                              'div',
                              { style: styles.benefitInfo },
                              h(
                                'div',
                                { style: styles.benefitTitleRow },
                                h('span', null, activity.title || activity.name || activity.id),
                                activity.badge ? h('span', { style: badgeStyle }, activity.badge) : null,
                              ),
                              activity.description ? h('div', { style: styles.benefitDesc }, activity.description) : null,
                              h(
                                'div',
                                { style: styles.benefitMeta },
                                activity.endTime ? h('span', null, `结束：${activity.endTime}`) : null,
                                activity.claimed === undefined && activity.statusError ? h('span', null, activity.statusError) : null,
                                activity.claimed === false && !activity.eligible && !activity.needsRealName && activity.eligibilityReason ? h('span', null, activity.eligibilityReason) : null,
                                activity.needsRealName && activity.claimed !== true
                                  ? h('a', { className: 'dsh-scnet-link', href: REAL_NAME_VERIFY_URL, target: '_blank', rel: 'noopener noreferrer' }, '去 SCNet 完成实名认证')
                                  : null,
                              ),
                            ),
                            h('span', { style: badgeStyle }, badgeText),
                          );
                        }),
                      ),
            ),
        !status.authenticated ? null : h('div', { style: styles.hint }, '自动领取只处理 SCNet 标记为「可领取」的每日免费额度 / 积分活动；平台要求实名认证时会提示先完成认证。'),
        h('div', { style: styles.hint }, '积分与额度由 SCNet 平台发放，本插件不保证到账数量或活动长期存在。'),
      );
    }

    function FlowSection({ authenticated, version }) {
      const [state, setState] = useState({ loading: false, flows: [], fetchedAt: '', error: '', cached: false });
      const [reloadTick, setReloadTick] = useState(0);

      useEffect(() => {
        if (!authenticated) return undefined;
        let cancelled = false;
        setState((prev) => ({ ...prev, loading: true, error: '' }));
        (async () => {
          const response = await api(API.benefitsFlow, { fresh: reloadTick > 0 });
          if (cancelled) return;
          if (response && response.ok) {
            setState({
              loading: false,
              flows: Array.isArray(response.flows) ? response.flows : [],
              fetchedAt: typeof response.fetchedAt === 'string' ? response.fetchedAt : '',
              error: '',
              cached: Boolean(response.cached),
            });
          } else {
            setState((prev) => ({
              ...prev,
              loading: false,
              error: (response && (response.message || response.error)) || '查询今日收支记录失败',
            }));
          }
        })().catch((error) => {
          if (cancelled) return;
          setState((prev) => ({
            ...prev,
            loading: false,
            error: error instanceof Error ? error.message : String(error),
          }));
        });
        return () => { cancelled = true; };
      }, [authenticated, version, reloadTick]);

      if (!authenticated) return null;
      const flows = Array.isArray(state.flows) ? state.flows : [];
      const meta = [];
      if (state.fetchedAt) meta.push(`更新于 ${formatTime(state.fetchedAt)}`);
      meta.push('北京时间今日，最多显示最近 100 条');

      return h(
        'div',
        { style: styles.group },
        h(
          'div',
          { style: styles.groupHeader },
          h('div', { style: styles.groupTitle }, '今日收支明细'),
          h(
            'div',
            { style: styles.actionRow },
            h(
              'button',
              {
                type: 'button',
                className: 'dsh-scnet-btn',
                style: { ...styles.button, ...(state.loading ? { opacity: 0.5, cursor: 'default' } : {}) },
                disabled: state.loading,
                onClick: () => setReloadTick((tick) => tick + 1),
                title: '重新向 SCNet 查询今日收支明细',
              },
              state.loading ? '查询中…' : '刷新明细',
            ),
          ),
        ),
        h('div', { style: styles.hint }, '数据来自 SCNet 控制台「收支明细」，含今日领取的积分/额度与模型调用消耗；负值表示消耗，正值表示入账。'),
        state.error ? h('div', { style: styles.warnBox }, `今日收支明细暂不可用：${state.error}`) : null,
        state.loading && flows.length === 0
          ? h('div', { style: styles.empty }, '正在查询今日收支明细…')
          : flows.length === 0 && !state.error
            ? h('div', { style: styles.empty }, '今日暂无收支记录。')
            : flows.length > 0
              ? h(
                  'div',
                  { style: styles.list },
                  flows.map((flow, index) => {
                    const amount = flow && flow.amount;
                    const title = [flow && flow.tradeType, flow && flow.subTradeType].filter(Boolean).join(' · ') || (flow && flow.remark) || '收支记录';
                    const amountStyle = typeof amount === 'number'
                      ? (amount > 0 ? { ...styles.flowAmount, ...styles.flowAmountIn } : (amount < 0 ? { ...styles.flowAmount, ...styles.flowAmountOut } : styles.flowAmount))
                      : styles.flowAmount;
                    return h(
                      'div',
                      { key: (flow && flow.flowId) || `flow-${index}`, style: styles.flowRow },
                      h(
                        'div',
                        { style: styles.flowMain },
                        h('span', { style: styles.flowTitle }, title),
                        h(
                          'span',
                          { style: styles.flowMeta },
                          flow && flow.tradeTime ? h('span', null, flow.tradeTime) : null,
                          flow && flow.paymentType ? h('span', null, flow.paymentType) : null,
                          flow && flow.remark && flow.remark !== title ? h('span', null, flow.remark) : null,
                        ),
                      ),
                      h(
                        'span',
                        { style: amountStyle },
                        formatFlowAmount(amount),
                        typeof (flow && flow.balance) === 'number'
                          ? h('span', { style: styles.flowBalance }, `余额 ${formatFlowAmount(flow.balance)}`)
                          : null,
                      ),
                    );
                  }),
                )
              : null,
        h('div', { style: styles.hint }, meta.join(' · ')),
      );
    }

