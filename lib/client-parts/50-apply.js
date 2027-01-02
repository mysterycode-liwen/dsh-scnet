    function apply(ctx) {
      try {
        ctx.inject(['slots', 'modelDirectories'], (scope) => {
          try {
            scope.slots.inject('conversation.composer.dock', () =>
              scope.slots.register(
                {
                  name: 'conversation.composer.dock',
                  id: 'scnet-credits',
                  order: 3,
                  inject: (sessionId) => {
                    try {
                      return { directory: scope.modelDirectories.directoryFor(sessionId).store };
                    } catch (error) {
                      console.error('[dsh-scnet] 解析会话模型目录失败：', error);
                      return { directory: null };
                    }
                  },
                },
                ScnetCreditsDock,
              ),
            );
          } catch (error) {
            console.error('[dsh-scnet] 输入框积分组件注册失败：', error);
          }
        });
      } catch (error) {
        console.error('[dsh-scnet] 无法注入模型目录服务：', error);
      }
      ctx.effect(() => {
        const disposers = [];
        const keep = (dispose) => { if (typeof dispose === 'function') disposers.push(dispose); };
        try {
          keep(
            ctx.slots.inject('settings.section', () =>
              ctx.slots.register(
                {
                  name: 'settings.section',
                  id: SECTION_ID,
                  order: 71,
                  label: () => SETTINGS_LABEL,
                  inject: () => ({ surface: 'settings' }),
                },
                ScnetPasswordCard,
              ),
            ),
          );
        } catch (error) {
          console.error('[dsh-scnet] 设置页注册失败：', error);
        }
        return () => {
          for (const dispose of disposers) {
            try { dispose(); } catch { /* slot already released */ }
          }
        };
      }, 'dsh-scnet: settings section');
    }

    exports.apply = apply;
    exports.inject = ['slots'];
    exports.name = '@mysterycode-liwen/dsh-scnet';
    return module.exports;
  },
});
