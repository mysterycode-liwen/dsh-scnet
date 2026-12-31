# SCNet Provider for DeepSeek Harness

![SCNet provider: password sign-in, automatic daily benefits claim, model key ready](preview.svg)

This plugin connects SCNet (www.scnet.cn) to DeepSeek Harness:

- **Password sign-in**: enter your account and password under "Settings → SCNet"; the plugin completes SCNet's RSA-encrypted login locally and exchanges it for a session.
- **Model key ready automatically**: after a successful sign-in the plugin obtains the model-service key and registers the OpenAI-compatible provider `scnet-password` (model `SCNet-Max`), selectable in the conversation model picker.
- **Automatic daily benefits claim**: when enabled, at most one automatic claim attempt is made per Beijing calendar day; accounts without real-name verification are blocked with a dedicated link to the verification page.
- **Composer Tokens pill**: shows the balance whenever the active conversation uses any model from this plugin's SCNet provider, auto-refreshes every 60 seconds, refreshes on click, and turns orange below 1,000,000; the settings page also lists today's income/expense records.
- **Credential vault**: fill the sign-in form from the local DSH credential vault in one click; with "remember password" checked, the password and session are stored only in DSH's local credential storage.

## Usage

1. Open "Settings → SCNet", enter your account and password (or click "fill from credential vault") and sign in.
2. On success the badge shows "Signed in · Model key ready".
3. Open the model picker in a conversation and choose `SCNet-Max`.

## Notes and limitations

- Status pages show account metadata and booleans only, never a password, cookie, token, or API key.
- When the plugin is off: the model provider is unregistered and automatic claims stop; saved credentials remain in local credential storage and can be deleted from the DSH credential panel.
- SCNet accounts without real-name verification cannot claim daily benefits automatically; the plugin provides a link to the verification page.
