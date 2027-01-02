# SCNet Provider for DeepSeek Harness

![SCNet provider: password sign-in, automatic daily benefits claim, model key ready](preview.svg)

This plugin connects SCNet (www.scnet.cn) to DeepSeek Harness:

- **Password sign-in**: enter your account and password under "Settings → SCNet"; the plugin completes SCNet's RSA-encrypted login locally and exchanges it for a session.
- **No stored password**: only the session cookie and model-service key are kept after sign-in. The plugin does not offer "remember password" and removes password fields left by older versions.
- **Model key ready automatically**: after a successful sign-in the plugin obtains the model-service key and registers the OpenAI-compatible provider `scnet-password` (model `SCNet-Max`), selectable in the conversation model picker. If a request fails with 401/403, the plugin refreshes the key once and retries that request only before any output was emitted.
- **Automatic daily benefits claim**: when enabled, up to four automatic attempts are made per Beijing calendar day, with 5 / 15 / 30-minute backoff after failures and an attempt reserved before the network call. Definitive outcomes end automatic attempts for the day. Manual and automatic claims share one single-flight lock, so overlapping triggers join the same operation. Accounts without real-name verification are blocked with a dedicated link to the verification page.
- **Composer Tokens pill**: shows the balance whenever the active conversation uses any model from this plugin's SCNet provider, auto-refreshes every 60 seconds, refreshes on click, and turns orange below 1,000,000; the settings page also lists today's income/expense records.
- **Credential vault**: fill the sign-in form from the local DSH credential vault in one click; the password stays only in the current page memory and the vault entry is not modified.

## Usage

1. Open "Settings → SCNet", enter your account and password (or click "fill from credential vault") and sign in.
2. On success the badge shows "Signed in · Model key ready".
3. Open the model picker in a conversation and choose `SCNet-Max`.

## Notes and limitations

- Status pages show account metadata and booleans only, never a password, cookie, token, or API key.
- When the plugin is off: the model provider is unregistered and automatic claims stop; the saved session and key remain in local credential storage and can be deleted from the DSH credential panel.
- SCNet accounts without real-name verification cannot claim daily benefits automatically; the plugin provides a link to the verification page.
- Automatic claims never store or use a password to sign in again. If the session expires, the plugin stops automatic attempts and asks you to sign in again.
