# Local API Vault for Paseo

Store personal API keys locally and approve agent API calls with one click in chat — agents never see your raw keys.

## Features

- **Zero external infrastructure:** No separate vault server, proxy, Docker container, or OIDC setup required.
- **1-tap presets:** Built-in presets for VirusTotal, Brave Search, Real-Debrid, Exa Search, Tavily, GitHub, OpenAI, OpenRouter, Shodan, and URLScan.
- **Paste `curl` auto-fill:** Paste any `curl` example from an API's docs under **+ Custom API** to auto-detect host, auth header/Bearer/query parameter, and HTTP method.
- **1-click chat approval card:** Pending requests appear right above the chat composer with **Allow once**, **Allow 15m**, and **Deny** buttons plus a 2-minute timeout and Paseo notifications.
- **Automatic discovery & redaction:** Configured services are announced to agents automatically; stored keys are AES-256-GCM encrypted at rest and scrubbed from all responses and errors.

## Installation

```bash
paseo plugin install github:Woesch-Nich/local-api-vault
```

## Development

```bash
npm install
npm run typecheck
paseo plugin install /absolute/path/to/local-api-vault
paseo plugin reload local-api-vault
```

## License

MIT
