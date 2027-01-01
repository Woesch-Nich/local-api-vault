# Local API Vault

Local API Vault stores your personal API keys locally and lets coding agents call protected HTTPS APIs without ever seeing the raw keys.

## How it works

1. You add an API service once in the Local API Vault screen (via a 1-tap preset, a pasted `curl` example, or custom fields).
2. Each agent session is automatically told which service slugs are available and receives `local_vault_list` and `local_vault_call`.
3. When an agent calls `local_vault_call`, an approval card appears directly in the chat footer (and in the API Vault panel) showing the service, HTTP method, URL, and reason.
4. One click approves that single call, grants 15-minute workspace access, or denies it. The daemon injects the stored API key into the outgoing HTTPS request, scrubs any raw, URL-encoded, or Base64 copy of stored keys from the response, and returns the result to the agent.

## Setup

Requires Paseo 0.23.2 or newer on Windows, macOS, or Linux, with agent tools enabled for your providers. No external server, Docker container, or third-party vault account is required.

Open **API Vault** from the sidebar, workspace panel, or Command Center (`Open Local API Vault`). Pick a built-in preset (VirusTotal, Brave Search, Real-Debrid, Exa Search, Tavily, GitHub, OpenAI, OpenRouter, Shodan, or URLScan) or choose **+ Custom API** (with optional `curl` auto-fill), paste your API key, and save.

## Data, permissions, and limits

- API keys are encrypted at rest with AES-256-GCM in the plugin's Paseo data directory (`services.json` and `.vault-key`). Raw keys are never returned over RPC to the client UI or to agents; only the last four characters are shown as a hint.
- Requests are sent over HTTPS only to the exact configured host, HTTP redirects are blocked, allowed methods are enforced, and responses are size-bounded and redacted before returning to the agent.
- Tool responses returned to an agent enter that agent's conversation history and are sent to its configured model provider.
- This plugin is not an OS sandbox. Processes running under the same OS user as the Paseo daemon can access local files in the daemon's data directory.
- Plugin RPCs and subscriptions use `workspace.read` (viewing status/services) and `workspace.write` (saving/deleting services and approving or revoking requests).
