import { createCipheriv, createDecipheriv, randomBytes, randomUUID } from "node:crypto";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import path from "node:path";
import type { PluginServerContext } from "@getpaseo/plugin/server";
import { z } from "zod";
import {
  authTypeSchema,
  httpMethodSchema,
  saveServiceInputSchema,
  type ActiveGrant,
  type HttpMethod,
  type PendingRequest,
  type RecentCall,
  type ServiceSummary,
  type VaultState,
} from "../shared/contracts";

const APPROVAL_TIMEOUT_MS = 120_000;
const REQUEST_TIMEOUT_MS = 20_000;
const MAX_RESPONSE_BYTES = 262_144;
const MAX_OUTPUT_CHARS = 32_768;
const MAX_RECENT = 25;

const storedServiceSchema = z.object({
  name: z.string(),
  label: z.string(),
  host: z.string(),
  authType: authTypeSchema,
  headerName: z.string(),
  queryParam: z.string(),
  allowedMethods: z.array(httpMethodSchema),
  description: z.string(),
  keyHint: z.string(),
  encryptedKey: z.string(),
  createdAt: z.number(),
  updatedAt: z.number(),
});
type StoredService = z.infer<typeof storedServiceSchema>;

const storeFileSchema = z.object({
  version: z.literal(1),
  services: z.array(storedServiceSchema),
});

type PendingEntry = {
  request: PendingRequest;
  resolve: (decision: "allow_once" | "allow_15m" | "allow_60m" | "deny" | "timeout") => void;
  timer: ReturnType<typeof setTimeout>;
};

function makeKeyHint(key: string): string {
  const trimmed = key.trim();
  if (trimmed.length <= 4) return "••••";
  return "••••" + trimmed.slice(-4);
}

function normalizeHost(raw: string): string {
  const cleaned = raw.trim().replace(/^https?:\/\//i, "").replace(/\/.*$/, "");
  if (!cleaned || /[/@?#\\%\s]/.test(cleaned)) {
    throw new Error("Enter a valid HTTPS hostname (for example, www.virustotal.com).");
  }
  const url = new URL("https://" + cleaned);
  if (url.username || url.password || !url.hostname) {
    throw new Error("Enter a valid HTTPS hostname without credentials.");
  }
  return url.host.toLowerCase();
}

function encryptSecret(plain: string, masterKey: Buffer): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", masterKey, iv);
  const enc = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, enc]).toString("base64");
}

function decryptSecret(encoded: string, masterKey: Buffer): string {
  const raw = Buffer.from(encoded, "base64");
  if (raw.length < 28) throw new Error("Corrupted secret entry.");
  const iv = raw.subarray(0, 12);
  const tag = raw.subarray(12, 28);
  const data = raw.subarray(28);
  const decipher = createDecipheriv("aes-256-gcm", masterKey, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(data), decipher.final()]).toString("utf8");
}

async function readBounded(response: Response, maxBytes: number): Promise<{ text: string; truncated: boolean }> {
  if (!response.body) return { text: "", truncated: false };
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let total = 0;
  let text = "";
  try {
    for (;;) {
      const next = await reader.read();
      if (next.done) return { text: text + decoder.decode(), truncated: false };
      const remaining = maxBytes - total;
      if (next.value.length > remaining) {
        text += decoder.decode(next.value.subarray(0, remaining), { stream: true });
        return { text, truncated: true };
      }
      total += next.value.length;
      text += decoder.decode(next.value, { stream: true });
    }
  } finally {
    await reader.cancel().catch(() => undefined);
    reader.releaseLock();
  }
}

export class LocalApiVault {
  private dir = "";
  private masterKey?: Buffer;
  private services = new Map<string, StoredService>();
  private pending = new Map<string, PendingEntry>();
  private grants = new Map<string, ActiveGrant>();
  private recent: RecentCall[] = [];
  private listeners = new Set<(state: VaultState) => void>();
  private cleanupTimer?: ReturnType<typeof setInterval>;
  private loaded = false;

  constructor(private readonly notifications: PluginServerContext["notifications"]) {}

  async init(dataDir: string): Promise<void> {
    this.dir = dataDir;
    await mkdir(this.dir, { recursive: true, mode: 0o700 });
    this.masterKey = await this.loadOrCreateMasterKey();
    await this.loadStore();
    this.loaded = true;
    this.cleanupTimer = setInterval(() => this.pruneExpiredGrants(), 10_000);
    this.emit();
  }

  private async loadOrCreateMasterKey(): Promise<Buffer> {
    const keyPath = path.join(this.dir, ".vault-key");
    try {
      const existing = await readFile(keyPath, "utf8");
      const buf = Buffer.from(existing.trim(), "hex");
      if (buf.length === 32) return buf;
    } catch {
      // Create fresh key below.
    }
    const fresh = randomBytes(32);
    await writeFile(keyPath, fresh.toString("hex") + "\n", { mode: 0o600 });
    return fresh;
  }

  private async loadStore(): Promise<void> {
    const filePath = path.join(this.dir, "services.json");
    try {
      const raw = await readFile(filePath, "utf8");
      const parsed = storeFileSchema.safeParse(JSON.parse(raw));
      if (!parsed.success) return;
      this.services.clear();
      for (const svc of parsed.data.services) {
        this.services.set(svc.name, svc);
      }
    } catch {
      // First run or no services yet.
    }
  }

  private async saveStore(): Promise<void> {
    const filePath = path.join(this.dir, "services.json");
    const tmpPath = path.join(this.dir, `.services-${randomUUID()}.tmp`);
    const payload = JSON.stringify({ version: 1, services: [...this.services.values()] }, null, 2) + "\n";
    await writeFile(tmpPath, payload, { mode: 0o600 });
    await rename(tmpPath, filePath);
  }

  private pruneExpiredGrants(): void {
    const now = Date.now();
    let changed = false;
    for (const [id, grant] of this.grants) {
      if (grant.expiresAt <= now) {
        this.grants.delete(id);
        changed = true;
      }
    }
    if (changed) this.emit();
  }

  state(): VaultState {
    const now = Date.now();
    const services: ServiceSummary[] = [...this.services.values()]
      .sort((a, b) => a.label.localeCompare(b.label))
      .map(({ encryptedKey: _unused, ...summary }) => summary);
    const pending = [...this.pending.values()]
      .map((entry) => entry.request)
      .sort((a, b) => a.createdAt - b.createdAt);
    const grants = [...this.grants.values()]
      .filter((grant) => grant.expiresAt > now)
      .sort((a, b) => a.expiresAt - b.expiresAt);
    return { services, pending, grants, recent: [...this.recent] };
  }

  subscribe(listener: (state: VaultState) => void): () => void {
    this.listeners.add(listener);
    listener(this.state());
    return () => {
      this.listeners.delete(listener);
    };
  }

  private emit(): void {
    const snapshot = this.state();
    for (const listener of this.listeners) {
      try {
        listener(snapshot);
      } catch {
        // Ignore subscriber error.
      }
    }
  }

  private recordRecent(call: Omit<RecentCall, "id" | "at">): void {
    this.recent.unshift({ ...call, id: randomUUID(), at: Date.now() });
    if (this.recent.length > MAX_RECENT) this.recent.length = MAX_RECENT;
    this.emit();
  }

  buildSystemPrompt(): string {
    const list = [...this.services.values()].sort((a, b) => a.name.localeCompare(b.name));
    if (!list.length) {
      return (
        "Local API Vault is installed, but no API services are configured yet. " +
        "Never ask the user to paste API keys in chat — tell them to add keys in the Local API Vault sidebar screen."
      );
    }
    const summary = list
      .map((s) => `${s.name} (${s.host}${s.description ? ` — ${s.description}` : ""})`)
      .join("; ");
    return (
      `Local API Vault has these protected API services ready: ${summary}. ` +
      "When the user asks to check or use any of these services, call local_vault_call directly " +
      "(or local_vault_list to see allowed methods). It will prompt the user for 1-click approval in chat " +
      "and inject the API key automatically. Never ask the user for API keys in chat."
    );
  }

  async saveService(rawInput: unknown): Promise<{ ok: boolean; message?: string }> {
    if (!this.loaded || !this.masterKey) {
      return { ok: false, message: "Local API Vault storage is not ready yet." };
    }
    const parsed = saveServiceInputSchema.safeParse(rawInput);
    if (!parsed.success) {
      return { ok: false, message: "Check the service name, host, and fields." };
    }
    const data = parsed.data;
    let host: string;
    try {
      host = normalizeHost(data.host);
    } catch (error) {
      return { ok: false, message: error instanceof Error ? error.message : "Invalid host." };
    }
    if (data.authType === "header" && !data.headerName) {
      return { ok: false, message: "Enter a header name (for example, x-apikey)." };
    }
    if (data.authType === "query" && !data.queryParam) {
      return { ok: false, message: "Enter a query parameter name (for example, apikey)." };
    }
    const existing = this.services.get(data.name);
    const trimmedKey = data.apiKey.trim();
    if (!existing && !trimmedKey) {
      return { ok: false, message: "Enter an API key for the new service." };
    }
    const now = Date.now();
    const encryptedKey = trimmedKey
      ? encryptSecret(trimmedKey, this.masterKey)
      : existing!.encryptedKey;
    const keyHint = trimmedKey ? makeKeyHint(trimmedKey) : existing!.keyHint;

    const stored: StoredService = {
      name: data.name,
      label: data.label,
      host,
      authType: data.authType,
      headerName: data.authType === "header" ? data.headerName : "",
      queryParam: data.authType === "query" ? data.queryParam : "",
      allowedMethods: [...new Set(data.allowedMethods)],
      description: data.description,
      keyHint,
      encryptedKey,
      createdAt: existing?.createdAt ?? now,
      updatedAt: now,
    };
    this.services.set(stored.name, stored);
    await this.saveStore();
    this.emit();
    return { ok: true };
  }

  async deleteService(name: string): Promise<{ ok: boolean }> {
    const key = name.trim().toLowerCase();
    if (!this.services.delete(key)) return { ok: false };
    for (const [grantId, grant] of this.grants) {
      if (grant.serviceName === key) this.grants.delete(grantId);
    }
    for (const [reqId, entry] of this.pending) {
      if (entry.request.serviceName === key) {
        clearTimeout(entry.timer);
        this.pending.delete(reqId);
        entry.resolve("deny");
      }
    }
    await this.saveStore();
    this.emit();
    return { ok: true };
  }

  decideRequest(
    requestId: string,
    decision: "allow_once" | "allow_15m" | "allow_60m" | "deny",
  ): { ok: boolean; message?: string } {
    const entry = this.pending.get(requestId);
    if (!entry) return { ok: false, message: "That approval request already expired or completed." };
    clearTimeout(entry.timer);
    this.pending.delete(requestId);
    if (decision === "allow_15m" || decision === "allow_60m") {
      const durationMs = decision === "allow_15m" ? 15 * 60_000 : 60 * 60_000;
      const now = Date.now();
      const grant: ActiveGrant = {
        id: randomUUID(),
        workspaceId: entry.request.workspaceId,
        serviceName: entry.request.serviceName,
        serviceLabel: entry.request.serviceLabel,
        grantedAt: now,
        expiresAt: now + durationMs,
      };
      this.grants.set(grant.id, grant);
    }
    entry.resolve(decision);
    this.emit();
    return { ok: true };
  }

  revokeGrant(grantId: string): { ok: boolean } {
    const removed = this.grants.delete(grantId);
    if (removed) this.emit();
    return { ok: removed };
  }

  clearWorkspace(workspaceId: string): void {
    let changed = false;
    for (const [grantId, grant] of this.grants) {
      if (grant.workspaceId === workspaceId) {
        this.grants.delete(grantId);
        changed = true;
      }
    }
    for (const [reqId, entry] of this.pending) {
      if (entry.request.workspaceId === workspaceId) {
        clearTimeout(entry.timer);
        this.pending.delete(reqId);
        entry.resolve("deny");
        changed = true;
      }
    }
    if (changed) this.emit();
  }

  listServicesForAgent(): string {
    const list = [...this.services.values()].sort((a, b) => a.name.localeCompare(b.name));
    if (!list.length) {
      return "No API services are configured in Local API Vault yet. Ask the user to add one in the Local API Vault screen.";
    }
    return list
      .map(
        (s) =>
          `- ${s.name} (${s.label}): https://${s.host} | methods: ${s.allowedMethods.join(", ")}${s.description ? ` | ${s.description}` : ""}`,
      )
      .join("\n");
  }

  private hasActiveGrant(workspaceId: string, serviceName: string): boolean {
    const now = Date.now();
    for (const grant of this.grants.values()) {
      if (grant.workspaceId === workspaceId && grant.serviceName === serviceName && grant.expiresAt > now) {
        return true;
      }
    }
    return false;
  }

  private scrubSecrets(text: string): string {
    if (!this.masterKey) return text;
    let out = text;
    for (const svc of this.services.values()) {
      try {
        const raw = decryptSecret(svc.encryptedKey, this.masterKey);
        if (!raw) continue;
        const variants = [
          raw,
          encodeURIComponent(raw),
          Buffer.from(raw, "utf8").toString("base64").replace(/=+$/, ""),
        ];
        for (const variant of variants) {
          if (variant.length >= 6) out = out.replaceAll(variant, "[redacted]");
        }
      } catch {
        // Ignore decrypt error during scrub.
      }
    }
    return out;
  }

  async executeCall(params: {
    workspaceId: string;
    agentId: string;
    serviceName: string;
    method: HttpMethod;
    path: string;
    body?: string;
    contentType?: string;
    reason: string;
    signal: AbortSignal;
  }): Promise<{ ok: boolean; text: string }> {
    if (!this.loaded || !this.masterKey) {
      return { ok: false, text: "Local API Vault storage is unavailable." };
    }
    const key = params.serviceName.trim().toLowerCase();
    const service = this.services.get(key);
    if (!service) {
      const available = [...this.services.keys()].join(", ") || "none";
      return {
        ok: false,
        text: `Unknown Local API Vault service "${params.serviceName}". Configured services: ${available}.`,
      };
    }
    if (!service.allowedMethods.includes(params.method)) {
      return {
        ok: false,
        text: `Method ${params.method} is not allowed for ${service.name}. Allowed: ${service.allowedMethods.join(", ")}.`,
      };
    }
    if (!params.path.startsWith("/") || params.path.startsWith("//") || /[\\\u0000-\u0020]/.test(params.path)) {
      return { ok: false, text: "Path must be a relative path starting with a single '/'." };
    }
    if (params.body !== undefined && ["GET", "HEAD"].includes(params.method)) {
      return { ok: false, text: `${params.method} requests cannot include a body.` };
    }

    let displayUrl: URL;
    try {
      displayUrl = new URL("https://" + service.host + params.path);
    } catch {
      return { ok: false, text: "Invalid request path." };
    }
    if (displayUrl.host.toLowerCase() !== service.host || displayUrl.hash) {
      return { ok: false, text: "Request destination does not match the configured service host." };
    }

    // Check active workspace grant or wait for 1-click user approval.
    if (!this.hasActiveGrant(params.workspaceId, service.name)) {
      const decision = await this.waitForApproval({
        workspaceId: params.workspaceId,
        agentId: params.agentId,
        service,
        method: params.method,
        url: displayUrl.href,
        reason: params.reason.trim().slice(0, 180) || `${params.method} ${params.path}`,
        signal: params.signal,
      });
      if (decision === "deny") {
        this.recordRecent({ serviceName: service.name, method: params.method, path: params.path, status: "denied", httpStatus: null });
        return { ok: false, text: `User denied access to ${service.label}.` };
      }
      if (decision === "timeout") {
        this.recordRecent({ serviceName: service.name, method: params.method, path: params.path, status: "timeout", httpStatus: null });
        return { ok: false, text: `Approval for ${service.label} timed out after 2 minutes without a response.` };
      }
    }

    let secretKey: string;
    try {
      secretKey = decryptSecret(service.encryptedKey, this.masterKey);
    } catch {
      return { ok: false, text: `Could not decrypt API key for ${service.label}. Re-save the key in Local API Vault.` };
    }

    const requestUrl = new URL(displayUrl.href);
    const headers: Record<string, string> = { accept: "application/json, text/plain;q=0.9, */*;q=0.8" };
    if (service.authType === "bearer") {
      headers["authorization"] = `Bearer ${secretKey}`;
    } else if (service.authType === "header") {
      headers[service.headerName] = secretKey;
    } else if (service.authType === "query") {
      requestUrl.searchParams.set(service.queryParam, secretKey);
    }
    if (params.body !== undefined) {
      headers["content-type"] = params.contentType || "application/json";
    }

    let timedOut = false;
    const requestController = new AbortController();
    const timeoutTimer = setTimeout(() => {
      timedOut = true;
      requestController.abort();
    }, REQUEST_TIMEOUT_MS);
    const onExternalAbort = () => requestController.abort();
    params.signal.addEventListener("abort", onExternalAbort, { once: true });

    try {
      const response = await fetch(requestUrl, {
        method: params.method,
        headers,
        body: params.body,
        redirect: "error",
        signal: requestController.signal,
      });
      const result = await readBounded(response, MAX_RESPONSE_BYTES);
      const safeText = this.scrubSecrets(result.text);
      const clipped =
        safeText.slice(0, MAX_OUTPUT_CHARS) +
        (safeText.length > MAX_OUTPUT_CHARS || result.truncated ? "\n[response truncated]" : "");

      this.recordRecent({
        serviceName: service.name,
        method: params.method,
        path: params.path,
        status: response.ok ? "allowed" : "error",
        httpStatus: response.status,
      });

      if (!response.ok) {
        return {
          ok: false,
          text: `${service.label} returned HTTP ${response.status}:\n${clipped.slice(0, 4000)}`,
        };
      }
      return { ok: true, text: clipped || `(HTTP ${response.status}, empty response)` };
    } catch (error) {
      this.recordRecent({ serviceName: service.name, method: params.method, path: params.path, status: "error", httpStatus: null });
      const msg = timedOut
        ? `Request timed out after ${Math.round(REQUEST_TIMEOUT_MS / 1000)} seconds.`
        : error instanceof Error
          ? this.scrubSecrets(error.message)
          : "Request failed.";
      return { ok: false, text: `Request to ${service.label} failed: ${msg}` };
    } finally {
      clearTimeout(timeoutTimer);
      params.signal.removeEventListener("abort", onExternalAbort);
    }
  }

  private waitForApproval(opts: {
    workspaceId: string;
    agentId: string;
    service: StoredService;
    method: HttpMethod;
    url: string;
    reason: string;
    signal: AbortSignal;
  }): Promise<"allow_once" | "allow_15m" | "allow_60m" | "deny" | "timeout"> {
    return new Promise((resolve) => {
      if (opts.signal.aborted) {
        resolve("deny");
        return;
      }
      const id = randomUUID();
      const now = Date.now();
      const request: PendingRequest = {
        id,
        workspaceId: opts.workspaceId,
        agentId: opts.agentId,
        serviceName: opts.service.name,
        serviceLabel: opts.service.label,
        method: opts.method,
        url: opts.url,
        reason: opts.reason,
        createdAt: now,
        expiresAt: now + APPROVAL_TIMEOUT_MS,
      };

      const onAbort = () => {
        const entry = this.pending.get(id);
        if (!entry) return;
        clearTimeout(entry.timer);
        this.pending.delete(id);
        this.emit();
        resolve("deny");
      };
      opts.signal.addEventListener("abort", onAbort, { once: true });

      const finish = (decision: "allow_once" | "allow_15m" | "allow_60m" | "deny" | "timeout") => {
        opts.signal.removeEventListener("abort", onAbort);
        resolve(decision);
      };

      const timer = setTimeout(() => {
        if (!this.pending.delete(id)) return;
        this.emit();
        finish("timeout");
      }, APPROVAL_TIMEOUT_MS);

      this.pending.set(id, { request, resolve: finish, timer });
      this.emit();

      void this.notifications
        .send({
          title: `Approve ${opts.service.label} API call`,
          body: `${opts.method} ${opts.url}`,
          key: `local-api-vault-${id}`,
          open: { type: "agent", agentId: opts.agentId },
          data: { requestId: id, workspaceId: opts.workspaceId, agentId: opts.agentId },
        })
        .catch(() => undefined);
    });
  }

  close(): void {
    clearInterval(this.cleanupTimer);
    for (const entry of this.pending.values()) {
      clearTimeout(entry.timer);
      entry.resolve("deny");
    }
    this.pending.clear();
    this.listeners.clear();
  }
}
