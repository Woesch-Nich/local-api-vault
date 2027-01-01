import type { PluginScreenProps } from "@getpaseo/plugin/client";
import { useRpc } from "@getpaseo/plugin/client";
import { useMemo, useState } from "react";
import { Pressable, ScrollView, Text, TextInput, View } from "react-native";
import {
  decideRequestRpc,
  deleteServiceRpc,
  revokeGrantRpc,
  saveServiceRpc,
  type AuthType,
  type HttpMethod,
  type ServiceSummary,
} from "../shared/contracts";
import { useNow, useVaultState } from "./vault-hooks";

const METHODS: readonly HttpMethod[] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"];

const AUTH_TYPES: readonly { value: AuthType; label: string }[] = [
  { value: "bearer", label: "Bearer token" },
  { value: "header", label: "Custom header" },
  { value: "query", label: "Query param" },
];

interface ServiceForm {
  name: string;
  label: string;
  host: string;
  authType: AuthType;
  headerName: string;
  queryParam: string;
  apiKey: string;
  allowedMethods: HttpMethod[];
  description: string;
}

const EMPTY_FORM: ServiceForm = {
  name: "",
  label: "",
  host: "",
  authType: "bearer",
  headerName: "",
  queryParam: "",
  apiKey: "",
  allowedMethods: ["GET", "POST"],
  description: "",
};

interface ServicePreset {
  id: string;
  title: string;
  host: string;
  authType: AuthType;
  headerName?: string;
  queryParam?: string;
  allowedMethods: HttpMethod[];
  description: string;
}

const SERVICE_PRESETS: readonly ServicePreset[] = [
  {
    id: "virustotal",
    title: "VirusTotal",
    host: "www.virustotal.com",
    authType: "header",
    headerName: "x-apikey",
    allowedMethods: ["GET", "POST"],
    description: "VirusTotal v3 API (GET /api/v3/files/{hash}, /api/v3/domains/{domain}, /api/v3/ip_addresses/{ip})",
  },
  {
    id: "brave-search",
    title: "Brave Search",
    host: "api.search.brave.com",
    authType: "header",
    headerName: "X-Subscription-Token",
    allowedMethods: ["GET"],
    description: "Brave Search API (GET /res/v1/web/search?q=...)",
  },
  {
    id: "real-debrid",
    title: "Real-Debrid",
    host: "api.real-debrid.com",
    authType: "bearer",
    allowedMethods: ["GET", "POST", "PUT", "DELETE"],
    description: "Real-Debrid API (GET /rest/1.0/user, /rest/1.0/torrents, /rest/1.0/downloads, POST /rest/1.0/unrestrict/link)",
  },
  {
    id: "exa",
    title: "Exa Search",
    host: "api.exa.ai",
    authType: "header",
    headerName: "x-api-key",
    allowedMethods: ["POST", "GET"],
    description: "Exa AI Search API (POST /search, /contents)",
  },
  {
    id: "tavily",
    title: "Tavily",
    host: "api.tavily.com",
    authType: "bearer",
    allowedMethods: ["POST"],
    description: "Tavily Search API (POST /search, /extract)",
  },
  {
    id: "github",
    title: "GitHub",
    host: "api.github.com",
    authType: "bearer",
    allowedMethods: ["GET", "POST", "PATCH"],
    description: "GitHub REST API (GET /repos/{owner}/{repo}, /user)",
  },
  {
    id: "openai",
    title: "OpenAI",
    host: "api.openai.com",
    authType: "bearer",
    allowedMethods: ["GET", "POST"],
    description: "OpenAI API (POST /v1/responses, /v1/chat/completions)",
  },
  {
    id: "openrouter",
    title: "OpenRouter",
    host: "openrouter.ai",
    authType: "bearer",
    allowedMethods: ["GET", "POST"],
    description: "OpenRouter API (POST /api/v1/chat/completions)",
  },
  {
    id: "shodan",
    title: "Shodan",
    host: "api.shodan.io",
    authType: "query",
    queryParam: "key",
    allowedMethods: ["GET"],
    description: "Shodan API (GET /shodan/host/{ip}, /shodan/host/search?query=...)",
  },
  {
    id: "urlscan",
    title: "URLScan",
    host: "urlscan.io",
    authType: "header",
    headerName: "API-Key",
    allowedMethods: ["GET", "POST"],
    description: "urlscan.io API (POST /api/v1/scan/, GET /api/v1/search/?q=...)",
  },
];

function slugify(input: string): string {
  return input
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48);
}

const IGNORED_HEADERS = new Set([
  "accept",
  "accept-encoding",
  "accept-language",
  "content-type",
  "content-length",
  "user-agent",
  "cache-control",
  "origin",
  "referer",
  "host",
]);

function parseCurlExample(raw: string): Partial<ServiceForm> & { summary?: string } | null {
  const cleaned = raw.replace(/\\\r?\n/g, " ").trim();
  if (!cleaned) return null;

  const urlMatch = cleaned.match(/https?:\/\/[^\s'"`]+/i);
  if (!urlMatch) return null;

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(urlMatch[0].replace(/[),.;]+$/, ""));
  } catch {
    return null;
  }

  const host = parsedUrl.host.toLowerCase();
  const hostParts = parsedUrl.hostname.split(".").filter((p) => !["www", "api", "rest", "v1", "v2", "v3"].includes(p.toLowerCase()));
  const rawName = hostParts[0] || parsedUrl.hostname.split(".")[0] || "custom-api";
  const label = rawName.charAt(0).toUpperCase() + rawName.slice(1);
  const name = slugify(rawName);

  const methodMatch = cleaned.match(/(?:^|\s)(?:-X|--request)\s+['"]?([A-Za-z]+)['"]?/);
  const hasBody = /(?:^|\s)(?:-d|--data(?:-raw|-binary|-urlencode)?|--json)\s+/.test(cleaned);
  const detectedMethod = (methodMatch?.[1]?.toUpperCase() ?? (hasBody ? "POST" : "GET")) as HttpMethod;
  const allowedMethods: HttpMethod[] = METHODS.includes(detectedMethod)
    ? (detectedMethod === "GET" ? ["GET"] : ["GET", detectedMethod])
    : ["GET", "POST"];

  let authType: AuthType = "bearer";
  let headerName = "";
  let queryParam = "";

  const headerRegex = /(?:-H|--header)\s+(?:"([^"]+)"|'([^']+)')/g;
  for (const match of cleaned.matchAll(headerRegex)) {
    const headerLine = (match[1] ?? match[2] ?? "").trim();
    const colon = headerLine.indexOf(":");
    if (colon <= 0) continue;
    const hName = headerLine.slice(0, colon).trim();
    const hVal = headerLine.slice(colon + 1).trim();
    const lower = hName.toLowerCase();
    if (lower === "authorization") {
      if (/^bearer\b/i.test(hVal)) {
        authType = "bearer";
        headerName = "";
      } else {
        authType = "header";
        headerName = hName;
      }
      break;
    }
    if (!IGNORED_HEADERS.has(lower)) {
      authType = "header";
      headerName = hName;
      break;
    }
  }

  if (authType === "bearer" && !headerName) {
    for (const [param] of parsedUrl.searchParams.entries()) {
      if (/^(api[_-]?key|key|token|access[_-]?token|auth)$/i.test(param)) {
        authType = "query";
        queryParam = param;
        break;
      }
    }
  }

  const cleanPath = parsedUrl.pathname + (parsedUrl.search ? "?..." : "");
  const description = `${label} API (${detectedMethod} ${cleanPath})`;
  const authSummary =
    authType === "header" ? `Header: ${headerName}` : authType === "query" ? `Query: ?${queryParam}=...` : "Bearer token";

  return {
    name,
    label,
    host,
    authType,
    headerName,
    queryParam,
    allowedMethods,
    description,
    summary: `Detected ${host} (${authSummary}, ${allowedMethods.join("/")})`,
  };
}

type Banner = { tone: "success" | "error"; text: string };
type Decision = "allow_once" | "allow_15m" | "deny";
type VaultScreenProps = Pick<PluginScreenProps, "theme" | "layout">;

export function VaultScreen({ theme, layout }: VaultScreenProps) {
  const state = useVaultState();
  const saveService = useRpc(saveServiceRpc);
  const deleteService = useRpc(deleteServiceRpc);
  const decideRequest = useRpc(decideRequestRpc);
  const revokeGrant = useRpc(revokeGrantRpc);
  const now = useNow(1000);

  const [selectedPresetId, setSelectedPresetId] = useState<string | null>(null);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [curlInput, setCurlInput] = useState("");
  const [curlNotice, setCurlNotice] = useState<string | null>(null);
  const [form, setForm] = useState<ServiceForm>(EMPTY_FORM);
  const [editingName, setEditingName] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [actionBanner, setActionBanner] = useState<Banner | null>(null);
  const [formBanner, setFormBanner] = useState<Banner | null>(null);

  const services = state?.services ?? [];
  const pending = state?.pending ?? [];
  const grants = state?.grants ?? [];
  const recent = state?.recent ?? [];
  const editingService: ServiceSummary | undefined =
    editingName === null ? undefined : services.find((service) => service.name === editingName);

  const isPresetMode = selectedPresetId !== null && selectedPresetId !== "custom" && editingName === null;

  const styles = useMemo(
    () => ({
      scroll: { flex: 1, backgroundColor: theme.colors.surface0 },
      content: {
        padding: layout.compact ? 16 : 24,
        gap: 16,
        paddingBottom: 40,
      },
      header: { gap: 4 },
      title: { color: theme.colors.foreground, fontSize: 20, fontWeight: "700" as const },
      subtitle: { color: theme.colors.foregroundMuted, fontSize: 13, lineHeight: 19 },
      section: {
        backgroundColor: theme.colors.surface1,
        borderColor: theme.colors.border,
        borderWidth: 1,
        borderRadius: 12,
        padding: layout.compact ? 12 : 16,
        gap: 10,
      },
      sectionTitle: { color: theme.colors.foreground, fontSize: 15, fontWeight: "700" as const },
      sectionHint: { color: theme.colors.foregroundMuted, fontSize: 12, fontWeight: "600" as const },
      empty: { color: theme.colors.foregroundMuted, fontSize: 13 },
      card: {
        backgroundColor: theme.colors.surface2,
        borderColor: theme.colors.border,
        borderWidth: 1,
        borderRadius: 10,
        padding: 12,
        gap: 8,
      },
      cardHeader: {
        flexDirection: "row" as const,
        alignItems: "center" as const,
        justifyContent: "space-between" as const,
        gap: 8,
        flexWrap: "wrap" as const,
      },
      itemTitle: { color: theme.colors.foreground, fontSize: 14, fontWeight: "700" as const },
      itemLine: { color: theme.colors.foreground, fontSize: 13 },
      itemMeta: { color: theme.colors.foregroundMuted, fontSize: 12, lineHeight: 17 },
      slug: { color: theme.colors.foregroundMuted, fontSize: 12 },
      timer: { color: theme.colors.statusWarning, fontSize: 12, fontWeight: "600" as const },
      reason: { color: theme.colors.foregroundMuted, fontSize: 13, lineHeight: 18 },
      buttonRow: {
        flexDirection: layout.compact ? ("column" as const) : ("row" as const),
        gap: 8,
        marginTop: 2,
      },
      buttonBase: {
        paddingVertical: 10,
        paddingHorizontal: 12,
        borderRadius: 8,
        alignItems: "center" as const,
        justifyContent: "center" as const,
        flex: layout.compact ? undefined : 1,
      },
      allowOnceButton: { backgroundColor: theme.colors.accent },
      allowOnceText: { color: theme.colors.accentForeground, fontSize: 13, fontWeight: "700" as const },
      secondaryButton: {
        backgroundColor: theme.colors.surface1,
        borderColor: theme.colors.border,
        borderWidth: 1,
      },
      secondaryText: { color: theme.colors.foreground, fontSize: 13, fontWeight: "600" as const },
      dangerButton: {
        backgroundColor: theme.colors.surface1,
        borderColor: theme.colors.statusDanger,
        borderWidth: 1,
      },
      dangerText: { color: theme.colors.statusDanger, fontSize: 13, fontWeight: "600" as const },
      inlineButtons: {
        flexDirection: "row" as const,
        gap: 8,
        flexWrap: "wrap" as const,
        marginTop: 2,
      },
      smallButton: {
        paddingVertical: 7,
        paddingHorizontal: 10,
        borderRadius: 8,
        backgroundColor: theme.colors.surface1,
        borderColor: theme.colors.border,
        borderWidth: 1,
      },
      smallButtonText: { color: theme.colors.foreground, fontSize: 12, fontWeight: "600" as const },
      smallDangerButton: {
        paddingVertical: 7,
        paddingHorizontal: 10,
        borderRadius: 8,
        backgroundColor: theme.colors.surface1,
        borderColor: theme.colors.statusDanger,
        borderWidth: 1,
      },
      smallDangerText: { color: theme.colors.statusDanger, fontSize: 12, fontWeight: "600" as const },
      presetRow: {
        flexDirection: "row" as const,
        flexWrap: "wrap" as const,
        gap: 8,
      },
      presetChip: {
        paddingVertical: 8,
        paddingHorizontal: 12,
        borderRadius: 999,
        borderWidth: 1,
        borderColor: theme.colors.border,
        backgroundColor: theme.colors.surface2,
      },
      presetChipActive: {
        backgroundColor: theme.colors.accent,
        borderColor: theme.colors.accent,
      },
      presetChipText: { color: theme.colors.foreground, fontSize: 13, fontWeight: "600" as const },
      presetChipTextActive: { color: theme.colors.accentForeground },
      presetSummary: {
        backgroundColor: theme.colors.surface2,
        borderColor: theme.colors.border,
        borderWidth: 1,
        borderRadius: 8,
        padding: 10,
        gap: 2,
      },
      advancedToggle: {
        alignSelf: "flex-start" as const,
        paddingVertical: 4,
      },
      advancedToggleText: { color: theme.colors.foregroundMuted, fontSize: 12, fontWeight: "600" as const },
      field: { gap: 5 },
      label: { color: theme.colors.foregroundMuted, fontSize: 12, fontWeight: "600" as const },
      input: {
        backgroundColor: theme.colors.surface2,
        borderColor: theme.colors.border,
        borderWidth: 1,
        borderRadius: 8,
        paddingHorizontal: 10,
        paddingVertical: 9,
        fontSize: 14,
        color: theme.colors.foreground,
      },
      inputDisabled: { opacity: 0.6 },
      hint: { color: theme.colors.foregroundMuted, fontSize: 12, lineHeight: 17 },
      chipRow: { flexDirection: "row" as const, flexWrap: "wrap" as const, gap: 6 },
      chip: {
        paddingVertical: 7,
        paddingHorizontal: 12,
        borderRadius: 999,
        borderWidth: 1,
        borderColor: theme.colors.border,
        backgroundColor: theme.colors.surface2,
      },
      chipActive: {
        backgroundColor: theme.colors.accent,
        borderColor: theme.colors.accent,
      },
      chipText: { color: theme.colors.foreground, fontSize: 12, fontWeight: "600" as const },
      chipTextActive: { color: theme.colors.accentForeground },
      banner: {
        borderWidth: 1,
        borderRadius: 8,
        paddingVertical: 9,
        paddingHorizontal: 12,
        backgroundColor: theme.colors.surface2,
      },
      bannerText: { fontSize: 13, fontWeight: "600" as const, lineHeight: 18 },
      formActions: {
        flexDirection: layout.compact ? ("column" as const) : ("row" as const),
        gap: 8,
        marginTop: 2,
      },
      primaryButton: {
        backgroundColor: theme.colors.accent,
        paddingVertical: 11,
        paddingHorizontal: 16,
        borderRadius: 8,
        alignItems: "center" as const,
        justifyContent: "center" as const,
        flex: layout.compact ? undefined : 1,
      },
      primaryButtonText: { color: theme.colors.accentForeground, fontSize: 14, fontWeight: "700" as const },
      activityRow: {
        flexDirection: "row" as const,
        alignItems: "center" as const,
        justifyContent: "space-between" as const,
        gap: 10,
        paddingVertical: 6,
        borderBottomWidth: 1,
        borderBottomColor: theme.colors.border,
      },
      activityMain: { flex: 1, gap: 2 },
      badge: {
        borderWidth: 1,
        borderRadius: 999,
        paddingVertical: 3,
        paddingHorizontal: 8,
      },
      badgeText: { fontSize: 11, fontWeight: "700" as const },
    }),
    [theme, layout.compact],
  );

  const toneColor = (tone: Banner["tone"]) =>
    tone === "success" ? theme.colors.statusSuccess : theme.colors.statusDanger;

  function updateForm<K extends keyof ServiceForm>(key: K, value: ServiceForm[K]) {
    setForm((previous) => ({ ...previous, [key]: value }));
  }

  function selectPreset(preset: ServicePreset) {
    setEditingName(null);
    setSelectedPresetId(preset.id);
    setShowAdvanced(false);
    setFormBanner(null);
    setForm({
      name: preset.id,
      label: preset.title,
      host: preset.host,
      authType: preset.authType,
      headerName: preset.headerName ?? "",
      queryParam: preset.queryParam ?? "",
      apiKey: "",
      allowedMethods: [...preset.allowedMethods],
      description: preset.description,
    });
  }

  function selectCustom() {
    setEditingName(null);
    setSelectedPresetId("custom");
    setShowAdvanced(false);
    setCurlInput("");
    setCurlNotice(null);
    setFormBanner(null);
    setForm(EMPTY_FORM);
  }

  function handleCurlChange(text: string) {
    setCurlInput(text);
    const parsed = parseCurlExample(text);
    if (!parsed) {
      setCurlNotice(text.trim() ? "Paste a full curl command or https:// URL to auto-fill." : null);
      return;
    }
    setForm((previous) => ({
      ...previous,
      name: parsed.name ?? previous.name,
      label: parsed.label ?? previous.label,
      host: parsed.host ?? previous.host,
      authType: parsed.authType ?? previous.authType,
      headerName: parsed.headerName ?? "",
      queryParam: parsed.queryParam ?? "",
      allowedMethods: parsed.allowedMethods ?? previous.allowedMethods,
      description: parsed.description ?? previous.description,
    }));
    setCurlNotice(parsed.summary ?? "Auto-filled from curl example.");
  }

  function toggleMethod(method: HttpMethod) {
    setForm((previous) => ({
      ...previous,
      allowedMethods: previous.allowedMethods.includes(method)
        ? previous.allowedMethods.filter((item) => item !== method)
        : [...previous.allowedMethods, method],
    }));
  }

  function startEdit(service: ServiceSummary) {
    setForm({
      name: service.name,
      label: service.label,
      host: service.host,
      authType: service.authType,
      headerName: service.headerName,
      queryParam: service.queryParam,
      apiKey: "",
      allowedMethods: [...service.allowedMethods],
      description: service.description,
    });
    setSelectedPresetId("custom");
    setShowAdvanced(false);
    setEditingName(service.name);
    setConfirmDelete(null);
    setFormBanner(null);
    setActionBanner(null);
  }

  function resetForm() {
    setForm(EMPTY_FORM);
    setSelectedPresetId(null);
    setEditingName(null);
    setShowAdvanced(false);
    setCurlInput("");
    setCurlNotice(null);
    setFormBanner(null);
  }

  async function handleSave() {
    if (busyKey) return;
    setFormBanner(null);

    const label = form.label.trim();
    const slug = editingName ?? (form.name.trim().toLowerCase() || slugify(label));
    if (!label || !slug) {
      setFormBanner({ tone: "error", text: "Pick a service or enter a name first." });
      return;
    }
    if (!form.host.trim()) {
      setFormBanner({ tone: "error", text: "Enter the API host (for example, api.search.brave.com)." });
      return;
    }
    if (form.authType === "header" && !form.headerName.trim()) {
      setFormBanner({ tone: "error", text: "Open Advanced settings and enter the header name." });
      return;
    }
    if (form.authType === "query" && !form.queryParam.trim()) {
      setFormBanner({ tone: "error", text: "Open Advanced settings and enter the query parameter name." });
      return;
    }
    if (form.allowedMethods.length === 0) {
      setFormBanner({ tone: "error", text: "Select at least one allowed HTTP method." });
      return;
    }
    if (!editingName && !form.apiKey.trim()) {
      setFormBanner({ tone: "error", text: "Paste your API key." });
      return;
    }

    setBusyKey("save");
    try {
      const result = await saveService({
        name: slug,
        label,
        host: form.host.trim(),
        authType: form.authType,
        headerName: form.authType === "header" ? form.headerName.trim() : "",
        queryParam: form.authType === "query" ? form.queryParam.trim() : "",
        apiKey: form.apiKey.trim(),
        allowedMethods: form.allowedMethods,
        description: form.description.trim(),
      });
      if (result.ok) {
        setFormBanner({
          tone: "success",
          text: editingName ? `Updated ${label}.` : `Saved ${label} — agents can now ask to use it!`,
        });
        setForm(EMPTY_FORM);
        setSelectedPresetId(null);
        setEditingName(null);
        setShowAdvanced(false);
      } else {
        setFormBanner({ tone: "error", text: result.message ?? "Could not save the service." });
      }
    } catch (error) {
      setFormBanner({
        tone: "error",
        text: error instanceof Error ? error.message : "Could not save the service.",
      });
    } finally {
      setBusyKey(null);
    }
  }

  async function handleDelete(serviceName: string) {
    if (busyKey) return;
    if (confirmDelete !== serviceName) {
      setConfirmDelete(serviceName);
      return;
    }
    setBusyKey(`delete:${serviceName}`);
    setActionBanner(null);
    try {
      const result = await deleteService({ name: serviceName });
      if (result.ok) {
        setActionBanner({ tone: "success", text: `Deleted ${serviceName}.` });
        if (editingName === serviceName) resetForm();
      } else {
        setActionBanner({ tone: "error", text: `Could not delete ${serviceName}.` });
      }
    } catch (error) {
      setActionBanner({
        tone: "error",
        text: error instanceof Error ? error.message : `Could not delete ${serviceName}.`,
      });
    } finally {
      setConfirmDelete(null);
      setBusyKey(null);
    }
  }

  async function handleDecision(requestId: string, decision: Decision) {
    if (busyKey) return;
    setBusyKey(`decide:${requestId}`);
    setActionBanner(null);
    try {
      const result = await decideRequest({ requestId, decision });
      if (!result.ok) {
        setActionBanner({
          tone: "error",
          text: result.message ?? "That approval request already expired or completed.",
        });
      }
    } catch (error) {
      setActionBanner({
        tone: "error",
        text: error instanceof Error ? error.message : "Could not record the decision.",
      });
    } finally {
      setBusyKey(null);
    }
  }

  async function handleRevoke(grantId: string) {
    if (busyKey) return;
    setBusyKey(`revoke:${grantId}`);
    setActionBanner(null);
    try {
      const result = await revokeGrant({ grantId });
      if (!result.ok) {
        setActionBanner({ tone: "error", text: "That grant was already removed." });
      }
    } catch (error) {
      setActionBanner({
        tone: "error",
        text: error instanceof Error ? error.message : "Could not revoke the grant.",
      });
    } finally {
      setBusyKey(null);
    }
  }

  return (
    <ScrollView style={styles.scroll} contentContainerStyle={styles.content}>
      <View style={styles.header}>
        <Text style={styles.title}>Local API Vault</Text>
        <Text style={styles.subtitle}>
          Pick a service, paste your key, and save. Agents never see your keys and always ask for 1-click approval first.
        </Text>
        {state === null ? <Text style={styles.subtitle}>Loading vault…</Text> : null}
      </View>

      {actionBanner ? (
        <View style={[styles.banner, { borderColor: toneColor(actionBanner.tone) }]}>
          <Text style={[styles.bannerText, { color: toneColor(actionBanner.tone) }]}>{actionBanner.text}</Text>
        </View>
      ) : null}

      {pending.length > 0 ? (
        <View style={styles.section}>
          <Text style={styles.sectionTitle}>Pending approvals</Text>
          {pending.map((request) => {
            const remainingSeconds = Math.max(0, Math.ceil((request.expiresAt - now) / 1000));
            const busy = busyKey !== null;
            return (
              <View key={request.id} style={styles.card}>
                <View style={styles.cardHeader}>
                  <Text style={styles.itemTitle}>{request.serviceLabel}</Text>
                  <Text style={styles.timer}>{remainingSeconds}s remaining</Text>
                </View>
                <Text style={styles.itemLine} numberOfLines={2}>
                  {request.method} {request.url}
                </Text>
                <Text style={styles.reason}>{request.reason}</Text>
                <View style={styles.buttonRow}>
                  <Pressable
                    accessibilityRole="button"
                    disabled={busy}
                    style={[styles.buttonBase, styles.allowOnceButton]}
                    onPress={() => void handleDecision(request.id, "allow_once")}
                  >
                    <Text style={styles.allowOnceText}>Allow once</Text>
                  </Pressable>
                  <Pressable
                    accessibilityRole="button"
                    disabled={busy}
                    style={[styles.buttonBase, styles.secondaryButton]}
                    onPress={() => void handleDecision(request.id, "allow_15m")}
                  >
                    <Text style={styles.secondaryText}>Allow 15m</Text>
                  </Pressable>
                  <Pressable
                    accessibilityRole="button"
                    disabled={busy}
                    style={[styles.buttonBase, styles.dangerButton]}
                    onPress={() => void handleDecision(request.id, "deny")}
                  >
                    <Text style={styles.dangerText}>Deny</Text>
                  </Pressable>
                </View>
              </View>
            );
          })}
        </View>
      ) : null}

      {grants.length > 0 ? (
        <View style={styles.section}>
          <Text style={styles.sectionTitle}>Active grants</Text>
          {grants.map((grant) => {
            const minutes = Math.max(0, Math.ceil((grant.expiresAt - now) / 60000));
            return (
              <View key={grant.id} style={[styles.card, styles.cardHeader]}>
                <View style={styles.activityMain}>
                  <Text style={styles.itemTitle}>{grant.serviceLabel}</Text>
                  <Text style={styles.itemMeta}>{minutes} min remaining</Text>
                </View>
                <Pressable
                  accessibilityRole="button"
                  disabled={busyKey !== null}
                  style={styles.smallButton}
                  onPress={() => void handleRevoke(grant.id)}
                >
                  <Text style={styles.smallButtonText}>Revoke</Text>
                </Pressable>
              </View>
            );
          })}
        </View>
      ) : null}

      <View style={styles.section}>
        <Text style={styles.sectionTitle}>
          {editingName ? `Edit ${editingService?.label ?? editingName}` : "Add an API key"}
        </Text>
        {editingName === null ? (
          <>
            <Text style={styles.sectionHint}>1. Pick a service</Text>
            <View style={styles.presetRow}>
              {SERVICE_PRESETS.map((preset) => {
                const active = selectedPresetId === preset.id;
                return (
                  <Pressable
                    key={preset.id}
                    accessibilityRole="button"
                    style={[styles.presetChip, active ? styles.presetChipActive : null]}
                    onPress={() => selectPreset(preset)}
                  >
                    <Text style={[styles.presetChipText, active ? styles.presetChipTextActive : null]}>
                      {preset.title}
                    </Text>
                  </Pressable>
                );
              })}
              <Pressable
                accessibilityRole="button"
                style={[styles.presetChip, selectedPresetId === "custom" ? styles.presetChipActive : null]}
                onPress={selectCustom}
              >
                <Text
                  style={[
                    styles.presetChipText,
                    selectedPresetId === "custom" ? styles.presetChipTextActive : null,
                  ]}
                >
                  + Custom API
                </Text>
              </Pressable>
            </View>
          </>
        ) : null}

        {selectedPresetId !== null || editingName !== null ? (
          <>
            {isPresetMode ? (
              <View style={styles.presetSummary}>
                <Text style={styles.itemTitle}>{form.label}</Text>
                <Text style={styles.itemMeta}>
                  https://{form.host} •{" "}
                  {form.authType === "header"
                    ? `Header: ${form.headerName}`
                    : form.authType === "query"
                      ? `Query: ?${form.queryParam}=...`
                      : "Bearer token"}
                </Text>
              </View>
            ) : (
              <>
                {editingName === null ? (
                  <View style={styles.field}>
                    <Text style={styles.label}>Auto-fill from docs (optional — paste a curl example or URL)</Text>
                    <TextInput
                      style={[styles.input, { minHeight: 62, textAlignVertical: "top" as const }]}
                      value={curlInput}
                      onChangeText={handleCurlChange}
                      placeholder={'curl -H "x-api-key: YOUR_KEY" https://api.example.com/v1/search'}
                      placeholderTextColor={theme.colors.foregroundMuted}
                      multiline
                      autoCapitalize="none"
                      autoCorrect={false}
                    />
                    {curlNotice ? <Text style={styles.hint}>{curlNotice}</Text> : null}
                  </View>
                ) : null}

                <View style={styles.field}>
                  <Text style={styles.label}>Name</Text>
                  <TextInput
                    style={styles.input}
                    value={form.label}
                    onChangeText={(value) => {
                      updateForm("label", value);
                      if (editingName === null) updateForm("name", slugify(value));
                    }}
                    placeholder="My API"
                    placeholderTextColor={theme.colors.foregroundMuted}
                  />
                </View>

                <View style={styles.field}>
                  <Text style={styles.label}>API Host</Text>
                  <TextInput
                    style={styles.input}
                    value={form.host}
                    onChangeText={(value) => updateForm("host", value)}
                    placeholder="api.example.com"
                    placeholderTextColor={theme.colors.foregroundMuted}
                    autoCapitalize="none"
                    autoCorrect={false}
                  />
                </View>
              </>
            )}

            <View style={styles.field}>
              <Text style={styles.label}>
                {isPresetMode ? `2. Paste your ${form.label} API key` : "API key"}
              </Text>
              <TextInput
                style={styles.input}
                value={form.apiKey}
                onChangeText={(value) => updateForm("apiKey", value)}
                placeholder={
                  editingService?.keyHint
                    ? `Leave blank to keep existing key (${editingService.keyHint})`
                    : "Paste API key here"
                }
                placeholderTextColor={theme.colors.foregroundMuted}
                secureTextEntry
                autoCapitalize="none"
                autoCorrect={false}
              />
            </View>

            <Pressable
              accessibilityRole="button"
              style={styles.advancedToggle}
              onPress={() => setShowAdvanced((v) => !v)}
            >
              <Text style={styles.advancedToggleText}>
                {showAdvanced ? "Hide advanced settings ▾" : "Advanced settings (auth header, methods, slug) ▸"}
              </Text>
            </Pressable>

            {showAdvanced ? (
              <View style={styles.card}>
                <View style={styles.field}>
                  <Text style={styles.label}>Service slug</Text>
                  <TextInput
                    style={[styles.input, editingName !== null ? styles.inputDisabled : null]}
                    value={form.name}
                    onChangeText={(value) => updateForm("name", value)}
                    placeholder="virustotal"
                    placeholderTextColor={theme.colors.foregroundMuted}
                    autoCapitalize="none"
                    autoCorrect={false}
                    editable={editingName === null}
                  />
                </View>

                {isPresetMode ? (
                  <View style={styles.field}>
                    <Text style={styles.label}>API Host</Text>
                    <TextInput
                      style={styles.input}
                      value={form.host}
                      onChangeText={(value) => updateForm("host", value)}
                      autoCapitalize="none"
                      autoCorrect={false}
                    />
                  </View>
                ) : null}

                <View style={styles.field}>
                  <Text style={styles.label}>Auth type</Text>
                  <View style={styles.chipRow}>
                    {AUTH_TYPES.map((option) => {
                      const active = form.authType === option.value;
                      return (
                        <Pressable
                          key={option.value}
                          accessibilityRole="button"
                          style={[styles.chip, active ? styles.chipActive : null]}
                          onPress={() => updateForm("authType", option.value)}
                        >
                          <Text style={[styles.chipText, active ? styles.chipTextActive : null]}>
                            {option.label}
                          </Text>
                        </Pressable>
                      );
                    })}
                  </View>
                </View>

                {form.authType === "header" ? (
                  <View style={styles.field}>
                    <Text style={styles.label}>Header name</Text>
                    <TextInput
                      style={styles.input}
                      value={form.headerName}
                      onChangeText={(value) => updateForm("headerName", value)}
                      placeholder="x-api-key"
                      placeholderTextColor={theme.colors.foregroundMuted}
                      autoCapitalize="none"
                      autoCorrect={false}
                    />
                  </View>
                ) : null}

                {form.authType === "query" ? (
                  <View style={styles.field}>
                    <Text style={styles.label}>Query parameter name</Text>
                    <TextInput
                      style={styles.input}
                      value={form.queryParam}
                      onChangeText={(value) => updateForm("queryParam", value)}
                      placeholder="apikey"
                      placeholderTextColor={theme.colors.foregroundMuted}
                      autoCapitalize="none"
                      autoCorrect={false}
                    />
                  </View>
                ) : null}

                <View style={styles.field}>
                  <Text style={styles.label}>Allowed methods</Text>
                  <View style={styles.chipRow}>
                    {METHODS.map((method) => {
                      const active = form.allowedMethods.includes(method);
                      return (
                        <Pressable
                          key={method}
                          accessibilityRole="button"
                          style={[styles.chip, active ? styles.chipActive : null]}
                          onPress={() => toggleMethod(method)}
                        >
                          <Text style={[styles.chipText, active ? styles.chipTextActive : null]}>
                            {method}
                          </Text>
                        </Pressable>
                      );
                    })}
                  </View>
                </View>

                <View style={styles.field}>
                  <Text style={styles.label}>Description (hint for agents)</Text>
                  <TextInput
                    style={styles.input}
                    value={form.description}
                    onChangeText={(value) => updateForm("description", value)}
                    placeholder="Optional endpoint hint for models"
                    placeholderTextColor={theme.colors.foregroundMuted}
                  />
                </View>
              </View>
            ) : null}

            <View style={styles.formActions}>
              <Pressable
                accessibilityRole="button"
                disabled={busyKey !== null}
                style={[styles.primaryButton, busyKey !== null ? { opacity: 0.6 } : null]}
                onPress={() => void handleSave()}
              >
                <Text style={styles.primaryButtonText}>
                  {editingName ? `Update ${form.label || editingName}` : `Save ${form.label || "Key"}`}
                </Text>
              </Pressable>
              <Pressable
                accessibilityRole="button"
                style={[styles.secondaryButton, styles.buttonBase]}
                onPress={resetForm}
              >
                <Text style={styles.secondaryText}>Cancel</Text>
              </Pressable>
            </View>
          </>
        ) : null}

        {formBanner ? (
          <View style={[styles.banner, { borderColor: toneColor(formBanner.tone) }]}>
            <Text style={[styles.bannerText, { color: toneColor(formBanner.tone) }]}>{formBanner.text}</Text>
          </View>
        ) : null}
      </View>

      <View style={styles.section}>
        <Text style={styles.sectionTitle}>Saved API keys</Text>
        {services.length === 0 ? (
          <Text style={styles.empty}>No keys saved yet. Tap a service above to add one in 5 seconds.</Text>
        ) : (
          services.map((service) => {
            const isEditing = editingName === service.name;
            const confirming = confirmDelete === service.name;
            return (
              <View
                key={service.name}
                style={[styles.card, isEditing ? { borderColor: theme.colors.accent } : null]}
              >
                <View style={styles.cardHeader}>
                  <Text style={styles.itemTitle}>{service.label}</Text>
                  <Text style={styles.slug}>{service.keyHint || "—"}</Text>
                </View>
                <Text style={styles.itemMeta}>
                  {service.host} • {service.allowedMethods.join(", ")}
                </Text>
                <View style={styles.inlineButtons}>
                  <Pressable
                    accessibilityRole="button"
                    style={styles.smallButton}
                    onPress={() => startEdit(service)}
                  >
                    <Text style={styles.smallButtonText}>{isEditing ? "Editing" : "Edit"}</Text>
                  </Pressable>
                  <Pressable
                    accessibilityRole="button"
                    disabled={busyKey !== null}
                    style={styles.smallDangerButton}
                    onPress={() => void handleDelete(service.name)}
                  >
                    <Text style={styles.smallDangerText}>{confirming ? "Confirm delete" : "Delete"}</Text>
                  </Pressable>
                  {confirming ? (
                    <Pressable
                      accessibilityRole="button"
                      style={styles.smallButton}
                      onPress={() => setConfirmDelete(null)}
                    >
                      <Text style={styles.smallButtonText}>Cancel</Text>
                    </Pressable>
                  ) : null}
                </View>
              </View>
            );
          })
        )}
      </View>

      {recent.length > 0 ? (
        <View style={styles.section}>
          <Text style={styles.sectionTitle}>Recent activity</Text>
          {recent.map((call) => {
            const tone =
              call.status === "allowed"
                ? theme.colors.statusSuccess
                : call.status === "timeout"
                  ? theme.colors.statusWarning
                  : theme.colors.statusDanger;
            return (
              <View key={call.id} style={styles.activityRow}>
                <View style={styles.activityMain}>
                  <Text style={styles.itemLine} numberOfLines={1}>
                    {call.method} {call.path}
                  </Text>
                  <Text style={styles.itemMeta}>
                    {call.serviceName} • {new Date(call.at).toLocaleTimeString()}
                  </Text>
                </View>
                <View style={[styles.badge, { borderColor: tone }]}>
                  <Text style={[styles.badgeText, { color: tone }]}>
                    {call.status}
                    {call.httpStatus !== null ? ` ${call.httpStatus}` : ""}
                  </Text>
                </View>
              </View>
            );
          })}
        </View>
      ) : null}
    </ScrollView>
  );
}
