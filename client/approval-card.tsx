import type { PluginChatFooterItemProps } from "@getpaseo/plugin/client";
import { useRpc } from "@getpaseo/plugin/client";
import { useMemo, useState } from "react";
import { Pressable, Text, View } from "react-native";
import { decideRequestRpc, type PendingRequest } from "../shared/contracts";
import { useNow, useVaultState } from "./vault-hooks";

type Decision = "allow_once" | "allow_15m" | "deny";

export function ApprovalFooterCard({ theme, layout, agentId, workspaceId }: PluginChatFooterItemProps) {
  const state = useVaultState();
  const decide = useRpc(decideRequestRpc);
  const now = useNow(1000);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const pending = useMemo<PendingRequest[]>(() => {
    const all = state?.pending ?? [];
    if (all.length === 0) return [];
    const forAgent = all.filter((request) => request.agentId === agentId);
    if (forAgent.length > 0) return forAgent;
    if (!workspaceId) return [];
    return all.filter((request) => request.workspaceId === workspaceId);
  }, [state, agentId, workspaceId]);

  const styles = useMemo(
    () => ({
      card: {
        backgroundColor: theme.colors.surface1,
        borderColor: theme.colors.border,
        borderWidth: 1,
        borderRadius: 12,
        padding: layout.compact ? 12 : 16,
        gap: 8,
        marginBottom: 8,
      },
      header: {
        flexDirection: "row" as const,
        alignItems: "center" as const,
        justifyContent: "space-between" as const,
        gap: 8,
      },
      serviceLabel: { color: theme.colors.foreground, fontSize: 14, fontWeight: "700" as const },
      timer: { color: theme.colors.statusWarning, fontSize: 12, fontWeight: "600" as const },
      endpoint: { color: theme.colors.foreground, fontSize: 13, fontWeight: "600" as const },
      reason: { color: theme.colors.foregroundMuted, fontSize: 13, lineHeight: 18 },
      buttons: {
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
        backgroundColor: theme.colors.surface2,
        borderColor: theme.colors.border,
        borderWidth: 1,
      },
      secondaryText: { color: theme.colors.foreground, fontSize: 13, fontWeight: "600" as const },
      denyButton: {
        backgroundColor: theme.colors.surface2,
        borderColor: theme.colors.statusDanger,
        borderWidth: 1,
      },
      denyText: { color: theme.colors.statusDanger, fontSize: 13, fontWeight: "600" as const },
      errorText: { color: theme.colors.statusDanger, fontSize: 12 },
    }),
    [theme, layout.compact],
  );

  if (pending.length === 0) return null;

  const onDecide = async (requestId: string, decision: Decision) => {
    if (busyId) return;
    setBusyId(requestId);
    setError(null);
    try {
      const result = await decide({ requestId, decision });
      if (!result?.ok && result?.message) setError(result.message);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not record the decision.");
    } finally {
      setBusyId(null);
    }
  };

  return (
    <View>
      {pending.map((request) => {
        const remainingSeconds = Math.max(0, Math.ceil((request.expiresAt - now) / 1000));
        const busy = busyId === request.id;
        return (
          <View key={request.id} style={[styles.card, busy ? { opacity: 0.6 } : null]}>
            <View style={styles.header}>
              <Text style={styles.serviceLabel}>{request.serviceLabel}</Text>
              <Text style={styles.timer}>{remainingSeconds}s remaining</Text>
            </View>
            <Text style={styles.endpoint} numberOfLines={2}>
              {request.method} {request.url}
            </Text>
            <Text style={styles.reason}>{request.reason}</Text>
            <View style={styles.buttons}>
              <Pressable
                accessibilityRole="button"
                accessibilityLabel={`Allow once for ${request.serviceLabel}`}
                disabled={busy}
                style={[styles.buttonBase, styles.allowOnceButton]}
                onPress={() => void onDecide(request.id, "allow_once")}
              >
                <Text style={styles.allowOnceText}>Allow once</Text>
              </Pressable>
              <Pressable
                accessibilityRole="button"
                accessibilityLabel={`Allow 15 minutes for ${request.serviceLabel}`}
                disabled={busy}
                style={[styles.buttonBase, styles.secondaryButton]}
                onPress={() => void onDecide(request.id, "allow_15m")}
              >
                <Text style={styles.secondaryText}>Allow 15m</Text>
              </Pressable>
              <Pressable
                accessibilityRole="button"
                accessibilityLabel={`Deny ${request.serviceLabel}`}
                disabled={busy}
                style={[styles.buttonBase, styles.denyButton]}
                onPress={() => void onDecide(request.id, "deny")}
              >
                <Text style={styles.denyText}>Deny</Text>
              </Pressable>
            </View>
          </View>
        );
      })}
      {error ? <Text style={styles.errorText}>{error}</Text> : null}
    </View>
  );
}
