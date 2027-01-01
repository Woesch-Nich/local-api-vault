import { useRpc, useSubscription } from "@getpaseo/plugin/client";
import { useEffect, useState } from "react";
import { getVaultStateRpc, watchVaultSub, type VaultState } from "../shared/contracts";

/**
 * Live vault state: fetch once over RPC so the surface renders immediately, then keep it fresh
 * from the vault.watch subscription (which also emits the current snapshot on subscribe).
 */
export function useVaultState(): VaultState | null {
  const fetchState = useRpc(getVaultStateRpc);
  const [state, setState] = useState<VaultState | null>(null);

  useEffect(() => {
    let active = true;
    fetchState({})
      .then((next) => {
        if (active) setState(next);
      })
      .catch(() => undefined);
    return () => {
      active = false;
    };
  }, [fetchState]);

  useSubscription(watchVaultSub, {}, (event) => {
    setState(event);
  });

  return state;
}

/** Re-renders once per interval so countdowns stay current. */
export function useNow(intervalMs = 1000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), intervalMs);
    return () => clearInterval(timer);
  }, [intervalMs]);
  return now;
}
