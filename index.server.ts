import { defineAgentTool, type PluginServerContext } from "@getpaseo/plugin/server";
import { z } from "zod";
import {
  decideRequestRpc,
  deleteServiceRpc,
  getVaultStateRpc,
  httpMethodSchema,
  revokeGrantRpc,
  saveServiceRpc,
  watchVaultSub,
} from "./shared/contracts";
import { LocalApiVault } from "./server/vault";

export default function contribute(server: PluginServerContext) {
  const vault = new LocalApiVault(server.notifications);
  const ready = vault
    .init(server.dataDir)
    .catch((err) => console.error("[local-api-vault] init failed:", err));

  const listTool = defineAgentTool({
    name: "local_vault_list",
    description:
      "List the protected API services configured in Local API Vault (such as VirusTotal) along with their hosts and allowed HTTP methods.",
    input: z.object({}),
    async execute() {
      await ready;
      return { text: vault.listServicesForAgent() };
    },
  });

  const callTool = defineAgentTool({
    name: "local_vault_call",
    description:
      "Send an HTTPS request to a configured Local API Vault service. The plugin asks the user for 1-click approval and injects the stored API key automatically so you never handle raw keys.",
    input: z.object({
      service: z.string().min(1).max(64).describe("Service slug from Local API Vault (e.g. 'virustotal')."),
      method: httpMethodSchema.default("GET").describe("HTTP method."),
      path: z
        .string()
        .min(1)
        .max(4096)
        .describe("Relative HTTPS path starting with '/' (e.g. '/api/v3/files/<sha256>')."),
      body: z.string().max(65_536).optional().describe("Optional request body for POST/PUT/PATCH."),
      contentType: z.string().max(128).optional().describe("Optional Content-Type header (defaults to application/json)."),
      reason: z
        .string()
        .min(1)
        .max(180)
        .describe("Short explanation shown to the user on the 1-click approval card."),
    }),
    async execute(input, { agent, signal }) {
      await ready;
      const result = await vault.executeCall({
        workspaceId: agent.workspaceId ?? "global",
        agentId: agent.id,
        serviceName: input.service,
        method: input.method,
        path: input.path,
        body: input.body,
        contentType: input.contentType,
        reason: input.reason,
        signal,
      });
      return result.ok ? { text: result.text } : { text: result.text, isError: true };
    },
  });

  server.addHook("agent.open.before", async ({ request }) => {
    await ready;
    if (request.purpose !== "interactive" && !request.background) return;
    const tools = request.capabilities.tools
      ? [listTool, callTool].filter((t) => !request.capabilities.disabledTools.includes(t.name))
      : [];
    if (!tools.length) return;
    const prompt = vault.buildSystemPrompt();
    return {
      ...request,
      tools: [...request.tools, ...tools],
      ...(request.capabilities.appendSystemPrompt
        ? { appendSystemPrompt: [...(request.appendSystemPrompt ?? []), prompt] }
        : {}),
    };
  });

  server.addHook("workspace.archive.after", async ({ workspace }) => {
    vault.clearWorkspace(workspace.id);
  });

  server.handle(getVaultStateRpc, async () => {
    await ready;
    return vault.state();
  });

  server.handle(saveServiceRpc, async (input) => {
    await ready;
    return vault.saveService(input);
  });

  server.handle(deleteServiceRpc, async ({ name }) => {
    await ready;
    return vault.deleteService(name);
  });

  server.handle(decideRequestRpc, async ({ requestId, decision }) => {
    await ready;
    return vault.decideRequest(requestId, decision);
  });

  server.handle(revokeGrantRpc, async ({ grantId }) => {
    await ready;
    return vault.revokeGrant(grantId);
  });

  server.handle(watchVaultSub, async (_input, { push, signal }) => {
    await ready;
    const unsubscribe = vault.subscribe((state) => {
      if (!signal.aborted) void push(state).catch(() => undefined);
    });
    return () => {
      unsubscribe();
    };
  });

  return () => {
    vault.close();
  };
}
