import { defineRpc, defineSubscription } from "@getpaseo/plugin";
import { z } from "zod";

export const authTypeSchema = z.enum(["header", "bearer", "query"]);
export type AuthType = z.infer<typeof authTypeSchema>;

export const httpMethodSchema = z.enum(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]);
export type HttpMethod = z.infer<typeof httpMethodSchema>;

export const serviceNameSchema = z
  .string()
  .trim()
  .toLowerCase()
  .regex(/^[a-z0-9][a-z0-9_-]{0,47}$/, "Use lowercase letters, numbers, hyphens, or underscores.");

export const serviceSummarySchema = z.object({
  name: z.string(),
  label: z.string(),
  host: z.string(),
  authType: authTypeSchema,
  headerName: z.string(),
  queryParam: z.string(),
  allowedMethods: z.array(httpMethodSchema),
  description: z.string(),
  keyHint: z.string(),
  createdAt: z.number(),
  updatedAt: z.number(),
});
export type ServiceSummary = z.infer<typeof serviceSummarySchema>;

export const pendingRequestSchema = z.object({
  id: z.string(),
  workspaceId: z.string(),
  agentId: z.string(),
  serviceName: z.string(),
  serviceLabel: z.string(),
  method: httpMethodSchema,
  url: z.string(),
  reason: z.string(),
  createdAt: z.number(),
  expiresAt: z.number(),
});
export type PendingRequest = z.infer<typeof pendingRequestSchema>;

export const activeGrantSchema = z.object({
  id: z.string(),
  workspaceId: z.string(),
  serviceName: z.string(),
  serviceLabel: z.string(),
  grantedAt: z.number(),
  expiresAt: z.number(),
});
export type ActiveGrant = z.infer<typeof activeGrantSchema>;

export const recentCallSchema = z.object({
  id: z.string(),
  serviceName: z.string(),
  method: z.string(),
  path: z.string(),
  status: z.enum(["allowed", "denied", "timeout", "error"]),
  httpStatus: z.number().nullable(),
  at: z.number(),
});
export type RecentCall = z.infer<typeof recentCallSchema>;

export const vaultStateSchema = z.object({
  services: z.array(serviceSummarySchema),
  pending: z.array(pendingRequestSchema),
  grants: z.array(activeGrantSchema),
  recent: z.array(recentCallSchema),
});
export type VaultState = z.infer<typeof vaultStateSchema>;

export const saveServiceInputSchema = z.object({
  name: serviceNameSchema,
  label: z.string().trim().min(1).max(64),
  host: z.string().trim().min(1).max(255),
  authType: authTypeSchema,
  headerName: z.string().trim().max(128).default(""),
  queryParam: z.string().trim().max(128).default(""),
  apiKey: z.string().max(4096).default(""),
  allowedMethods: z.array(httpMethodSchema).min(1).default(["GET", "POST"]),
  description: z.string().trim().max(240).default(""),
});

export const getVaultStateRpc = defineRpc({
  name: "vault.state",
  permissions: ["workspace.read"],
  input: z.object({}),
  output: vaultStateSchema,
});

// Use z.custom so malformed inputs never echo secret apiKey values in Zod errors.
export const saveServiceRpc = defineRpc({
  name: "vault.service.save",
  permissions: ["workspace.write"],
  input: z.custom<z.input<typeof saveServiceInputSchema>>(() => true),
  output: z.object({
    ok: z.boolean(),
    message: z.string().optional(),
  }),
});

export const deleteServiceRpc = defineRpc({
  name: "vault.service.delete",
  permissions: ["workspace.write"],
  input: z.object({ name: z.string().min(1).max(64) }),
  output: z.object({ ok: z.boolean() }),
});

export const decideRequestRpc = defineRpc({
  name: "vault.request.decide",
  permissions: ["workspace.write"],
  input: z.object({
    requestId: z.string().min(1).max(128),
    decision: z.enum(["allow_once", "allow_15m", "allow_60m", "deny"]),
  }),
  output: z.object({
    ok: z.boolean(),
    message: z.string().optional(),
  }),
});

export const revokeGrantRpc = defineRpc({
  name: "vault.grant.revoke",
  permissions: ["workspace.write"],
  input: z.object({ grantId: z.string().min(1).max(128) }),
  output: z.object({ ok: z.boolean() }),
});

export const watchVaultSub = defineSubscription({
  name: "vault.watch",
  permissions: ["workspace.read"],
  input: z.object({}),
  event: vaultStateSchema,
});
