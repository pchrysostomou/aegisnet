/**
 * The asset inventory, the services somebody knows, and the audit trail.
 *
 * These are server-side reads like the incident routes: the token comes from the session
 * cookie, and the API decides what the caller may see. `assets.read` is a viewer permission;
 * `audit.read` is an admin one, so the audit page is drawn only for an admin and the API
 * refuses anybody else regardless. The one write here takes a service off the list again.
 */
import { requireAccessToken } from "@/lib/session";

import { apiRequest } from "./client";
import {
  assetPage,
  auditPage,
  knownService,
  knownServicePage,
  type AssetPage,
  type AuditPage,
  type KnownServicePage,
} from "./schemas";

export async function listAssets(options: {
  q?: string;
  environment?: string;
  cursor?: string;
  limit?: number;
}): Promise<AssetPage> {
  const { data } = await apiRequest("/api/v1/assets", {
    schema: assetPage,
    accessToken: await requireAccessToken(),
    query: {
      q: options.q,
      environment: options.environment,
      cursor: options.cursor,
      limit: options.limit ?? 50,
    },
  });
  return data;
}

export async function listKnownServices(cursor?: string): Promise<KnownServicePage> {
  const { data } = await apiRequest("/api/v1/known-services", {
    schema: knownServicePage,
    accessToken: await requireAccessToken(),
    query: { cursor, limit: 50 },
  });
  return data;
}

/** Have a service reported again (ADR-048). */
export async function forgetService(id: string): Promise<void> {
  await apiRequest(`/api/v1/known-services/${encodeURIComponent(id)}`, {
    schema: knownService,
    method: "DELETE",
    accessToken: await requireAccessToken(),
  });
}

export async function listAudit(options: {
  action?: string;
  result?: string;
  cursor?: string;
  limit?: number;
}): Promise<AuditPage> {
  const { data } = await apiRequest("/api/v1/audit", {
    schema: auditPage,
    accessToken: await requireAccessToken(),
    query: {
      action: options.action,
      result: options.result,
      cursor: options.cursor,
      limit: options.limit ?? 50,
    },
  });
  return data;
}
