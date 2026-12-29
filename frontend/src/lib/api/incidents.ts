/**
 * Reading cases. Server-side only; the token comes from the session cookie, never from a
 * caller, so a component cannot accidentally ask on somebody else's behalf.
 */
import { requireAccessToken } from "@/lib/session";

import { apiRequest, apiText } from "./client";
import {
  alertDetail,
  brief,
  briefList,
  incidentDetail,
  incidentPage,
  note,
  notePage,
  ruleList,
  sensorHealth,
  timelinePage,
  type BriefList,
  type IncidentDetail,
  type IncidentPage,
  type IncidentStatus,
  type Note,
  type NotePage,
  type Rule,
  type SensorHealth,
  type TimelinePage,
} from "./schemas";

export const PAGE_SIZE = 25;

/** Asking for a brief can legitimately take minutes: the API allows a 45-second call and two
 * retries, each after a pause of a few seconds, so the default 10-second budget would abort a
 * request the API then completes — the analyst would be told it failed while a brief was quietly
 * stored, and would press the button again. The wait belongs to whichever is longer, and it is the
 * API's. */
export const BRIEF_TIMEOUT_MS = 150_000;

/** A large case is assembled from several queries. Longer than a list, far shorter than a brief. */
export const REPORT_TIMEOUT_MS = 60_000;

export interface IncidentFilters {
  status?: IncidentStatus;
  open?: boolean;
  severityMin?: number;
  correlationKey?: string;
  cursor?: string;
  limit?: number;
}

export async function listIncidents(filters: IncidentFilters = {}): Promise<IncidentPage> {
  const { data } = await apiRequest("/api/v1/incidents", {
    schema: incidentPage,
    accessToken: await requireAccessToken(),
    query: {
      status: filters.status,
      // The API reads `open` as a flag; sending it as false would still narrow nothing, but
      // an absent parameter is the honest way to say "no opinion".
      open: filters.open ? "true" : undefined,
      severity_min: filters.severityMin,
      correlation_key: filters.correlationKey,
      cursor: filters.cursor,
      limit: filters.limit ?? PAGE_SIZE,
    },
  });
  return data;
}

export async function getIncident(id: string): Promise<IncidentDetail> {
  const { data } = await apiRequest(`/api/v1/incidents/${encodeURIComponent(id)}`, {
    schema: incidentDetail,
    accessToken: await requireAccessToken(),
  });
  return data;
}

export async function listNotes(id: string, limit = 50): Promise<NotePage> {
  const { data } = await apiRequest(`/api/v1/incidents/${encodeURIComponent(id)}/notes`, {
    schema: notePage,
    accessToken: await requireAccessToken(),
    query: { limit },
  });
  return data;
}

export async function listTimeline(
  id: string,
  cursor?: string,
  limit = 200,
): Promise<TimelinePage> {
  const { data } = await apiRequest(`/api/v1/incidents/${encodeURIComponent(id)}/timeline`, {
    schema: timelinePage,
    accessToken: await requireAccessToken(),
    query: { limit, cursor },
  });
  return data;
}

/** Move a case. A refusal is a `409` and comes back as an `ApiError` the caller shows to the
 * analyst; it is a normal answer, not a fault (ADR-024). */
export async function changeStatus(
  id: string,
  move: { from: IncidentStatus; to: IncidentStatus },
  closing: { reason?: string; rememberServices?: boolean; revision?: number } = {},
): Promise<IncidentDetail> {
  const { data } = await apiRequest(`/api/v1/incidents/${encodeURIComponent(id)}/status`, {
    schema: incidentDetail,
    method: "POST",
    accessToken: await requireAccessToken(),
    body: {
      status: move.to,
      // Whoever was faster is not overruled by a page that did not show it yet.
      from_status: move.from,
      ...(closing.reason ? { closure_reason: closing.reason } : {}),
      ...(closing.rememberServices ? { remember_services: true } : {}),
      ...(closing.revision === undefined ? {} : { revision: closing.revision }),
    },
  });
  return data;
}

export async function addNote(id: string, body: string): Promise<Note> {
  const { data } = await apiRequest(`/api/v1/incidents/${encodeURIComponent(id)}/notes`, {
    schema: note,
    method: "POST",
    accessToken: await requireAccessToken(),
    body: { body },
  });
  return data;
}

/** Every brief written about a case, newest version first. A viewer may read these: a brief is
 * a narrative about alerts they can already see (ADR-031). */
export async function listBriefs(id: string): Promise<BriefList> {
  const { data } = await apiRequest(`/api/v1/incidents/${encodeURIComponent(id)}/briefs`, {
    schema: briefList,
    accessToken: await requireAccessToken(),
  });
  return data;
}

/** Ask for a brief. Answers `201` even when the answer could not be produced — a failure is a
 * stored brief with a reason, not an error (ADR-031) — so the caller re-reads and shows it. */
export async function generateBrief(id: string): Promise<void> {
  await apiRequest(`/api/v1/incidents/${encodeURIComponent(id)}/briefs`, {
    schema: brief,
    method: "POST",
    accessToken: await requireAccessToken(),
    timeoutMs: BRIEF_TIMEOUT_MS,
  });
}

/** The case as Markdown, straight through. Not `apiRequest`: that one parses JSON against a
 * schema, and this body is a document. */
export async function exportReport(id: string): Promise<string> {
  return apiText(
    `/api/v1/incidents/${encodeURIComponent(id)}/report.md`,
    await requireAccessToken(),
    REPORT_TIMEOUT_MS,
  );
}

/** How the sensors and the rules are doing (ADR-050). Whoever reads the queue has to know. */
export async function getSensorHealth(): Promise<SensorHealth> {
  const { data } = await apiRequest("/api/v1/sensors", {
    schema: sensorHealth,
    accessToken: await requireAccessToken(),
  });
  return data;
}

/** What each rule is called and looks for, as the registry says it. */
export async function listRules(): Promise<Rule[]> {
  const { data } = await apiRequest("/api/v1/detections/rules", {
    schema: ruleList,
    accessToken: await requireAccessToken(),
  });
  return data;
}

export async function getAlert(id: string) {
  const { data } = await apiRequest(`/api/v1/alerts/${encodeURIComponent(id)}`, {
    schema: alertDetail,
    accessToken: await requireAccessToken(),
  });
  return data;
}
