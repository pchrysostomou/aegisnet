/**
 * The shapes the API promises, restated so this app can refuse anything else.
 *
 * These mirror `backend/src/aegisnet/api/schemas.py` and are documented in
 * `docs/api-milestone-1.md` … `api-milestone-5.md`. Parsing at the boundary is not ceremony:
 * every string below started life in a packet somebody else sent, and a response that has
 * drifted from the contract should fail here — loudly, in one place — rather than as an
 * undefined halfway down a component tree.
 *
 * `backend/tests/unit/test_dashboard_contract.py` holds every list of names in this file
 * against the one the API uses. A name that only one of the two knows would take a page down.
 *
 * Deliberately not exhaustive. A field this dashboard does not render is a field it does not
 * validate; `.loose()` would be the opposite trade and would let a rename pass silently.
 */
import { z } from "zod";

export const incidentStatuses = [
  "new",
  "triaging",
  "investigating",
  "contained_recommended",
  "closed_true_positive",
  "closed_false_positive",
  "closed_benign",
] as const;
export const incidentStatus = z.enum(incidentStatuses);
export type IncidentStatus = z.infer<typeof incidentStatus>;

export const closedStatuses: readonly IncidentStatus[] = [
  "closed_true_positive",
  "closed_false_positive",
  "closed_benign",
];

export const isClosed = (status: IncidentStatus): boolean => closedStatuses.includes(status);

export const timelineEntryType = z.enum([
  "alert_fired",
  "observation",
  "status_change",
  "note_added",
  "brief_generated",
  "report_exported",
  "asset_linked",
]);
export type TimelineEntryType = z.infer<typeof timelineEntryType>;

export const entityType = z.enum(["asset", "src_ip", "dest_ip", "domain"]);
export const alertStatus = z.enum(["open", "correlated", "suppressed"]);
export const sourceType = z.enum(["suricata_eve", "zeek_conn", "zeek_dns"]);

/** Where an address has its name from, the most telling first (ADR-049). */
export const nameSource = z.enum(["inventory", "tls", "http", "dns"]);

/** 1..5, the only severities the backend will emit. */
export const severity = z.number().int().min(1).max(5);

const isoDateTime = z.string().min(1);

export const incident = z.object({
  id: z.uuid(),
  case_number: z.string(),
  title: z.string(),
  severity,
  severity_rationale: z.record(z.string(), z.unknown()),
  status: incidentStatus,
  primary_asset_id: z.uuid().nullable(),
  correlation_key: z.string(),
  window_start: isoDateTime,
  window_end: isoDateTime,
  distinct_rule_count: z.number().int(),
  assigned_to: z.uuid().nullable(),
  closed_at: isoDateTime.nullable(),
  closure_reason: z.string().nullable(),
  created_at: isoDateTime,
  updated_at: isoDateTime,
});
export type Incident = z.infer<typeof incident>;

export const alert = z.object({
  id: z.uuid(),
  rule_id: z.string(),
  severity,
  confidence: z.number(),
  entity_type: entityType,
  entity_value: z.string(),
  first_seen: isoDateTime,
  last_seen: isoDateTime,
  event_count: z.number().int(),
  status: alertStatus,
  evidence: z.record(z.string(), z.unknown()),
});
export type Alert = z.infer<typeof alert>;

/** A device, the network it calls at the rhythm of a machine, and the port (ADR-048). */
const service = z.object({ device: z.string(), network: z.string(), port: z.number().int() });

/** What an address is called: by the inventory, or by the machine that asked for it. */
export const addressName = z.object({ address: z.string(), name: z.string(), source: nameSource });
export type AddressName = z.infer<typeof addressName>;

/** What a signature of the sensor recognises, in the words of its publisher. */
export const signatureName = z.object({ id: z.number().int(), text: z.string() });
export type SignatureName = z.infer<typeof signatureName>;

/** The first call that is on record, and the first record of the device itself. */
export const firstContact = z.object({ at: isoDateTime, device_since: isoDateTime });
export type FirstContact = z.infer<typeof firstContact>;

/** The regular connections a case is about. `known_since` is null while they are reported. */
export const caseService = service.extend({
  known_since: isoDateTime.nullable(),
  first_contact: firstContact.nullable(),
  names: z.array(z.string()),
});
export type CaseService = z.infer<typeof caseService>;

export const knownService = service.extend({
  id: z.uuid(),
  incident_id: z.uuid(),
  case_number: z.string(),
  closure_reason: z.string().nullable(),
  created_at: isoDateTime,
  removed_at: isoDateTime.nullable(),
  last_seen: isoDateTime.nullable(),
  last_alert_id: z.uuid().nullable(),
});
export type KnownService = z.infer<typeof knownService>;

/** One record behind an alert, as the sensor wrote it. */
export const sensorObservation = z.object({
  sample_id: z.uuid(), event_id: z.uuid(), batch_id: z.uuid(),
  source_type: sourceType, source_label: z.string(),
  sensor_uid: z.string().nullable(), event_time: isoDateTime, event_type: z.string(),
  src_ip: z.string().nullable(), dest_ip: z.string().nullable(),
  src_port: z.number().int().nullable(), dest_port: z.number().int().nullable(), proto: z.string().nullable(),
  bytes_toserver: z.number().nonnegative().nullable(), dns_query: z.string().nullable(),
  sig_signature: z.string().nullable(), sig_signature_id: z.number().int().nullable(),
});
export type SensorObservation = z.infer<typeof sensorObservation>;

export const alertDetail = alert.extend({
  incident_id: z.uuid().nullable(),
  case_number: z.string().nullable(),
  names: z.array(addressName),
  signatures: z.array(signatureName),
  first_contact: firstContact.nullable(),
  known_service: knownService.nullable(),
  observations: z.array(sensorObservation),
});

/** A rule in its own words, from the registry. */
export const rule = z.object({
  rule_id: z.string(),
  name: z.string(),
  description: z.string(),
  mitre_hint: z.string().nullable(),
});
export const ruleList = z.array(rule);
export type Rule = z.infer<typeof rule>;

export const timelineEntry = z.object({
  id: z.uuid(),
  occurred_at: isoDateTime,
  entry_type: timelineEntryType,
  summary: z.string(),
  detail: z.record(z.string(), z.unknown()),
  alert_id: z.uuid().nullable(),
  actor_user_id: z.uuid().nullable(),
  /** What the account is called now; null when nobody signed in did this. */
  actor_name: z.string().nullable(),
  created_at: isoDateTime,
});
export type TimelineEntry = z.infer<typeof timelineEntry>;

export const briefStatus = z.enum(["complete", "failed"]);
export type BriefStatus = z.infer<typeof briefStatus>;

/** `offline_fixture` is the sample committed to the repository, stored on a case of the demonstration
 * while the feature is off. It must never be shown as something a model said (ADR-031), which is why it is
 * a field rather than an inference from `model` being null. */
export const briefSource = z.enum(["perplexity", "offline_fixture"]);
export type BriefSource = z.infer<typeof briefSource>;

export const incidentDetail = incident.extend({
  services: z.array(caseService),
  names: z.array(addressName),
  signatures: z.array(signatureName),
  alerts: z.array(alert),
  timeline: z.array(timelineEntry),
  timeline_truncated: z.boolean(),
  /** Grows with everything that joins the case. Whoever closes it hands back what they saw. */
  revision: z.number().int().nonnegative(),
  allowed_transitions: z.array(incidentStatus),
  /** Where a brief would come from if somebody asked now; null when nobody can be asked. */
  brief_offer: briefSource.nullable(),
});
export type IncidentDetail = z.infer<typeof incidentDetail>;

/** Every list route answers this shape; `next_cursor` is null on the last page. */
export const page = <T extends z.ZodType>(item: T) =>
  z.object({ items: z.array(item), next_cursor: z.string().nullable() });

export const incidentPage = page(incident);
export type IncidentPage = z.infer<typeof incidentPage>;

export const note = z.object({
  id: z.uuid(),
  incident_id: z.uuid(),
  author_id: z.uuid().nullable(),
  author_name: z.string().nullable(),
  body: z.string(),
  created_at: isoDateTime,
});
export type Note = z.infer<typeof note>;

export const notePage = page(note);
export type NotePage = z.infer<typeof notePage>;

export const timelinePage = page(timelineEntry);
export type TimelinePage = z.infer<typeof timelinePage>;

export const briefCitation = z.object({
  id: z.number().int(),
  url: z.string(),
  title: z.string(),
});
export type BriefCitation = z.infer<typeof briefCitation>;

export const briefClaim = z.object({
  text: z.string(),
  /** `observed`, `reading` or `external`, but typed as the API types it. A narrower enum here
   * would turn a value the domain adds later into a contract error that blanks the whole case
   * page. */
  kind: z.string(),
  citations: z.array(z.number().int()),
  /** False means that the claim needs a source and has none that is accepted, or states what
   * nobody could have told the model. Shown as `UNVERIFIED`; never dropped (ADR-030, ADR-041). */
  verified: z.boolean(),
});
export type BriefClaim = z.infer<typeof briefClaim>;

export const briefRecommendation = z.object({ action: z.string(), detail: z.string() });
export type BriefRecommendation = z.infer<typeof briefRecommendation>;

export const brief = z.object({
  id: z.uuid(),
  incident_id: z.uuid(),
  version: z.number().int(),
  status: briefStatus,
  source: briefSource,
  packet_hash: z.string(),
  packet_truncated: z.boolean(),
  model: z.string().nullable(),
  summary: z.string().nullable(),
  /** The summary in two parts, drawn apart by the API: the sentences that keep to the words
   * evidence can be told in, and the ones that say more (ADR-041). */
  summary_evidence: z.string(),
  summary_reading: z.string(),
  limitations: z.string().nullable(),
  claims: z.array(briefClaim),
  recommendations: z.array(briefRecommendation),
  citations: z.array(briefCitation),
  has_unverified: z.boolean(),
  failure_reason: z.string().nullable(),
  created_at: isoDateTime,
});
export type Brief = z.infer<typeof brief>;

/** A bare array: `GET /briefs` is `response_model=list[BriefOut]`, with no page envelope. */
export const briefList = z.array(brief);
export type BriefList = z.infer<typeof briefList>;

export const knownServicePage = page(knownService);
export type KnownServicePage = z.infer<typeof knownServicePage>;

export const assetEnvironments = ["lab", "dev", "staging", "prod_sim"] as const;
export const assetEnvironment = z.enum(assetEnvironments);

export const assetNetwork = z.object({
  id: z.uuid(),
  cidr: z.string(),
  is_primary: z.boolean(),
});

export const asset = z.object({
  id: z.uuid(),
  hostname: z.string().nullable(),
  environment: assetEnvironment,
  owner: z.string().nullable(),
  criticality: z.number().int().min(1).max(5),
  tags: z.array(z.string()),
  description: z.string().nullable(),
  is_active: z.boolean(),
  created_at: isoDateTime,
  updated_at: isoDateTime,
  networks: z.array(assetNetwork),
});
export type Asset = z.infer<typeof asset>;

export const assetPage = page(asset);
export type AssetPage = z.infer<typeof assetPage>;

export const auditResults = ["success", "denied", "error"] as const;
export const auditResult = z.enum(auditResults);

export const auditRow = z.object({
  id: z.number().int(),
  occurred_at: isoDateTime,
  action: z.string(),
  target_type: z.string(),
  target_id: z.string().nullable(),
  result: auditResult,
  detail: z.record(z.string(), z.unknown()),
  actor_user_id: z.uuid().nullable(),
  actor_token_id: z.uuid().nullable(),
  actor_name: z.string().nullable(),
  actor_ip: z.string().nullable(),
  correlation_id: z.uuid().nullable(),
});
export type AuditRow = z.infer<typeof auditRow>;

export const auditPage = page(auditRow);
export type AuditPage = z.infer<typeof auditPage>;

/** What can be wrong with a sensor, or with the rules that read its records (ADR-050). */
export const sensorProblem = z.enum([
  "access_ended", "silent", "refused", "hears_nothing", "loses_packets", "no_signatures",
  "access_ends_soon",
]);
export type SensorProblem = z.infer<typeof sensorProblem>;

/** Why a rule has not done all of its work for some hours (ADR-051). */
export const unfinished = z.enum(["failed", "too_many_records", "too_many_alerts"]);
export type Unfinished = z.infer<typeof unfinished>;

const howMany = z.number().int().nonnegative();
export const sensor = z.object({
  id: z.uuid(),
  name: z.string(),
  heard_at: isoDateTime,
  token_expires_at: isoDateTime,
  report: z.object({
    received_at: isoDateTime,
    seconds: howMany,
    packets: howMany,
    lost: howMany,
    signatures: howMany,
    signatures_failed: howMany,
  }),
  problems: z.array(sensorProblem),
});
export type Sensor = z.infer<typeof sensor>;

export const sensorHealth = z.object({
  sensors: z.array(sensor),
  rules: z.object({
    ran_at: isoDateTime.nullable(),
    stopped: z.boolean(),
    unfinished: z
      .object({
        rule_id: z.string(),
        window_start: isoDateTime,
        window_end: isoDateTime,
        why: unfinished,
      })
      .nullable(),
    without_case: howMany,
  }),
});
export type SensorHealth = z.infer<typeof sensorHealth>;

export const roles = ["viewer", "analyst", "admin"] as const;
export const role = z.enum(roles);
export type Role = z.infer<typeof role>;

export const currentUser = z.object({
  id: z.uuid(),
  email: z.string(),
  display_name: z.string(),
  role,
});
export type CurrentUser = z.infer<typeof currentUser>;

export const tokenResponse = z.object({
  access_token: z.string().min(1),
  token_type: z.string(),
  expires_in: z.number().int().positive(),
});
export type TokenResponse = z.infer<typeof tokenResponse>;

/** The password was right, and this account also asks for a code (ADR-040). */
export const mfaChallenge = z.object({
  mfa_required: z.literal(true),
  challenge: z.string().min(1),
  expires_in: z.number().int().positive(),
});
export const loginAnswer = z.union([tokenResponse, mfaChallenge]);

export const mfaStatus = z.object({
  enabled: z.boolean(),
  enabled_at: isoDateTime.nullable(),
  recovery_codes_left: z.number().int().nonnegative(),
});
export type MfaStatus = z.infer<typeof mfaStatus>;

/** The same secret twice: for a camera and for a keyboard. */
export const mfaSetup = z.object({
  secret: z.string().regex(/^[A-Z2-7]+$/),
  uri: z.string().startsWith("otpauth://totp/"),
});
export type MfaSetup = z.infer<typeof mfaSetup>;

export const recoveryCodes = z.object({ recovery_codes: z.array(z.string().min(1)).min(1) });

/** The documented error envelope; every failure arrives in it (`api-milestone-1.md`). */
export const errorEnvelope = z.object({
  error: z.object({
    code: z.string(),
    message: z.string(),
    correlation_id: z.string().nullable(),
    details: z.array(z.object({ field: z.string(), issue: z.string() })).default([]),
  }),
});
export type ErrorEnvelope = z.infer<typeof errorEnvelope>;
