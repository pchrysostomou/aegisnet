# The database

PostgreSQL 16: 25 tables, built by twelve Alembic migrations. The head is `0012_events_autovacuum`.

| Migration | What it adds |
|---|---|
| `0001_m1_baseline` | `ingest_batches`, `events`, `ingest_rejects`, `assets`, `asset_networks`, `users`, `service_tokens`, `refresh_tokens`, `audit_log` |
| `0002_asset_network_delete_grant` | the one `DELETE` the application has, on `asset_networks` |
| `0003_detection_tables` | `detection_rules`, `detector_runs`, `alerts`, `alert_events`, `alert_assets`, `asset_baselines` |
| `0004_incident_tables` | `incidents`, `incident_alerts`, `incident_timeline`, `incident_notes` |
| `0005_brief_tables` | `investigation_briefs`, `brief_citations` |
| `0006_retention_role` | the grants of the `aegisnet_retention` role |
| `0007_sensor_evidence` | the Zeek source types, `events.sensor_uid` and the index that finds a connection |
| `0008_account_security` | two-step sign-in, `mfa_recovery_codes`, `password_resets` and `session_epoch` |
| `0009_known_services` | `known_services`, and the reason why an alert opened no case |
| `0010_sensor_reports` | `sensor_reports` |
| `0011_alert_events_event_id` | the index with which an event can be deleted quickly |
| `0012_events_autovacuum` | a setting of `events`: PostgreSQL goes over the new ones every 50,000 of them, which keeps the statistics quick |

**Conventions.** Primary keys are `uuid` (`gen_random_uuid()`, built into PostgreSQL), except in the two
link tables of an alert, the link table of a case, and `audit_log`. Every time is a `timestamptz` in UTC.
Most tables have `created_at`; `users`, `assets`, `detection_rules`, `ingest_batches` and `incidents`
also have `updated_at`. Open-ended values are `jsonb`, whose shape the application validates. Every hash
that is looked up carries a check on its length of 32 bytes.

**Reserved labels.** Some enum labels are written by nothing yet: `asset`, `dest_ip` and `domain` in
`alerts.entity_type`, `destination` in `alert_assets.role`,
`distinct_dest_per_hour` and `dns_queries_per_hour` in `asset_baselines.metric`, `analyst` in
`incident_alerts.added_by`, and `asset_linked` and `report_exported` in `incident_timeline.entry_type`.

## Who may do what

| Role | Rights |
|---|---|
| `aegisnet_migrator` | owns the schema and runs the migrations; no service of the stack uses it |
| `aegisnet_app` | `SELECT`, `INSERT` and `UPDATE`, and no DDL. On `audit_log`, `investigation_briefs` and `brief_citations` no `UPDATE` either. `DELETE` on `asset_networks` alone, because changing the networks of an asset replaces them |
| `aegisnet_retention` | `SELECT` and `DELETE` on the four tables that have a period, `SELECT` on `alert_events`, nothing else ([retention](#retention)) |

`backend/tests/db/test_grants.py` and `test_retention.py` check them against a real database
([ADR-012](adr/ADR-012-migrations-in-package-and-role-grants.md),
[ADR-033](adr/ADR-033-deletion-is-a-different-principal.md)).

## Overview

```mermaid
erDiagram
    INGEST_BATCHES ||--o{ EVENTS : contains
    INGEST_BATCHES ||--o{ INGEST_REJECTS : records
    ASSETS ||--o{ ASSET_NETWORKS : has
    ASSETS ||--o{ ASSET_BASELINES : "is profiled by"
    ASSETS ||--o{ ALERT_ASSETS : "is named by"
    DETECTION_RULES ||--o{ DETECTOR_RUNS : "is run in"
    DETECTION_RULES ||--o{ ALERTS : raises
    ALERTS ||--o{ ALERT_ASSETS : names
    ALERTS ||--o{ ALERT_EVENTS : cites
    EVENTS ||--o{ ALERT_EVENTS : "is evidence in"
    ALERTS ||--o| INCIDENT_ALERTS : "is filed by"
    INCIDENTS ||--o{ INCIDENT_ALERTS : holds
    INCIDENTS ||--o{ INCIDENT_TIMELINE : has
    INCIDENTS ||--o{ INCIDENT_NOTES : has
    INCIDENTS ||--o{ KNOWN_SERVICES : "makes known"
    KNOWN_SERVICES ||--o{ ALERTS : "keeps quiet"
    INCIDENTS ||--o{ INVESTIGATION_BRIEFS : "is summarised by"
    INVESTIGATION_BRIEFS ||--o{ BRIEF_CITATIONS : cites
    USERS ||--o{ INCIDENT_NOTES : writes
    USERS ||--o{ REFRESH_TOKENS : "is signed in by"
    USERS ||--o{ MFA_RECOVERY_CODES : keeps
    USERS ||--o{ PASSWORD_RESETS : "is let back in by"
```

`service_tokens` and `audit_log` stand apart. A token is named by the batches it sent; the audit trail has
no foreign key at all, so that nothing it speaks of can take an entry away with it.

---

## Ingest

### `ingest_batches`
Where every event came from. Nothing enters `events` without a batch.

| Column | Type | Notes |
|---|---|---|
| `id` | uuid PK | |
| `source_type` | enum(`suricata_eve`,`zeek_conn`,`zeek_dns`) | which sensor log the batch holds; the rules read `suricata_eve` batches only |
| `source_label` | text, 1–64 | who sent it, e.g. `border-a`; keep one label per sensor |
| `dataset_id` | text NULL | the id in `samples/registry.yml`, for an import |
| `dataset_licence` / `dataset_citation` | text NULL | copied from the registry with the batch; an exported report does not print them |
| `ingest_method` | enum(`api_ndjson`,`api_file`,`registry_import`,`api_zeek_log`) | the lines of an EVE log as the body, a multipart upload of any kind, an import, a Zeek log as the body |
| `actor_user_id` | uuid NULL → `users` | null for service tokens and the command line |
| `actor_token_id` | uuid NULL → `service_tokens` | |
| `events_received` / `events_stored` / `events_duplicate` / `events_rejected` | int | |
| `status` | enum(`received`,`normalizing`,`complete`,`failed`) | |
| `started_at` / `finished_at` / `updated_at` | timestamptz | |

Indexes: `(started_at DESC)`, `(status)`.

### `events`
Normalised Suricata EVE and Zeek records. The application never changes one and cannot delete one; the
`aegisnet_retention` role prunes them on a period, keeping any event that an alert still cites (ADR-033).

| Column | Type | Notes |
|---|---|---|
| `id` | uuid PK | |
| `batch_id` | uuid → `ingest_batches` ON DELETE CASCADE | |
| `event_hash` | bytea (32) UNIQUE | sha256 over the canonical subset of an EVE record; for Zeek over the log type, the source label and the record. It is what makes a second upload of the same file store nothing |
| `event_time` | timestamptz | EVE `timestamp`, except a **flow** record, which is filed under `flow.start`: its own timestamp is when Suricata emitted the record, not when the conversation happened (ADR-022). The emission time survives in `payload`. For Zeek it is `ts` |
| `ingested_at` | timestamptz | the server's clock (T-1.7) |
| `event_type` | enum(`alert`,`dns`,`http`,`flow`,`tls`,`fileinfo`,`anomaly`,`ssh`,`other`) | EVE `event_type`; a Zeek connection is a `flow`, a Zeek DNS record a `dns` |
| `flow_id` | bigint NULL | EVE `flow_id`, which ties the records of one flow together |
| `src_ip` / `dest_ip` | inet NULL | |
| `src_port` / `dest_port` | int NULL, 0–65535 | |
| `proto` / `app_proto` | text NULL | `TCP`, `UDP`, `ICMP`; the application protocol |
| `bytes_toserver` / `bytes_toclient` | bigint NULL | from `flow`; for Zeek `orig_ip_bytes` and `resp_ip_bytes` |
| `pkts_toserver` / `pkts_toclient` | bigint NULL | |
| `dns_query` / `dns_rrtype` / `dns_rcode` | text NULL | the name is cleaned of control characters and capped |
| `http_host` / `http_url_path` | text NULL | cleaned and capped |
| `sig_signature` / `sig_category` | text NULL | a signature of Suricata's own that matched: evidence, not an AegisNet alert |
| `sig_signature_id` / `sig_severity` | int NULL | |
| `sensor_uid` | text NULL | the UID of a Zeek connection; null for Suricata |
| `payload` | jsonb | the validated rest of the EVE record, or the validated Zeek record. A sweep reads five values out of it: the TCP flags seen in each direction of a flow, which way an alert points, and how bad and how sure its publisher calls a signature (ADR-043, ADR-046) |

Names follow the [Suricata EVE JSON format](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html).

Indexes:
```
UNIQUE (event_hash)
BTREE  (event_time DESC)
BTREE  (src_ip, event_time DESC)
BTREE  (dest_ip, event_time DESC)
BTREE  (event_type, event_time DESC)
BTREE  (flow_id) WHERE flow_id IS NOT NULL
BTREE  (dest_port, event_time DESC) WHERE dest_port IS NOT NULL
BTREE  (src_ip, dest_ip, src_port, dest_port, proto, event_time)   -- one connection, for Zeek evidence
GIN    (payload jsonb_path_ops)
```
There is no partitioning, because the volumes are those of a lab. Ranges of `event_time` would be the way
to add it.

### `ingest_rejects`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid PK | |
| `batch_id` | uuid → `ingest_batches` ON DELETE CASCADE | |
| `line_number` | int > 0 | |
| `reason_code` | enum(`json_parse`,`schema_invalid`,`missing_required`,`timestamp_out_of_range`,`too_large`,`too_deep`,`unsupported_event_type`) | |
| `detail` | text ≤ 512 | cleaned |
| `raw_excerpt` | text ≤ 256 NULL | the start of the line without control characters, for whoever looks into it; never sent anywhere |
| `created_at` | timestamptz | what retention goes by |

Index: `(batch_id, line_number)`.

---

## Inventory

### `assets`, `asset_networks`

| `assets` column | Type | Notes |
|---|---|---|
| `id` | uuid PK | |
| `hostname` | text UNIQUE NULL | |
| `environment` | enum(`lab`,`dev`,`staging`,`prod_sim`) | |
| `owner` | text NULL | a team or a person |
| `criticality` | smallint 1–5, default 3 | feeds the severity of an alert |
| `tags` | text[] | GIN index |
| `description` | text NULL | |
| `is_active` | bool | an asset is deactivated, never deleted |
| `created_at` / `updated_at` | timestamptz | |

`asset_networks`: `id`, `asset_id` → `assets`, `cidr` cidr, `is_primary` bool, `created_at`. A GiST index on
`cidr` answers "which network holds this address", and `(asset_id, cidr)` is unique. The most specific
network that holds an address decides, then a primary one, then the oldest asset
([ADR-015](adr/ADR-015-asset-inventory-and-event-reads.md)).

---

## Detection

### `detection_rules`
The rules as they ran, so that an alert can be read against the exact version that raised it. Written from
the code before a sweep.

`id`, `rule_id` text UNIQUE (`D-001` …), `name`, `version` int, `enabled` bool, `base_severity` smallint
1–5, `window_seconds` int, `params` jsonb (the thresholds), `description`, `mitre_hint` text NULL (for
information only), `updated_at`.

### `detector_runs`
One row for each rule and sweep, whether it worked or not (ARCHITECTURE §7).

`id`, `rule_id` → `detection_rules`, `window_start`, `window_end`, `events_examined` int, `alerts_created`
int, `status` enum(`success`,`error`,`skipped`), `error_detail` text NULL (why it failed or was skipped, or how many alerts a
run that did its work left out, ADR-051), `duration_ms` int, `created_at`.
Index: `(created_at DESC)`.

### `alerts`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid PK | |
| `rule_id` | uuid → `detection_rules` ON DELETE RESTRICT | |
| `rule_version` | int | the version that fired |
| `dedup_key` | text UNIQUE | the rule, the entity and the time bucket; what keeps a second sweep from raising the same alert again. D-004 adds the destination, D-006 the kind of threat and whether somebody outside had called, and both use the UTC day as their bucket. An alert ends in `:after=<case number>` when its predecessor's case was closed as a true positive (ADR-039), or was closed in any way before a new signature matched (ADR-046). One about a service that is reported again ends in `:after=<its id>` (ADR-048) |
| `severity` | smallint 1–5 | |
| `confidence` | numeric(3,2), 0–1 | |
| `severity_rationale` | jsonb | the arithmetic: `formula`, `base`, `asset_criticality`, `asset_criticality_source`, `signal_strength`, `raw`, `result` |
| `entity_type` | enum(`asset`,`src_ip`,`dest_ip`,`domain`) | what correlation groups by |
| `entity_value` | text | |
| `first_seen` / `last_seen` | timestamptz | `last_seen` moves forward while later sweeps find the same key, until the alert's case is closed. While it does, `evidence`, `event_count`, `confidence`, `severity`, its rationale and `rule_version` become those of the sweep that found the most ([ADR-044](adr/ADR-044-an-alert-grows-with-what-it-describes.md)). Apart from `status`, nothing else about a stored alert changes |
| `evidence` | jsonb | **derived and bounded**: counts, ports, intervals, thresholds. The ids of the events are in `alert_events` |
| `event_count` | int ≥ 1 | every event that counted, which may be more than the saved samples |
| `status` | enum(`open`,`correlated`,`suppressed`) | `correlated` once a case holds it; `suppressed` when it is about a known service and opens none |
| `known_service_id` | uuid NULL → `known_services` | set exactly while the status is `suppressed`, which a check enforces |
| `created_at` | timestamptz | |

Indexes: `(first_seen DESC, id DESC)`, `(severity DESC, first_seen DESC)`,
`(entity_type, entity_value, first_seen)`, `GIN (evidence)`.

`alert_events`: `alert_id`, `event_id` (together the primary key), `role` enum(`first`,`last`,`peak`,`sample`);
at most 50 for one alert. Index: `(event_id)`, which PostgreSQL uses for every event that is deleted.
`alert_assets`: `alert_id`, `asset_id` (together the primary key), `role` enum(`source`,`destination`).

### `asset_baselines`
What is normal for an asset, used by D-005. A nightly job writes it, never a detector (ADR-019).

`id`, `asset_id` → `assets`, `metric` enum(`outbound_bytes_per_hour`,`distinct_dest_per_hour`,`dns_queries_per_hour`),
`window_days` int, `mean` double, `stddev` double, `p95` double, `sample_count` int, `computed_at`. Unique on
`(asset_id, metric, window_days)`. Of several rows for one asset, D-005 uses the one that was computed last.

---

## Cases

### `incidents`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid PK | |
| `case_number` | text UNIQUE | `AEG-2026-0001`, from the sequence `incident_case_seq` |
| `title` | text | what happened, in the words of every rule that has an alert in it, and the machine the case is about: its name in the inventory, when it has one, and its address |
| `severity` | smallint 1–5 | the highest of its alerts, one more when three different rules or more fired |
| `severity_rationale` | jsonb | the arithmetic that produced it, so that it can be worked out again rather than believed (ADR-023) |
| `status` | enum(`new`,`triaging`,`investigating`,`contained_recommended`,`closed_true_positive`,`closed_false_positive`,`closed_benign`) | |
| `correlation_key` | text | the entity that groups its alerts, `src_ip=10.10.0.42` |
| `window_start` / `window_end` | timestamptz | from the first alert to the last |
| `distinct_rule_count` | int ≥ 1 | |
| `primary_asset_id` | uuid NULL → `assets` | the machine, from the newest alert that names one (ADR-049) |
| `assigned_to` | uuid NULL → `users` | reserved: nothing sets it yet |
| `closed_at` / `closure_reason` | timestamptz NULL / text NULL | `closed_at` is set exactly while the status is a closed one, which a check enforces |
| `created_at` / `updated_at` | timestamptz | |

Indexes: `(created_at DESC)`, `(status)`, and `(correlation_key, window_end DESC)` over open cases only: the
lookup that correlation makes on every run, and partial because a closed case never takes a new alert.

`incident_alerts`: `incident_id`, `alert_id` (together the primary key), `added_at`, `added_by`
enum(`correlation_engine`,`analyst`). `alert_id` is UNIQUE on its own as well: an alert is in one case at
most, which is what makes a second correlation run a no-op rather than a second opinion (ADR-023).

### `incident_timeline`
What happened in a case, in order. The application only adds to it.

`id`, `incident_id` → `incidents`, `occurred_at`, `entry_type`
enum(`alert_fired`,`observation`,`status_change`,`note_added`,`brief_generated`,`report_exported`,`asset_linked`),
`summary` text, `detail` jsonb, `actor_user_id` uuid NULL, `alert_id` uuid NULL, `created_at`.

Index: `(incident_id, occurred_at)`. `(incident_id, entry_type, alert_id)` is UNIQUE: a case says the same
thing about an alert once, however often correlation runs. PostgreSQL counts NULLs as distinct there, so the
constraint only ever stops a repeat *about the same alert*: a case takes as many `status_change` and
`note_added` lines as an analyst produces. Correlation inserts `ON CONFLICT DO NOTHING`; what a person does
is inserted plainly, because doing the same thing twice is two things worth recording (ADR-024). Reads are
ordered by `(occurred_at, id)`, which is what the keyset cursor carries.

### `incident_notes`
`id`, `incident_id` → `incidents`, `author_id` uuid NULL → `users`, `body` text (1–8,000 characters),
`created_at`. Index: `(incident_id, created_at)`.

Notes are never edited. This is the **only** place where the text of a note is stored: the timeline and the
audit trail say that a note exists and how long it is (ADR-024).

### `known_services`
A regular connection that somebody expects, from the case that was closed with it
([ADR-048](adr/ADR-048-whoever-closes-a-case-can-say-that-a-service-is-expected.md)).

`id`, `device` inet, `network` cidr, `port` int, `incident_id` → `incidents`, `created_by` uuid NULL → `users`,
`created_at`, `removed_by` uuid NULL → `users`, `removed_at` timestamptz NULL.

A service that is reported again keeps its row, with `removed_at`. `(device, network, port)` is UNIQUE over the rows
without one: a service is known once, whoever says it.

### `sensor_reports`
What each sensor last said about itself ([ADR-050](adr/ADR-050-a-sensor-says-how-it-is-doing.md)): one row for each
service token that reports, written over every ten minutes. It is no history.

`token_id` uuid PK → `service_tokens` ON DELETE CASCADE, `received_at`, `seconds` int, `packets` bigint, `lost` bigint,
`signatures` int, `signatures_failed` int. `seconds` is above 0 and nothing else is below 0, which a check enforces.

### `investigation_briefs`
**Append-only**: the application holds `SELECT` and `INSERT` and nothing else, the same grant `audit_log`
has and for the same reason. A brief records what a model said at a moment, next to exactly what was asked;
one that can be edited afterwards is evidence of nothing (ADR-031).

Asking again writes the next version instead of replacing one. A *failed* attempt is stored too, so "the API
was down at 03:10" is a row and not a gap.

| Column | Type | Notes |
|---|---|---|
| `id` | uuid PK | |
| `incident_id` | uuid → `incidents` ON DELETE CASCADE | |
| `version` | int ≥ 1 | UNIQUE with `incident_id`; given out in the transaction that writes, so a race loses rather than overwrites |
| `status` | enum(`complete`,`failed`) | an answer that the schema or the safety filter refused is `failed`, with the reason |
| `source` | enum(`perplexity`,`offline_fixture`) | the second is the committed sample, stored only on cases of a registered dataset while the feature is off, and never shown as a model's words |
| `packet_hash` | text | sha256 of exactly what was sent, or would have been: the key of the cache, and the record of what left |
| `packet_truncated` | bool | the packet did not hold the whole case |
| `model` | text NULL | null unless a model answered |
| `summary` | text NULL | what was admitted of it; the API divides it into evidence and interpretation when it is read |
| `limitations` | text NULL | what the packet did not say, and how many sentences AegisNet left out |
| `claims` | jsonb | `[{text, kind: observed\|external, citations: [int], verified: bool}]`; the API works out which observed ones are the model's reading |
| `recommendations` | jsonb | `[{action, detail}]`, with an `action` from the nine in `domain/briefs/safety.py` |
| `has_unverified` | bool | a claim with nothing behind it, or a sentence anywhere with `[UNVERIFIED]` in it |
| `failure_reason` | text NULL | short and machine-readable: [the list](api-milestone-5.md) |
| `prompt_tokens` / `completion_tokens` | int NULL | what the call cost |
| `requested_by` | uuid NULL → `users` ON DELETE SET NULL | null for the command line |
| `created_at` | timestamptz | |

Checks: `(status = 'complete') = (summary IS NOT NULL)` and `(status = 'failed') = (failure_reason IS NOT
NULL)`, so that a complete brief with nothing to say, or a failed one without a reason, cannot be stored at
all. Index: `(incident_id, version DESC)`.

The packet itself is stored nowhere, only its hash: a copy would be a second record of the same evidence. It
can be built again from the case as long as the case has not changed.

### `brief_citations`
The sources a brief pointed at. Append-only on the same grant.

`id`, `brief_id` → `investigation_briefs` ON DELETE CASCADE, `citation_id` int (the number a claim refers to
it by, UNIQUE with `brief_id`), `url`, `title`, `created_at`.

A check demands `url LIKE 'https://%'`. The domain refuses any other citation first; the database says it
again, because a citation is a link somebody will open.

The rule "a source or `UNVERIFIED`" lives on the claim and not here. An external claim without an accepted
source, and any claim that states what nobody told the model, is kept with `verified: false` and shown
marked (ADR-030, ADR-041), which is more use to an analyst than a claim that quietly disappeared.

---

## Accounts and audit

### `users`
`id`, `email` citext UNIQUE, `display_name`, `password_hash` text (Argon2id), `role`
enum(`admin`,`analyst`,`viewer`), `is_active` bool, `failed_login_count` int, `locked_until` timestamptz NULL,
`last_login_at` timestamptz NULL, `created_at`, `updated_at`. An account that was closed is not active, and it is
never deleted, because notes and audit entries name it.

`session_epoch` int is raised by every change to how the user signs in and by closing the account; a session
made under another number is over. `mfa_salt` bytea NULL (32 bytes), `mfa_enabled_at` timestamptz NULL and
`mfa_last_step` bigint NULL belong to the second step. The salt is not a secret, because the one in the phone
is derived from it and `SECRET_KEY`, and the last step is what makes a code from the phone work once. A check
refuses a second step that is on without a salt (ADR-040).

### `mfa_recovery_codes`, `password_resets`
`id`, `user_id` → `users` ON DELETE CASCADE, `code_hash` bytea UNIQUE (sha256 of 80 random bits),
`created_at`, `spent_at` timestamptz NULL; `password_resets` also has `expires_at`. A code that has served, or
has been replaced, is stamped rather than deleted: the application may delete from neither table.

### `service_tokens`
`id`, `name` text UNIQUE, `token_hash` bytea UNIQUE (sha256 of 32 random bytes; the token itself is shown
once, when it is made), `role` enum(`ingest_service`), `created_by` uuid NULL → `users`, `expires_at`,
`revoked_at` NULL, `last_used_at` NULL, `created_at`.

### `refresh_tokens`
`id`, `user_id` → `users`, `token_hash` bytea UNIQUE, `issued_at`, `expires_at`, `rotated_to` uuid NULL (the
token that replaced it), `revoked_at` NULL, `user_agent_hash`, `ip_hash`, `session_epoch`.

A session is a chain of these rows. Using a token that has already been replaced revokes the whole chain. An
access token carries the id of the row it was issued with, and ends when that row's chain does
([ADR-042](adr/ADR-042-a-session-ends-where-it-is-stored.md)).

### `audit_log`
Append-only: the application holds `INSERT` and `SELECT`, **no `UPDATE` and no `DELETE`** (T-2.5, T-5.3).

`id` bigint (generated always as identity), `occurred_at`, `actor_user_id` NULL, `actor_token_id` NULL,
`actor_ip` inet NULL, `action` text, `target_type` text, `target_id` text NULL, `result`
enum(`success`,`denied`,`error`), `detail` jsonb (nothing sensitive), `correlation_id` uuid NULL.
Indexes: `(occurred_at DESC)`, `(actor_user_id, occurred_at DESC)`, `(action, occurred_at DESC)`.

[`SECURITY.md`](../SECURITY.md) lists the actions that are written. Two that early drafts of this document
named, `brief.requested` and `brief.egress`, never were: a brief writes `brief.generated`, and an export
`report.exported`.

A `429` is written nowhere in the database. The counters are in Redis, and the audit trail holds refused
permissions (`rbac.denied`), refused sign-ins (`auth.login_failed`) and refused uploads (`ingest.refused`).
Early drafts also described a table `rate_limit_events`; it was never built, and nothing here depends on it.

---

## Retention

Implemented ([ADR-033](adr/ADR-033-deletion-is-a-different-principal.md)) and **off by default**:
`RETENTION_ENABLED` is false, because this is the only thing the project does that cannot be undone.

| Table | Period | Column |
|---|---|---|
| `events` | 90 days | `event_time` — **except any event an alert still points at**, kept regardless |
| `ingest_rejects` | 30 days | `created_at` |
| `detector_runs` | 30 days | `created_at` |
| `audit_log` | 365 days (never below 30) | `occurred_at` |

Everything else is kept indefinitely, and the list is written out in `domain/retention.py` rather than
implied: a table in neither list is a table nobody decided about, and a test fails on one.

**Deletion is a different principal.** `aegisnet_retention` holds `SELECT, DELETE` on exactly those four
tables, plus `SELECT` on `alert_events` so that the exception for evidence can be expressed. It cannot
`INSERT` and cannot `UPDATE` anything, anywhere, which is what lets `audit_log` and the brief tables stay
append-only *for the application* while still having a bound. The run's own record is written by the
application role, which cannot delete from any of the four, so deleting without a trace would take two
credentials.

`events.event_time` is the sensor's clock, not the clock of the import: a batch imported today that carries
week-old traffic is already a week into its ninety days.
