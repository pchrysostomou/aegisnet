# Core API: conventions, sign-in, accounts, ingest, assets, events and audit

This is the first of the four documents that describe the API as it is in the current release. The
others build on the conventions, the error envelope, the permissions and the rate limits set out here:
[detections](api-milestone-2.md), [incidents](api-milestone-3.md), and
[briefs and the Markdown export](api-milestone-5.md). The numbers in the file names are the project
phases that delivered them; phase 4 was the dashboard, which is a client of these four.

A running stack describes itself as OpenAPI at `/docs`, except with `ENV=production`.

Base path: `/api/v1`. All responses are `application/json`, except the Markdown export. A request body
with a field that is not named here is refused. A value that the database cannot hold is a `422`, in a
filter, a cursor or a body: a null character, half of a surrogate pair, a number past its column, or a
moment that falls outside the years 1 to 9999 once it is in UTC. A note and a closure reason are the
exception: they lose their control characters, a null character included, and are kept.

A list answers `{ "items": [ … ], "next_cursor": "…" | null }`. Send `next_cursor` back as `cursor` for
the next page. `limit` is 1 to 200, 50 unless said otherwise.

## Auth model

Ingest is never anonymous. The credential model and the full permission matrix are in
[`SECURITY.md`](../SECURITY.md).

- `Authorization: Bearer <jwt>` for users (HS256, 15 min; ADR-016).
- `X-Ingest-Token: <token>` for sensors: a service token with the `ingest_service` role, which may
  upload and read `/meta/version` and nothing else.
- Roles: `admin`, `analyst`, `viewer`, `ingest_service`. Every route declares the permission it needs;
  there is no implicit-allow path. `analyst`+ below means an analyst or an admin.

## Standard error shape

```json
{
  "error": {
    "code": "validation_failed",
    "message": "Request failed validation.",
    "correlation_id": "3f9c1a5e-…",
    "details": [{"field": "body.assets.3.environment", "issue": "Field required"}]
  }
}
```
No stack traces, no SQL, no internal paths (T-2.7). `correlation_id` matches the server's log entry and
the `X-Correlation-ID` header of the response.

| Status | Codes |
|---|---|
| `401` | `unauthenticated`, `invalid_credentials`, `challenge_expired` |
| `403` | `forbidden` |
| `404` | `not_found` |
| `408` | `request_timeout`: the body did not arrive in time |
| `409` | `conflict`, `network_overlap`, `case_has_grown`, `status_changed_concurrently`, `dataset_unavailable` |
| `413` | `payload_too_large` |
| `422` | `validation_failed`, `reauthentication_failed` |
| `429` | `rate_limited`, with `Retry-After` |
| `500` | `internal_error` |
| `503` | `service_unavailable`, `database_not_migrated` |

`503` means that the request was fine and something it needs was not there: PostgreSQL cannot be
reached, its disk or the one that uploads wait on is full, or a job could not be queued because Redis cannot
be reached (ADR-042).
`Retry-After` says when to send it again. A query that took too long is a `503` as well, whose message asks for a narrower window or page
(ADR-036). `database_not_migrated` waits for whoever runs the stack: the code is newer than the tables, and
`make migrate` has to run.

## Rate limits (defaults, counted in Redis)

| Endpoint group | Limit |
|---|---|
| `POST /auth/login` | 50 / 15 min per client address and 20 per account, right passwords included. 5 consecutive failures lock the account for 15 minutes, and each further one doubles the lock up to 60; a lock that nobody touches for 24 h is forgotten (ADR-036) |
| `POST /auth/login/mfa` | The same two limits, counted apart from the password step. The account's is only touched once the challenge has been checked |
| `POST /account/mfa/*`, `POST /account/password` | 20 / 15 min per user, one budget for each route |
| `POST /account/password/reset` | 50 / 15 min per client address |
| `POST /ingest/eve`, `POST /ingest/zeek/*` | 30 requests/min and 200 MiB/hour, per token or user |
| Read endpoints | 120 requests/min per user or token |
| Everything else, `POST /ingest/import` among it | 60 requests/min per user; `POST /auth/refresh` per client address |

`/healthz`, `/readyz`, `GET /auth/me` and `POST /auth/logout` have no limit. Asking for a brief has two
daily limits of its own ([briefs](api-milestone-5.md)).

Past a limit the answer is `429` with `Retry-After`. If Redis cannot be reached, everything above the
read endpoints in this table is refused with `429`, and reads and the rest go on and log an error
(ADR-016).

---

## Endpoints

### Health & meta

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `GET` | `/healthz` | none | Liveness. `{"status":"ok"}` |
| `GET` | `/readyz` | none | Readiness: PostgreSQL and Redis can be reached. `503` when one cannot |
| `GET` | `/api/v1/meta/version` | any credential | `app_name`, `version`, `environment`, `schema_revision`, and `git_sha`, which is `null` in production |

### Auth

**`POST /api/v1/auth/login`**
```json
{ "email": "analyst@example.test", "password": "..." }
```
→ `200 { "access_token": "...", "token_type": "bearer", "expires_in": 900 }` and the refresh token in a
`HttpOnly; Secure; SameSite=Strict` cookie. One and the same `401 invalid_credentials` for an unknown
address, a wrong password, an inactive account and a locked one.
Audit: `auth.login_success` / `auth.login_failed`.

With two-step sign-in on, the right password answers `200 { "mfa_required": true, "challenge": "...",
"expires_in": 300 }`, with no token and no cookie. Audit: `auth.mfa_challenged`.

**`POST /api/v1/auth/login/mfa`** — the second step.
```json
{ "challenge": "...", "code": "123456" }
```
`code` is six digits from the authenticator app or a recovery code. Spaces do not matter in either, nor
hyphens and case in a recovery code. → the same `200` and cookie as above. A wrong code or a locked
account is `401 invalid_credentials`; a challenge that is too old, already used or not ours is
`401 challenge_expired`, and the way on is the password again. Audit: `auth.login_success` with
`second_factor`, or `auth.login_failed`.

**`POST /api/v1/auth/refresh`** — no body; the refresh cookie is the credential. Answers as a sign-in
does, with a new access token and a new cookie. Using a cookie that was already used ends the session it
belongs to → `401`.

**`POST /api/v1/auth/logout`** — ends the session: its refresh token and every access token issued in it
stop working at once (ADR-042). `204`.

**`GET /api/v1/auth/me`** — `{ id, email, display_name, role }`.

### Account

How the calling user signs in (ADR-040). Every role but a service token has these for itself, and nobody
has them for somebody else. Each change ends **every** session of the user, the caller's included.

| Route | Body → answer |
|---|---|
| `GET /api/v1/account/mfa` | → `{ enabled, enabled_at, recovery_codes_left }` |
| `POST /api/v1/account/mfa/setup` | `{ password }` → `{ secret, uri }`, shown once. `uri` is what a QR code carries. Nothing is on yet, and asking again makes a new secret |
| `POST /api/v1/account/mfa/enable` | `{ code }` → `{ recovery_codes: [ten] }`, shown once |
| `POST /api/v1/account/mfa/disable` | `{ password, code }`, where `code` may be a recovery code → `204` |
| `POST /api/v1/account/password` | `{ current_password, new_password }` → `204` |
| `POST /api/v1/account/password/reset` | `{ code, new_password }` → `204`. No session: the credential is the one-time code that an operator issued with `make reset-password`. A wrong, used or expired one is `401 invalid_credentials` |

| Refusal | Status and code |
|---|---|
| The password or the code was wrong | `422 reauthentication_failed`. Not a `401`: the session is still good |
| Too many wrong ones | `429` with `Retry-After`; the account is locked, as after failed logins. A wrong code at `mfa/enable` does not count towards the lock; the route's own limit bounds it |
| Already on, not on, or set up again in another window | `409 conflict` |
| The new password is not 12–128 characters, starts or ends with whitespace, or is the current one | `422 validation_failed` on the new password |

Audit: `user.mfa_setup_started`, `user.mfa_enabled`, `user.mfa_disabled`, `user.password_changed`,
`user.password_reset`; refusals as `auth.reauthentication_failed` and `auth.password_reset_refused`.

### Ingest

**`POST /api/v1/ingest/eve`** — `ingest_service` or `admin` · Suricata EVE, one JSON record per line, in
one of two forms:

1. `application/x-ndjson`: the lines themselves, streamed. A `Content-Length` is not needed.
2. `multipart/form-data` with the file in the field `file`. The request has to carry a `Content-Length`.

Query parameters, for both:

| Param | Type | Default | Notes |
|---|---|---|---|
| `source_label` | 1–64 characters of `A-Z a-z 0-9 . _ -` | required | who sent it; keep one label per sensor |
| `mode` | `sync` \| `async` | `async` | `sync` takes at most 1,000 lines and answers with the finished batch |

Hard limits (T-1.4, T-1.5), all of them settings except the last:

| Setting | Default | When it is broken |
|---|---|---|
| `INGEST_MAX_BODY_BYTES` | 50 MiB | `413`, nothing stored |
| `INGEST_UPLOAD_TIMEOUT_SECONDS` | 120 | `408`, nothing stored |
| `INGEST_MAX_LINES` | 200,000 | the lines up to the limit are stored and the batch ends as `failed` |
| `INGEST_MAX_LINE_BYTES`, `INGEST_MAX_JSON_DEPTH`, `INGEST_MAX_KEYS_PER_OBJECT` | 64 KiB, 12, 200 | the line is rejected |
| — | 1,000 items in one array | the line is rejected |

`async` answers `202 Accepted`, and the worker does the rest:
```json
{
  "batch_id": "9c2f…",
  "status": "received",
  "bytes_received": 4718592,
  "accepted_at": "2026-08-28T01:22:04Z",
  "poll_url": "/api/v1/ingest/batches/9c2f…"
}
```
`sync` answers `200 OK` with the finished batch, in the shape `GET /ingest/batches/{batch_id}` returns:
```json
{
  "source_type": "suricata_eve",
  "batch_id": "9c2f…",
  "status": "complete",
  "source_label": "lab-sensor-1",
  "dataset_id": null,
  "counts": { "received": 101, "stored": 96, "duplicate": 0, "rejected": 5 },
  "started_at": "2026-08-28T01:22:04Z",
  "finished_at": "2026-08-28T01:22:05Z"
}
```

What an upload can count on:

- **After `202` it is imported.** The file is on the disk by then and stays there until its batch is finished.
  When the database or the queue goes away in between, the batch stays open and is taken up again within ten
  minutes of their return. When the database is there and refuses, because its disk is full for example, it is
  tried again about once an hour. Only a file that is itself at fault makes its batch `failed` (ADR-045).
- **Sending a file again is safe.** Nothing new is stored, and every line that was accepted the first
  time counts as a `duplicate`.
- **A bad line costs only itself.** It is kept as a reject with its line number, a reason and an excerpt
  of at most 256 characters, cleaned of control characters, and the rest of the batch goes on. That
  includes a line whose numbers do not fit the columns they would go to, and one with `NaN` or
  `Infinity` in it, which is not JSON.
- **The answer never echoes the log.**

**`POST /api/v1/ingest/zeek/conn`** and **`POST /api/v1/ingest/zeek/dns`** — `ingest_service` or `admin` ·
the same upload for a native Zeek `conn.log` or `dns.log`, tab-separated with its headers or one JSON
record per line. Parameters, limits and answers are those of `/ingest/eve`; header lines count as lines.
No detector reads these events and no sweep is queued for them. They stand beside an alert as evidence
([`sensor-evidence.md`](sensor-evidence.md)).

**`POST /api/v1/ingest/import`** — `admin`
```json
{ "dataset_id": "demo-scenario-multi-stage-01", "source_label": "demo-run-1" }
```
Looks `dataset_id` up in the committed registry (`samples/registry.yml`), checks the recorded checksum and
that the real path is inside `samples/`, then ingests. **No path is accepted from the client** (T-1.6).
→ `202` with the same envelope. An id that is not registered is `404`; a file that is missing or does not
match its checksum is `409 dataset_unavailable`.

**`GET /api/v1/ingest/batches`** — `analyst`+ · newest first. Filters: `status`, `source_label`, `from`,
`to`.

**`GET /api/v1/ingest/batches/{batch_id}`** — `analyst`+ · one batch, in the shape above. The licence and
citation of a dataset are stored with the batch but not returned; `samples/registry.yml` has them.

**`GET /api/v1/ingest/batches/{batch_id}/rejects`** — `analyst`+ · the rejected lines: `line_number`,
`reason_code`, `detail`, `raw_excerpt`, `created_at`.

### Sensors
How the sensors and the rules are doing ([ADR-050](adr/ADR-050-a-sensor-says-how-it-is-doing.md)).

**`POST /api/v1/sensors/report`** — `ingest_service` only · a sensor says every ten minutes what it counted
since its last report, and how many signatures it knows:
```json
{ "seconds": 600, "packets": 182334, "lost": 12, "signatures": 53754, "signatures_failed": 1 }
```
→ `204`. The report is about the token that sends it and takes the place of the last one.

**`GET /api/v1/sensors`** — `viewer`+
```json
{
  "sensors": [
    {
      "id": "0b0f8a4e-…", "name": "sensor-1",
      "heard_at": "2026-12-28T11:58:04Z",
      "token_expires_at": "2027-03-01T09:00:00Z",
      "report": { "received_at": "2026-12-28T11:52:01Z", "seconds": 600, "packets": 182334, "lost": 12,
                  "signatures": 53754, "signatures_failed": 1 },
      "problems": []
    }
  ],
  "rules": { "ran_at": "2026-12-28T11:55:00Z", "stopped": false, "unfinished": null, "without_case": 0 }
}
```
Every token that has reported and is not revoked, by name. `heard_at` counts records and reports.
`problems`, the worst first: `access_ended` (the token ran out), `silent` (nothing for an hour), `refused` (AegisNet could
use none of the records of the last hour), `hears_nothing`, `loses_packets` (more than 5 % of at least 1,000),
`no_signatures`, `access_ends_soon` (within 14 days). The two about packets need a report over five minutes or more.
`stopped` is true when there is a sensor and no rule has done its work for an hour, or for three
`SWEEP_CADENCE_MINUTES` if that is longer. `unfinished` names the newest hours of the last day that a rule did not
finish: `{ "rule_id", "window_start", "window_end", "why" }`, where `why` is `failed`, `too_many_records` (more than the
rules read at once) or `too_many_alerts` (more than one window raises; the clearest ones are stored). `without_case` counts
the alerts of the last week that have waited for a case for more than an hour.

### Assets

**`POST /api/v1/assets`** — `analyst`+
```json
{
  "hostname": "lab-web-01",
  "environment": "lab",
  "owner": "platform-team",
  "criticality": 4,
  "tags": ["web", "dmz"],
  "description": "Lab web server",
  "networks": [{ "cidr": "192.0.2.10/32", "is_primary": true }]
}
```
Only `environment` is required. `criticality` is 1–5 (3 if left out); a `cidr` has no host bits set, and
at most 32 are allowed; `tags` are at most 20, each of 1–32 characters of `a-z 0-9 -`.
→ `201` with the asset as stored. A network that overlaps one of another active asset is
`409 network_overlap`.

**`GET /api/v1/assets`** — `viewer`+ · filters `environment`, `criticality_min`, `tag`, `q` (part of a
hostname or of an owner), `include_inactive`.

**`GET /api/v1/assets/{asset_id}`** — `viewer`+

**`PATCH /api/v1/assets/{asset_id}`** — `analyst`+ · a partial update, audited with what it was before and
after. A field that is left out keeps its value, and `networks` replaces the whole list. `null` empties
the hostname, the owner or the description, and is a `422` for anything else, because an asset has to have
the rest. An asset that is activated again is a `409` if another one has its address by now.

**`DELETE /api/v1/assets/{asset_id}`** — `admin` · deactivates it (`is_active: false`); what points at it
stays.

**`POST /api/v1/assets/bulk`** — `admin` · `{ "assets": [ … ] }`, at most 500, all or none →
`201 { "created": [ … ] }`.

**`GET /api/v1/assets/resolve?ip=192.0.2.10`** — `viewer`+ · which asset owns an address. The most specific
network wins, then a primary one, then the oldest asset: the same rule the detectors use.
`{ "matched": true, "ip": "…", "asset": { … }, "matched_cidr": "192.0.2.10/32" }`, or
`{ "matched": false, "ip": "…", "asset": null, "matched_cidr": null }`.

### Events (read-only)

**`GET /api/v1/events`** — `viewer`+

| Filter | Notes |
|---|---|
| `from` / `to` | ISO-8601, required together; max span 30 days |
| `event_type` | `alert`, `flow`, `dns`, `http`, `tls` and the other stored types; repeatable |
| `src_ip` / `dest_ip` | exact or CIDR |
| `dest_port` | int, repeatable |
| `flow_id` | bigint |
| `batch_id` | uuid |
| `asset_id` | uuid — resolves via `asset_networks` |
| `limit` / `cursor` | newest first |

> `event_time` is when the event happened, which for a **flow** record is `flow.start` rather
> than the record's own timestamp — Suricata stamps a flow record when it emits it (ADR-022).
> The emission time is in the event's `payload`.

Returns the columns of the event, and its `payload` for `analyst`+ only; it is `null` for a viewer. The
`X-Query-Duration-ms` header says how long the query took.

**`GET /api/v1/events/{event_id}`** — `analyst`+ · one event with its payload.

**`GET /api/v1/events/stats`** — `viewer`+ · `{ total, by_type, by_hour }` over a window. Filters: `from`,
`to`, `event_type`, `asset_id`.

### Audit (read-only)

**`GET /api/v1/audit`** — `admin` · newest first. Filters: `action`, `actor` (a user id), `result`, `from`,
`to`. An entry names the account in `actor_user_id` or the service token in `actor_token_id`, and says in `actor_name`
what either is called now. Two can have the same name, so the id is what counts. Nothing changes or deletes an entry
through the API. [`SECURITY.md`](../SECURITY.md) lists the actions.

---

## Acceptance criteria

- [x] OpenAPI docs generated and reachable at `/docs` (disabled when `ENV=production`) — `tests/integration/test_meta.py`.
- [x] Every route has an explicit permission dependency; a test enumerates routes and fails on any route without one — `tests/security/test_rbac.py`.
- [x] Posting the committed synthetic sample twice yields identical stored-event counts (idempotency test) — `tests/db/test_ingest_store.py`, `make demo-ingest` twice.
- [x] Oversized body, oversized line, deep JSON, and traversal attempts all return `4xx` and are audit-logged — an oversized body is refused with `413` and audited as `ingest.refused`; an oversized line or deep JSON becomes a reject row with a reason code inside an audited batch; a traversal attempt in `dataset_id` is refused with `422` by validation and audited as `ingest.refused` naming the field, never the value (`tests/integration/test_ingest_routes.py`).
- [x] `GET /api/v1/assets/resolve` returns the most specific CIDR match under an overlapping-network fixture — `tests/db/test_asset_store.py`, `tests/integration/test_asset_routes.py`.
- [x] `viewer` cannot read `events[].payload`; `analyst` can. Asserted in the RBAC matrix test — `tests/security/test_rbac.py`, `tests/integration/test_event_routes.py`.
