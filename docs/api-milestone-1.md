# AegisNet — Core API: conventions, auth, ingest, assets and events (v1.0.0)

Scope: foundation, ingest, normalization, asset inventory, event read. Status: **implemented.**
Detectors and alerts ([`api-milestone-2.md`](api-milestone-2.md)), incidents
([`api-milestone-3.md`](api-milestone-3.md)), and briefs with the Markdown export
([`api-milestone-5.md`](api-milestone-5.md)) have their own contracts, which build on the
conventions, error envelope, auth and rate limits set out here.
Last updated: 2026-12-26 (two-step sign-in, the account routes and password resets, ADR-040; what the
database cannot hold)

Base path: `/api/v1`. All responses `application/json`. All request bodies validated with Pydantic v2
(`model_config = ConfigDict(extra="forbid")` on every DTO). A value that the database cannot hold is a
`422`, in a filter, a cursor or a body: a null character, half of a surrogate pair, a number past its
column, or a moment that falls outside the years 1 to 9999 once it is in UTC.

## Auth model

Ingest is never anonymous. The credential model and the full permission matrix are in
[`SECURITY.md`](../SECURITY.md).

- `Authorization: Bearer <jwt>` for user endpoints (HS256, 15 min; ADR-016).
- `X-Ingest-Token: <token>` for ingest endpoints (service tokens, `ingest_service` role; may also read `/meta/version`).
- Roles: `admin`, `analyst`, `viewer`, `ingest_service`. Every route declares a required
  permission via a FastAPI dependency; there is no implicit-allow path.

## Standard error shape

```json
{
  "error": {
    "code": "validation_failed",
    "message": "Request body failed validation.",
    "correlation_id": "3f9c1a5e-...",
    "details": [{"field": "body.events[3].timestamp", "issue": "invalid datetime"}]
  }
}
```
No stack traces, no SQL, no internal paths (T-2.7). `correlation_id` matches the server log entry.

## Rate limits (defaults, Redis-backed)

| Endpoint group | Limit |
|---|---|
| `POST /auth/login` | 5 / 15 min per IP **and** per account; 5 consecutive failures lock the account, each further failure doubling the lock from 15 minutes to a 60-minute ceiling; a lock nobody touches for 24 h is forgotten (ADR-036) |
| `POST /auth/login/mfa` | The same two limits, counted apart from the password step. The account's is only touched once the challenge has been checked |
| `POST /account/mfa/*`, `POST /account/password` | 5 / 15 min per user, one budget for each route |
| `POST /account/password/reset` | 5 / 15 min per IP |
| `POST /ingest/*` | 30 requests/min per token; 200 MB/hour per token |
| Read endpoints | 120 requests/min per user |
| Everything else | 60 requests/min per subject |

Exceeded → `429` with `Retry-After`. If Redis is unreachable, ingest and everything above it in this table refuse (`429`); reads and the default group proceed and log an error (ADR-016).

`503 service_unavailable` means that the request was fine and something it needs was not there, and
says with `Retry-After` when to send it again: PostgreSQL cannot be reached, or a job could not be
queued because Redis cannot (ADR-042). A query that took too long is a `503` as well, whose message
asks for a narrower window or page (ADR-036).

---

## Endpoints

### Health & meta

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `GET` | `/healthz` | none | Liveness. `{"status":"ok"}` |
| `GET` | `/readyz` | none | Readiness: DB + Redis reachable. `503` when not |
| `GET` | `/api/v1/meta/version` | any authed | App version, git sha, schema revision |

### Auth

**`POST /api/v1/auth/login`**
```json
{ "email": "analyst@example.test", "password": "..." }
```
→ `200 { "access_token": "...", "token_type": "bearer", "expires_in": 900 }` and a `HttpOnly; Secure;
SameSite=Strict` refresh cookie. Generic `401 invalid_credentials` on any failure (no user enumeration).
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

**`POST /api/v1/auth/refresh`** — rotates the refresh token; reuse of a rotated token revokes the chain → `401`.
**`POST /api/v1/auth/logout`** — revokes the refresh chain. `204`.
**`GET /api/v1/auth/me`** — `{ id, email, display_name, role }`.

### Account

How the calling user signs in (ADR-040). Every role but a service token has these for itself, and nobody
has them for somebody else. Each change ends **every** session of the user, the caller's included.

**`GET /api/v1/account/mfa`** — `{ enabled, enabled_at, recovery_codes_left }`.
**`POST /api/v1/account/mfa/setup`** — `{ password }` → `{ secret, uri }`, shown once. `uri` is what a QR code
carries. Nothing is on yet, and asking again makes a new secret.
**`POST /api/v1/account/mfa/enable`** — `{ code }` → `{ recovery_codes: [ten] }`, shown once.
**`POST /api/v1/account/mfa/disable`** — `{ password, code }`, where `code` may be a recovery code. `204`.
**`POST /api/v1/account/password`** — `{ current_password, new_password }`. `204`.
**`POST /api/v1/account/password/reset`** — no session; the credential is the one-time code an operator issued
with `make reset-password`. `{ code, new_password }` → `204`. A wrong, used or expired code is
`401 invalid_credentials`.

| Refusal | Status and code |
|---|---|
| The password or the code was wrong | `422 reauthentication_failed`. Not a `401`: the session is still good |
| Too many wrong ones | `429` with `Retry-After`; the account is locked, as after failed logins |
| Already on, not on, or set up again in another window | `409 conflict` |
| The new password is too short, too long, or the current one | `422 validation_failed`, field `new_password` |

Audit: `user.mfa_setup_started`, `user.mfa_enabled`, `user.mfa_disabled`, `user.password_changed`,
`user.password_reset`; refusals as `auth.reauthentication_failed` and `auth.password_reset_refused`.

### Ingest

**`POST /api/v1/ingest/eve`** — `ingest_service` or `admin`

Two content types:

1. `application/x-ndjson` — raw EVE lines, streamed and parsed line by line.
2. `multipart/form-data` — field `file` (an `.json`/`.ndjson`/`.log` file) + optional `source_label`.

Query/form parameters (validated):

| Param | Type | Default | Notes |
|---|---|---|---|
| `source_label` | str, 1–64 chars, `^[A-Za-z0-9._-]+$` | required | free-form label for provenance |
| `dataset_id` | str NULL | none | must exist in `samples/registry.yml` if supplied |
| `mode` | `sync` \| `async` | `async` | `sync` capped at 1,000 lines, for tests/demos |

Hard limits (T-1.4/T-1.5), all configurable, all enforced **before** parsing:
`max_body_bytes = 50 MB`, `max_lines = 200_000`, `max_line_bytes = 64 KB`, `max_json_depth = 12`,
`max_json_keys_per_object = 200`.

Response `202 Accepted` (async):
```json
{
  "batch_id": "9c2f...",
  "status": "normalizing",
  "events_received": 12045,
  "accepted_at": "2026-08-28T01:22:04Z",
  "poll_url": "/api/v1/ingest/batches/9c2f..."
}
```
Response `200 OK` (sync) returns the completed batch summary including `events_stored`,
`events_duplicate`, `events_rejected`.

Behaviour guarantees:
- Idempotent: a re-posted identical file yields `events_duplicate == events_received` and stores nothing new.
- Partial tolerance: bad lines land in `ingest_rejects`; the batch still completes. That includes a line
  whose numbers do not fit the columns they would go to, and one with `NaN` or `Infinity` in it, which is
  not JSON.
- Never reflects raw log content back in the response body beyond a sanitized 256-char excerpt.

**`POST /api/v1/ingest/import`** — `admin`
```json
{ "dataset_id": "synthetic-portscan-01", "source_label": "demo-run-1" }
```
Resolves `dataset_id` against the committed registry, verifies the recorded checksum, resolves the real path and
asserts it is inside `samples/`, then ingests. **No path parameter is accepted from the client** (T-1.6).
→ `202` with the same batch envelope.

**`GET /api/v1/ingest/batches`** — `analyst`+ · paginated list, filters `status`, `source_label`, date range.
**`GET /api/v1/ingest/batches/{batch_id}`** — `analyst`+ · full batch detail with counts, timings, dataset licence/citation.
**`GET /api/v1/ingest/batches/{batch_id}/rejects`** — `analyst`+ · paginated rejects with `reason_code`, `line_number`, sanitized excerpt.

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
Validation: `criticality` 1–5; `environment` enum; `cidr` parsed with `ipaddress`; overlapping CIDRs across
assets rejected with `409 network_overlap`; `tags` max 20 items, each ≤32 chars, `^[a-z0-9-]+$`.
→ `201` with the created asset.

**`GET /api/v1/assets`** — `viewer`+ · filters `environment`, `criticality_min`, `tag`, `q` (hostname substring); paginated.
**`GET /api/v1/assets/{asset_id}`** — `viewer`+
**`PATCH /api/v1/assets/{asset_id}`** — `analyst`+ · partial update; audit-logged with before/after diff.
A field that is left out keeps its value. `null` empties the hostname, the owner or the description, and is
a `422` for anything else, because an asset has to have the rest.
**`DELETE /api/v1/assets/{asset_id}`** — `admin` · soft delete (`is_active=false`); historical links preserved.
**`POST /api/v1/assets/bulk`** — `admin` · array of assets (max 500) for seeding, atomic.
**`GET /api/v1/assets/resolve?ip=192.0.2.10`** — `viewer`+ · returns the matching asset or `{"matched": false}` using
most-specific-CIDR-wins. Exists so detector/asset-resolution behaviour is testable through the API.

### Events (read-only)

**`GET /api/v1/events`** — `viewer`+

| Filter | Notes |
|---|---|
| `from` / `to` | ISO-8601, required together; max span 30 days |
| `event_type` | enum, repeatable |
| `src_ip` / `dest_ip` | exact or CIDR |
| `dest_port` | int, repeatable |
| `flow_id` | bigint |
| `batch_id` | uuid |
| `asset_id` | uuid — resolves via `asset_networks` |
| `limit` / `cursor` | keyset pagination on `(event_time, id)`; `limit` max 200, default 50 |

> `event_time` is when the event happened, which for a **flow** record is `flow.start` rather
> than the record's own timestamp — Suricata stamps a flow record when it emits it (ADR-022).
> The emission time is in the event's `payload`.

Returns promoted columns plus a **redaction-aware** `payload`. `payload` is included only for `analyst`+; `viewer`
receives promoted columns only. Response includes `X-Query-Duration-ms` for the latency NFR.

**`GET /api/v1/events/{event_id}`** — `analyst`+ · single event with full validated payload.
**`GET /api/v1/events/stats`** — `viewer`+ · counts by `event_type` and by hour over the requested window.

### Audit (read-only)

**`GET /api/v1/audit`** — `admin` · paginated, filters `action`, `actor`, `result`, date range. No mutation endpoints exist.

---

## Acceptance criteria

- [x] OpenAPI docs generated and reachable at `/docs` (disabled when `ENV=production`) — `tests/integration/test_meta.py`.
- [x] Every route has an explicit permission dependency; a test enumerates routes and fails on any route without one — `tests/security/test_rbac.py`.
- [x] Posting the committed synthetic sample twice yields identical stored-event counts (idempotency test) — `tests/db/test_ingest_store.py`, `make demo-ingest` twice.
- [x] Oversized body, oversized line, deep JSON, and traversal attempts all return `4xx` and are audit-logged — an oversized body is refused with `413` and audited as `ingest.refused`; an oversized line or deep JSON becomes a reject row with a reason code inside an audited batch; a traversal attempt in `dataset_id` is refused with `422` by validation and audited as `ingest.refused` naming the field, never the value (`tests/integration/test_ingest_routes.py`).
- [x] `GET /api/v1/assets/resolve` returns the most specific CIDR match under an overlapping-network fixture — `tests/db/test_asset_store.py`, `tests/integration/test_asset_routes.py`.
- [x] `viewer` cannot read `events[].payload`; `analyst` can. Asserted in the RBAC matrix test — `tests/security/test_rbac.py`, `tests/integration/test_event_routes.py`.
