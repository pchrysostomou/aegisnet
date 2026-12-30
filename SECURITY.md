# Security

AegisNet is a local, single-tenant security-analytics stack for a lab. It runs on one machine under
`docker compose` and binds to loopback; no deployment beyond that is supported.

This document describes the controls of the current release and how to verify them.
[`THREAT_MODEL.md`](THREAT_MODEL.md) has the threats they answer. The API contract is in four
documents: [sign-in, accounts, ingest, assets, events and audit](docs/api-milestone-1.md),
[detections](docs/api-milestone-2.md), [incidents](docs/api-milestone-3.md), and
[briefs and the Markdown export](docs/api-milestone-5.md).

## Reporting a vulnerability

Use GitHub's private vulnerability reporting on this repository (**Security → Report a
vulnerability**). Please do not open a public issue for anything exploitable. Include the commit, the
steps, and what you observed; a proof of concept against the committed synthetic corpus is welcome.

AegisNet is finished and no longer maintained. This is its last release, and no fix is promised.

## Authentication

| Credential | Who | Form | Lifetime | Storage |
|---|---|---|---|---|
| Password | users | Argon2id (`argon2-cffi` defaults) | until changed | hash only |
| Second step | users who turned it on | six digits from an authenticator app (RFC 6238) | 30 s, one step early or late, once | a random salt; the secret is derived from it and `SECRET_KEY`, and never stored |
| Recovery code | the same users | ten codes of 80 random bits, shown once | until used, or the second step is turned off | sha256 only |
| Sign-in challenge | a user between the two steps | signed statement that the password was right | 5 min, one sign-in | not stored; its `jti` is remembered in Redis once used |
| Reset code | a user an operator let back in | 80 random bits, printed once | 1 hour by default, a day at most, once | sha256 only |
| Access token | users | HS256 JWT, `Authorization: Bearer` | 15 min (`ACCESS_TTL_SECONDS`), or until its session ends | not stored; its `jti` is the id of the refresh token issued with it |
| Refresh token | users | 32 random bytes, `HttpOnly; Secure; SameSite=Strict` cookie scoped to `/api/v1/auth` | 14 days (`REFRESH_TTL_DAYS`), rotated on every use | sha256 only |
| Service token | sensors, CI | 32 random bytes, `X-Ingest-Token` | ≤ 365 days, set at creation | sha256 only |

- **Password policy** is length only, 12–128 characters, no leading or trailing whitespace.
  Composition rules are deliberately absent.
- **Login** answers the same `401 invalid_credentials` body for an unknown address, a wrong password,
  an inactive account and a locked account, and each of the four costs one Argon2id verification, so
  the time does not tell them apart either. The reason goes to the audit trail, never to the caller.
- **Lockout**: after `LOGIN_MAX_FAILURES` (5) consecutive failures the account is locked for
  `LOGIN_LOCKOUT_MINUTES` (15), and **each further failure doubles the lock** up to
  `LOGIN_LOCKOUT_MAX_MINUTES` (60): 15, 30, 60, 60 … The counter goes back to zero on a successful
  login, and a lock that nobody has touched for `LOGIN_FAILURE_RESET_HOURS` (24) is forgotten.
  Attempts on one account are settled one after another, so sending many at once buys no more of them.
  `make unlock-user EMAIL=…` clears the counter and the lock, and its audit entry is written in the
  same transaction. The [rate limits](#rate-limits) are wider than the lock, so its owner gets in at once.
- **Two-step sign-in** is each user's own choice, on the account page. With it on, a right password
  answers with the challenge and no session; `POST /auth/login/mfa` finishes with a code from the
  phone or a recovery code. A code is accepted and used up in one statement, so it works once even for
  two requests that arrive together. Wrong codes count towards the same lock as wrong passwords, and
  the count is cleared only when both steps have succeeded.
- **A change to how you sign in ends every session** of that user, the browser that made it included:
  turning the second step on or off, changing the password, resetting either. Every session carries
  the user's `session_epoch`, which is raised in the same transaction as the change and compared on
  every request. Each change made while signed in asks for the password again, and a wrong one counts
  towards the lock.
- **Changing `SECRET_KEY` voids every enrolled phone**, because the secret in it is derived from the
  key. Recovery codes do not depend on it: one signs in and another turns the second step off, so that
  it can be set up again. `make reset-mfa EMAIL=…` does the same for somebody who has none
  ([ADR-040](docs/adr/ADR-040-a-second-step-the-database-cannot-give-away.md)).
- **Access tokens** carry `iss`, `sub`, `role`, `email`, `epoch`, `iat`, `exp` and `jti`. Verification
  requires every claim but `email`, checks the signature and the issuer, and checks `exp` and `iat`
  against the service clock with 30 s of tolerance, so a token whose lifetime exceeds policy is refused
  even if it was signed with the real key. One whose role is no longer the stored role is refused as
  well, and so is every token of a closed account: `make change-user` counts from the next request.
- **Refresh tokens** rotate on every use, in one statement, so of two uses at the same moment only one
  counts. Presenting a rotated or revoked token is treated as theft: the whole chain is revoked,
  `auth.refresh_reuse_detected` is audited, and the cookie is cleared. A token from before a change to
  how its owner signs in is only refused, without that alarm.
- **A session is over when PostgreSQL says so.** An access token names the refresh token that was
  issued with it, and a request is accepted only while that chain is open. Signing out, a replayed
  refresh token and a change to how one signs in therefore end the access tokens at once as well, and
  none of it depends on Redis
  ([ADR-042](docs/adr/ADR-042-a-session-ends-where-it-is-stored.md)).
- **The dashboard** keeps both tokens in cookies of its own, `HttpOnly` and `SameSite=Lax`. No script
  in the page can read them, and the browser never learns the API's address. The browser drops them
  after twelve hours without use, long before the refresh token itself would run out
  ([ADR-026](docs/adr/ADR-026-the-dashboard-holds-the-session-and-the-browser-holds-nothing.md)).
  Every page also says what it may run: the scripts that were sent with it, and nothing that somebody
  got into a name, a note or a brief. It loads nothing from another machine and sends no form to one
  ([ADR-054](docs/adr/ADR-054-a-page-runs-only-what-was-sent-with-it.md)).
- **Service tokens** are the only credential ingest sensors hold. They carry the `ingest_service` role
  and can do nothing but ingest, report on their own sensor and read the version route. They are
  minted, renewed and revoked from the operator CLI (`make create-service-token`,
  `make renew-service-token`, `make revoke-service-token`) and printed exactly once. A renewed token
  keeps its name and gets a new secret, and the old secret ends at that moment.
- **Users** are created only from the operator CLI (`make create-user`). The password is read from
  stdin, never from argv, so it stays out of shell history and process lists. There is no
  self-registration. `make change-user EMAIL=…` gives an account another role (`ROLE=…`) or closes it
  (`ACTIVE=no`). Closing it ends every session and any reset code. The account itself stays, because
  notes and audit entries name it, and `ACTIVE=yes` opens it again.
- **A forgotten password** needs an operator. `make reset-password EMAIL=…` prints a one-time code; its
  owner chooses the new password at `/reset`, so the operator neither picks it nor sees it. A new code
  replaces the last one, and using it leaves the second step on. Nothing sends mail: the code is handed
  over by whatever means the two already trust. A wrong, used or expired code gets one answer.

`SECRET_KEY` must be at least 32 bytes; the application refuses to start otherwise. `make bootstrap`
generates one. Access tokens are signed with it. The sign-in challenge and the two-step secrets each
get a key of their own derived from it, so a challenge can never be read as an access token. The
secrets that the application reads from `.env` are redacted from the JSON logs by value, and any field
whose name looks like a credential by its name.

## Authorisation

Every route declares the permission it needs through one FastAPI dependency; a security test
enumerates the router and fails on any route without one. The allowlist of credential-free routes is
exactly `GET /healthz`, `GET /readyz`, `POST /api/v1/auth/login`, `POST /api/v1/auth/refresh`,
`POST /api/v1/auth/login/mfa` and `POST /api/v1/account/password/reset`; the last two check the sign-in
challenge and the reset code in the request itself. A present-but-invalid credential is refused with
`401`, never downgraded to anonymous. A denial is `403 forbidden` and is audited as `rbac.denied` with
the route and the permission.

| Permission | viewer | analyst | admin | ingest_service |
|---|:-:|:-:|:-:|:-:|
| `meta.read` — `/api/v1/meta/version` | ✓ | ✓ | ✓ | ✓ |
| `auth.self` — `/auth/me`, `/auth/logout`, one's own second step and password under `/account` | ✓ | ✓ | ✓ | |
| `assets.read` — list, get, resolve | ✓ | ✓ | ✓ | |
| `events.read` — list, stats (no payload) | ✓ | ✓ | ✓ | |
| `alerts.read` — alerts, alert detail with its sensor evidence, the rule registry | ✓ | ✓ | ✓ | |
| `incidents.read` — cases, their alerts, timeline, notes and the Markdown export, the known services, how the sensors are doing | ✓ | ✓ | ✓ | |
| `briefs.read` — investigation briefs on a case | ✓ | ✓ | ✓ | |
| `assets.write` — create, patch | | ✓ | ✓ | |
| `events.payload` — payload in lists, `GET /events/{id}` | | ✓ | ✓ | |
| `ingest.read` — batches, rejects | | ✓ | ✓ | |
| `detections.read` — detector runs and baselines | | ✓ | ✓ | |
| `incidents.write` — status transitions, notes, taking a service off the list of known ones | | ✓ | ✓ | |
| `briefs.generate` — ask for a brief (spends budget, sends a packet outward) | | ✓ | ✓ | |
| `assets.admin` — bulk create, deactivate | | | ✓ | |
| `ingest.write` — `POST /ingest/eve`, `POST /ingest/zeek/conn`, `POST /ingest/zeek/dns` | | | ✓ | ✓ |
| `sensors.report` — `POST /sensors/report`, about the sensor that the token belongs to | | | | ✓ |
| `ingest.import` — `POST /ingest/import` | | | ✓ | |
| `audit.read` — `GET /audit` | | | ✓ | |
| `detections.run` — `POST /detections/sweeps`, `POST /detections/baselines/recompute` | | | ✓ | |

Roles nest (viewer ⊂ analyst ⊂ admin) and a service token is not a user: it cannot read its own
batches, and nobody, an administrator included, can report on a sensor in its place. The matrix is `ROLE_PERMISSIONS` in `backend/src/aegisnet/domain/auth.py` and is asserted role
by route in `backend/tests/security/test_rbac.py`.

The operator CLI asks for no permission. Whoever can run it holds the host, `.env` and the database
already (THREAT_MODEL TB-6).

## Audit trail

`audit_log` is append-only for the runtime role (`SELECT`, `INSERT`; `UPDATE`, `DELETE` and `TRUNCATE`
are refused by PostgreSQL, proven by `backend/tests/db/test_grants.py`). Each row carries the action,
target, result, actor (user id or service-token id), client address, correlation id and a bounded
detail object. For anything done in the dashboard the client address is that of the `web` container.
`detail` is sanitised before it is written: keys that look like credentials (`password`, `secret`,
`token`, `api_key`, `authorization`, `cookie`, `credential`) are dropped, control characters are
stripped, values are capped at 512 characters, at most 32 keys and one level of nesting are kept.

| About | Actions |
|---|---|
| Signing in | `auth.login_success`, `auth.login_failed`, `auth.mfa_challenged`, `auth.reauthentication_failed`, `auth.password_reset_refused`, `auth.refresh`, `auth.refresh_reuse_detected`, `auth.logout` |
| Accounts | `user.created`, `user.changed`, `user.unlocked`, `user.password_changed`, `user.password_reset_issued`, `user.password_reset`, `user.mfa_setup_started`, `user.mfa_enabled`, `user.mfa_disabled`, `user.mfa_reset`, `service_token.created`, `service_token.renewed`, `service_token.revoked` |
| Permissions | `rbac.denied` |
| Ingest | `ingest.batch_created`, `ingest.import_requested`, `ingest.refused` |
| Inventory | `asset.created`, `asset.bulk_created`, `asset.updated`, `asset.deactivated` |
| Detection | `detection.sweep_requested`, `detection.baselines_requested` |
| Cases | `incident.status_changed`, `incident.status_change_refused`, `incident.note_added`, `known_service.removed`, `brief.generated`, `report.exported` |
| Retention | `retention.started`, `retention.pruned` |

Admins read the trail at `GET /api/v1/audit` (newest first, filters, keyset cursors) and on the
dashboard's audit page.

Signing in with the second step writes which kind of code finished it, and `auth.mfa_challenged` on its
own is worth reading: a right password that no code follows is what a stolen password looks like from
here. What an operator changes about an account (`user.changed`, `user.unlocked`, `user.mfa_reset`,
`user.password_reset_issued`) is written in the same transaction as the change. No entry holds a code or a
password.

An incident transition writes `incident.status_changed` on success and `incident.status_change_refused`
with `result: denied` when the workflow forbade the move or another analyst had already moved the case;
the detail names the statuses and the reason, never the analyst's own words. A note writes
`incident.note_added` carrying only the note's id and its length. **No analyst free text reaches this
table**: the 512-character cap and the control-character strip would make an audited copy differ from
the note it claims to be, and the credential-key filter cannot see into prose. The text lives in
`incident_notes`, and a closure reason lives on the case and in its timeline (ADR-024).

The retention job writes `retention.started` with the cutoff of each table before it removes anything, and
`retention.pruned` when it is over: how many rows went from each table and the oldest cutoff it used, never
a row it removed. A run that the database cut off writes the second with `result: error`, the rows that were
gone by then and the reason. A run that was stopped from outside, as by an update in the middle of it, has a
start and no end. Both are written by the **app** role, which cannot delete; the deleting is done by
`aegisnet_retention`, a third role holding `SELECT, DELETE` on the four tables with a period and no ability
to write anywhere. That split is what lets `audit_log` stay append-only for the application while still
having a bound, and it means a deletion with no trace would need two credentials (ADR-033).

Exporting a case as Markdown writes `report.exported` with the case number and the document's size in
bytes, never the document. It is the only **read** that writes an audit row, and it is deliberate: an
export is the whole case as plain text in a file somebody can forward. It appends nothing to the case
itself, so two exports are the same bytes as long as the case, the inventory entries of its assets and
the records behind its names have not changed (ADR-032, ADR-049).

Asking for a brief writes `brief.generated`: `success` when one was produced, `error` when it could not
be, with the reason. The detail carries the version, the status, the source, whether anything in it is
marked `UNVERIFIED`, and the **SHA-256 of the evidence packet**: which question was asked, not the
question itself and not the answer. The packet is written nowhere, because a copy of it would be a
second, quieter record of the same evidence. It can be built again from the case only as long as the
case has not changed, because the status, the alerts and their last sighting are in it; the hash is what
makes two attempts comparable. The brief's own words live in `investigation_briefs`, which is
append-only for the same reason this table is (ADR-031).

`make brief` and `make export` go through the same services and write the same entries, with `via: cli`
in the detail and no actor.

## Rate limits

Fixed windows in Redis, one counter per limit, subject and window; `429` with `Retry-After` when
exceeded.

| Limit | Default | Subject | If Redis is down |
|---|---|---|---|
| Login, per account | `RATE_LIMIT_LOGIN_PER_15MIN` (20) | account (hashed) | refuse (`429`) |
| Login, per address | `RATE_LIMIT_LOGIN_IP_PER_15MIN` (50) | client address | refuse (`429`) |
| The second step | the same two numbers, counted apart from the password step | client address, and the account once its challenge has been checked | refuse (`429`) |
| Reset codes | `RATE_LIMIT_LOGIN_IP_PER_15MIN` (50) | client address | refuse (`429`) |
| Changing how one signs in | `RATE_LIMIT_LOGIN_PER_15MIN` (20), one budget for each of the four changes | user | refuse (`429`) |
| Uploads (`/ingest/eve`, `/ingest/zeek/*`) | `RATE_LIMIT_INGEST_PER_MIN` (30) | token or user | refuse (`429`) |
| Bytes uploaded | `RATE_LIMIT_INGEST_BYTES_PER_HOUR` (200 MiB) | token or user | refuse (`429`) |
| Reads | `RATE_LIMIT_READ_PER_MIN` (120) | user or token | allow, log an error |
| Everything else | `RATE_LIMIT_DEFAULT_PER_MIN` (60) | user or token; the client address for `/auth/refresh` | allow, log an error |
| Brief asks, per case | `BRIEF_INCIDENT_DAILY_LIMIT` (10) / UTC day | the incident | refuse (`429`) |
| Brief asks, per analyst | `BRIEF_USER_DAILY_LIMIT` (20) / UTC day | the user | refuse (`429`) |
| Outbound briefs | `BRIEF_DAILY_BUDGET` (50) / UTC day | the whole deployment | refuse; the counter is the cap |

`/healthz`, `/readyz`, `GET /auth/me` and `POST /auth/logout` have no limit.

- **Without Redis**, the routes an attacker would push on refuse, and reads go on, so an analyst is not
  locked out by a cache outage. Whoever is signed in stays signed in, because no session is kept there.
  A request that has to queue work answers `503 service_unavailable` with `Retry-After`, and so does
  every request that needs PostgreSQL while it cannot be reached.
- **The client address is the transport peer.** Proxy headers are not trusted, because nothing
  terminates TLS in front of the API. The dashboard is one peer: everybody who signs in through it
  shares the per-address budget (THREAT_MODEL R-9).
- **The budget for briefs is one number for the deployment**, because the API and the CLI each hold
  their own client and two private counters are two caps. An ask past it is not a `429`: it is a stored
  brief with `failure_reason: budget_exhausted`. The two limits above it belong to the API; an operator
  who asks from the command line is held by the budget alone.
- **One limit is not a counter.** `INGEST_UPLOAD_TIMEOUT_SECONDS` (120 s) bounds how long a request body
  may take to arrive. Every other ingest limit bounds a *size*, and no size cap is ever reached by a
  body delivered one byte at a time; past the deadline the partial upload is discarded, the refusal is
  `408 request_timeout`, and it is audited as `ingest.refused` like any other (T-1.4).
- **Statement budgets.** Rate limits bound what a caller may ask for; `DB_STATEMENT_TIMEOUT_MS` (5 s)
  bounds what the database then spends on it. The worker, the CLI and the retention prune get
  `DB_JOB_STATEMENT_TIMEOUT_MS` (5 min), because a sweep over 200 000 events legitimately does more work
  than a request should, and the migrator gets none at all: an index build over a populated table must
  never be cancelled half way. A cancelled statement answers `503 service_unavailable`: the query asked
  for too much, and a narrower one may work.

`make load-test` fires whole budgets at once against a running stack, and the `Load tests` workflow does
the same against its own. [`docs/evaluation.md`](docs/evaluation.md) §10 has what came back and what it
does not cover: the hourly byte limit, and the two daily limits on briefs, which
`backend/tests/security/test_brief_limits.py` exhausts over HTTP instead.

## Ingest hardening

- A declared `Content-Length` above `INGEST_MAX_BODY_BYTES` (50 MiB) is refused before a byte is read; a
  raw body without one is streamed to the spool under the same cap and discarded the moment it crosses
  it. Both refusals are audited as `ingest.refused`. A multipart body without one is a `422`.
- `mode=sync` parses at most `INGEST_SYNC_MAX_LINES` (1000) lines inline. Larger uploads use
  `mode=async`, where the API opens the batch row and hands the worker the batch id, the name of the
  spool entry and the source label, never event data (ARCHITECTURE TB-5). The spool is a named Docker
  volume shared by the `api` and `worker` services and nothing else.
- Per-line caps (length, nesting depth, key and item counts) and the line budget per batch apply to EVE
  and Zeek uploads alike. The sanitiser strips control characters from anything that can reach a log or
  a screen and replaces half of a surrogate pair, and a line the database could not hold is rejected on
  its own (T-1.5).
- Dataset imports accept a registered dataset id only, never a path.

## The isolated lab

The lab (`infra/lab/`, [ADR-021](docs/adr/ADR-021-isolated-suricata-lab.md)) is the only part of this
repository that touches a network interface, and it is opt-in: every service carries the `lab` profile,
so nothing starts without `--profile lab`, and the application stack never starts it.

- Its network is `internal: true`, which removes the default route, **and** sets
  `com.docker.network.bridge.inhibit_ipv4`, which leaves the bridge without an address of its own. The
  second matters: without it, a container reaches whatever the Docker host listens on at the subnet's
  first address over its own on-link route, no default route required. `make lab-preflight` proves the
  result from inside a running container instead of trusting the declaration, and fails the run if
  anything answers.
- The sensor runs in **IDS mode only** and cannot act on traffic: no inline transport, no `copy-mode`,
  no IPS flag, and every rule begins with `alert`. Tests assert all of it.
- It is the one place where a capability is added back after `cap_drop: ALL`: `NET_RAW`, on the sensor
  alone, because no capability-less process can open a packet socket. The list is pinned by a test, so
  widening it is a visible decision.
- The generator has exactly one destination, the lab's own target, addressed by compose service name. A
  test walks every committed lab file and fails on any address outside documentation and private space,
  any name outside `example.test`/`example.com`, and any mention of scanning or exploitation tooling.
- A capture is written into a Docker volume, not onto the host, and reaches the operator's disk only
  through `make lab-export`. Publishing an excerpt requires `tools/sanitize_eve.py`, which strips
  content-bearing fields and then refuses to write at all if what remains holds an unclassified key, an
  address or hostname outside documentation space (anywhere, including inside a list or a URL), or a
  URL parameter whose name announces a credential. `--check` re-runs that refusal against a file as it
  sits on disk, so it is an assertion about the committed bytes.

[`docs/evaluation.md`](docs/evaluation.md) §7 is the pre-flight checklist an operator works through
before a run, and §9 records what the first run found.

## A sensor on a network of your own

The [guide](docs/live-sensor.md) has you install Suricata from your distribution. Two things run beside it. One reads
its log and talks to AegisNet, and one fetches signatures:

- `tools/send_events.py` runs as a systemd service under a user that exists only while it runs, with no
  capability. The one thing that it may write is its place in the log. It ignores proxies, does not follow
  redirects, and refuses to send its token unencrypted to anything but the machine itself, unless somebody
  starts it with `--allow-http`.
- The token is in `/etc/aegisnet-sender.env`, which only root can read. Whoever takes it can add events and
  report on that one sensor, and nothing else, and `make revoke-service-token` ends it.
- AegisNet's port stays on `127.0.0.1`. A sensor on another machine reaches it through SSH, with a key that the
  guide restricts to that one port: it opens no shell, no file and no other port. That takes a line in front of
  the key and a setting of the SSH server, because OpenSSH has no option on a key for Unix sockets.
- `aegisnet-signatures.service` asks Emerging Threats for their free signatures once a day, over HTTPS. The request
  tells them the versions of the system, of Python and of Suricata, and nothing about your network. Before that,
  `tools/home_networks.py` writes into Suricata's configuration which addresses the machine itself has. Both run as root,
  because Suricata's files belong to root, and may write to Suricata's two directories and nowhere else.
- **Those signatures are somebody else's**, and AegisNet takes them at their word (R-6). A wrong one accuses a machine,
  and a missing one is silence. None can do more than that: `infra/sensor/modify.conf` turns every action that touches
  traffic into an alert, and Suricata by itself runs no script of a signature and writes no file for one outside its
  own directory. The project's own, in `infra/sensor/aegisnet.rules`, only raise alerts.

## What is not there

- **TLS and a reverse proxy.** The API and web ports bind to `127.0.0.1` only. `COOKIE_SECURE` (`true`
  by default) marks the API's own refresh cookie. The dashboard's cookies are `Secure` at every address
  but this machine's own, where nothing crosses a network and older versions of Safari would not keep
  them. The `curl` calls in the README send credentials as headers and need no cookie.
- **A way for an administrator to require two-step sign-in**, hardware keys, a list of one's sessions,
  revoking somebody else's from the API, and user administration over HTTP. New recovery codes need the
  second step turned off and on again.
- **Encryption of what is stored.** The database's volume is as readable as the disk it is on, and so is the
  file from `make backup`, which holds every event, note and password hash. Only whoever made the file may
  read it; keep it, and the `.env` beside it, somewhere safe.
- **Image digest pinning.** Base images are pinned by tag on purpose, with the image scan as the
  compensating control; `THREAT_MODEL.md` R-10 gives the reasoning and what the scan does not cover.
- **A brief from the real Perplexity API.** The integration is built and off by default, and nobody has
  asked the real API for a brief from this repository
  ([what was checked without a key](docs/perplexity-integration.md#what-has-not-been-tried)).

## Verification

[`THREAT_MODEL.md`](THREAT_MODEL.md) §6 names the tests behind every mitigation, threat by threat. The
suites that hold this page up:

| About | Tests, under `backend/tests/` |
|---|---|
| Credentials and sessions | `unit/test_auth_domain.py`, `unit/test_auth_service.py`, `unit/test_account_service.py`, `unit/test_totp.py`, `unit/test_cli_auth.py`, `integration/test_auth_routes.py`, `integration/test_account_routes.py`, `db/test_auth_store.py`, `db/test_account_store.py` |
| Who may do what | `security/test_rbac.py`: route enumeration and the matrix |
| The audit trail and the grants | `unit/test_audit_service.py`, `integration/test_audit_routes.py`, `db/test_audit_store.py`, `db/test_grants.py`, `db/test_retention.py` |
| Limits | `unit/test_redis_adapters.py`, `integration/test_without_redis.py`, `security/test_brief_limits.py`, `db/test_statement_timeout.py`, `load/test_rate_limits.py` |
| Ingest | `unit/test_spool.py`, `integration/test_ingest_routes.py`, `security/test_payload_limits.py`, `security/test_path_traversal.py` |
| The lab and the containers | `security/test_lab_policy.py`, `security/test_compose_policy.py`, `security/test_dockerfiles.py`, `security/test_image_scan.py` |

The `stack` CI job creates a user and a service token through the CLI, proves the version route answers
`401` without a credential, ingests the synthetic corpus over HTTP with a service token, and reads the
finished batch and the audit trail as the user.
