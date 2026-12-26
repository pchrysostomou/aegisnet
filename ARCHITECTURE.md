# AegisNet — System Architecture

Status: **Target design; §0 says what of it is on `main` at `v1.0.0`.** The rest is the design the
code was built towards, which is why parts of it still read as a plan. Where the plan and the code
differ, §0 is the row that was checked against the code, and the
[evidence log](docs/history/status-log.md#evidence) records the checks.
Last updated: 2026-12-26 (reconciled against the code at the `v1.0.0` release gate; the later changes are marked)

---

## 0. Implementation status at `v1.0.0`

| Part of this document | State on `main` |
|---|---|
| §1 layering and `domain/` purity | Implemented and enforced by import-linter in CI (two contracts) |
| §2 `api`, `worker`, `db`, `broker/cache`, `web` | Running: FastAPI api with auth, RBAC, audit and rate limits; Dramatiq worker with seven actors (`import_dataset`, `import_upload`, `run_detectors`, `recompute_baselines`, and the three periodic ones — `scheduled_sweep`, `nightly_baselines`, `nightly_retention`); PostgreSQL 16 with three roles (app, migrator, and the retention role, which holds the only `DELETE` on the four retained tables — the app role's one `DELETE` grant is on `asset_networks`, which `PATCH /assets/{id}` replaces wholesale); Redis 7 as broker, limiter and denylist; the Next.js 16 analyst dashboard |
| §2 `scheduler` (periodiq) | Deferred by ADR-010; **delivered with the detectors (ADR-020)**: a sixth service sending the ten-minute sweep and the nightly baseline recompute, and the nightly retention prune (ADR-033) |
| §2 `perplexity` client | Implemented (ADR-029 – ADR-032): the redaction boundary, the hardened client, the brief schema and its citation and safety checks, two append-only tables and the dashboard panel. **Off by default, and no outbound call has ever been made from this repository** |
| §3 ingest → validate → persist → enqueue | Implemented: HTTP and registry import, capped spool, per-line rejects, idempotent `event_hash`, audit per batch |
| §3 detectors, baselines, correlation, redaction, briefs, export | All implemented: detectors, baselines and alert storage; correlation and the incident workflow (ADR-023 – ADR-025); the redaction boundary and briefs (ADR-029 – ADR-031); the deterministic `report.md` export (ADR-032). One of them runs somewhere other than §2's table says: a brief is generated in the request path rather than by the worker. Correlation was an operator command until 2026-12-26 and now follows every sweep in the worker (ADR-039) |
| §4 trust boundaries | Mitigations in place with named tests for every boundary. TB-3 and TB-4 arrived with the investigation brief and are no exception: §6's matrix is thirty-seven rows, every one of them a `test` row (`THREAT_MODEL.md`) |
| §6 topology | Six services, loopback only, samples mounted read-only, `ingest_spool` volume shared by api and worker; plus the opt-in lab on its own `internal: true` network (ADR-021), which the application stack never starts |
| §7 failure modes | Redis down: login, ingest and a brief request fail closed (`429`), reads proceed; malformed lines become rejects; a detector exception is isolated per rule and recorded in `detector_runs`. The two Perplexity rows are implemented and asserted against an `httpx.MockTransport` only — **no outbound call has ever been made from this repository**, so how the real API fails is unobserved |

## 1. Architectural style

A **modular monolith** backend with an out-of-process worker tier, plus a separate frontend app.

Why not microservices: the domain is small, the transactions are cross-cutting (ingest → normalize → detect →
correlate), and a reviewer must be able to run everything with one command. Why not a single process: detection
sweeps, baseline recomputation, and Perplexity API calls are long-running and must not block the request path.

Backend layering is strict, and two import-linter contracts enforce it in CI:

```mermaid
flowchart TB
    entry["<b>api/ · workers/ · cli.py</b><br/>routers, the permission dependency, DTOs, actors, operator commands"]
    services["<b>services/</b><br/>ingest · assets · event reads · auth · audit · detection and baselines<br/>correlation and incidents · briefs · reports · retention"]
    adapters["<b>adapters/</b><br/>SQL stores and migrations · Redis limiter, denylist and budget<br/>spool and dataset registry · queue · the Perplexity client"]
    domain["<b>domain/</b><br/>EVE and Zeek parsing · asset and auth rules · the five detectors and severity<br/>correlation · redaction · the brief and report contracts · ports and value objects<br/><i>no I/O, no ORM, no clock</i>"]
    entry --> services --> adapters --> domain
    services --> domain
```

Each layer may depend only on the ones below it, and `domain/` imports no infrastructure at all.
That is what makes the five detectors and the redactor unit-testable against fixtures with no
database. Services reach storage through the Protocols in `domain/ports.py`, so the whole HTTP
surface runs in the test suite against in-memory fakes with a settable clock.

## 2. Components

| Component | Tech | Responsibility |
|---|---|---|
| `web` | Next.js 16 (App Router), TypeScript; no CSS framework — the dashboard shipped on one stylesheet and declined the planned Tailwind | Analyst dashboard |
| `api` | Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2.0 (async), Alembic | REST API, auth/RBAC, validation, rate limiting, audit logging, enqueue jobs |
| `worker` | Dramatiq | Normalization, detector sweeps, correlation, baseline recompute, Perplexity brief generation |
| `scheduler` | periodiq (Dramatiq companion) | Periodic detector sweep (every 10 min, 60 min lookback) + nightly baseline recompute + nightly retention prune (ADR-033) — **in the stack (ADR-020)**; a completed ingest batch also queues its own sweep |
| `db` | PostgreSQL 16 | System of record; JSONB for event payloads and evidence |
| `broker/cache` | Redis 7 | Dramatiq broker, rate-limit counters, the daily brief budget, the access-token denylist. The Perplexity response cache is **not** here — it is per-process inside the client, which is exactly why the budget had to move to Redis (three processes held three counters) |
| `perplexity` | External HTTPS | Sole external egress, via a single hardened client module |

### Background-work decision: **Dramatiq** (with periodiq)

Chosen over Celery and RQ. Justification:

1. **Per-actor reliability primitives are first-class.** `max_retries`, exponential backoff with jitter, and
   `time_limit` are declared on the actor itself. The Perplexity integration and detector sweeps both need
   exactly this, and Celery requires more configuration ceremony to get equivalent behaviour safely.
2. **Deterministic testing.** Dramatiq ships `StubBroker` + `Worker`, so integration tests can enqueue a job,
   `join()` the queue, and assert on database state inside pytest with no live Redis and no `eager` mode
   caveats. This directly serves the requirement that detectors and correlation have real integration tests.
3. **Smaller surface, less foot-gun.** Celery's configuration space (result backends, prefetch, ack semantics,
   protocol versions) is the largest source of "works locally, breaks in CI" issues in a portfolio project.
   AegisNet needs a job queue, not a distributed task framework.
4. **RQ rejected** because its retry/scheduling story is thinner and its worker model is fork-per-job, which is
   a poor fit for repeated detector sweeps that benefit from a warm process.

Trade-off accepted: a smaller ecosystem and fewer StackOverflow answers than Celery. Mitigation: the job layer
is thin and confined to `adapters/queue/`, so swapping brokers later is a contained change.

## 3. Data flow

```mermaid
flowchart TB
    subgraph LAB["Isolated Docker lab / offline datasets"]
        SURI["Suricata<br/>eve.json"]
        SYN["Synthetic EVE<br/>generator (in-repo)"]
        PUB["Public dataset<br/>(optional, offline)"]
    end

    subgraph EDGE["Trust boundary 1 — untrusted input"]
        ING["POST /api/v1/ingest/eve<br/>+ whitelisted file import"]
    end

    subgraph API["api service (FastAPI)"]
        AUTH["Auth + RBAC<br/>+ rate limit"]
        VAL["Pydantic validation<br/>+ size/line caps"]
        AUD["Audit logger"]
        READ["Read API<br/>incidents / alerts / assets"]
        EXP["Markdown report<br/>renderer"]
    end

    subgraph WORK["worker + scheduler (Dramatiq)"]
        NORM["Normalizer"]
        DET["Detector engine<br/>D-001..D-005"]
        BASE["Baseline<br/>recompute"]
        CORR["Correlation engine"]
        RED["Redactor →<br/>CaseEvidencePacket"]
        PXC["Perplexity client<br/>timeout/retry/cache"]
        BV["Response schema<br/>validator + citation check"]
    end

    subgraph DATA["Persistence"]
        PG[("PostgreSQL 16<br/>events, assets, alerts,<br/>incidents, briefs, audit")]
        RD[("Redis 7<br/>broker, cache,<br/>rate limits")]
    end

    subgraph EXT["Trust boundary 3 — external egress"]
        PPLX["Perplexity API"]
    end

    UI["Next.js dashboard"]

    SURI --> ING
    SYN --> ING
    PUB --> ING
    ING --> AUTH --> VAL --> PG
    VAL -.enqueue.-> RD
    AUD --> PG

    RD --> NORM --> PG
    NORM -.enqueue.-> DET
    PG --> DET --> PG
    BASE --> PG
    DET -.enqueue.-> CORR --> PG

    PG --> RED --> PXC
    PXC <-->|"HTTPS, redacted<br/>packet only"| PPLX
    PXC --> BV --> PG
    PXC <--> RD

    UI -->|"JWT, RBAC"| READ
    UI --> EXP
    READ --> PG
    EXP --> PG

    classDef untrusted fill:#3a1f1f,stroke:#c0504d,color:#fff
    classDef external fill:#1f2a3a,stroke:#4a7ebb,color:#fff
    class LAB,EDGE untrusted
    class EXT external
```

### An upload, end to end

```mermaid
sequenceDiagram
    autonumber
    participant S as Sensor
    participant A as api
    participant R as Redis
    participant W as worker
    participant P as PostgreSQL
    S->>A: POST /api/v1/ingest/eve?source_label=…&mode=async<br/>X-Ingest-Token + NDJSON body
    A->>A: authenticate · ingest.write · per-token limits · body cap
    A->>A: mint a spool name, stream the body into it
    A->>P: open batch (provenance, actor id)
    A->>P: audit ingest.batch_created
    A->>R: enqueue import_upload(batch_id, spool_name, label)
    A-->>S: 202 Accepted + poll_url
    R->>W: message (ids only)
    W->>W: read spool lines · limits · sanitise · validate · normalise · hash
    W->>P: INSERT events ON CONFLICT (event_hash) DO NOTHING · rejects · counts
    W->>W: remove the spool entry
    S->>A: GET poll_url (Bearer token with ingest.read)
    A-->>S: status complete, counts {received, stored, duplicate, rejected}
```

`mode=sync` runs the same pipeline inline for uploads of at most 1000 lines and answers
with the finished batch. Ingesting the same lines twice stores nothing the second time and
reports every line as a duplicate. An admin's `POST /api/v1/detections/sweeps` queues
`run_detectors` the same way an upload queues `import_upload`: the worker loads the interval once,
runs every rule, and writes alerts under a unique dedup key and one `detector_runs` row per rule.
It then correlates the same interval, so the alerts are filed into cases before the message is done.

### How a request is handled

```mermaid
flowchart LR
    req(["HTTP request"]) --> cid["correlation id<br/>(echoed, canonical UUID)"]
    cid --> cred{"credential?"}
    cred -->|"none / invalid"| r401["401 unauthenticated"]
    cred -->|"Bearer JWT"| user["principal: user<br/>role from the database"]
    cred -->|"X-Ingest-Token"| svc["principal: service token"]
    user --> perm{"has the route's<br/>permission?"}
    svc --> perm
    perm -->|"no"| r403["403 forbidden<br/>audited rbac.denied"]
    perm -->|"yes"| rl{"rate limit"}
    rl -->|"exceeded"| r429["429 + Retry-After"]
    rl -->|"ok"| handler["route → service → store"]
    handler --> resp(["JSON response<br/>one error envelope for every failure"])
```

## 4. Trust boundaries (summary; full analysis in `THREAT_MODEL.md`)

| # | Boundary | Crossing data | Primary control |
|---|---|---|---|
| TB-1 | Lab/dataset → API ingest | Attacker-influenced log text | Pydantic validation, size caps, no eval/format of log content, JSONB storage never rendered as HTML |
| TB-2 | Browser → API | Analyst actions | JWT auth with an optional second step, RBAC, CSRF-safe token handling, server-side state-machine validation |
| TB-3 | AegisNet → Perplexity | `CaseEvidencePacket` only | Allow-list serializer, redaction test suite, size cap, no raw log text |
| TB-4 | Perplexity → AegisNet | LLM-generated text + citations | `InvestigationBrief` schema validation, citation resolution check, render as untrusted text (no HTML injection, links `rel="noopener noreferrer nofollow"`) |
| TB-5 | API → worker | Job payloads | Ids only, never blobs; worker re-reads from DB |

## 5. Key design decisions (ADR summaries)

**ADR-001 — Store both raw-ish payload and promoted columns.** Events keep a validated JSONB `payload` plus
typed columns for the fields detectors actually query (`src_ip`, `dest_ip`, `dest_port`, `proto`, `event_type`,
`bytes_toserver`, `bytes_toclient`, `dns_query`). Rationale: detectors stay fast and indexable while nothing
useful from EVE is lost. Cost: some duplication; accepted.

**ADR-002 — Detectors are pure functions over a window.** Signature `detect(window: EventWindow, params: RuleParams) -> list[DetectionResult]`.
Rationale: labelled positive/negative fixtures become trivial, and evaluation metrics are honest.

**ADR-003 — Two kinds of "alert".** Suricata's own signature hits are *evidence* (`events.payload.alert`),
while AegisNet detector output is an `alerts` row. Conflating them would make the evaluation meaningless.

**ADR-004 — Correlation is entity+time windowed, not graph-based.** Deterministic, explainable, cheap. Graph
correlation is a v2 idea.

**ADR-005 — Idempotent ingest by `event_hash`.** `sha256` over a canonical subset of EVE fields. Re-running the
demo does not duplicate data — critical for reproducibility.

**ADR-006 — Perplexity responses are cached by packet hash.** Deterministic demos, lower cost, and a reviewer
without an API key still sees a brief from a committed fixture in demo mode.

**ADR-007 — Frontend never talks to the database.** All access via the API, so RBAC and audit logging cannot be
bypassed.

## 6. Deployment topology (Docker Compose)

Six services: `db` (PostgreSQL 16), `redis` (Redis 7), `api` (FastAPI), `worker` (Dramatiq:
`import_dataset`, `import_upload`, `run_detectors`, `recompute_baselines` and the three periodic
actors), `scheduler` (periodiq, which sends `scheduled_sweep`, `nightly_baselines` and
`nightly_retention`; Redis only, no volume) and `web` (the Next.js dashboard). All of them share
one internal bridge network. Only `api` (8000) and `web` (3000) publish ports, and only on
`127.0.0.1`. `api` and `worker` mount `./samples` read-only at `/app/samples`, the only place a
dataset can be imported from, and share the `ingest_spool` volume where uploads wait between the
request and the actor (ADR-016). Healthchecks gate `api` on `db` and `redis`, and `web` on `api`;
the worker's and the scheduler's healthchecks are process liveness only. Readiness (`/readyz`)
covers PostgreSQL and Redis reachability and names no component in its response. Secrets come
from `.env`, which is never committed, and `.env.example` is its template.

**Least privilege in every container.** Every service sets `cap_drop: ["ALL"]` and
`no-new-privileges:true` and runs as a non-root user. The project images set `USER` in their
Dockerfiles. The official `postgres` and `redis` images start as root and drop privileges with
`gosu` or `setpriv`, which needs `CAP_SETUID` and so fails under `cap_drop: ALL`; they are started
directly as `postgres` and `redis` via `user:`, so no privilege switch is ever attempted.

**Read-only root filesystems.** Every container runs on one, with exactly the writable paths it
needs as sized `tmpfs` mounts. Those were measured rather than guessed: `docker diff` against a
stack that had been up for seven hours showed that `db` writes only its socket directory, that
`api`, `worker` and `scheduler` write only under `/tmp`, and that `redis` and `web` write nothing
at all. A policy test pins that list, so widening it is a decision rather than a line somebody adds
(ADR-037).

**Base images are pinned by minor tag, not by digest.** Why, and what the image scan covers
instead, is residual risk R-10 in `THREAT_MODEL.md`. Findings in the pulled datastore images go to
the job log rather than to the Security tab (ADR-038).

**Three database roles**, created by `infra/postgres/init/01_roles.sh`. `aegisnet_migrator` owns
the schema. `aegisnet_app` is the runtime role and never receives DDL rights. `aegisnet_retention`
is the only role that may `DELETE` from the four tables with a retention period, and it can write
nothing anywhere, so the audit log and the brief tables stay append-only for the application even
though the deployment has a retention policy (ADR-033). The script validates every interpolated
role name and secret against a strict allowlist, fails closed, and creates no tables: the schema is
created only by `make migrate`, which runs the Alembic revisions shipped inside the package under
the migrator role (ADR-012).

**The lab is a separate stack.** The Suricata sensor (ADR-021) lives in
`infra/lab/docker-compose.lab.yml`, behind the `lab` profile, on its own `internal: true` network
with no default route, so lab traffic can never leave the host and the application stack never
starts it. It is the only place in the repository where a capability is added back after
`cap_drop: ALL`: `NET_RAW`, on the sensor alone, because no process without it can open a packet
socket. A test pins that exception to that one service.

## 7. Failure modes and degradation

| Failure | Behaviour |
|---|---|
| Redis down | Login and ingest answer `429` (limits fail closed, ADR-016); reads and the default group proceed and log an error; a queued import waits for the broker to return |
| Perplexity unreachable / 429 / 5xx | Retry with backoff, then mark brief `failed`; incident fully usable; error surfaced non-blockingly in UI |
| Perplexity returns unparseable output | Brief rejected and stored with `failure_reason` `malformed_json` or `schema_rejected`, recorded, no partial brief shown |
| Malformed EVE lines | Per-line reject into `ingest_rejects`; batch still succeeds; counts reported |
| Detector exception | Isolated per rule per window; recorded in `detector_runs` with error; other detectors continue |

## 8. Future extension: Zeek

The normalizer is an interface (`SourceNormalizer.normalize(line: str) -> NormalizedEvent | Reject`). Adding
Zeek JSON means one new implementation plus a `source_type` on `ingest_batch`. No schema change to `events` is
anticipated beyond an enum value. Deliberately out of v1 scope.
