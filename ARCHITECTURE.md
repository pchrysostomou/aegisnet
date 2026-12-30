# Architecture

AegisNet reads what a network sensor wrote down, looks for six patterns in it, groups what it finds into
cases, and gives an analyst a place to work them. This page explains how it is built and why, as of
v2.3.1. Everything in it was checked against the code.

1. [Style and layers](#1-style-and-layers)
2. [The parts](#2-the-parts)
3. [How work flows](#3-how-work-flows)
4. [Trust boundaries](#4-trust-boundaries)
5. [Decisions](#5-decisions)
6. [How it is deployed](#6-how-it-is-deployed)
7. [When a part fails](#7-when-a-part-fails)
8. [Limits of this design](#8-limits-of-this-design)
9. [Extending it](#9-extending-it)

```mermaid
flowchart LR
    sensor["Suricata or Zeek<br/>log files"]
    browser["Analyst's<br/>browser"]
    model["Perplexity<br/>(off by default)"]

    subgraph stack["AegisNet: six containers on one machine"]
        web["<b>web</b><br/>dashboard"]
        api["<b>api</b><br/>checks and answers<br/>every request"]
        worker["<b>worker</b><br/>imports files, runs the rules,<br/>opens the cases"]
        scheduler["<b>scheduler</b><br/>the clock"]
        redis[("<b>redis</b><br/>queue, counters")]
        db[("<b>db</b><br/>PostgreSQL")]
    end

    browser --> web --> api
    sensor -->|upload| api
    api --> db
    api -->|jobs| redis
    scheduler -->|jobs| redis
    redis -->|jobs| worker
    worker --> db
    api -.->|a redacted case,<br/>when an analyst asks| model
```

Four things hold everywhere:

- **Rules decide, never a model.** An alert stores the numbers it was raised on and the arithmetic behind
  its severity. The optional AI brief can comment on a case and cannot change one.
- **What comes from outside is not trusted.** A log line, an analyst's note and a model's answer are each
  checked, bounded and cleaned before they are stored. Text from a log is shown as it is. Notes and briefs may
  use simple formatting, nothing becomes HTML, and the only links are a brief's `https` sources.
- **Nothing acts by itself.** No part of AegisNet scans, blocks or contacts anything on the network it
  watches. The one thing that makes hostile traffic is the lab's generator, which reaches only the lab's own
  container.
- **Doing it twice changes nothing.** The same file from the same sensor stores no second copy, the same sweep
  raises no second alert, and a case whose records have not changed exports to the same bytes.

## 1. Style and layers

The backend is a **modular monolith**: one Python package with three ways in, which are the API, the worker
and the command line. The dashboard is a separate application that knows only the API.

Not microservices, because the domain is small, its steps share one database (import, detect, group), and
whoever reviews it must be able to run everything with one command. Not one process either, because an
import or a sweep can take minutes and must not hold up a request.

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 520}}}%%
flowchart TB
    entry["<b>api · workers · cli</b><br/>how a request comes in: routes, permissions, limits, jobs, commands"]
    services["<b>services</b><br/>what happens: import, sweep, group, sign in, ask for a brief, export"]
    adapters["<b>adapters</b><br/>the outside world: PostgreSQL, Redis, files, Perplexity"]
    domain["<b>domain</b><br/>the rules themselves: reading a log line, the six detectors, severity,<br/>grouping, the workflow, redaction, what a brief may say"]
    entry --> services --> adapters --> domain
```

A layer may import the ones below it and never one above it. `domain/` touches no infrastructure at all: no
database, no network, no files, no clock. Two import contracts and
[a test](backend/tests/unit/test_domain_is_pure.py) hold that up in CI, and it is what lets every detector and
the redaction be tested on plain data. Services reach storage through the Protocols
in `domain/ports.py`, so every route runs in the test suite against in-memory stores, with a clock that the
test sets. [`backend/README.md`](backend/README.md) goes through the modules.

## 2. The parts

| Service | Built with | What it does | Talks to |
|---|---|---|---|
| `web` | Next.js 16, React 19, TypeScript | Draws the dashboard on the server and keeps the session in cookies that no script can read | `api` |
| `api` | Python 3.12, FastAPI, Pydantic, SQLAlchemy | Signs people in, checks every request, takes uploads, answers reads, changes cases, asks for briefs, exports a case | `db`, `redis`, and Perplexity when briefs are on |
| `worker` | Dramatiq | Imports files, runs the rules, files alerts into cases, recomputes baselines, deletes what is too old | `db`, `redis` |
| `scheduler` | periodiq | Puts a job on the queue when its time comes; runs none itself | `redis` |
| `db` | PostgreSQL 16 | Keeps everything that is kept: events, alerts, cases, briefs, accounts and the audit trail, in [25 tables](docs/data-model.md) | — |
| `redis` | Redis 7 | Holds the queue, the counters of the rate limits and of the daily brief budget, and the sign-in challenges that were already used. It writes nothing to disk | — |

The **command line** (`python -m aegisnet.cli`, behind most `make` targets) runs in a container of its own
for the length of one command and calls the same services as the API. Accounts are made there, because
there is no user administration over HTTP.

### Why Dramatiq

Chosen over Celery and RQ when the project was planned, for four reasons that still hold:

1. **A job says its own limits.** Its queue, its time limit and its retries stand on the actor. Every job
   here may run for thirty minutes, and none is tried again because it failed: running one again is always
   safe, but a batch that failed should be seen as failed.
2. **Tests need no broker.** With Dramatiq's `StubBroker` a test can put a job on the queue, let a worker
   run it, and look at the database.
3. **There is less to configure.** Celery's result backends, prefetching and acknowledgement modes are a
   large surface for a project that needs a queue and nothing more.
4. **The process stays warm.** RQ starts a new process for every job, which does not suit a sweep that
   comes every ten minutes.

The price is a smaller community. The queue is confined to `adapters/queue/` and `workers/`, so another one
would touch little else.

## 3. How work flows

### From a log to a case

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 520}}}%%
flowchart TB
    file(["a log file"]) --> import["<b>Import</b><br/>every line is bounded, cleaned, checked and normalised"]
    import -->|good lines| events[("events")]
    import -->|refused lines, and why| rejects[("ingest_rejects")]
    baselines[("asset_baselines")] -->|what is normal for an asset| sweep
    events --> sweep["<b>Sweep</b><br/>six rules over one interval"]
    sweep -->|evidence and severity| alerts[("alerts")]
    alerts --> group["<b>Correlation</b><br/>the same address, close in time"]
    group --> cases[("incidents")]
    cases --> analyst["<b>Analyst</b><br/>looks at the evidence, moves the case, writes notes,<br/>says what is expected, exports a report"]
```

1. **Import.** A line that is too long, too deep, malformed or impossible to store is written down as
   refused, with a reason, and the rest of the file goes on. A good line becomes one event with typed
   columns for what the rules ask about and a hash of what identifies it. A line that is already stored is
   counted as a duplicate.
2. **Sweep.** A sweep takes one interval of at most 24 hours, loads its events once, and hands each rule the
   slices it wants: ten minutes for a scan, a login burst or a DNS anomaly, an hour for beaconing, volume and
   known malware. What counts as inside your network is every private address, and the public ones that `HOME_NETWORKS`
   names. An alert keeps its evidence, some of the events behind it, and its severity together with
   the formula:
   `clamp(floor(base + 0.5 * (asset_criticality - 3) + 2 * (signal_strength - 0.5) + 0.5), 1, 5)`.
   A key made of the rule, the address and the time slot makes the same finding the same alert. For beaconing
   the destination is part of it, and for malware its kind. When a later sweep finds more under that key, the
   alert grows and its case becomes as severe. One window of one rule raises 200 alerts at most, so that a flood of
   forged packets does not bury the machine that is in trouble ([ADR-051](docs/adr/ADR-051-a-flood-of-alerts-neither-buries-the-queue-nor-stops-it.md)).
   [`docs/detection-rules.md`](docs/detection-rules.md) specifies the rules.
3. **Correlation.** An alert joins an open case about the same address if no more than an hour lies between
   the two and the case stays within 24 hours; otherwise it opens a new one. A case is as
   severe as its worst alert, and one step more when three different rules agree. A closed case never
   takes in a new alert. An alert about a service that somebody called expected is kept, and opens no case.
   Every run looks back a week for alerts without a case, so none is lost when the worker is stopped at a bad moment.
4. **Analyst.** The workflow is data in `domain/incidents.py`: `new`, `triaging`, `investigating`,
   `contained_recommended`, and three ways to close. The API refuses a move the workflow does not list, and
   two people who move one case at the same moment cannot both win. Whoever closes one as benign can say that
   the service behind it is expected ([ADR-048](docs/adr/ADR-048-whoever-closes-a-case-can-say-that-a-service-is-expected.md)).
   Every alert that joins a case, every move, every note and every brief is a line in its timeline.

### An upload, step by step

```mermaid
sequenceDiagram
    autonumber
    participant S as Sensor
    participant A as api
    participant P as PostgreSQL
    participant R as Redis
    participant W as worker
    S->>A: POST /api/v1/ingest/eve with a service token
    Note over A: checks token, permission<br/>and limits, then writes the<br/>body to the spool
    A->>P: open a batch, write the audit entry
    A->>R: import_upload (batch id, spool name, label)
    A-->>S: 202 and where to ask about the batch
    R->>W: the job
    W->>P: events and refused lines, 500 at a time
    W->>P: close the batch with its counts
    W->>R: run_detectors for the hours the events fall in
    Note over W: removes the file<br/>from the spool
    R->>W: the job
    W->>P: alerts, then the cases they belong to
```

On a live network the sensor's side is `tools/send_events.py`. It reads the log that Suricata is writing and hands
over what is new once a minute. It moves on only after a `202`, and writes down how far it got, so neither a restart
nor a rotated log costs a line ([guide](docs/live-sensor.md)). Every ten minutes it also reports how many packets the
sensor heard and lost and how many signatures it knows. The queue of cases says so when a sensor goes quiet, hears
nothing, loses packets or sends what cannot be used ([ADR-050](docs/adr/ADR-050-a-sensor-says-how-it-is-doing.md)).

After the `202` the file in the spool is the only copy, so it stays there until the whole sequence is done, or
until its own lines turn out to be at fault. An upload whose job was lost, or whose import lost the database, is
therefore still there, and every five minutes the scheduler has the worker look for it ([ADR-045](docs/adr/ADR-045-what-was-accepted-is-imported.md)).

A job carries ids and never the data itself. With `mode=sync` the API does steps 6 to 8 itself, for at
most 1,000 lines, and answers with the finished batch. An administrator can also import a registered dataset
by its id: `POST /api/v1/ingest/import` accepts no path.

Zeek connection and DNS logs come in the same way through `POST /api/v1/ingest/zeek/{conn|dns}`. They are
further evidence: no rule reads them, and an alert's page shows the Zeek records that match its samples by
address, port, protocol and time ([sensor evidence](docs/sensor-evidence.md)).

### What starts a sweep

| What | Interval | Files its alerts into cases |
|---|---|---|
| A finished Suricata batch, imported by the worker or uploaded with `mode=sync` | The hours its good lines fall in, new or not, in pieces of at most 24 | yes |
| The scheduler, every ten minutes | The last full hour and what there is of this one | yes |
| An administrator, with `POST /api/v1/detections/sweeps` | The one that was asked for | yes |
| `make run-detectors` | The one that was asked for | with `MODE=async`; otherwise `make correlate` does it |

At night the scheduler also asks for the baselines of the last seven days (02:00 UTC) and for retention
(03:00 UTC), which deletes nothing unless `RETENTION_ENABLED` is on. How often, how far back and at which
hour are settings ([`.env.example`](.env.example)), and so is whether a batch starts a sweep.

### A request

```mermaid
flowchart LR
    req(["request"]) --> id["correlation id"]
    id --> cred{"who is<br/>asking?"}
    cred -->|nobody, or a<br/>bad credential| r401["401"]
    cred -->|"a user (access token)<br/>or a sensor (service token)"| perm{"may<br/>they?"}
    perm -->|no| r403["403<br/>and an audit entry"]
    perm -->|yes| rate{"too<br/>often?"}
    rate -->|yes| r429["429<br/>and when to try again"]
    rate -->|no| work["route → service → store"]
    work --> res(["answer"])
```

Every route names the one permission it needs, and a test fails for a route that names none. Six answer
without a session: `/healthz`, `/readyz`, the two steps of signing in, renewing a session, and choosing a
new password with a reset code. So do `/docs` and `/openapi.json`, unless `ENV` is `production`. Most routes
that change something, the event list and the report count a request before they look at the permission. A
limit that guards a password, a code, an upload or a brief refuses when Redis cannot count; every other limit
lets the request through. Every refusal has the same shape, says nothing about the inside, and carries the
correlation id that the log lines carry ([the API](docs/api-milestone-1.md)).

### Signing in and staying signed in

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant W as web
    participant A as api
    participant P as PostgreSQL
    B->>W: email and password
    W->>A: POST /auth/login
    A->>P: the password's hash, the failures so far
    opt the account has two-step sign-in
        A-->>W: a challenge, good for five minutes and one sign-in
        B->>W: a code from the phone, or a recovery code
        W->>A: POST /auth/login/mfa
    end
    A->>P: store the session
    A-->>W: access token (15 minutes), refresh token (14 days)
    W-->>B: both, in cookies that no script can read
    Note over B,P: later, for every page
    B->>W: a page
    opt the access cookie has run out
        W->>A: POST /auth/refresh
        A->>P: exchange the refresh token for a new one, once
        A-->>W: new tokens
    end
    W->>A: what the page needs, with the access token
    A->>P: is this session still there, and what may its user do?
    A-->>W: JSON, checked against a schema
    W-->>B: HTML
```

A session is a chain of rows in PostgreSQL: each renewal closes one and adds the next, and an access token
names the one it was issued with. Signing out, using a refresh token twice, changing the password, turning the
second step on or off and closing the account all end the chain there, and the access tokens that belong to it
stop at once ([ADR-042](docs/adr/ADR-042-a-session-ends-where-it-is-stored.md)). The secret of the second step
is derived from a key outside the database, so a copy of the database gives nobody a code
([ADR-040](docs/adr/ADR-040-a-second-step-the-database-cannot-give-away.md)). [`SECURITY.md`](SECURITY.md) has
every lifetime and limit.

### An investigation brief

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 520}}}%%
flowchart TB
    ask(["an analyst asks for a brief"]) --> limits{"daily limits<br/>left?"}
    limits -->|no| r429["429"]
    limits -->|yes| packet["<b>Packet</b><br/>only fields that were named one by one,<br/>with tokens in place of addresses and names"]
    packet --> on{"briefs on,<br/>key present?"}
    on -->|no| own{"a case of the<br/>sample data?"}
    own -->|no| r409["409, nothing is stored"]
    own -->|yes| sample["<b>Sample</b><br/>a brief from the repository"]
    on -->|yes| model["<b>Perplexity</b><br/>45 seconds, two more tries, 256 KiB, a daily budget"]
    sample --> reader["<b>Reading</b><br/>the shape, the sources and every sentence:<br/>show it, mark it, or leave it out"]
    model --> reader
    model -->|no answer| failed
    reader -->|accepted| stored[("a new version of the brief")]
    reader -->|refused| failed[("a failed brief, and why")]
```

This happens inside the API request, because an analyst is waiting for it. An answer has no field for a
status or a severity, and may only recommend from a fixed list of things a person does. It is not shown as
it came: one that asks for something no brief may ask for is turned away, sentences that have no place in a
brief are left out, and what nobody measured is marked `[UNVERIFIED]`. A failed attempt is stored like any
other version. A source counts only when the search that the model made for this very answer returned that
page ([ADR-052](docs/adr/ADR-052-a-source-is-a-page-that-the-search-returned.md)). Nobody has asked Perplexity
for a brief from this repository, so how the real service fails has only been simulated
([integration](docs/perplexity-integration.md)).

### A case as a document

`GET /api/v1/incidents/{id}/report.md`, the dashboard's download button and `make export` render the same
Markdown. The renderer is a pure function of what is stored, sorts everything by a unique key and prints no
clock, so the same stored records give the same bytes to everybody with the same permissions; a viewer's
copy leaves out the list of imports, which viewers may not read. Text that came from a log, an analyst or a
model is escaped ([ADR-032](docs/adr/ADR-032-the-report-changes-nothing-and-escapes-everything.md)).

## 4. Trust boundaries

The [threat model](THREAT_MODEL.md) analyses each of them and maps every threat to the tests that hold its
mitigation up.

| Boundary | What crosses it | What guards it |
|---|---|---|
| **TB-1** Log files → the ingest API | Text that an attacker can influence | Caps on size, depth, count and time, and one schema per format. The text is stored as data: it is never executed, pasted into a query or rendered as HTML |
| **TB-2** Browser → dashboard → API | What an analyst does | Sign-in with an optional second step, a permission checked on every request, cookies no script can read, a page that runs only what was sent with it, a workflow the server enforces |
| **TB-3** AegisNet → Perplexity | One packet about one case | An allow-list, tokens in place of names and addresses, a size cap, daily limits; off by default |
| **TB-4** Perplexity → AegisNet | Text a model wrote, with sources | A strict schema, a reading of every sentence, sources only from listed sites and only what a search returned; rendered as text |
| **TB-5** API and scheduler → worker | Jobs | Ids, times, a label or a number of days, never event data; the worker reads everything else from the database itself |
| **TB-6** The operator → the machine | Commands and settings | Trusted: whoever runs the stack owns it |

## 5. Decisions

The first seven were made before there was code:

**ADR-001: Keep the event and its columns.** An event keeps its cleaned content as JSON, and what the rules
ask about has typed columns beside it: addresses, ports, protocol, bytes, the DNS question. The rules stay
fast and nothing useful is lost. The price is some duplication.

**ADR-002: A detector is a pure function over a window.** It has a specification and one method,
`run(window: EventWindow) -> list[DetectionResult]`. The same window gives the same result, so labelled
cases are easy to write and a measurement means something.

**ADR-003: Two kinds of alert.** What Suricata's own signatures raise is an event like any other, and
evidence. What an AegisNet rule finds is a row in `alerts`. Mixing them would make the evaluation
meaningless. D-006 keeps to that: it is a rule that reads those events, and decides which of them mean malware
and which machine is meant ([ADR-046](docs/adr/ADR-046-a-signature-that-knows-malware-opens-a-case.md)).

**ADR-004: Cases are grouped by address and time, not by a graph.** It can be explained in a sentence, it is
cheap, and it is the same every time. An attack that moves from host to host makes one case for each.

**ADR-005: Importing twice is safe.** The hash of the fields that identify an event is unique in the
database, so a file that is sent again adds nothing.

**ADR-006: One question, one answer.** The API remembers the answer to a packet by its hash while it runs, so
an unchanged case is not paid for twice, and a checkout without a key shows a sample from the repository.

**ADR-007: The dashboard never touches the database.** Everything goes through the API, so nothing gets
around permissions and the audit trail.

The later ones are files in [`docs/adr/`](docs/adr/README.md), one for each decision, with the reasons and
what was given up:

| About | Records |
|---|---|
| Reading logs | [013](docs/adr/ADR-013-event-hash-payload-and-event-type-triage.md) what identifies an event · [014](docs/adr/ADR-014-ingest-entrypoints-ports-and-worker-layer.md) the ways in and the worker · [022](docs/adr/ADR-022-event-time-and-dns-direction.md) when an event happened · [045](docs/adr/ADR-045-what-was-accepted-is-imported.md) what an accepted upload can count on |
| Assets and events | [015](docs/adr/ADR-015-asset-inventory-and-event-reads.md) the inventory and bounded reads |
| Detection | [017](docs/adr/ADR-017-detector-interface-and-labelled-fixtures.md) what a rule may see · [018](docs/adr/ADR-018-detection-sweep-alert-storage-and-failure-isolation.md) the sweep · [019](docs/adr/ADR-019-baselines-precomputed-and-address-keyed.md) baselines · [020](docs/adr/ADR-020-schedule-post-ingest-sweep-and-evaluation-harness.md) the schedule · [039](docs/adr/ADR-039-real-command-and-control-does-not-keep-perfect-time.md) beaconing, rebuilt on real malware · [043](docs/adr/ADR-043-the-rules-are-judged-on-what-their-own-sensor-sees.md) how the rules are judged · [044](docs/adr/ADR-044-an-alert-grows-with-what-it-describes.md) what a later sweep may add to an alert · [046](docs/adr/ADR-046-a-signature-that-knows-malware-opens-a-case.md) known malware · [051](docs/adr/ADR-051-a-flood-of-alerts-neither-buries-the-queue-nor-stops-it.md) a flood of alerts |
| Cases | [023](docs/adr/ADR-023-correlation-and-incidents.md) what makes two alerts one case · [024](docs/adr/ADR-024-incident-api-workflow-enforcement-and-analyst-text.md) the workflow · [025](docs/adr/ADR-025-the-scenario-is-data-and-correlation-is-scored-pairwise.md) how the grouping is scored · [032](docs/adr/ADR-032-the-report-changes-nothing-and-escapes-everything.md) the export · [048](docs/adr/ADR-048-whoever-closes-a-case-can-say-that-a-service-is-expected.md) services that are expected · [049](docs/adr/ADR-049-an-alert-says-what-the-addresses-are-called.md) what an address is called |
| Sign-in and permissions | [016](docs/adr/ADR-016-authentication-rbac-audit-and-rate-limits.md) roles, audit and limits · [026](docs/adr/ADR-026-the-dashboard-holds-the-session-and-the-browser-holds-nothing.md) the dashboard holds the session · [040](docs/adr/ADR-040-a-second-step-the-database-cannot-give-away.md) the second step · [042](docs/adr/ADR-042-a-session-ends-where-it-is-stored.md) where a session ends |
| The dashboard | [027](docs/adr/ADR-027-markdown-is-parsed-into-elements-never-into-html.md) Markdown without HTML · [028](docs/adr/ADR-028-a-browser-suite-for-what-the-other-tests-cannot-see.md) the browser suite · [054](docs/adr/ADR-054-a-page-runs-only-what-was-sent-with-it.md) what a page may run |
| Briefs | [029](docs/adr/ADR-029-nothing-leaves-that-was-not-named.md) what may leave · [030](docs/adr/ADR-030-the-model-is-a-witness-not-an-authority.md) what a model may say · [031](docs/adr/ADR-031-a-brief-is-append-only-and-a-failure-is-a-brief.md) how it is stored · [041](docs/adr/ADR-041-an-answer-is-read-before-anybody-reads-it.md) how it is read · [052](docs/adr/ADR-052-a-source-is-a-page-that-the-search-returned.md) which API is asked, and what counts as a source · [047](docs/adr/ADR-047-the-sample-brief-stands-on-sample-data-only.md) where the sample stands |
| Running it | [009](docs/adr/ADR-009-defer-suricata-lab.md) and [021](docs/adr/ADR-021-isolated-suricata-lab.md) the lab · [010](docs/adr/ADR-010-defer-scheduler.md) the scheduler · [011](docs/adr/ADR-011-bootstrap-env-secrets.md) secrets · [012](docs/adr/ADR-012-migrations-in-package-and-role-grants.md) migrations · [033](docs/adr/ADR-033-deletion-is-a-different-principal.md) deletion · [037](docs/adr/ADR-037-the-last-three-rows-are-about-the-deployment.md) read-only containers · [050](docs/adr/ADR-050-a-sensor-says-how-it-is-doing.md) how a sensor is doing |
| Keeping the claims true | [034](docs/adr/ADR-034-the-threat-model-is-checked-by-the-suite.md) the threat model is checked by the suite · [035](docs/adr/ADR-035-three-limits-the-model-claimed-and-the-code-did-not-have.md) and [036](docs/adr/ADR-036-two-bounds-that-live-inside-the-application.md) what that found · [038](docs/adr/ADR-038-the-security-tab-said-two-things-and-both-were-wrong.md) reading the scanners |

## 6. How it is deployed

Six services in [`docker-compose.yml`](docker-compose.yml), on one Docker network. Only `web` (3000) and
`api` (8000) publish a port, and only on `127.0.0.1`. `api` and `worker` see `./samples` read-only, the only
place a dataset can be imported from, and share the volume `ingest_spool`, where an upload waits between the
request and the job. The other volume, `db_data`, is the database. `api`, `worker` and `scheduler` are the
same code with different commands.

**Start-up order.** `api` and `worker` wait for `db` and `redis` to be healthy, `scheduler` for `redis`, and
`web` for `api`. `/readyz` says whether the API reaches both PostgreSQL and Redis, without naming the one it
does not. The tables are created by `make migrate` and by nothing else.

**Containers.** Every service runs as a user that is not root, drops every capability, cannot gain
privileges, and has a read-only root filesystem with a few small writable mounts that were measured rather
than guessed (ADR-037). `postgres` and `redis` are started directly as their own users, because their images
otherwise start as root and need a capability to step down. Base images are pinned by tag and not by
digest; [R-10](THREAT_MODEL.md#4-residual-risks-accepted) says why.

**Three database roles.** `aegisnet_migrator` owns the schema and runs the migrations. `aegisnet_app` is the
role the services use: it cannot change the schema, cannot change or delete an audit entry or a stored
brief, and may delete from one table only, the networks of an asset. `aegisnet_retention` may delete from
the four tables that have a retention period and can write nothing (ADR-033).

**Secrets** come from `.env`, which is never committed. `make bootstrap` writes it with random values, and
the application refuses to start with a placeholder.

**A copy.** Everything that is kept is in PostgreSQL. `make backup` writes it to one file while everything runs.
`make restore` reads the file to its end, replaces the database with it and starts the services again, on this
machine or another; a copy from an older version then needs `make migrate`. `.env` belongs with the file,
because the second step of signing in is derived from the `SECRET_KEY` in it.

**The lab is a separate stack.** The Suricata sensor lives in `infra/lab/docker-compose.lab.yml`, behind the
`lab` profile, on a network of its own that has no way out. `docker compose up` never starts it, and it is
the only place where a capability is added back: `NET_RAW`, on the sensor alone, because nothing can open a
packet socket without it ([runbook](infra/lab/README.md)). A sensor for a real network belongs to neither stack.
It is Suricata's own package on a machine that can hear the network. `infra/sensor/` has what goes with it: the
services that send its records, a timer that fetches the signatures of the day from Emerging Threats, and the
signatures for failed logins.

## 7. When a part fails

Measured on 2026-12-26, by stopping each part of a running stack and asking it for everything. What becomes of
uploads was tried again on 2026-12-27, in [a rehearsal](docs/evaluation.md#a-rehearsal-of-a-live-network-2026-12-27)
with a sensor that went on sending.

| What is gone | What still works | What does not, and how it answers | When it is back |
|---|---|---|---|
| Redis | Reading, moving cases, writing notes, renewing a session, signing out | Signing in, changing a password or the second step, uploading and asking for a brief: `429`, because nothing can count them. What needs the queue: `503`, after four to five seconds | Everything works again within seconds. Jobs that were waiting are lost, but not the uploads among them: their files are found within ten minutes. A lost sweep of older hours has to be asked for again |
| PostgreSQL | `/healthz` and the sign-in page | Every other request: `503`, with `Retry-After` except from `/readyz`. The dashboard says that it could not load, and nobody is signed out | Everything works again in under a second. An upload that was being imported is finished within ten minutes. Any other job that was running has failed and is not tried again |
| The API | The sign-in page, signing out in this browser, the worker, the scheduler and the command line | The dashboard says that it could not load, or that AegisNet is not available, and nobody is signed out. What somebody is typing on a case stays there | Everything works again as soon as the API is healthy |
| The dashboard | Everything else | There is no page to open. What is being typed on one that is open stays there | It answers again within a second, and nobody is signed out |
| The worker | Everything else | Uploads are accepted and wait; no rule runs | It goes on with the queue at once. A job it was killed in the middle of starts again within two minutes |
| The scheduler | Everything else | No sweep every ten minutes, no look for forgotten uploads, no baselines and no retention at night | It goes on with the next one that is due. What was missed is not made up for |

And inside a running system:

| What goes wrong | What happens |
|---|---|
| Lines that cannot be read | Each is stored as refused with a reason, and the rest of the file is imported |
| A disk is full, PostgreSQL's or the one that uploads wait on | Reading goes on. Whatever has to be stored there is refused with a `503`, and the log says `database_disk_full` or `upload_disk_full`. An upload that was accepted before keeps its file, and is imported about an hour after there is room again at the latest |
| A sensor goes quiet, hears nothing, loses packets, has no signatures, or its token ends | The dashboard says so above the queue, and what to do about it. The records wait on the sensor |
| A rule raises an error | That rule's run is stored as failed with the error, and the other rules go on |
| An interval holds more than 200,000 events | It is swept in shorter ones, down to an hour. An hour that still holds more is skipped by every rule and the run says why, because half an answer would look like a whole one |
| Perplexity does not answer, refuses, or answers badly | Up to two more tries where another can help, then a failed brief with the reason. The case is not touched |
| The same job runs twice | The same events, the same alerts and the same cases |
| The code was updated and the tables were not | `503`. `make up`, the command line, the sign-in page and the log all say to run `make migrate` |

## 8. Limits of this design

- **One machine, one team.** There is one worker process with two threads, and no notion of tenants.
- **No TLS.** Everything listens on `127.0.0.1`. Whoever wants to reach it from elsewhere has to put a proxy
  with a certificate in front of the dashboard. The dashboard's cookies then need https.
- **One address for everybody.** The API sees the dashboard's address and not the browser's, so everybody who
  signs in through it shares one budget of attempts ([R-9](THREAT_MODEL.md#4-residual-risks-accepted)).
- **The queue is not durable.** It lives in Redis's memory. That keeps Redis free of anything worth
  stealing. An upload does not depend on it, because its file waits in the spool, but a sweep that somebody
  asked for can be lost with it.
- **A host is an address.** One that changes its address starts a new case, and a rule sees only the traffic
  the sensor saw.
- **Windows have edges.** A pattern that falls on both sides of one can stay under a threshold in each half.
- **Batch, not stream.** An alert is minutes behind the traffic: it waits for the file, the import and the
  sweep.

## 9. Extending it

**A new rule** is a module in `backend/src/aegisnet/domain/detectors/` with a `spec` and a `run`, an entry in
`registry.py`, labelled cases in `tools/gen_labelled_fixtures.py`, and a section in
[`docs/detection-rules.md`](docs/detection-rules.md). `make gen-fixtures` renders the cases. Commit them, and
`make eval` scores the rule. The sweep, the grouping and the API need no change. Two places need its words, and a
test asks for each: the title of a case in `domain/incidents.py`, and the sentence that says what the rule found in
the dashboard's `src/lib/evidence.ts`. What a brief may be told of its evidence is decided one field at a time, in
`domain/redaction/packet.py`.

**A new log format** is a reader that turns one line into a `NormalizedEvent` or a `Reject`, a line in
`services/ingest_service.py` that picks it, a new `SourceType` with its migration, and a way in for it in
`api/v1/ingest.py`. Zeek was added this way in v2.1.0.
