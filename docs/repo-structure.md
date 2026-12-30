# Repository structure

What is in every directory, as of `v2.3.1`. The shorter map is in the
[README](../README.md#repository-map); [`ARCHITECTURE.md`](../ARCHITECTURE.md) says how the parts work
together, and [`backend/README.md`](../backend/README.md) and
[`frontend/README.md`](../frontend/README.md) go module by module.

```
aegisnet/
├── README.md                          the entry point: what it does, how to run it, where things are
├── ARCHITECTURE.md                    components, layers, how work flows, and the first seven decisions
├── THREAT_MODEL.md                    STRIDE per boundary, residual risks, and §6 — the coverage
│                                      matrix `tests/security/test_threat_coverage.py` parses
├── SECURITY.md                        credential model, RBAC matrix, audit actions, limits
├── CONTRIBUTING.md                    ground rules, the local checks, how an ADR is numbered
├── CODE_OF_CONDUCT.md                 short, and about arguing with the work not the person
├── PLANNING.md                        the planning index, kept for its reading order
├── CHANGELOG.md                       Keep a Changelog; `[Unreleased]` is work after the tag
├── LICENSE                            MIT
├── Makefile                           running the stack, operating it and checking the backend;
│                                      `make help` lists every target
├── docker-compose.yml                 the six-service stack: db, redis, api, worker, scheduler, web
├── docker-compose.test.yml            the test runners: the hermetic suite, the database suite with
│                                      its ephemeral PostgreSQL, the load suite against a running stack
├── docker-compose.override.yml.example
│                                      optional local overrides, to copy and edit
├── .env.example                       every setting, no real values
├── .pre-commit-config.yaml            file checks, ruff, ruff-format, gitleaks, and a refusal to
│                                      commit .env, packet captures or live sensor output
├── .gitleaks.toml                     the secret scan's four allowed fakes, by value not by path
├── .hadolint.yaml  .sonarcloud.properties  .gitattributes  .gitignore  .dockerignore
│
├── .github/
│   ├── pull_request_template.md
│   ├── ISSUE_TEMPLATE/                bug report, "a claim is wrong", and a config that routes
│   │                                  anything exploitable to private reporting
│   └── workflows/
│       ├── ci.yml                     backend · frontend · manifests · migrations · stack · lab · e2e
│       ├── load.yml                   the load suite on a fresh stack: every week, and when it or
│       │                              the code behind the limits changes
│       └── security.yml               gitleaks · pip-audit · pnpm audit · trivy (images)
│
├── docs/
│   ├── overview.md                    the two-minute version of the README
│   ├── STATUS.md                      what was built, what was measured, and what was not
│   ├── history/
│   │   ├── status-log.md              the working record until 2026-12-25, with its evidence log
│   │   └── threat-model-reviews.md    what each review of the threat model changed, and when
│   ├── PRD.md                         the original requirements and the v1.0 Definition of Done
│   ├── delivery-plan.md               the original plan: six milestones and their acceptance criteria
│   ├── milestone-1-implementation-prompt.md
│   │                                  the instruction the first milestone was built from
│   ├── data-model.md                  the PostgreSQL schema, indexes, retention periods
│   ├── api-milestone-1.md             the v1 conventions, error envelope, auth and account routes,
│   │                                  rate limits, ingest, assets, events, audit
│   ├── api-milestone-2.md             alerts, rules, runs, sweeps, baselines
│   ├── api-milestone-3.md             incidents: list, detail, timeline, notes, transitions
│   ├── api-milestone-5.md             briefs and the Markdown export (there is no
│   │                                  api-milestone-4.md: the dashboard is a client of these)
│   ├── detection-rules.md             D-001 … D-006 specs, parameters, guards, limitations
│   ├── evaluation.md                  method, §8 labelled results, §9 the lab run and recorded
│   │                                  traffic, §10 the rate limits, §11 the filter on AI answers
│   ├── sensor-evidence.md             Zeek and Suricata evidence behind each alert (since v2.1)
│   ├── live-sensor.md                 AegisNet on a network of your own, step by step
│   ├── perplexity-integration.md      what is sent, what is accepted back, how it fails
│   ├── demo-script.md                 three minutes from a running stack to a case
│   ├── RELEASE_CHECKLIST.md           what is checked before a tag, and why that check
│   ├── fresh-clone-transcript.txt     the reproduction run, including the step that failed
│   ├── repo-structure.md              this file
│   ├── adr/                           ADR-009 … ADR-054, one file per decision, and an index
│   │                                  (ADR-001 … ADR-007 are paragraphs in ARCHITECTURE.md §5,
│   │                                  written before the directory existed)
│   └── screenshots/                   generated by `pnpm e2e:shots`, never taken by hand
│
├── backend/
│   ├── pyproject.toml                 ruff, mypy, pytest, import-linter config
│   ├── uv.lock                        pinned deps
│   ├── Dockerfile  .dockerignore      multi-stage, non-root
│   ├── alembic.ini                    no URL; points into the package (ADR-012)
│   ├── README.md                      the package module by module, and what each suite covers
│   ├── src/aegisnet/
│   │   ├── main.py                    FastAPI app factory
│   │   ├── config.py                  pydantic-settings, SecretStr for every secret
│   │   ├── logging.py                 structured JSON logs, secret scrubbing filter
│   │   ├── version.py                 the app version and the schema revision it expects
│   │   ├── cli.py                     argparse (ADR-014): ingest, inventory, users and tokens,
│   │   │                              detection, correlation, briefs, export, retention, evaluation
│   │   │
│   │   ├── api/
│   │   │   ├── deps.py                authentication, permissions, rate limits, and the container
│   │   │   │                          of services the routes read from
│   │   │   ├── errors.py              global handlers, correlation ids
│   │   │   ├── schemas.py             the request and response DTOs; every inbound body forbids
│   │   │   │                          unknown fields
│   │   │   └── v1/                    health · auth · account · ingest · sensors · assets · events ·
│   │   │                              alerts · detections · incidents · known_services · briefs ·
│   │   │                              reports · audit · meta
│   │   │
│   │   ├── domain/                    PURE. no I/O, no ORM, no clock, no network.
│   │   │   ├── ports.py               the Protocols services call and adapters implement
│   │   │   ├── models.py              frozen dataclasses: NormalizedEvent, Reject
│   │   │   ├── enums.py               the schema enumerations both layers need
│   │   │   ├── eve/                   schema · normalizer · sanitize · hashing · limits
│   │   │   ├── zeek.py                the native Zeek connection and DNS log formats
│   │   │   ├── detectors/             model.py (window and result bounds), severity.py,
│   │   │   │                          baselines.py, registry.py, evaluation.py and the six
│   │   │   │                          rules: port_scan · auth_burst · dns_anomaly ·
│   │   │   │                          beaconing · volume_anomaly · known_malware (plus
│   │   │   │                          addresses.py, flows.py and matches.py: inside or
│   │   │   │                          outside, answered or not, and whose word it is)
│   │   │   ├── redaction/             packet.py · pseudonyms.py · scanner.py · vocabulary.py
│   │   │   │                          (ADR-029)
│   │   │   ├── briefs/                schema.py and safety.py, the brief contract (ADR-030);
│   │   │   │                          wording · asking · stating · phrases · evidence ·
│   │   │   │                          figures · sources, how an answer is read before it
│   │   │   │                          is stored (ADR-041)
│   │   │   ├── correlation.py         entity+time windowed grouping (ADR-023)
│   │   │   ├── correlation_eval.py    pairwise scoring of the grouping (ADR-025)
│   │   │   ├── incidents.py           the workflow as data: transitions, severity, case number, title
│   │   │   ├── reports.py             the deterministic Markdown renderer (ADR-032)
│   │   │   ├── totp.py                one-time codes for two-step sign-in (ADR-040)
│   │   │   ├── names.py               the addresses in some alerts, and what each is called (ADR-049)
│   │   │   ├── known_services.py      a regular connection that somebody expects (ADR-048)
│   │   │   ├── sensors.py             when a sensor or the rules need somebody to look (ADR-050)
│   │   │   ├── storable.py            what PostgreSQL cannot hold, refused before it gets there
│   │   │   └── assets.py  auth.py  pagination.py  retention.py  text.py
│   │   │
│   │   ├── services/                  use-cases; orchestrate domain + adapters
│   │   │   ├── ingest_service.py  detection_service.py  correlation_service.py
│   │   │   ├── baseline_service.py  brief_service.py  report_service.py
│   │   │   ├── incident_service.py  known_services.py  address_service.py
│   │   │   ├── asset_service.py  event_read_service.py  upload_service.py  sensor_service.py
│   │   │   ├── auth_service.py  account_service.py  audit_service.py  retention_service.py
│   │   │   └── evaluation_service.py  scenario_service.py  schedule.py
│   │   │
│   │   ├── adapters/
│   │   │   ├── db/                    engine, session, models, the SQL stores, sensor_evidence.py
│   │   │   │                          (the records that match an alert's samples), and
│   │   │   │                          migrations/ (Alembic in-package, ADR-012; head 0012)
│   │   │   ├── queue/                 broker factory, queue and actor names, the enqueuers
│   │   │   │                          (the actors themselves live in workers/: ADR-014)
│   │   │   ├── cache/                 redis_client.py, rate_limiter.py (the limiter, and the used
│   │   │   │                          sign-in challenges)
│   │   │   ├── perplexity/            client.py, budget.py, errors.py — the only outbound path
│   │   │   └── files/                 registry · spool · ndjson · labelled · provenance
│   │   │
│   │   └── workers/                   main.py (the entrypoint of the worker and the scheduler),
│   │                                  actors.py (the jobs), and schedule.py — the four periodic
│   │                                  actors (ADR-020, ADR-033, ADR-045)
│   │
│   └── tests/
│       ├── conftest.py  fakes.py      the app factory, the fakes the services are tested against
│       ├── hostile.py  injections.py  lines no sensor would write, and text meant for a model
│       ├── unit/                      pure logic, including unit/eve/
│       ├── detectors/                 the six rules, the registry, the sweep, the harness
│       ├── integration/               every route over HTTP against the fakes
│       ├── security/                  marker `security`: RBAC, limits, path traversal, hostile
│       │                              parameters, redaction and prompt injection, the filter on AI
│       │                              answers, the committed manifests (Compose, Dockerfiles, lab,
│       │                              image scan, secret scan), and the THREAT_MODEL §6 parser
│       ├── db/                        marker `db`, opt-in: a real PostgreSQL (AEGISNET_DB_TESTS=1)
│       ├── load/                      marker `load`, opt-in: whole rate-limit budgets at once
│       │                              against a running stack (AEGISNET_LOAD_TESTS=1)
│       └── fixtures/                  eve/ · labelled/ (cases + labels.yml) · briefs/ and
│                                      passages/ (steered and honest AI answers, whole and in
│                                      parts, ADR-041)
│
├── frontend/
│   ├── package.json  pnpm-lock.yaml  tsconfig.json
│   ├── next.config.mjs  eslint.config.mjs  vitest.config.mts  playwright.config.ts
│   ├── Dockerfile  .dockerignore      multi-stage, non-root, no npm in the runtime image
│   ├── README.md                      what the dashboard is, and how to run its suites
│   ├── public/                        empty; the image copies it
│   ├── src/
│   │   ├── proxy.ts                   renews an expired session, and says what a page may run
│   │   ├── app/                       login/ · reset/ · account/ · account/two-step/ · incidents/ ·
│   │   │                              incidents/[id]/ · alerts/[id]/ (the evidence behind one
│   │   │                              alert) · known-services/ · assets/ · audit/, and four route
│   │   │                              handlers: api/health/, which Compose's healthcheck calls,
│   │   │                              api/whoami/ (who is signed in), incidents/[id]/report.md/
│   │   │                              (the export), and incidents/[id]/brief/ (asks for a brief)
│   │   ├── components/                kebab-case: alert-evidence · badges · brief-panel ·
│   │   │                              case-alerts · case-title · citation-list · done ·
│   │   │                              load-error · masthead · network-text · new-password ·
│   │   │                              pager · restored · safe-markdown · section-nav ·
│   │   │                              sensor-health · sensor-observations ·
│   │   │                              severity-profile · submit · timestamp
│   │   └── lib/                       api/ (client.ts, the one module that calls the API; its zod
│   │                                  schemas; account, incidents and inventory), session.ts,
│   │                                  session-ended.ts, safe-path.ts, visible.ts, form.ts, qr.ts,
│   │                                  case-status.ts, evidence.ts (what a rule measured, in
│   │                                  words), names.ts, service-text.ts, beacon-evidence.ts
│   ├── e2e/                           the Playwright suite; two auth setup projects
│   └── playwright/                    .auth/ holds live sessions and is gitignored
│
├── samples/
│   ├── README.md                      provenance, licence, required citations per dataset
│   ├── registry.yml                   dataset id → file, checksum, licence, citation
│   ├── synthetic/                     committed, generated EVE (the primary demo path)
│   ├── lab/                           one sanitised capture of real Suricata output
│   ├── scenarios/                     the multi-stage scenario, its ground truth, and one Zeek
│   │                                  connection that matches its volume alert
│   ├── assets/                        asset inventory seed files
│   ├── briefs/                        the sample brief, for the demonstration's cases while the
│   │                                  feature is off (ADR-047)
│   └── external/                      gitignored; operator-fetched public datasets
│
├── infra/
│   ├── lab/                           OPT-IN isolated Suricata lab (ADR-021); nothing runs by default
│   │   ├── docker-compose.lab.yml     three services, `lab` profile, internal-only network
│   │   ├── README.md                  the runbook: what is safe about it, how to run it
│   │   ├── preflight.py               asks a running container whether it can reach anything
│   │   ├── suricata/  target/  generators/
│   │   └── out/                       gitignored; where an exported capture lands
│   ├── sensor/                        for a live sensor (docs/live-sensor.md): the services that
│   │                                  bring its log to AegisNet, the one that fetches the
│   │                                  signatures of the day with its timer and settings, and
│   │                                  signatures of failed logins
│   ├── postgres/init/                 roles and least-privilege grants (empty data dir only)
│   └── scripts/                       bootstrap_env.py, the .env generator
│
└── tools/
    ├── gen_synthetic_eve.py           the seeded synthetic EVE generator
    ├── gen_demo_scenario.py           the multi-stage correlation scenario
    ├── gen_labelled_fixtures.py       renders the labelled detector cases
    ├── send_events.py                 follows a sensor's log and uploads what is new in it
    ├── home_networks.py               tells a sensor which addresses are its network's own
    ├── measure_benign_hours.py        alerts per rule on recorded benign traffic
    ├── measure_recordings.py          the rules on recordings of malware and of clean computers
    ├── recordings.csv                 those recordings: what each was used for, and where it is
    ├── measure_brief_filter.py        what the filter on AI answers does with the committed ones
    └── sanitize_eve.py                makes a lab capture publishable, or refuses
```

The tree leaves out five files at the root of `frontend/src/app/`: `layout.tsx`, `page.tsx`, `globals.css`,
`patch-panel.svg`, the picture on the sign-in page, and `contrast.test.ts`, which holds the colours to what
people can read.

## Conventions

- **Import discipline:** `domain/` may not import from `adapters/`, `services/` or `api/`, and `api`,
  `workers` and `cli` are siblings that may not import each other. Both are import-linter contracts
  checked by `make lint` and by CI. This is what keeps detectors pure and testable.
- **Naming:** a detector module is named after its rule (`D-001` → `port_scan.py`), and
  [`detection-rules.md`](detection-rules.md) is the single source of truth for ids, versions and
  thresholds.
- **Migrations:** every schema change ships an Alembic revision in the same commit; nothing creates
  tables by itself in any environment, and `tests/db/test_migrations.py` proves that the models and the
  migrated database agree.
- **Fixtures:** every labelled case has a `labels.yml` beside its events that says what must be found,
  so the evaluation never hardcodes an expectation in a test body.
- **Nothing real in `samples/synthetic/`:** every address is from RFC 5737 or RFC 1918 and every name is
  under `example.com` or `example.test`. `samples/lab/` is the one exception, and it is real output from
  traffic this project generated against itself, put through `sanitize_eve.py`.
- **The tasks an operator repeats are `make` targets**, added by the commit that makes them work;
  `python -m aegisnet.cli` has a few more commands for looking things up, and the dashboard's own tasks
  are `pnpm` scripts.
