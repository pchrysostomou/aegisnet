# AegisNet — Monorepo Structure

Status: **the layout as it is at `v1.0.0`.** Last updated: 2026-09-07.

This file used to describe a *planned* layout, written with the planning documents before any code
existed, and it stayed that way until `v1.0.0` while the tree moved underneath it. Two
ADRs recorded it going out of date as an accepted cost ([ADR-012](adr/ADR-012-migrations-in-package-and-role-grants.md),
[ADR-014](adr/ADR-014-ingest-entrypoints-ports-and-worker-layer.md)) and nobody came back. What it
listed by the end was a `.github/workflows/frontend.yml` and a `frontend/tailwind.config.ts` that
were never built, `base.py` and `auth_failure.py` and `pseudonymizer.py` and `export_service.py`
under names the code does not use, and PascalCase component files in a directory that is entirely
kebab-case. It is now a description rather than a plan, and the shorter map in
[`README.md`](../README.md#repository-map) is the one to read first.

```
aegisnet/
├── README.md                          the entry point: what it does, how to run it, the roadmap
├── ARCHITECTURE.md                    components, layering, the data-flow diagram, ADR-001 … ADR-007
├── THREAT_MODEL.md                    STRIDE per boundary, residual risks, and §6 — the coverage
│                                      matrix `tests/security/test_threat_coverage.py` parses
├── SECURITY.md                        credential model, RBAC matrix, audit actions, limits
├── CONTRIBUTING.md                    ground rules, the local checks, how an ADR is numbered
├── CODE_OF_CONDUCT.md                 short, and about arguing with the work not the person
├── PLANNING.md                        the planning index, kept for its reading order
├── CHANGELOG.md                       Keep a Changelog; `[Unreleased]` is work after the tag
├── LICENSE                            MIT
├── Makefile                           every operator and developer task; `make help` lists them
├── docker-compose.yml                 the six-service stack: db, redis, api, worker, scheduler, web
├── docker-compose.test.yml            the hermetic test runner and its ephemeral database
├── docker-compose.override.yml.example
├── .env.example                       every setting, no real values
├── .pre-commit-config.yaml            ruff, ruff-format, secret scan, PII canary scan
├── .gitleaks.toml                      the secret scan's four allowed fakes, by value not by path
├── .hadolint.yaml  .sonarcloud.properties  .gitattributes  .gitignore  .dockerignore
│
├── .github/
│   ├── pull_request_template.md
│   ├── ISSUE_TEMPLATE/                bug report, "a claim is wrong", and a config that routes
│   │                                  anything exploitable to private reporting
│   └── workflows/
│       ├── ci.yml                     backend · frontend · manifests · migrations · stack · lab · e2e
│       └── security.yml               gitleaks · pip-audit · pnpm audit · trivy (images)
│
├── docs/
│   ├── overview.md                    the two-minute version of the README
│   ├── STATUS.md                      what was built, what was measured, and what was not
│   ├── history/
│   │   └── status-log.md              the working record until 2026-12-25, with its evidence log
│   ├── PRD.md                         scope, out-of-scope, the v1.0 Definition of Done
│   ├── delivery-plan.md               six milestones, acceptance criteria, commands
│   ├── data-model.md                  the PostgreSQL schema, indexes, retention periods
│   ├── api-milestone-1.md             the v1 conventions, error envelope, auth, rate limits
│   ├── api-milestone-2.md             alerts, rules, runs, sweeps, baselines
│   ├── api-milestone-3.md             incidents: list, detail, timeline, notes, transitions
│   ├── api-milestone-5.md             briefs and the Markdown export (there is no
│   │                                  api-milestone-4.md: the dashboard is a client of these)
│   ├── detection-rules.md             D-001 … D-005 specs, parameters, guards, limitations
│   ├── evaluation.md                  method, §8 labelled results, §9 the lab run, §10 the limits
│   ├── sensor-evidence.md             Zeek and Suricata evidence behind each alert (v2.1)
│   ├── perplexity-integration.md      what is sent, what is accepted back, how it fails
│   ├── demo-script.md                 three minutes from a running stack to a case
│   ├── RELEASE_CHECKLIST.md           what is checked before a tag, and why that check
│   ├── fresh-clone-transcript.txt     the reproduction run, including the step that failed
│   ├── milestone-1-implementation-prompt.md
│   ├── repo-structure.md              this file
│   ├── adr/                           ADR-009 … ADR-041, one file per decision, and an index
│   │                                  (ADR-001 … ADR-007 are paragraphs in ARCHITECTURE.md §5,
│   │                                  written before the directory existed)
│   └── screenshots/                   generated by `pnpm e2e:shots`, never taken by hand
│
├── backend/
│   ├── pyproject.toml                 ruff, mypy, pytest, import-linter config
│   ├── uv.lock                        pinned deps
│   ├── Dockerfile                     multi-stage, non-root
│   ├── alembic.ini                    no URL; points into the package (ADR-012)
│   ├── README.md                      required by packaging; points back here
│   ├── src/aegisnet/
│   │   ├── main.py                    FastAPI app factory
│   │   ├── config.py                  pydantic-settings, SecretStr for every secret
│   │   ├── logging.py                 structured JSON logs, secret scrubbing filter
│   │   ├── version.py                 the app version and the schema revision it expects
│   │   ├── cli.py                     argparse (ADR-014): ingest, inventory, detection,
│   │   │                              correlation, briefs, export, retention, evaluation
│   │   │
│   │   ├── api/
│   │   │   ├── deps.py                auth, RBAC, pagination, rate-limit dependencies
│   │   │   ├── errors.py              global handlers, correlation ids
│   │   │   ├── schemas.py             every request/response DTO, `extra="forbid"`
│   │   │   └── v1/                    health · auth · ingest · assets · events · alerts
│   │   │                              detections · incidents · briefs · reports · audit · meta
│   │   │
│   │   ├── domain/                    PURE. no I/O, no ORM, no clock, no network.
│   │   │   ├── ports.py               the Protocols services call and adapters implement
│   │   │   ├── models.py              frozen dataclasses: NormalizedEvent, EventWindow, …
│   │   │   ├── enums.py               the schema enumerations both layers need
│   │   │   ├── eve/                   schema · normalizer · sanitize · hashing · limits
│   │   │   ├── detectors/             model.py (window and result bounds), severity.py,
│   │   │   │                          baselines.py, registry.py, evaluation.py and the five
│   │   │   │                          rules: port_scan · auth_burst · dns_anomaly ·
│   │   │   │                          beaconing · volume_anomaly (plus addresses.py)
│   │   │   ├── redaction/             packet.py · pseudonyms.py · scanner.py · vocabulary.py
│   │   │   │                          (ADR-029)
│   │   │   ├── briefs/                schema.py and safety.py, the brief contract (ADR-030);
│   │   │   │                          wording · asking · stating · phrases · evidence ·
│   │   │   │                          figures · sources, how an answer is read before it
│   │   │   │                          is stored (ADR-041)
│   │   │   ├── correlation.py         entity+time windowed grouping (ADR-023)
│   │   │   ├── correlation_eval.py    pairwise scoring of the grouping (ADR-025)
│   │   │   ├── incidents.py           the workflow as data: transitions, severity, case number
│   │   │   ├── assets.py  auth.py  pagination.py  retention.py  text.py  totp.py  zeek.py
│   │   │   └── reports.py             the deterministic Markdown renderer (ADR-032)
│   │   │
│   │   ├── services/                  use-cases; orchestrate domain + adapters
│   │   │   ├── ingest_service.py  detection_service.py  correlation_service.py
│   │   │   ├── baseline_service.py  brief_service.py  report_service.py
│   │   │   ├── incident_service.py  asset_service.py  event_read_service.py
│   │   │   ├── auth_service.py  account_service.py  audit_service.py  retention_service.py
│   │   │   └── evaluation_service.py  scenario_service.py  schedule.py
│   │   │
│   │   ├── adapters/
│   │   │   ├── db/                    engine, session, models, the SQL stores, and
│   │   │   │                          migrations/ (Alembic in-package, ADR-012; head 0008)
│   │   │   ├── queue/                 broker factory, queue and actor names, the enqueuers
│   │   │   │                          (the actors themselves live in workers/: ADR-014)
│   │   │   ├── cache/                 redis_client.py, rate_limiter.py (limiter + denylist)
│   │   │   ├── perplexity/            client.py, budget.py, errors.py — the only outbound path
│   │   │   └── files/                 registry · spool · ndjson · labelled · provenance
│   │   │
│   │   └── workers/                   main.py (the dramatiq entrypoint), actors.py, and
│   │                                  schedule.py — the three periodic actors (ADR-020, ADR-033)
│   │
│   └── tests/
│       ├── conftest.py  fakes.py      the app factory, the fakes the services are tested against
│       ├── unit/                      pure logic, including unit/eve/
│       ├── detectors/                 the five rules, the registry, the sweep, the harness
│       ├── integration/               every route over HTTP against the fakes
│       ├── security/                  marker `security`: RBAC, redaction canaries, payload
│       │                              limits, path traversal, the compose and lab policies,
│       │                              the image scan, and the THREAT_MODEL §6 parser
│       ├── db/                        marker `db`, opt-in: a real PostgreSQL (AEGISNET_DB_TESTS=1)
│       ├── load/                      marker `load`, opt-in: whole rate-limit budgets at once
│       │                              against a running stack (AEGISNET_LOAD_TESTS=1)
│       └── fixtures/                  eve/ · labelled/ (cases + labels.yml) · briefs/ and
│                                      passages/ (steered and honest AI answers, whole and in
│                                      parts, ADR-041)
│
├── frontend/
│   ├── package.json  pnpm-lock.yaml  tsconfig.json
│   ├── next.config.mjs  eslint.config.mjs  vitest.config.ts  playwright.config.ts
│   ├── Dockerfile                     multi-stage, non-root, no npm in the runtime image
│   ├── README.md                      what the dashboard is, and how to run its suites
│   ├── src/
│   │   ├── proxy.ts                   rotates an expired session before the render
│   │   ├── app/                       login/ · incidents/ · incidents/[id]/ · assets/ · audit/
│   │   │                              and api/health/ — the route Compose's healthcheck calls
│   │   │                              and incidents/[id]/report.md/ (the export route handler)
│   │   ├── components/                kebab-case, display only: safe-markdown · brief-panel ·
│   │   │                              citation-list · badges · masthead · timestamp
│   │   └── lib/                       api/ (the one module that calls the API, and its zod
│   │                                  schemas), session.ts, safe-path.ts, visible.ts
│   ├── e2e/                           the Playwright suite; two auth setup projects
│   └── playwright/                    .auth/ holds live sessions and is gitignored
│
├── samples/
│   ├── README.md                      provenance, licence, required citations per dataset
│   ├── registry.yml                   dataset id → file, checksum, licence, citation
│   ├── synthetic/                     committed, generated EVE (the primary demo path)
│   ├── lab/                           one sanitised capture of real Suricata output
│   ├── scenarios/                     the multi-stage scenario and its ground truth
│   ├── assets/                        asset inventory seed files
│   ├── briefs/                        the offline brief served when the feature is off
│   └── external/                      gitignored; operator-fetched public datasets
│
├── infra/
│   ├── lab/                           OPT-IN isolated Suricata lab (ADR-021); nothing runs by default
│   │   ├── docker-compose.lab.yml     three services, `lab` profile, internal-only network
│   │   ├── README.md                  the runbook: what is safe about it, how to run it
│   │   ├── preflight.py               asks a running container whether it can reach anything
│   │   ├── suricata/  target/  generators/
│   │   └── out/                       gitignored; where an exported capture lands
│   ├── postgres/init/                 roles and least-privilege grants (empty data dir only)
│   └── scripts/                       bootstrap_env.py, the .env generator
│
└── tools/
    ├── gen_synthetic_eve.py           the seeded synthetic EVE generator
    ├── gen_demo_scenario.py           the multi-stage correlation scenario
    ├── gen_labelled_fixtures.py       renders the labelled detector cases
    ├── measure_benign_hours.py        alerts per rule on recorded benign traffic
    ├── compare_beacon_rules.py        D-004 version 1 against version 2 on recorded traffic
    ├── measure_brief_filter.py        what the filter on AI answers does with the committed ones
    └── sanitize_eve.py                makes a lab capture publishable, or refuses
```

## Conventions

- **Import discipline:** `domain/` may not import from `adapters/`, `services/` or `api/`, and
  `api`, `workers` and `cli` are siblings that may not import each other. Both are import-linter
  contracts checked by `make lint` and by CI. This is what keeps detectors pure and testable.
- **Naming:** a detector module is named after its rule (`D-001` → `port_scan.py`), and
  [`docs/detection-rules.md`](detection-rules.md) is the single source of truth for ids, versions
  and default parameters.
- **Migrations:** every schema change ships an Alembic revision in the same commit; no
  auto-create in any environment, and `tests/db/test_migrations.py` proves the models and the
  migrated database agree.
- **Fixtures:** every labelled fixture directory contains a `labels.yml` stating the expected
  detections, so the evaluation harness never hardcodes expectations in test bodies.
- **Nothing real in `samples/synthetic/`:** every address is from RFC 5737 or RFC 1918 and every
  name is under `example.com` or `example.test`. `samples/lab/` is the one exception, and it is
  real output from traffic this project generated against itself, put through `sanitize_eve.py`.
- **Every operator task is a `make` target**, added by the commit that makes it work.
