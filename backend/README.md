# AegisNet backend

The API, the worker, the scheduler and the command line, in one Python package. Start with the
[README](../README.md) for what AegisNet does and how to run it, and with
[`ARCHITECTURE.md`](../ARCHITECTURE.md) for how the parts fit. This page says where things are.

## The four layers

```
api · workers · cli   →   services   →   adapters   →   domain
how a request comes in    what happens    PostgreSQL,    the rules themselves
                                          Redis, files,
                                          Perplexity
```

A layer may import the ones to its right and never one to its left; `uv run lint-imports` fails
otherwise. `domain/` is pure: no database, no network, no files and no clock. That is why every rule
can be tested without starting anything.

### `domain/`: the rules themselves

| Module | What it holds |
|---|---|
| `eve/` | reading one Suricata line: parse limits, clean-up, schema, normaliser and the `event_hash` that makes an import repeatable (ADR-013) |
| `zeek.py` | the native Zeek connection and DNS log formats |
| `detectors/` | what a rule may see and may return (`model.py`), the severity formula, the baseline statistics, the internal-address list, the registry, and the rules: `port_scan`, `auth_burst`, `dns_anomaly`, `beaconing`, `volume_anomaly`, `known_malware` (ADR-017, ADR-019, ADR-046, [specifications](../docs/detection-rules.md)); `evaluation.py` scores them |
| `correlation.py`, `incidents.py` | what makes two alerts one case, what a case is called, and the workflow as data (ADR-023, ADR-024); `correlation_eval.py` scores the grouping (ADR-025) |
| `names.py`, `known_services.py`, `sensors.py` | what an address is called (ADR-049), a regular connection that somebody expects (ADR-048), and when a sensor or the rules need somebody to look (ADR-050) |
| `redaction/` | the evidence packet, the only thing that may leave the deployment (ADR-029) |
| `briefs/` | what a brief may contain, and how an answer is read before it is stored (ADR-030, ADR-041) |
| `reports.py` | a case as Markdown, the same bytes for the same records (ADR-032) |
| `auth.py`, `totp.py` | permissions, the role matrix, the password policy, token hashing, and one-time codes (ADR-016, ADR-040) |
| `assets.py` | asset specifications, overlapping networks, and which asset owns an address |
| `ports.py` | the Protocols that services call and adapters implement (ADR-014, ADR-015) |
| `models.py`, `enums.py`, `pagination.py`, `retention.py`, `storable.py`, `text.py` | value objects, the schema's enumerations, keyset cursors, what is old enough to delete, what PostgreSQL cannot hold, and characters that change a text without showing in it |

### `services/`: what happens

| Module | What it does |
|---|---|
| `ingest_service` | reads a file line by line, stores the good lines and records why the others were refused |
| `detection_service`, `baseline_service`, `schedule` | the sweep over an interval (ADR-018), each asset's hourly history, and when both happen without being asked (ADR-020) |
| `correlation_service`, `incident_service` | files alerts into cases; an analyst's moves and notes |
| `brief_service`, `report_service` | asks for a brief and keeps every version (ADR-031); exports a case |
| `auth_service`, `account_service`, `audit_service` | sign-in, sessions and service tokens (ADR-016, ADR-042); two-step sign-in, passwords and resets (ADR-040); the audit trail |
| `asset_service`, `event_read_service`, `retention_service` | the inventory, bounded reads of events, and deleting what is too old (ADR-033) |
| `address_service`, `known_services`, `sensor_service`, `upload_service` | names for the addresses of an alert, the services that open no case, how the sensors are doing, and uploads whose import was cut off (ADR-045) |
| `evaluation_service`, `scenario_service` | `make eval`: scores the rules and the grouping, and writes [`docs/evaluation.md`](../docs/evaluation.md) §8 |

### `adapters/`: the outside world

| Module | What it talks to |
|---|---|
| `db/` | PostgreSQL: the engines (one time limit for the API, a longer one for jobs), the session factory, the models of all 25 tables, one store per subject, `sensor_evidence.py` (the records that match an alert's samples), and `migrations/`, which ship inside the package (ADR-012) |
| `queue/` | Redis as the message broker: queue and actor names, and putting a job on a queue |
| `cache/` | Redis for counters: the rate limits, and the sign-in challenges that were already used |
| `perplexity/` | the only way out: the client, its daily budget and its errors (ADR-030) |
| `files/` | the dataset registry, the upload spool, line-by-line reading, the labelled cases, and the commit behind a published number |

### `api/`, `workers/` and `cli.py`: how a request comes in

| Module | What it is |
|---|---|
| `main.py` | the FastAPI application, wired together |
| `api/deps.py` | who is asking, whether they may, and how often: `require(permission)` guards every route |
| `api/errors.py`, `api/schemas.py` | one error envelope for every failure; the request and response bodies |
| `api/v1/` | the routes: `health`, `meta`, `auth`, `account`, `ingest`, `sensors`, `assets`, `events` and `audit` ([reference](../docs/api-milestone-1.md)), `alerts` and `detections` ([reference](../docs/api-milestone-2.md)), `incidents` and `known_services` ([reference](../docs/api-milestone-3.md)), `briefs` and `reports` ([reference](../docs/api-milestone-5.md)) |
| `workers/` | `main.py`, which the worker and the scheduler both start; `actors.py`, the four jobs that somebody or something asks for; `schedule.py`, the four that run by the clock |
| `cli.py` | `python -m aegisnet.cli`, below |
| `config.py`, `logging.py`, `version.py` | settings that refuse to load with a placeholder for a secret, JSON logs that scrub secrets, and the version with the schema revision it expects |

## The command line

`python -m aegisnet.cli --help` describes all thirty-five commands. Most have a `make` target that
runs them inside the container; the README shows the ones an operator needs.

| For | Commands |
|---|---|
| Datasets and imports | `datasets`, `import-dataset`, `batch`, `batches`, `rejects` |
| Events and assets | `events`, `event-stats`, `seed-assets`, `assets`, `asset`, `resolve` |
| Detection | `run-detectors`, `detector-runs`, `alerts`, `alert`, `recompute-baselines`, `baselines` |
| Cases | `correlate`, `incidents`, `incident`, `brief`, `export` |
| Accounts | `create-user`, `change-user`, `users`, `unlock-user`, `reset-password`, `reset-mfa`, `create-service-token`, `renew-service-token`, `service-tokens`, `revoke-service-token` |
| Upkeep and evaluation | `retention`, `eval-detectors`, `eval-correlation` |

## Tests

The default suite needs no PostgreSQL, no Redis and no network. Two suites are opt-in: the database
suite (`make test-db`), which starts its own PostgreSQL, and the load suite (`make load-test`),
which needs a running stack.

| Directory | Marker | What it covers |
|---|---|---|
| `tests/unit/` | `unit` | most services against in-memory stores and most of `domain/` by itself: the EVE and Zeek readers, assets, sign-in and one-time codes, grouping, retention, the report renderer; the Redis adapters on `fakeredis`; settings, logs, the broker, the wiring; the command line; and most scripts in `tools/` |
| `tests/detectors/` | `unit` | the six rules: thresholds, guards, samples and purity; the severity formula, the baselines, the sweep (a rule that raises stops only itself), the schedule, every labelled case, and the committed scenario |
| `tests/integration/` | `integration` | every route over HTTP against fakes, with cookies, rate limits and the audit entries each one leaves; what still works without Redis; every committed corpus against its manifest and checksum |
| `tests/security/` | `security` | the mitigations of the [threat model](../THREAT_MODEL.md) by number: roles against routes, limits, path traversal, hostile parameters, what may leave the deployment and what comes back; the Compose files, Dockerfiles, `.env.example`, scan settings and what a live sensor is given read as data; and the coverage table of the threat model itself |
| `tests/db/` | `db` | a real PostgreSQL 16: every migration up and down, the models against the schema, what each database role may do, statement timeouts, every SQL store, and a hostile upload followed to the request that would leave |
| `tests/load/` | `load` | whole rate-limit budgets fired at once at a running stack; seven tests |

`tests/fakes.py` holds the in-memory stores, `tests/hostile.py` lines that no sensor would write,
and `tests/injections.py` text that is meant for a model. `conftest.py` sets `ENV=test` before the
package is imported, so the tests do not depend on your shell.

## Commands for development

Run these from this directory. `make check` runs the same checks from the root, over `tools/` and
`infra/lab/` as well.

| Command | What it does |
|---|---|
| `uv sync --frozen` | installs the locked dependencies |
| `uv run ruff check src tests` | lints |
| `uv run ruff format --check src tests` | checks the format |
| `uv run lint-imports` | checks the layers above |
| `uv run mypy` | checks the types, strictly on `domain/` |
| `ENV=test uv run pytest` | runs the default suite |
| `ENV=test uv run pytest tests/detectors -k beacon` | runs a part of it |
| `ENV=test uv run pytest --cov=aegisnet --cov-report=term-missing` | says which lines no test reached |
| `uv run alembic heads` | names the schema revision that this build expects |

This file is here because Python packaging wants the package's `readme` inside the project directory.
