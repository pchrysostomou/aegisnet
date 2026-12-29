# Contributing

AegisNet was developed in the open as a portfolio and learning project. It is complete and no longer
maintained ([`docs/STATUS.md`](docs/STATUS.md)), so an issue or a pull request may stay unanswered. A
report that something here is wrong is still welcome. The rules below are the ones it was built by, and
they serve a fork as well.

## Ground rules

- **Defensive only.** Nothing that scans, probes, exploits or takes automated action
  against any system will be merged, whatever the framing.
- **No real telemetry in the tree.** Captures and sensor output are ignored by git. Fixtures are
  generated, with RFC 1918 and RFC 5737 addresses and names under `example.test` or `example.com`. Only the
  DNS cases for D-003 use other names, because a rule about names has to see names like a cloud service's
  or a generated domain's.
- **Claims need evidence.** A change that says something works points at the test or the measurement that
  shows it. `docs/STATUS.md`, `CHANGELOG.md` and `THREAT_MODEL.md` are updated in the same change as the
  code, not afterwards.

## Workflow

1. Fork and branch from `main`.
2. Run the checks locally before opening a pull request:

   ```bash
   make backend-install
   make check
   make test-db
   ```

   `make check` runs ruff, the import contracts, the format, mypy and the default test suite. `make test-db`
   runs the database suite, which needs Docker and a `.env` from `make bootstrap`.

   For a change to the dashboard:

   ```bash
   cd frontend && pnpm install && pnpm typecheck && pnpm lint && pnpm test && pnpm build
   ```

3. Keep the change scoped. Behavioural changes come with tests; security-relevant changes
   also update `THREAT_MODEL.md` (which test verifies the mitigation) and, when the
   credential or permission model moves, `SECURITY.md`. A change to a detection rule or a
   labelled case comes with `make gen-fixtures` and `make eval`: one test pins the fixtures
   to their generator, another pins `docs/evaluation.md` §8 to the harness.
4. Architectural decisions get an ADR under `docs/adr/`, numbered after the last one.
5. Open the pull request with the template filled in. CI must be green: the `ci` workflow (backend,
   dashboard, manifests, migrations against PostgreSQL, the whole Compose stack, the lab's isolation, the
   browser suite), the `security` workflow (dependency audits, secret scan, image scan), and the
   `Load tests` workflow when the rate limits or their suite change.

## Style

- Python 3.12, Ruff formatting, strict mypy on `domain/`. Docstrings explain *why*.
- Text files have LF line endings; `.gitattributes` keeps them so, because several are copied straight
  into Linux containers.
- `domain/` stays pure: no I/O, no ORM, no clock; services take their stores through the
  Protocols in `domain/ports.py`.
- The tasks an operator repeats are `make` targets, added by the commit that makes them work.
- No secret-shaped string literals anywhere, tests included; derive test keys from
  expressions. The `security` workflow's gitleaks step rejects them — the commits of your push,
  and the whole history on the weekly run, so a literal you push and rewrite next commit is
  cleared from the first scan and never from the second.
- `.gitleaks.toml` allows exactly four strings, all of them fakes already in the history, all by
  anchored value. **It is not where you put a new one.** Build the value from expressions
  instead; `tests/security/test_secret_scan_config.py` fails if an allowed value comes back into
  the tree as a literal, and it will fail on your commit rather than on somebody's Monday.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting on this repository, as described in
[`SECURITY.md`](SECURITY.md). Please do not open a public issue for anything exploitable.
