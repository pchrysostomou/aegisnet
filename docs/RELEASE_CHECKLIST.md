# Release checklist

## Version 2.3.1

Finished on 2026-12-30, and the last one. It corrects what the kinds of check found that version 2.3.0 had never had,
and it has nothing new.

| Check | Result |
|---|---|
| `make check` | Ruff, both import contracts, mypy and 3,070 hermetic tests passed, in their own order, in two random ones, each file alone, and on 2027-01-01, 2028-02-29 and 2034-07-01. |
| PostgreSQL 16 | `make test-db`: 205 database tests passed. |
| Dashboard | TypeScript, ESLint, 376 unit tests and the production build passed. |
| Browser suite | 51 Playwright checks passed, as an analyst and as a viewer. |
| Other browsers, a screen reader | Chromium, Firefox and Safari's engine, wide and as a phone: signing in, every page, a note, a status, a closure and signing out, after which the Back button shows nothing. The forms of the account in all three. A case worked with the keyboard alone. axe finds nothing on any page. |
| Lighthouse | Accessibility and best practices 100 on every page, speed 96 or more. |
| A model that takes its time | A stand-in that answers after 14 to 20 seconds, in all three browsers: links, notes, signing out, and going away and coming back work meanwhile. The brief is stored also when the tab is closed. |
| Made-up requests | Tens of thousands to every endpoint, as each role and as a sensor, without one internal error. wapiti and sqlmap found nothing that can be used. |
| Services that hang | PostgreSQL, Redis and the API were frozen in turn instead of stopped. The dashboard answered within ten seconds, if only to say that it could not load, and everything went on when they came back. |
| A year of data | [What it takes](STATUS.md#what-was-measured) |
| Load | The seven tests passed. |
| An update | Databases that versions 1.0.0, 2.1.1, 2.2.0 and 2.3.0 had filled and worked on: every case, note, brief and report was read before the update and after it, and nothing was missing. The `.env` of each of them still does. CI runs the steps of an update on a real Docker on every change. A page that stayed open says that it has to be loaded again, and keeps what was typed. |
| The computer it runs on | The quickstart and the demonstration on Fedora 45 with SELinux, in a checkout that a umask of 077 had closed, in a folder with spaces and Greek letters in its name, and with Python 3.9, 3.10 and 3.11. With Docker 24, 26 and 29; the lab needs 26 or newer. The scheduler through three days on a computer that sleeps at night. |
| Known advisories | None against any of the 332 pinned packages on the day of the release. |
| The guide for a sensor | Every command of it typed on a whole Ubuntu 24.04 computer. More than 50,000 signatures were in force, and the trial and the name of a real malware each became a case within two minutes. Everything came back by itself after a restart, a power cut, two days off and a sleep. |
| Backup, the rehearsal | As version 2.2.0 below: nothing that they are about has changed. CI restores a backup on every change. |
| Detector evaluation | As version 2.2.0 below. D-005 compares with the newest baseline now, and the labelled cases have one each. |
| Documents | Every changed statement read against the code, every command typed at a terminal, in bash and the quickstart in zsh as well, and every link and anchor followed. |

The tag belongs on a commit of `main` whose checks are all green.

## Version 2.3.0

Released on 2026-12-29. It has what two reviews of version 2.2.0 found and what a third one found in
the corrections, and no change to a rule.

| Check | Result |
|---|---|
| `make check` | Ruff, both import contracts, mypy and 3,023 hermetic tests passed. |
| PostgreSQL 16 | `make test-db`: 193 database tests passed. |
| Dashboard | TypeScript, ESLint, 339 unit tests and the production build passed. |
| Browser suite | 37 Playwright checks passed, as an analyst and as a viewer. From this version on, each of them also fails when a page is refused something by its own content policy. |
| Load | The seven tests passed, with the new budgets for signing in. |
| An update from v2.2.0 | Six cases with 4,834 alerts, their notes, their timelines and their reports, read from the published version and then from this one over the same database. Nothing was missing or different but what the changelog names, and what had been done before the update has a name as well. |
| Outages | The API was killed under an open case. What had been typed was still there, nobody was signed out, and the case was back as soon as the API was. The other services as version 2.2.0 below. |
| Backup, the guide, the rehearsal | As version 2.2.0 below: nothing that they are about has changed. CI restores a backup on every change. |
| Detector evaluation | As version 2.2.0 below: the rules are the same, line for line. |
| Documents | Every changed statement read against the code, and every link and anchor followed. |

The tag belongs on a commit of `main` whose checks are all green.

## Version 2.2.0

Released on 2026-12-29.

| Check | Result |
|---|---|
| `make check` | Ruff, both import contracts, mypy and 2,981 hermetic tests passed. |
| PostgreSQL 16 | `make test-db`: 189 database tests passed. |
| Dashboard | TypeScript, ESLint, 322 unit tests and the production build passed. |
| Browser suite | 31 Playwright checks passed against the stack below, as an analyst and as a viewer. |
| Load | `make load-test`: seven tests passed. |
| A fresh clone | The five commands of the README's quickstart, with an empty build cache: the stack was up after 50 seconds and showed the three cases. Every command that the README names was then run once. |
| An update from v2.1.1 | Cases, notes, briefs, accounts and reports were all there after `git pull`, `make up` and `make migrate`. |
| Backup | Restored over the same database, into an empty stack with other passwords, and from the schema before this one. A file cut in the middle and a file that is no backup were refused with the database untouched. |
| Outages | Each of the six services was stopped in turn. [What happened](../ARCHITECTURE.md#7-when-a-part-fails) |
| Detector evaluation | All 49 labelled cases as labelled. Of the computers on recordings that no rule was designed with, the rules name 34 of 54 infected ones and 3 of 18 clean ones. [Methods and results](evaluation.md#the-rules-with-the-guides-sensor-and-its-signatures-2026-12-28) |
| The guide | Every command of [`live-sensor.md`](live-sensor.md) run from top to bottom on an Ubuntu 24.04 that had nothing on it. Two recordings of ransomware, played to that sensor, were each a case within two minutes, counted from the malware's first call to its server for one and from its first attempt to spread for the other. [What happened](evaluation.md#ransomware-on-the-wire-2026-12-28) |
| A sensor that listens | Seven hours of recorded traffic, played back at its own pace, with each part of the system stopped at least once. No record was lost. It is a rehearsal: nobody has run this version on a network of their own. [What happened](evaluation.md#a-rehearsal-of-a-live-network-2026-12-27) |
| Documents | Every statement read against the code, and every link and anchor followed. |

The tag belongs on a commit of `main` whose checks are all green.

## Version 2.1.0

Released on 2026-11-29.

| Check | Result |
|---|---|
| `make check` | Ruff, import contracts, mypy and 1,384 hermetic tests passed. Coverage was 93.64% overall and 98% in the domain package. The database and load suites run separately. |
| PostgreSQL 16 | 97 database tests passed, including migrations, grants and sensor evidence. |
| Frontend | TypeScript, ESLint, 168 unit tests and the production build passed. |
| Running stack | Fresh database, migration to `0007_sensor_evidence`, demo ingestion, four rules in one correlated case and two byte-identical case exports. All 23 Playwright checks passed with analyst and viewer accounts. |
| Load | Seven tests passed with an analyst and an ingest token on an isolated network. Set `AEGISNET_LOAD_NETWORK` to select a custom stack. |
| Detector evaluation | The seven committed D-004 fixtures and independent benign and heartbeat measurements informed the threshold decision. [Methods and results](evaluation.md#independent-d-004-threshold-comparison) |

Version 2.1.1 followed on the same day with the incident queue on small screens. Its checks are the ones
its pull request ran, and it has no table of its own.

Verify a release download with `shasum -a 256 -c SHA256SUMS` from the directory containing both assets. The release points to the tested commit on `main`. [Release history](https://github.com/pchrysostomou/aegisnet/releases)

## Version 1.0.0

Ticked below for **v1.0.0 (2026-09-06)**. Every box was checked against the repository at
the commit being tagged, not from memory. The numbers and the two disclaimers in §5 are from that day;
[`STATUS.md`](STATUS.md) has the present ones, and the trackers that §2 speaks of are now in the
[status log](history/status-log.md).

---

## 1. The suites

- [x] `make check` — ruff, `ruff format --check`, mypy (strict on `domain/`), `lint-imports`, and
      the hermetic suite. **1334 passed, 100 skipped.**
- [x] `make test-db` — **95 passed** against a real PostgreSQL 16. The grant matrix, the migration
      round trip and the statement timeouts only mean anything here.
- [x] Frontend: `tsc --noEmit`, `eslint .`, `vitest run` (**158 passed**), `next build`.
- [x] Coverage: **98% on `domain/`** (gate ≥85), **94% overall** (gate ≥70).
- [x] CI green on the tagged commit — all thirteen checks ([evidence log](history/status-log.md#evidence)), including `lab`, `trivy`,
      `e2e`, `update-uv-graph` (which fired because the version bump changed `uv.lock`) and
      SonarCloud's quality gate.
- [ ] `make load-test` — **not run for this release, and that is a decision.** It spends real
      fifteen-minute login budgets against a deployment, so it belongs to an operator with a stack
      they own. `docs/evaluation.md` §10 records both the original measurements and the
      post-release run on 2026-11-29, which passed all seven tests.

The **Load tests** workflow runs the full suite on a fresh runner, weekly for as long as the repository is
active (GitHub stops schedules after 60 days without activity). Before a new release, dispatch it on the
candidate branch.

## 2. The claims

The largest class of defect this project has produced is not a broken test. It is a document that
was true when written and quietly stopped being true. Before v1.0.0 an audit of every factual claim
found **19 blocking** stale statements — including a README headline three milestones out of date
and a `SECURITY.md` "not there yet" list naming two things that had shipped.

- [x] `THREAT_MODEL.md` §6 parses and every reference resolves — `test_threat_coverage.py`, which
      fails on a renamed test, a deleted row, or a residual-risk id §4 does not define.
- [x] §6 holds only `test` and `accepted`. **Thirty-six `test`, no `partial`.**
- [x] Every "not yet", "deferred", "planned" and "arrives in", and every reference to an unfinished
      milestone, in `README.md`, `SECURITY.md`, `ARCHITECTURE.md` and `THREAT_MODEL.md` re-read
      against the code. Grep for those words; do not trust that the last change updated them,
      because the last change updated only what it touched.
- [x] The package's own docstring and `__version__` describe the project as it is.
- [x] `docs/STATUS.md`'s milestone tracker, phase row and open-risks table agree with its own
      step-by-step trackers. They disagreed before this audit.
- [x] Test counts in `README.md` and `docs/STATUS.md` match what pytest actually reports.

## 3. Reproduction

- [x] A fresh clone, following **only** the README — `docs/fresh-clone-transcript.txt`.
      It failed once, and the transcript keeps the failure: a `db_data` volume from an earlier
      checkout carried the roles of an older `.env`, so `make migrate` died with `password
      authentication failed`. `make up` now warns about exactly that. **Do not re-run a
      reproduction until it looks clean and then commit the clean one** — the failure is the
      finding.
- [x] `make demo-scenario` produces the documented result: `AEG-2026-0001`, four rules on one host,
      severity 5 escalated, and a bystander case that is *not* folded into it. 12 seconds.
- [x] `make export REF=…` twice gives byte-identical output.
- [x] `docs/demo-script.md` walks in under three minutes, with timings measured on the fresh clone.

## 4. Supply chain

- [x] `gitleaks` clean on history and diff. **Read this one carefully: it was ticked while it was
      false.** A push scan covers the push's commits and nothing else, so "green on the last push"
      is not evidence about history. Run the wide scan — `gh workflow run security.yml`, or
      `gitleaks git -v` in a full clone — and read the count. It was 7 on 2026-09-05 and nobody saw
      it for two days.
- [x] `pip-audit --strict` and `pnpm audit --prod` clean.
- [x] The image scan gates on the images this project builds and reports on the two it pulls
      (R-10). It found a CRITICAL in npm's bundled `tar` on its first working run — a package no
      lockfile audit can see, because it is not in any lockfile here.
- [x] **The Security tab is read, not inferred from the workflow list.** `gh api
      repos/<owner>/<repo>/code-scanning/alerts` and the Dependabot and secret-scanning equivalents.
      A green check beside the last push says nothing about alerts, and nothing about the scheduled
      runs either — check `gh run list --workflow security.yml` for the last *scheduled* one. Both
      were skipped at the 2026-09-07 close-out; both were red
      ([ADR-038](adr/ADR-038-the-security-tab-said-two-things-and-both-were-wrong.md)).
- [x] **No action pinned to a deprecated runtime.** `grep -hoE "uses: [^ ]+" .github/workflows/*.yml
      | sort -u` and check each. This has bitten twice: Node 20 removal caught
      `actions/upload-artifact@v4` ten days before it would have broken, and only because an
      unrelated failure prompted the audit.
- [x] Every action pinned to a release tag: the major one where the publisher moves it (`actions/*`,
      `gitleaks-action`, `codeql-action`), an exact one otherwise.

## 5. The tag

- [x] Version bumped in all four places that carry it: `backend/src/aegisnet/__init__.py`,
      `backend/pyproject.toml`, `backend/uv.lock` (`uv lock` writes it), `frontend/package.json`. No test
      pins the literal — the meta test reads `APP_VERSION` — so a partial bump would not have failed
      anything. Check all four.
- [x] `CHANGELOG.md`'s `[Unreleased]` converted to a dated release heading.
- [x] The two standing disclaimers survive the release and are still true: **detector accuracy on
      real traffic is unmeasured**, and **no outbound API call has ever been made from this
      repository**.
- [x] `git tag -a v1.0.0` on a commit whose CI is green, annotated with what the release is and
      what it does not claim.

---

## What this checklist would not have caught

Worth writing down, because a checklist that reads as exhaustive is its own hazard.

- **Accuracy.** Nothing here tests whether the detectors are any good on real traffic. §8 of the
  [evaluation](evaluation.md) measures them against data this repository generated; §9 is one lab run and,
  since v2.1, recorded traffic: benign captures, and malware for D-004 only. A green release says the rules
  do what their specifications say, not that the specifications are right.
- **The datastore images.** `postgres:16-alpine` and `redis:7-alpine` are scanned and *reported*,
  not gated. A HIGH finding there will print and will not stop a release (R-10).
- **A tampered upstream tag.** Base images follow tags, so an image that changes to something
  malicious but free of known CVEs passes every check here. That is what digest pinning would have
  covered, and R-10 records why it was not applied.
- **Anything a single maintainer cannot see about their own work.** The claims audit above was run
  by an adversarial reviewer against the files, and it found nineteen blocking defects that the
  person who wrote them had read past a dozen times.
