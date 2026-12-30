# AegisNet

[![ci](https://github.com/pchrysostomou/aegisnet/actions/workflows/ci.yml/badge.svg)](https://github.com/pchrysostomou/aegisnet/actions/workflows/ci.yml)
[![security](https://github.com/pchrysostomou/aegisnet/actions/workflows/security.yml/badge.svg)](https://github.com/pchrysostomou/aegisnet/actions/workflows/security.yml)
[![Version 2.3.1](https://img.shields.io/badge/version-2.3.1-blue)](CHANGELOG.md#231--2026-12-30)
[![Python 3.12](https://img.shields.io/badge/python-3.12-3776AB?logo=python&logoColor=white)](backend/pyproject.toml)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](LICENSE)

**A network threat-detection lab that runs on one machine.** AegisNet reads the logs of a Suricata sensor, with
Zeek's as further evidence, looks for six signs of trouble, groups what it finds into cases, and gives an
analyst a dashboard to work them. Its rules are deterministic, and each alert shows the numbers it was raised
on. Nothing in it scans, blocks or contacts the network it watches.

It is for whoever wants to follow a detection from the line in a log to the closed case, and for whoever wants to
keep an eye on a small network of their own.

<p align="center">
  <img src="docs/screenshots/tour.gif" width="880" alt="A tour of the dashboard. The queue holds three cases. The critical one is opened: four alerts about one machine, each told in one sentence, with the numbers and the connections behind it, and a sample brief. An analyst moves the case on and writes a note, and the timeline says who did what.">
</p>

<p align="center"><sub>The dashboard after <code>make demo-scenario</code>, in forty seconds. Everything in it is synthetic.
As still pictures: <a href="docs/screenshots/incident-queue.png">the queue</a>,
<a href="docs/screenshots/incident-case.png">the critical case</a> and
<a href="docs/screenshots/incident-queue-mobile.png">the queue on a phone</a>.</sub></p>

> **Finished.** [Version 2.3.1](CHANGELOG.md#231--2026-12-30) is the last one, and the project is no longer
> maintained. Its dependencies are frozen, so a new advisory against a pinned version is expected and not a
> regression. The scan for them repeats every week, and the *security* badge can turn red without a change here.

[What it does](#what-it-does) · [Quickstart](#quickstart) · [Using it](#using-it) ·
[How it is built](#how-it-is-built) · [How well it works](#how-well-it-works) · [Security](#security) ·
[Safety and scope](#safety-and-scope-boundary) · [Development](#development) ·
[Documentation](#documentation) · [History](#history)

## What it does

1. **It reads what a sensor wrote down.** Suricata's EVE logs, and Zeek's connection and DNS logs as further
   evidence. Every line is checked, cleaned and stored once. A line that cannot be read is kept as refused,
   with the reason, and the rest of the file goes on.

2. **It looks for six patterns** in the Suricata logs, every ten minutes and after each upload:

   | Rule | Looks for | [ATT&CK](https://attack.mitre.org/) |
   |---|---|---|
   | D-001 | One address that tries many ports, or many machines | T1046 |
   | D-002 | A burst of failed logins | T1110 |
   | D-003 | DNS used as a tunnel, or asking for generated names | T1071.004 |
   | D-004 | A machine that calls the same place at steady intervals | T1071 |
   | D-005 | Far more data going out than is normal for that machine | T1041 |
   | D-006 | Traffic that the sensor's signatures know from malware | T1071 |

3. **It opens cases by itself.** Alerts about one address, close in time, become one case. Its title says what
   happened and who did it. It is as severe as its worst alert, and one step more when three different rules
   agree.

4. **It shows why.** An alert says in one sentence what the machine did. Below that are what the rule measured
   beside what it asks for, the names of the addresses, and samples of the connections. A case has a workflow
   that the server enforces, notes, and a timeline that says who did what. Whoever closes a case can say that a
   service was expected, which then opens no new one.

5. **It writes the case down.** A case exports as a Markdown report, the same bytes for as long as the case and
   the records behind it stay the same. An analyst can also ask an AI model for a brief. That is off by default:
   the model gets redacted numbers and never an address or a line of a log, may only suggest things from a fixed
   list, and cannot change the case.

## Quickstart

You need Docker with a recent Compose, `make`, and Python 3.11 or newer. Ports 3000 and 8000 must be free. The
images and their build take about 4 GB of disk. The running stack uses about 500 MB of memory, and up to 1.5 GB
while it works through the largest uploads.

```bash
git clone https://github.com/pchrysostomou/aegisnet.git
cd aegisnet

make bootstrap
make up
make migrate
make demo-scenario
make create-user EMAIL=admin@example.test ROLE=admin
```

`make bootstrap` writes `.env`, with random passwords. `make up` builds the images, starts six services and waits
until all are healthy. `make migrate` creates the tables. `make demo-scenario` imports a made-up attack and runs
the rules over it, which opens three cases. The last one asks for a password of 12 characters or more.

Open <http://127.0.0.1:3000> and sign in. [`docs/demo-script.md`](docs/demo-script.md) is a tour of three
minutes.

> **Updating an older version?** In its folder, run `git pull`, `make build`, `make up` and `make migrate`.
> Everything it holds stays. `make build` also fetches the security patches of PostgreSQL, Redis and the other
> images, so these commands are worth running now and then without a new version too. Docker keeps what was
> replaced, up to 3 GB each time. `docker image prune` and `docker builder prune` give the space back, and leave
> the data alone.
>
> **Starting over in a new folder?** Run `make down` first. It deletes the old database, which has the passwords
> of the old `.env`. `make up` warns when it finds one.

`make compose-down` stops everything and keeps the data, `make up` starts it again, and `make down` stops it
and deletes the database.

## Using it

### With your own network

[`docs/live-sensor.md`](docs/live-sensor.md) sets up a Suricata sensor on a network that is yours, with fresh
signatures of known malware every day, and a small service that hands over what it writes once a minute. From then
on the cases open by themselves, and the dashboard says when a sensor has gone quiet.

### With a log you already have

The first command prints a token, once. The second sends the file with it:

```bash
make create-service-token NAME=sensor-1

curl -H "X-Ingest-Token: <token>" --data-binary @eve.json \
  "http://127.0.0.1:8000/api/v1/ingest/eve?source_label=sensor-1"
```

The answer is `202` with the id of the batch, and `make batch ID=…` says how far it has come. The worker imports
it, runs the rules over the hours it covers and opens the cases. Zeek's logs go to `/api/v1/ingest/zeek/conn` and
`/api/v1/ingest/zeek/dns`, as JSON or in Zeek's own tab-separated form.

One upload may hold 50 MiB or 200,000 lines, and a token may send 200 MiB an hour. `tools/send_events.py` cuts a
longer file into pieces and waits when it is asked to. Lines that are already stored are skipped, so sending a
file twice does no harm.

D-005 compares a machine with its own past, so it stays silent until the machine is in the
[inventory](docs/api-milestone-1.md) and its averages are worked out. That takes 24 hours of its traffic, and happens
every night at 02:00 UTC, or at once with `make recompute-baselines`.

### From the command line

| To | Run |
|---|---|
| list the cases, or read one | `make incidents` · `make incident REF=…`, with a number from that list, such as `AEG-2026-0001` |
| export a case | `make export REF=… > case.md` |
| ask for a brief | `make brief REF=…`, once briefs are [turned on](docs/perplexity-integration.md#turning-it-on); until then the demonstration's cases get a sample |
| run the rules over an interval | `make run-detectors FROM=2026-09-05T09:00:00Z TO=2026-09-05T16:00:00Z MODE=async` |
| list the accounts, or create one | `make users` · `make create-user EMAIL=… ROLE=viewer`, or `analyst`, or `admin` |
| say what cases call somebody | `NAME="Maria P."` behind either `create-user` or `change-user` |
| give an account another role, or close it | `make change-user EMAIL=… ROLE=analyst` · `make change-user EMAIL=… ACTIVE=no` |
| unlock one after too many wrong passwords | `make unlock-user EMAIL=…` |
| replace a forgotten password | `make reset-password EMAIL=…`, which prints a code to use at `/reset` |
| turn two-step sign-in off after a lost phone | `make reset-mfa EMAIL=…` |
| list the sensors' tokens, renew one, or revoke one | `make service-tokens` · `make renew-service-token NAME=…` · `make revoke-service-token ID=…` |
| see what is old enough to be deleted | `make retention` |
| save the whole database, or put it back | `make backup` · `make restore`, both with `FILE=…` if you like |
| look at the services and their logs | `make compose-ps` · `make compose-logs` |

`make help` lists every target. Keep a copy of `.env` beside a backup, because two-step sign-in depends on the
key in it.

### Over HTTP

```bash
API=http://127.0.0.1:8000/api/v1
ACCESS=$(curl -s "$API/auth/login" -H 'content-type: application/json' \
  -d '{"email":"admin@example.test","password":"<the password>"}' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

curl -H "Authorization: Bearer $ACCESS" "$API/incidents?limit=5"
curl -H "Authorization: Bearer $ACCESS" "$API/incidents/<id>/report.md"
```

A token lasts fifteen minutes. An account with two-step sign-in gets a challenge first and finishes at
`/auth/login/mfa`. <http://127.0.0.1:8000/docs> shows every route of a running stack, and the contracts are
written down by area: [ingest, assets, events and accounts](docs/api-milestone-1.md),
[detections](docs/api-milestone-2.md), [incidents](docs/api-milestone-3.md) and
[briefs](docs/api-milestone-5.md).

## How it is built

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

- **The rules are pure functions.** Detection, severity, grouping and redaction touch no database, no network
  and no clock, and CI fails when somebody makes them. The same events give the same alerts.
- **Doing it twice changes nothing.** The same file from the same sensor stores no second copy, and the same
  sweep raises no second alert. An import that was cut off can simply run again.
- **Least privilege is in the database's own grants.** The services' role cannot change the schema, an audit
  entry or a stored brief. Another role can delete what is too old and can write nothing.
- **Decisions are written down.** [Forty-six records](docs/adr/README.md) say what was decided and why, and
  several say what turned out to be wrong.

It is Python 3.12 with FastAPI, SQLAlchemy and Dramatiq, PostgreSQL 16, Redis 7, and Next.js 16 with React 19
and TypeScript. [`ARCHITECTURE.md`](ARCHITECTURE.md) explains the parts, follows an upload, a sign-in and a
brief from end to end, and says what happens when each part fails.

## How well it works

AegisNet makes **no claim about accuracy on a live network**. This is what was tried, and
[`docs/evaluation.md`](docs/evaluation.md) has the rest:

| Tried on | What happened |
|---|---|
| 49 cases written for the rules, 26 of which have to stay quiet | All judged as they were labelled |
| A made-up attack in four steps, with two unrelated scans around it | Three cases, as intended |
| Real Suricata output from the project's own lab | Four rules fire on it. D-005 needs a day of history first, and no malware runs there for D-006 |
| Recordings of 54 infected computers that no rule was designed with, read by a sensor set up as in [the guide](docs/live-sensor.md) | The rules find 34 of them, eight of those only because a signature knows that malware. The other 20 go unnoticed |
| Recordings of 18 clean computers, read in the same way | Three are accused by mistake |
| Eight days of a house full of devices, with nothing wrong | 11 to 15 alerts a day about devices that contact an online service at steady intervals. Whoever marks each service as expected when it first turns up has 15 to look at on the first day, and twelve more over the next seven. One day had six others, because a machine of the university that made the recordings opened 1,774 SSH sessions with two of the devices |
| A rehearsal of a live network. For seven hours a sensor listened to recordings of that house and of an infected device, played back at their own pace, while other machines guessed passwords and scanned | The cases opened by themselves: within four minutes of the infected device's first call, and within three for the others. No record was lost, although parts of the system were stopped meanwhile |
| Recordings of two computers with ransomware, played back to a sensor that had just been set up from nothing | A case opened for each of them within two minutes, counted from the malware's first call to its server for one and from its first attempt to spread for the other |
| A live network of somebody's own | Not yet. [The guide](docs/live-sensor.md) is for whoever wants to be the first |

More than 3,000 tests need nothing but Python, 205 run against a real PostgreSQL, and a browser suite uses the
dashboard as an analyst would. On every change CI also starts the whole stack, uploads a port scan over HTTP and
waits for the case that has to open by itself.

## Security

- **Accounts.** Three roles, passwords hashed with Argon2id, optional two-step sign-in with recovery codes, a
  lock after five failures, and sessions that the server ends at once when somebody signs out, changes how they
  sign in or loses the account.
- **The browser.** Tokens stay in cookies that no script can read. Text from a log is shown as it is. Notes and
  briefs may use simple formatting, and nothing that anybody wrote becomes HTML. A page runs no script but its own.
- **Input.** An upload is limited in rate, size and time before a line of it is read, and then line by line.
- **Audit.** Sign-ins, refused permissions, changes made over the API and an operator's changes to accounts go
  to a table that the application can add to and not edit.
- **Checked, not described.** The [threat model](THREAT_MODEL.md) maps each of its 42 threats to the tests
  that hold its mitigation up, and the suite fails when one of them is gone. CI also looks for secrets, for
  known vulnerabilities in the dependencies and for those in the images.

[`SECURITY.md`](SECURITY.md) has the details, what is not there, and how to report a vulnerability.

## Safety and scope boundary

AegisNet is a defensive tool that only reads.

- **No offensive capability.** It does not scan, probe, exploit or brute-force anything, and no change that
  does will be accepted. The one part that makes such traffic is the lab's generator, and it can reach nothing
  but the lab's own container.
- **No automated response.** It never blocks traffic, changes a firewall, disables an account or isolates a
  machine. A brief may only suggest things for a person to do.
- **Local by default.** The dashboard and the API listen on `127.0.0.1` only. The database and Redis publish no
  port at all.
- **Only what you are allowed to analyse.** Use the synthetic data, your own lab, or the logs of systems you
  administer.
- **One part captures packets, and only when you ask.** The [lab](infra/lab/README.md) is three containers on a
  Docker network with no way out, and its sensor watches traffic they make themselves. `make lab-preflight`
  checks from inside that nothing can be reached. A sensor on a network of your own is a program that you
  install yourself, and AegisNet only reads its log.
- **Captures are never committed.** Git ignores them. An excerpt of the lab's output gets in only after
  [`tools/sanitize_eve.py`](tools/sanitize_eve.py) has taken out whatever could identify anybody, and it
  writes nothing when it is not sure.

## Development

The backend needs [`uv`](https://docs.astral.sh/uv/), the dashboard Node 22.13 or newer with `corepack`.

```bash
make backend-install
make check
make test-db
make eval

cd frontend
pnpm install
pnpm typecheck && pnpm lint && pnpm test && pnpm build
pnpm e2e
```

`make check` runs the linter, the import contracts, the format, the types and the default test suite.
`make test-db` runs the database suite, on a PostgreSQL 16 of its own. `make eval` scores the rules again and
refreshes [§8 of the evaluation](docs/evaluation.md). `pnpm e2e` is the browser suite, which needs a running stack.

[`CONTRIBUTING.md`](CONTRIBUTING.md) describes the workflow, [`backend/README.md`](backend/README.md) the
package and its tests, [`frontend/README.md`](frontend/README.md) the dashboard, and
[`infra/lab/README.md`](infra/lab/README.md) how to run the lab.

## Repository map

```
backend/     the Python package: API, worker, command line, migrations and tests
frontend/    the dashboard and its browser suite
infra/       what creates the database roles and the .env, the Suricata lab, and what a live sensor needs
samples/     synthetic logs, a sanitised capture from the lab, asset lists, the sample brief
tools/       the generators of the synthetic data, the sanitiser, what a live sensor runs, and the programs that measured the rules
docs/        the documents below
.github/     CI, the security scans, the load tests, and the templates
```

[`docs/repo-structure.md`](docs/repo-structure.md) has the full tree.

## Documentation

| For | Read |
|---|---|
| **Start here** | [Two minutes](docs/overview.md) · [Status: what was built, verified and not verified](docs/STATUS.md) · [Demo script](docs/demo-script.md) · [Your own network](docs/live-sensor.md) |
| **How it works** | [Architecture](ARCHITECTURE.md) · [Detection rules](docs/detection-rules.md) · [Data model](docs/data-model.md) · [Sensor evidence](docs/sensor-evidence.md) · [Investigation briefs](docs/perplexity-integration.md) · [Decision records](docs/adr/README.md) |
| **The API** | [Ingest, assets, events, accounts](docs/api-milestone-1.md) · [Detections](docs/api-milestone-2.md) · [Incidents](docs/api-milestone-3.md) · [Briefs](docs/api-milestone-5.md) |
| **Trust** | [Security](SECURITY.md) · [Threat model](THREAT_MODEL.md) · [Evaluation](docs/evaluation.md) · [Release checklist](docs/RELEASE_CHECKLIST.md) |
| **Parts** | [Backend](backend/README.md) · [Dashboard](frontend/README.md) · [Lab](infra/lab/README.md) · [Samples](samples/README.md) · [Screenshots](docs/screenshots/README.md) |
| **The record** | [Changelog](CHANGELOG.md) · [Status log](docs/history/status-log.md) · [Requirements](docs/PRD.md) · [Delivery plan](docs/delivery-plan.md) · [First plan](PLANNING.md) |

## History

- **v1.0.0** (2026-09-06): everything the [delivery plan](docs/delivery-plan.md) asked for. Import, the first
  five rules, the lab, cases, the dashboard, briefs and the report.
- **v2.1.0** and **v2.1.1** (2026-11-29): Zeek evidence, a measurement on recorded benign traffic, and a
  dashboard that works on a phone.
- **v2.2.0** (2026-12-29): the rules judged on malware they had never seen and corrected, a sixth one for malware
  that is already known, a guide for a network of your own, cases that open by themselves and say what happened,
  two-step sign-in, briefs that are read before anybody sees them, and every document checked against the code.
- **v2.3.0** (2026-12-29): a case that says who worked on it, two people on one case who cannot undo each other's
  decision unseen, and pages that run no script but their own.
- **v2.3.1** (2026-12-30): corrections only, after every kind of check that the project had never had: other browsers,
  a screen reader, the clock of 2027, a year of data, made-up requests, services that hang.

The [changelog](CHANGELOG.md) lists every change.

## Licence

[MIT](LICENSE). It covers this project's own code and data. Public datasets that somebody imports keep their
own terms, and each batch records its source.
