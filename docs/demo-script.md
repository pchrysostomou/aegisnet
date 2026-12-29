# Demo script

Three minutes, from a running stack to a case somebody can act on. The timings were measured on
2026-12-26, on a stack with an empty database.

**Before you start** (not part of the three minutes): `make bootstrap && make up && make migrate`, and
`make create-user EMAIL=admin@example.test ROLE=admin` for the account you will sign in with. If another copy
of AegisNet has run on this machine, run `make down` first, which deletes its database. The README's
Quickstart says why, and [the transcript](fresh-clone-transcript.txt) what happens if you do not.

---

## 0:00 — What this is, and what it is not

> AegisNet reads Suricata EVE logs, with Zeek logs as a second view of the same traffic, runs six
> deterministic detectors over bounded windows, groups what they find into incidents, and writes the
> case out as a document. Everything it concludes is explainable: every alert stores the arithmetic
> that produced its severity.
>
> It is a lab project, tried on synthetic data, on traffic from its own lab and on public captures.
> **It makes no claim about detection accuracy on a live network** — `docs/evaluation.md` §8 says
> exactly what the numbers are, and §9 what a real sensor's output broke the first time it met one
> and how many infected computers the rules miss.

## 0:20 — One command builds the story

```bash
make demo-scenario
```

**About twenty seconds.** It seeds the inventory, imports a committed 318-event scenario and one matching
Zeek connection, computes a week of baselines so D-005 knows what normal looks like, sweeps the seven
hours that hold the attack and a later scan, and correlates.

What to point at in the output, in order:

- `alerts_created: 6, rules: 6` — six detectors ran; four of them fired.
- The per-rule rows: `D-001 success (3)`, `D-002 success (1)`, `D-003 success (0)`,
  `D-004 success (1)`, `D-005 success (1)`, `D-006 success (0)`. **Firing zero times is a result, not a
  gap** — there is no DNS anomaly in this scenario and no known malware, and a rule that fires anyway is
  worse than one that does not.
- `cases_opened: 3, escalated: 1`.

## 0:50 — Three cases, and why they are three

```bash
docker compose run --rm api python -m aegisnet.cli incidents
```

A number begins with the year in which the case was opened. The rest is the same on every fresh stack:

| Case | Entity | Rules | Severity |
|---|---|---|---|
| `AEG-2026-0001` | `10.10.0.42` | D-001, D-002, D-004, D-005 | **5 — escalated** |
| `AEG-2026-0002` | `10.10.0.77` | D-001 | 3 |
| `AEG-2026-0003` | `10.10.0.42` | D-001 | 4 |

The point to make: **one host doing four different things is one case, and a second host scanning
in the same hour is not folded into it.** Correlation groups by entity and time, so a bystander
stays a bystander. The third case is the same host later, outside the join window — a separate
episode rather than an extension, which is the honest reading.

Read the escalation out of the case itself, not out of a slide:

```json
"severity_rationale": {
  "formula": "min(5, max(member severities) + (1 if distinct rules >= 3 else 0))",
  "distinct_rules": 4, "member_max": 5, "escalated": true, "result": 5
}
```

## 1:30 — The dashboard

Open <http://127.0.0.1:3000> and sign in.

- **The queue** — three cases, newest first, filterable by status and severity. Each says what happened
  and who did it.
- **The case** — `AEG-2026-0001`: its four alerts, the timeline in the order things happened, and
  the workflow control drawn from the API's own `allowed_transitions` rather than a hardcoded list.
- **The evidence** — open the D-004 alert: what the machine did in one sentence, the name of the address
  that it calls, and what the rule measured beside what it asks for. Then the D-005 alert: the
  connection Suricata saw, and the Zeek record of the same one beside it.
- Move it `new → triaging` and add a note. Two things to say while doing it: the transition is a
  compare-and-set, so two analysts deciding at once cannot both win; and every change *and every
  refused change* is written to an append-only audit log the application cannot edit.
- Type something hostile into the note — `<script>alert(1)</script>` is the honest thing to try.
  It renders as text, because the renderer parses a small fixed grammar straight into React
  elements and never produces an HTML string.

## 2:20 — The case as a document

```bash
make export REF=AEG-$(date -u +%Y)-0001 > case.md
```

**Under three seconds.** Show the top of the file, then the appendix. Three things worth saying:

- **It is byte-identical across runs.** `make export REF=AEG-$(date -u +%Y)-0001 | diff - case.md` is empty.
  No clock reaches the document; every collection is sorted to a unique key.
- **Every untrusted value is escaped or fenced**, so a rule id or an analyst's note cannot become
  markup in whatever viewer opens it — and characters that change reading order are written out as
  `<U+202E>` rather than obeyed.
- **The appendix traces the evidence back to the import it came from**, and says so when it only
  sampled: "Traced from a sample of each alert's events."

## 2:50 — Close on the honest part

> The exported report opens by saying that it is not redacted, and its limitations say that it is
> evidence of what the detectors saw, not proof of what happened. The investigation-brief feature is off
> by default and **no outbound API call has ever been made from this repository**. `THREAT_MODEL.md` §6
> maps all forty-two threats to named passing tests, and a test parses that table so it cannot quietly
> go stale.

---

## If you have four minutes rather than three

Two additions, in the order they are worth showing:

```bash
make eval          # rewrites docs/evaluation.md §8 in place; a test pins the block
make lab-preflight # asks a running lab container whether it can reach anything
```

`make eval` is the one to show a sceptic: the numbers in the document are generated, and a
hand-edited metric fails the suite rather than passing review. `make lab-preflight` prints
`default routes: none` from *inside* a container on the lab network — the isolation asked of the
running thing rather than asserted by a manifest.

## What to do if something fails on stage

- **`make demo-scenario` reports `password authentication failed`** — a database volume from an
  earlier run. `make down && make up && make migrate`, then retry; `make down` deletes what that
  database holds. This is the one failure the fresh-clone reproduction actually hit.
- **The dashboard asks you to sign in again** — the session is over: twelve hours without use, a
  sign-out, or a changed password. Sign in again.
- **The dashboard says that AegisNet is not available** — the API does not answer. `docker compose ps`
  shows which service is not healthy; the page tries again by itself.
- **A detector reports `skipped`** — one hour held more than 200,000 events, or the rule is
  disabled. `docker compose run --rm api python -m aegisnet.cli detector-runs` gives the reason,
  which is a better answer than a rule that silently truncated its input.
