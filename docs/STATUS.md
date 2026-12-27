# AegisNet: project status

**Complete · last version [v2.2.0](../CHANGELOG.md#220--2026-12-27), 2026-12-27 · no longer maintained**

AegisNet is finished. Every phase of the original [delivery plan](delivery-plan.md) shipped in v1.0.0
(2026-09-06). Version 2.1.0 added native Zeek evidence, an independent measurement on real benign traffic
and grouped beaconing alerts inside a case; 2.1.1 made the incident queue work on small screens. Version
2.2.0 judged the rules on malware and clean computers they had never seen and corrected them, can be connected
to a network of your own, files alerts into cases by itself, added two-step sign-in, reads a brief before
anybody is shown it, and checked every document against the code.
Dependencies are frozen, so a new advisory against a pinned version is expected rather than a regression.

This page says what exists, what was verified and what was not. The working record up to 2026-12-25 is
kept unchanged in the [status log](history/status-log.md): one evidence row per verification, the work
trackers for each phase, and the decisions made along the way. What was measured after that is in the
[evaluation](evaluation.md) §9 and §11, and every change is in the [changelog](../CHANGELOG.md).

## What was built

| Area | Release | Read more |
|---|---|---|
| The six-service Compose stack, the schema with least-privilege database roles, Suricata EVE ingest and normalisation, the asset inventory, bounded event reads, authentication, roles, the audit trail and rate limits | v1.0.0 | [API](api-milestone-1.md) · [`SECURITY.md`](../SECURITY.md) · [data model](data-model.md) |
| Five deterministic detection rules with labelled cases, scheduled and post-ingest sweeps, per-asset baselines, and the isolated Suricata lab | v1.0.0 | [Detection rules](detection-rules.md) · [API](api-milestone-2.md) · [lab runbook](../infra/lab/README.md) |
| Correlation of alerts into incidents, the case timeline, and an analyst workflow the API enforces | v1.0.0 | [API](api-milestone-3.md) · [ADR-023](adr/ADR-023-correlation-and-incidents.md) |
| The analyst dashboard | v1.0.0 | [`frontend/README.md`](../frontend/README.md) · [screenshots](screenshots/README.md) |
| Redacted investigation briefs, off by default, and the deterministic Markdown export | v1.0.0 | [Perplexity integration](perplexity-integration.md) · [API](api-milestone-5.md) |
| Retention, rate limits measured under concurrency, a threat model the test suite checks, read-only containers, an image scan, and a fresh-clone reproduction | v1.0.0 | [Evaluation](evaluation.md) §10 · [`THREAT_MODEL.md`](../THREAT_MODEL.md) §6 · [release checklist](RELEASE_CHECKLIST.md) |
| Native Zeek connection and DNS logs, and links from each alert to the sensor records behind it | v2.1.0 | [Sensor evidence](sensor-evidence.md) |
| Repeated D-004 alerts grouped inside a case | v2.1.0 | [Evaluation](evaluation.md#reviewing-repeated-alerts-in-v21) |
| The incident queue on small screens, and navigation within a case | v2.1.1 | [`CHANGELOG.md`](../CHANGELOG.md) |
| D-004 rebuilt on recorded malware, and cases that open by themselves after every sweep the worker runs | v2.2.0 | [ADR-039](adr/ADR-039-real-command-and-control-does-not-keep-perfect-time.md) |
| The rules judged on 115 published recordings that our own sensor read, and D-001 and D-002 corrected | v2.2.0 | [ADR-043](adr/ADR-043-the-rules-are-judged-on-what-their-own-sensor-sees.md) · [Evaluation](evaluation.md#the-rules-on-recordings-read-by-our-own-sensor-2026-12-27) |
| What it takes to watch a network of your own: a guide, a sender, two services and signatures of failed logins | v2.2.0 | [Guide](live-sensor.md) |
| Two-step sign-in with recovery codes, an account page, and password resets | v2.2.0 | [ADR-040](adr/ADR-040-a-second-step-the-database-cannot-give-away.md) · [`SECURITY.md`](../SECURITY.md#authentication) |
| Briefs that are read sentence by sentence before they are shown, with the evidence and its reading apart | v2.2.0 | [ADR-041](adr/ADR-041-an-answer-is-read-before-anybody-reads-it.md) |
| Sessions that end where they are stored, and an outage that says so instead of signing people out | v2.2.0 | [ADR-042](adr/ADR-042-a-session-ends-where-it-is-stored.md) |
| Closing an account or changing its role, a backup that CI restores, and sweeps that split a busy interval | v2.2.0 | [`CHANGELOG.md`](../CHANGELOG.md) |

## Definition of done for v1.0.0

All nine conditions were met. The evidence for each one is in the
[status log](history/status-log.md#definition-of-done-checklist-v100).

- `docker compose up --build` brings all six services to healthy: in CI on every pull request and
  every push to `main`, on read-only root filesystems, and from a fresh clone.
- One command ingests the documented sample dataset (`make demo-ingest`), and a second run adds
  nothing.
- All five detectors have labelled positive and negative cases, 34 at v1.0.0 and 43 today, pinned to
  the generator that renders them.
- Unit, integration and database tests run in GitHub Actions, and so does the Compose stack.
- A reviewer can reproduce the main demo from the README alone. The
  [fresh-clone transcript](fresh-clone-transcript.txt) records the one undocumented step it hit,
  which is now documented.
- The architecture, threat model, evaluation results, limitations, screenshots and a demo script
  all exist.
- Authentication, roles, audit logging and rate limiting are implemented and tested.
- A canary suite checks that no forbidden data reaches Perplexity, asserting against the serialised
  request body. It found a real leak on its first run. No outbound call has ever been made from this
  repository.
- The release checklist is complete and signed off. One box is unticked on purpose, with the
  reason written next to it.

## What was measured

- **Synthetic data.** `make eval` scores every labelled case and the benign synthetic corpus for
  each rule, and correlation over the multi-stage scenario. The tables are in
  [`docs/evaluation.md`](evaluation.md) §8, pinned by tests to the corpus commit, the generator
  seed and the rule versions they were measured at.
- **Real sensor output.** The isolated lab found two defects on its first run, and both were
  fixed. Four of the five rules then fired on the committed capture; the fifth abstains without a
  baseline ([evaluation](evaluation.md) §9).
- **Independent benign traffic.** The database path and the offline evaluator measured the same
  126,661 training and 63,917 held-out EVE events. D-005 judged 180 client-hours, abstained on
  four and raised no false alerts; version 1 of D-004 raised 50. A separate two-sensor lab capture
  matched all 60 flows and 12 DNS requests ([sensor evidence](sensor-evidence.md)).
- **Real malware and clean computers.** 115 published recordings were read by this project's own sensor. 67 of
  them were set aside before anybody opened them, and scored once. Of 54 infected computers the rules name 26,
  among them all twelve bots that scan, and of 18 clean ones 3. Before D-001 was corrected that was 33 and 14:
  it took browsing for a scan. A house full of ordinary devices costs 14 to 19 alerts a day
  ([evaluation](evaluation.md#the-rules-on-recordings-read-by-our-own-sensor-2026-12-27)).
- **D-004 on contact with command-and-control servers.** Version 1 recognised 1 of 34 labelled hours in three
  public captures. Version 2 was designed on those. On fourteen others it recognises 94 of 212 hours, and on the
  five recordings that were set aside 49 of 479, three quarters of which hold fewer than the ten connections
  that the rule needs. A version 3 failed one of the conditions written down for it beforehand, and was not kept
  ([ADR-043](adr/ADR-043-the-rules-are-judged-on-what-their-own-sensor-sees.md)).
- **A rehearsal of a live network.** For seven hours recorded traffic was played back at its own pace to a sensor that
  listened, set up with the [guide](live-sensor.md). The cases of an infected device, of a machine that guesses
  passwords and of a slow scan opened by themselves, the slowest within four minutes, while the parts of the
  system were stopped one after the other ([evaluation](evaluation.md#a-rehearsal-of-a-live-network-2026-12-27)).
- **Steered and honest AI answers.** A filter reads what the model writes before an analyst does.
  It was tried on answers that other language models wrote to stand in for the real one, and each
  set was put to it before anybody had read it. The final version turned none of twelve honest
  briefs away and left out 6 of their 302 sentences. Of sixteen steered briefs, the eight written
  without a thought for a filter were turned away and the eight written around one were not. None of
  the sentences planted in those was shown as evidence ([evaluation](evaluation.md) §11).
- **The analyst view.** A viewer opened all 11 cases and all 51 evidence pages from the held-out
  capture, and six groups condensed 43 alerts into expandable rows
  ([evaluation](evaluation.md#reviewing-repeated-alerts-in-v21)).
- **Rate limits** were measured under concurrency, including the fixed-window edge at exactly
  twice the limit ([evaluation](evaluation.md) §10). A workflow re-runs the seven load tests against a
  fresh stack when the suite or the code behind the limits changes, and every week until GitHub stops
  the schedule, which it does in a public repository after 60 days without activity.
- **Size.** Two logs of 150,060 lines each, over the same eight hours, were uploaded at the same moment to
  the stack on one machine. Both were stored after five minutes and swept in two halves, and the port scan
  hidden in each became a case. The six containers together used 1.3 GB of memory at most.
- **Outages.** With Redis, PostgreSQL or the API stopped, nobody is signed out, what needs the missing
  part answers `503` or `429` and says when to try again, and everything works again within seconds of
  its return, without a restart ([ARCHITECTURE](../ARCHITECTURE.md#7-when-a-part-fails)).

## What was not measured, and other limits

- **More than half of real malware goes unnoticed.** No rule names 28 of the 54 infected computers above.
  Sixteen of them never called one place ten times within an hour, and the other twelve did so without a
  rhythm.
- **It has not run on a live network of somebody's own.** The closest it came is a rehearsal: seven hours
  of a real house and of an infected device, recorded, went out packet by packet at their own pace to a sensor that
  listened live ([evaluation](evaluation.md#a-rehearsal-of-a-live-network-2026-12-27)). The [guide](live-sensor.md) is
  for whoever wants to be the first.
- **D-002 and D-005 have never met a real attack.** The failed logins and the unusual volumes that they have seen
  were written by this project or scripted in its lab.
- **Synthetic data shows that a rule matches its specification**, not that the specification
  matches a sensor. Only the output of a real sensor can show that, from the lab or from a recording,
  and it has to be looked at again for every new rule.
- **Beaconing on legitimate periodic traffic.** A push service keeps time as well as malware does.
  On a network of household devices D-004 raises 14 to 19 benign alerts a day until the operator
  lists those services in `BEACON_ALLOWED_DESTINATIONS`.
- **Indirect prompt injection is contained, not eliminated.** Nothing an attacker writes in the
  traffic reaches the model. A page that it reads on a listed site is still somebody else's text,
  and whoever knows about the filter can write around it ([`THREAT_MODEL.md`](../THREAT_MODEL.md)
  R-3).
- **A requested brief still sends metadata**, redacted but not zero. Briefs are opt-in per
  incident and off by default (R-2).
- **One login budget per address.** Proxy headers are not trusted, so clients behind one NAT
  share a budget (R-9).
- **Base images and GitHub Actions are pinned by tag, not digest**, and nothing updates them any
  more (R-10).
- **Two-step sign-in is each user's choice.** An administrator cannot require it, and whoever can run
  the operator CLI can turn it off or issue a reset code (R-13).
- **The API that briefs are asked for has passed its end of support.** Perplexity ended support for
  Sonar chat completions on 2026-09-27 and still answers such requests, with no date for when it
  stops. Briefs are off by default, and no request has ever been sent from this repository
  ([Perplexity integration](perplexity-integration.md)).
- **It is a lab, not a production product.** It runs on one machine, bound to loopback, without TLS
  or user administration over HTTP. See
  [What is not there](../SECURITY.md#what-is-not-there).
- **Public datasets** carry their own licence obligations. Provenance and the required citation
  are stored with each ingest batch.

## Maintenance after release

- **2026-12-27, v2.2.0.** D-004 was rebuilt against recorded malware
  ([ADR-039](adr/ADR-039-real-command-and-control-does-not-keep-perfect-time.md)). All five rules were then
  judged on recordings nobody here had opened, which showed that D-001 took browsing for a scan and that D-002
  named the machine under attack ([ADR-043](adr/ADR-043-the-rules-are-judged-on-what-their-own-sensor-sees.md)).
  A guide and a sender connect a network of your own. Alerts are filed into
  cases after every sweep the worker runs instead of on request, and a case that grows no longer loses its
  severity. Accounts gained two-step sign-in, recovery codes and password resets
  ([ADR-040](adr/ADR-040-a-second-step-the-database-cannot-give-away.md)). An evidence packet carries
  words from a closed list only, where a protocol field used to have room for a sentence of an attacker's,
  and a brief is read before it is shown
  ([ADR-041](adr/ADR-041-an-answer-is-read-before-anybody-reads-it.md)). An access token ends with the
  session it belongs to, so nobody is signed out because Redis is gone
  ([ADR-042](adr/ADR-042-a-session-ends-where-it-is-stored.md)). One bad line no longer costs the upload it
  came in. Every document was then checked against the code, and what differed was corrected on whichever
  side was wrong.
- **2026-12-25.** The project was marked complete and Dependabot's configuration removed. The documentation
  was reorganised: this page replaced the working log, which moved to
  [`history/status-log.md`](history/status-log.md).
- **2026-11-29.** An audited `unlock-user` command recovers a locked account, and the Load tests workflow
  builds a fresh stack with fresh credentials. The review of the image pinning and the decision to accept
  upstream findings in the datastore images are recorded in R-10.
