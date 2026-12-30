# AegisNet: project status

**Complete · last version [v2.3.1](../CHANGELOG.md#231--2026-12-30), 2026-12-30 · no longer maintained**

AegisNet is finished. Every phase of the original [delivery plan](delivery-plan.md) shipped in v1.0.0
(2026-09-06). Version 2.1.0 added native Zeek evidence, an independent measurement on real benign traffic
and grouped beaconing alerts inside a case; 2.1.1 made the incident queue work on small screens. Version
2.2.0 judged the rules on malware and clean computers they had never seen and corrected them, added a rule
for malware that is already known, and can be connected to a network of your own. It files alerts into cases
by itself, says what their addresses are called and when a sensor has gone quiet, added two-step sign-in,
reads a brief before anybody is shown it, and checked every document against the code. Version 2.3.0 is what
two reviews of that release found: a case says who worked on it, and one analyst no longer undoes what another
has decided without seeing it. Version 2.3.1 corrects what the kinds of check found that had never been made.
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
| A sixth rule, for malware that the sensor's signatures know. It was kept because it met three conditions that were pushed before it was tried | v2.2.0 | [ADR-046](adr/ADR-046-a-signature-that-knows-malware-opens-a-case.md) · [Evaluation](evaluation.md#the-rules-with-the-guides-sensor-and-its-signatures-2026-12-28) |
| What it takes to watch a network of your own: a guide, a sender, a tunnel, signatures of failed logins, and those of the day for malware | v2.2.0 | [Guide](live-sensor.md) |
| Cases that say what happened, alerts that say what the addresses are called, services that somebody expects, and how the sensors are doing | v2.2.0 | [ADR-048](adr/ADR-048-whoever-closes-a-case-can-say-that-a-service-is-expected.md) · [ADR-049](adr/ADR-049-an-alert-says-what-the-addresses-are-called.md) · [ADR-050](adr/ADR-050-a-sensor-says-how-it-is-doing.md) |
| Two-step sign-in with recovery codes, an account page, and password resets | v2.2.0 | [ADR-040](adr/ADR-040-a-second-step-the-database-cannot-give-away.md) · [`SECURITY.md`](../SECURITY.md#authentication) |
| Briefs that are read sentence by sentence before they are shown, with the evidence and its reading apart, and with sources that a search returned | v2.2.0 | [ADR-041](adr/ADR-041-an-answer-is-read-before-anybody-reads-it.md) · [ADR-052](adr/ADR-052-a-source-is-a-page-that-the-search-returned.md) |
| Sessions that end where they are stored, and an outage that says so instead of signing people out | v2.2.0 | [ADR-042](adr/ADR-042-a-session-ends-where-it-is-stored.md) |
| Closing an account or changing its role, a backup that CI restores, and sweeps that split a busy interval | v2.2.0 | [`CHANGELOG.md`](../CHANGELOG.md) |
| Cases that say who worked on them, a page that is out of date and moves nothing, and pages that run no script but their own | v2.3.0 | [ADR-053](adr/ADR-053-a-case-says-who-worked-on-it.md) · [ADR-024](adr/ADR-024-incident-api-workflow-enforcement-and-analyst-text.md) · [ADR-054](adr/ADR-054-a-page-runs-only-what-was-sent-with-it.md) |
| No new part. Corrections of what other browsers, a screen reader, a year of data and mistakes made on purpose had shown | v2.3.1 | [`CHANGELOG.md`](../CHANGELOG.md) |

## Definition of done for v1.0.0

All nine conditions were met. The evidence for each one is in the
[status log](history/status-log.md#definition-of-done-checklist-v100).

- `docker compose up --build` brings all six services to healthy: in CI on every pull request and
  every push to `main`, on read-only root filesystems, and from a fresh clone.
- One command ingests the documented sample dataset (`make demo-ingest`), and a second run adds
  nothing.
- All five detectors had labelled positive and negative cases, 34 of them, pinned to the generator that
  renders them. Today there are 49, for six detectors.
- Unit, integration and database tests run in GitHub Actions, and so does the Compose stack.
- A reviewer can reproduce the main demo from the README alone. The
  [fresh-clone transcript](fresh-clone-transcript.txt) records the one undocumented step it hit,
  which is now documented.
- The architecture, threat model, evaluation results, limitations, screenshots and a demo script
  all exist.
- Authentication, roles, audit logging and rate limiting are implemented and tested.
- A canary suite checks that no forbidden data reaches Perplexity, asserting against the serialised
  request body. It found a real leak on its first run. No packet has ever been sent from this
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
- **Real malware and clean computers.** 115 published recordings were read by this project's own sensor, and 67 of
  them were set aside before anybody opened them. With the sensor that the guide sets up, the rules name 34 of the 54
  infected computers among those, all twelve bots that scan included, and 3 of 18 clean ones. Without signatures of
  malware it is 26 ([evaluation](evaluation.md#the-rules-with-the-guides-sensor-and-its-signatures-2026-12-28)).
- **What a house costs.** A house full of ordinary devices raises 11 to 15 alerts a day about regular connections.
  Whoever says for each service once that it is expected has 15 to look at on the first day and twelve in the seven
  days after it.
- **D-004 on contact with command-and-control servers.** Version 1 recognised 1 of 34 labelled hours in three
  public captures. Version 2 was designed on those. On fourteen others it recognises 94 of 212 hours, and on the
  five recordings that were set aside 49 of 479, three quarters of which hold fewer than the ten connections
  that the rule needs. A version 3 failed one of the conditions written down for it beforehand, and was not kept
  ([ADR-043](adr/ADR-043-the-rules-are-judged-on-what-their-own-sensor-sees.md)).
- **A rehearsal of a live network.** For seven hours recorded traffic was played back at its own pace to a sensor that
  listened, set up with the [guide](live-sensor.md). The cases of an infected device, of a machine that guesses
  passwords and of a slow scan opened by themselves, the slowest within four minutes, while the parts of the
  system were stopped one after the other ([evaluation](evaluation.md#a-rehearsal-of-a-live-network-2026-12-27)).
- **Real ransomware on the wire.** Two computers, one with Locky and one with WannaCry, were played back to a sensor
  that had been set up from nothing. Each was a case within two minutes, the one of its first call to its server and
  the other of its first attempt to spread ([evaluation](evaluation.md#ransomware-on-the-wire-2026-12-28)).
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
- **A year of use.** A database was filled with what a house with twenty devices leaves in a year: the 13.7 million
  events of the last 90 days, 8,030 alerts and 4,015 cases, 16 GB in all. Every page and every question about a day
  or a week is answered within a second, and one about a month within three. Right after a restart, a month of one
  computer can take a second attempt. The events that a day makes old are deleted in half a minute.
- **Outages.** With Redis, PostgreSQL or the API stopped, nobody is signed out, what needs the missing
  part answers `503` or `429` and says when to try again, and everything works again within seconds of
  its return, without a restart ([ARCHITECTURE](../ARCHITECTURE.md#7-when-a-part-fails)).

## What was not measured, and other limits

- **More than a third of real malware goes unnoticed.** No rule names 20 of the 54 infected computers above.
  Thirteen of them never called one place ten times within an hour, which is the least that D-004 can judge.
  New malware has no signature until somebody has met it.
- **It has not run on a live network of somebody's own.** The closest it came is a rehearsal: seven hours
  of a real house and of an infected device, recorded, went out packet by packet at their own pace to a sensor that
  listened live ([evaluation](evaluation.md#a-rehearsal-of-a-live-network-2026-12-27)). The [guide](live-sensor.md) is
  for whoever wants to be the first.
- **D-002 and D-005 have never met a real attacker.** The failed logins and the unusual volumes that they have seen
  were written by this project or scripted in its lab, but for one: on a recorded day a scanner of the network's own
  university opened 1,774 SSH sessions with two devices, and D-002 named it.
- **Synthetic data shows that a rule matches its specification**, not that the specification
  matches a sensor. Only the output of a real sensor can show that, from the lab or from a recording,
  and it has to be looked at again for every new rule.
- **Beaconing on legitimate periodic traffic.** A push service keeps time as well as malware does. D-004 cannot
  tell the two apart, and somebody has to say once for each service that it is expected.
- **What a signature says is believed.** Emerging Threats writes the signatures of malware, and new ones come every
  day. A wrong one makes a wrong case ([`THREAT_MODEL.md`](../THREAT_MODEL.md) R-6, T-1.12).
- **Indirect prompt injection is contained, not eliminated.** Nothing an attacker writes in the
  traffic reaches the model. A page that it reads on a listed site is still somebody else's text,
  and whoever knows about the filter can write around it ([`THREAT_MODEL.md`](../THREAT_MODEL.md)
  R-3).
- **A requested brief still sends metadata**, redacted but not zero. Briefs are opt-in per
  incident and off by default (R-2).
- **One login budget per address.** Proxy headers are not trusted, so clients behind one NAT
  share one, of 50 tries in fifteen minutes (R-9).
- **Base images and GitHub Actions are pinned by tag, not digest**, and nothing moves them to a new
  tag any more. The patches of the images come with `make build`, a step of every update (R-10).
- **Two-step sign-in is each user's choice.** An administrator cannot require it, and whoever can run
  the operator CLI can turn it off or issue a reset code (R-13).
- **No real answer of the model has been seen here.** There is no key, so nobody has asked Perplexity for a
  brief from this repository. The request agrees with the description that Perplexity publishes of its API,
  and briefs are off by default ([Perplexity integration](perplexity-integration.md#what-has-not-been-tried)).
- **It is a lab, not a production product.** It runs on one machine, bound to loopback, without TLS
  or user administration over HTTP. See
  [What is not there](../SECURITY.md#what-is-not-there).
- **Public datasets** carry their own licence obligations. Provenance and the required citation
  are stored with each ingest batch.

## Maintenance after release

- **2026-12-30, v2.3.1.** Every kind of check that the project had never had was made, and made again after the
  corrections until a whole round found nothing that somebody who uses it would notice: Safari's engine and Firefox, a
  screen reader, large letters, pages without scripts and pages older than an update; made-up requests and two attack
  tools, services that hang, a year of data, memory over many jobs; the dates of 2027, 2028 and 2034; every command of
  the documents typed at a terminal, on Docker 24, 26 and 29, also on Fedora with SELinux; the guide for a sensor
  followed on a whole Ubuntu computer that is switched off, loses its power and falls asleep; and mistakes put into
  the code to see which of them the tests notice. Five independent reviews read the corrections. What was wrong is in
  the [changelog](../CHANGELOG.md#231--2026-12-30). No threshold of a rule has changed.
- **2026-12-29, v2.3.0.** The published version 2.2.0 was set up from nothing and reviewed twice, by asking what a
  stranger would miss and by using it as two analysts would. A case did not say who had worked on it
  ([ADR-053](adr/ADR-053-a-case-says-who-worked-on-it.md)). A page left open undid a colleague's closure without a word
  ([ADR-024](adr/ADR-024-incident-api-workflow-enforcement-and-analyst-text.md)). A lock that an operator had lifted
  still kept its owner out ([ADR-036](adr/ADR-036-two-bounds-that-live-inside-the-application.md)). The sample brief told
  other numbers than the case above it. All of that is corrected, and so is what a review of the corrections found: a
  right password among twenty that arrived in one moment was let in, although the lock counts to five. A content policy
  stands behind the escaping of hostile text ([ADR-054](adr/ADR-054-a-page-runs-only-what-was-sent-with-it.md)), and no
  rule has changed.
- **2026-12-29, v2.2.0.** D-004 was rebuilt against recorded malware
  ([ADR-039](adr/ADR-039-real-command-and-control-does-not-keep-perfect-time.md)). All five rules were then
  judged on recordings nobody here had opened, which showed that D-001 took browsing for a scan and that D-002
  named the machine under attack ([ADR-043](adr/ADR-043-the-rules-are-judged-on-what-their-own-sensor-sees.md)).
  A sixth rule opens a case for malware that the sensor's signatures know
  ([ADR-046](adr/ADR-046-a-signature-that-knows-malware-opens-a-case.md)). A guide and a sender connect a
  network of your own, and the queue says when a sensor has gone quiet
  ([ADR-050](adr/ADR-050-a-sensor-says-how-it-is-doing.md)). Whoever closes a case can say that its service is
  expected ([ADR-048](adr/ADR-048-whoever-closes-a-case-can-say-that-a-service-is-expected.md)). Alerts are filed into
  cases after every sweep the worker runs instead of on request, and a case that grows no longer loses its
  severity. Accounts gained two-step sign-in, recovery codes and password resets
  ([ADR-040](adr/ADR-040-a-second-step-the-database-cannot-give-away.md)). An evidence packet carries
  words from a closed list only, where a protocol field used to have room for a sentence of an attacker's,
  and a brief is read before it is shown
  ([ADR-041](adr/ADR-041-an-answer-is-read-before-anybody-reads-it.md)). Briefs are asked of the API that
  Perplexity supports today ([ADR-052](adr/ADR-052-a-source-is-a-page-that-the-search-returned.md)). An access token ends with the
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
