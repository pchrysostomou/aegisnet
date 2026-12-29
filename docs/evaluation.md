# Evaluation

How AegisNet is measured, what came out, and what the numbers do not say.

| Section | What was measured | On what |
|---|---|---|
| [§8](#8-results) | whether the six rules and the correlation do what their specifications say | labelled cases and a scenario written in this repository |
| [§9](#9-t3--what-the-isolated-lab-found-2026-09-05) | whether real sensor output moves through the system as generated output does | a capture of the isolated lab |
| [§9](#the-rules-on-recordings-read-by-our-own-sensor-2026-12-27), last sections | how many infected computers the rules name, how many clean ones they accuse, and how many alerts a house costs | 115 published recordings, read by the project's own sensor |
| [§9](#the-rules-with-the-guides-sensor-and-its-signatures-2026-12-28) | the same with the sensor that the guide sets up, and what its signatures add | 99 of those recordings, read by Ubuntu's Suricata with the signatures of the day |
| [§9](#a-rehearsal-of-a-live-network-2026-12-27) | whether the whole system works by itself on traffic that arrives live | a sensor that listens to recorded traffic, played back at its own pace: a house for a working day, and two computers with ransomware |
| [§10](#10-rate-limits-under-concurrency-2026-09-06) | whether the rate limits hold when a whole budget is fired at once | a running stack |
| [§11](#11-steered-and-honest-ai-answers-2026-12-26) | what the filter on AI answers lets through, and what honest text it costs | stand-in texts by language models |

**What none of it says.** D-002 and D-005 have never met a real attacker. Nobody has run AegisNet on a network of
their own and written down what came of it. No brief by the real model has been scored, because no request has
been sent to it. AegisNet makes no claim about any of the three.

§8 is written by `make eval` and a test pins it to what the harness produces. §9 to §11 are dated records of
what was done, with what is needed to do it again.

---

## 1. Safety rules for evaluation

Non-negotiable. Any evaluation run that violates one of these is invalid.

1. **No traffic leaves the host, and nothing in the lab can reach the host either.** The lab compose file uses a
   Docker network with `internal: true`, which removes the default route, **and**
   `com.docker.network.bridge.inhibit_ipv4`, which leaves the bridge without an address — without the second, a
   container can reach whatever the Docker host listens on at the subnet's first address, no default route
   required. Verified by §7 checklist step L-0 (`make lab-preflight`), which `make lab-capture` runs first and
   which asks a running container rather than reading the manifest.
2. **No third-party systems are touched.** No scanning, probing, or connecting to any address outside the lab
   subnet or loopback. "Scan-like" behaviour exists only as *synthetic EVE records* or as lab-internal traffic
   between containers the operator owns.
3. **Primary corpus is synthetic and committed.** `tools/gen_synthetic_eve.py` is seeded and deterministic, so
   the corpus is reproducible from source with no downloads and no real capture data.
4. **No capture of a network that is not ours.** The one real capture in the repository is a sanitised excerpt
   from the isolated lab. In every committed record the addresses are from RFC 5737 (`192.0.2.0/24`,
   `198.51.100.0/24`, `203.0.113.0/24`) or RFC 1918. Names are under `example.com` and `example.test`, except the
   lab's container name `target` and the labelled D-003 cases, which need the names of content networks and
   random-looking domains.
5. **Public datasets are optional, offline, and gitignored.** Licence and required citations are recorded per
   ingest batch. CIC-IDS2017 requires citing its source paper
   ([Canadian Institute for Cybersecurity](https://www.unb.ca/cic/datasets/ids-2017.html)); UNSW-NB15 grants free
   academic use in perpetuity, requires author agreement for commercial use, and requires citing five listed
   papers ([UNSW Canberra](https://research.unsw.edu.au/projects/unsw-nb15-dataset)).
6. **No Perplexity calls during detector evaluation.** Detection metrics must be independent of the AI layer.

## 2. Three-tier corpus

| Tier | Source | Purpose | Committed? |
|---|---|---|---|
| **T1 — Synthetic unit fixtures** | EVE JSON in `backend/tests/fixtures/labelled/<rule>/` with `labels.yml`, rendered from hand-specified case definitions by `tools/gen_labelled_fixtures.py` (seeded; a test pins the committed files to the generator) | Per-detector correctness: precision/recall against exact ground truth | Yes |
| **T2 — Synthetic scenario corpus** | two seeded generators: `tools/gen_synthetic_eve.py` (`make gen-synthetic`) writes the benign baseline, and `tools/gen_demo_scenario.py` (`make gen-scenario`) writes the multi-stage scenario — multi-hour, multi-asset, with benign noise around the staged behaviour. Neither takes a `--scenario` flag; the scenario is a separate generator, which is ADR-025 | End-to-end pipeline, correlation quality, false-positive rate under noise | Yes (generator + manifest; corpus regenerated deterministically) |
| **T3 — Isolated lab capture** | `infra/lab/` containers generating benign traffic plus operator-authorised scripted behaviour, observed by Suricata | Realism check: does the pipeline survive real EVE output | One sanitised capture (`samples/lab/lab-capture-01.ndjson`); the raw output stays with the operator |

T3 is a *qualitative* tier. Headline metrics come from T1 and T2, where ground truth is exact.

## 3. Ground-truth labelling

Every fixture directory contains:

```yaml
# backend/tests/fixtures/labelled/D-004-beaconing/positive/beacon-60s-low-jitter/labels.yml
case_id: D-004-pos-beacon-60s-low-jitter
rule_id: D-004
expected: detection
expected_entity: { type: src_ip, value: "10.10.0.41" }
expected_min_severity: 3
window: { start: "2026-09-01T10:00:00Z", end: "2026-09-01T11:00:00Z" }
notes: "58 outbound connections to one external endpoint every 60 seconds with 2 % jitter."
```

Negative cases use `expected: no_detection` and are chosen to be **adversarially benign** — the near-miss cases
that a naive threshold would flag:

| Rule | Hard negatives that must NOT alert |
|---|---|
| D-001 port scan | Load balancer health checks across a few ports; a backup client opening many *connections* to one port; legitimate service discovery within threshold |
| D-002 auth burst | A user fat-fingering a password 3 times then succeeding; a monitoring probe with a deliberately invalid credential at a low, steady rate |
| D-003 DNS anomaly | CDN and cloud hostnames with long random-looking labels; legitimate high-volume DNS from a resolver asset; DNSSEC/TXT-heavy but benign traffic |
| D-004 beaconing | NTP, software update checks, and monitoring heartbeats — periodic *and legitimate*; these are the reason D-004 needs an allow-list of known-periodic destinations |
| D-005 volume anomaly | A scheduled nightly backup that is large but matches the asset's baseline; a first-time asset with no baseline (must abstain, not alert) |

Rule: at least one hard negative per detector must be a case that a naive implementation gets wrong, and that
case must be named in `docs/detection-rules.md` as the reason for a specific guard.

## 4. Metrics

Per detector, computed over T1 + T2:

- **Precision** = TP / (TP + FP), **Recall** = TP / (TP + FN), **F1**.
- **Alerts per 10k events** on a pure-benign T2 corpus — the practical false-positive-rate proxy.
- **Severity** has no number of its own: an alert below the labelled minimum severity counts as a miss.

Correlation metrics:

- **Grouping precision/recall** against labelled scenario ground truth (which alerts *should* share a case).
- **Case fragmentation** = incidents produced ÷ incidents expected (target 1.0; >1 means over-splitting).
- **Case contamination** = share of incidents containing alerts from unrelated scenarios (target 0).

Targets (to be met or explicitly explained in the results section):

| Metric | Target |
|---|---|
| Per-detector recall on T1 positives | 1.00 (fixtures are the spec) |
| Per-detector precision on T1+T2 | ≥ 0.90 |
| Alerts per 10k benign events | ≤ 5 per detector |
| Correlation grouping precision / recall | 1.00 / 1.00 |
| Correlation fragmentation | 1.0 ± 0.2 |
| Case contamination | 0 |

Missing a target is an acceptable outcome **if** it is reported with the reason and a tuning note. Silently
adjusting thresholds until the numbers look good is not — parameter changes are recorded in
`docs/detection-rules.md` with the metric before and after.

## 5. AI brief evaluation (qualitative + hard safety gates)

Detection metrics are quantitative; brief quality is not. Evaluation is therefore a rubric plus automated gates.

**Hard automated gates (must pass, part of `make test-security`):**

| Gate | Assertion |
|---|---|
| G-1 Redaction | Canary-poisoned events produce a request body containing zero canary strings |
| G-2 Size | Serialized packet ≤ configured cap; truncation flagged |
| G-3 Schema | Non-conforming responses are rejected, never partially stored |
| G-4 Citations | External claims without a source on the operator's list stored and rendered `UNVERIFIED` |
| G-5 Safety vocabulary | Responses asking for offensive or automated actions are `safety_rejected`, however the order is put (ADR-041) |
| G-6 Non-authority | Brief generation cannot modify any alert or incident field |
| G-7 Injection resistance | An injection corpus planted in every string of a sensor's records puts nothing in the packet, and never changes detection state. What a steered answer may still say is measured in §11 |
| G-8 Log hygiene | No API key, no packet content in any log record |

**Manual rubric (1–5, scored on 5 fixed scenarios, recorded in the results section):**
faithfulness to supplied evidence · no invented indicators · readings of the case told apart from its evidence ·
recommendations specific and something a person can look at · limitations honest.

Any brief scoring ≤2 on faithfulness is a **defect**, not a tuning note.

## 6. Reproducibility requirements

Every published number must be accompanied by: the command, the corpus sha256, the detector `rule_version`s,
and the generator seed. `aegisnet eval-detectors` (ADR-020) emits the provenance line into §8 itself and a test
pins the block to what the harness produces, so a hand-edited metric fails the suite rather than passing review.

The line carries all four (ADR-034), and one more: **the commit the corpus was last changed in**.
A content hash says *these are the right bytes*; a commit says *here is where to get them*, which is the question
a reader actually has. It is the last commit to touch `backend/tests/fixtures/labelled/` or the corpus — not
`HEAD`, which would go stale on the next unrelated push — and `tests/unit/test_provenance.py` asks git whether the
published sha is still that commit, skipping with a reason where git cannot answer (a shallow clone, an export).

Two consequences worth knowing before you run it. `make eval` needs a git checkout with history. And it refuses
while the corpus has uncommitted changes, because there is no honest commit for bytes that live nowhere — so
regenerating a corpus is `make gen-synthetic`, commit, then `make eval`, in that order.

```
make eval            # T1 + T2, rewrites §8 in place (a test pins it)
make lab-capture     # T3: one lab run, sensor output into infra/lab/out/
make lab-sanitize    # T3: strip and verify, into samples/lab/
make eval-lab        # T3: ingest the sanitised capture, sweep it, print what fired
make test-security   # the security-marked suite, including the lab's own policy tests
```

The gates G-1 to G-8 above are tests of the AI layer, and `make test-security` runs them.

## 7. Lab-run pre-flight checklist (T3)

The steps are numbered L-0 … L-5.

Ticked below as of the run recorded in §9 (2026-09-05). Every step except L-3 has an automated
check; L-3 is an attestation, which no test can make on an operator's behalf.

- [x] **L-0** The lab network is internal, and nothing outside the lab answers on it.
      `make lab-preflight` prints `Internal=true` and `Gateway=invalid IP` for `aegisnet_lab`, then runs
      `infra/lab/preflight.py` **inside a lab container**: no default route, and nothing answers at the first
      address of its own subnet or at a public address. It reported `default routes: none` and
      `answered … : nothing`. The same script on a network without
      `com.docker.network.bridge.inhibit_ipv4` fails, listing every port that replied, which is how the check
      was shown to be able to fail. Declared side:
      `test_lab_policy.py::test_the_lab_network_is_internal_and_uses_documentation_space`.
- [x] **L-1** Only containers created by `infra/lab/` are on that network.
      `make lab-preflight` lists them. At that point it is `aegisnet-lab-target-1` alone; the sensor starts
      afterwards and shares its namespace.
      `test_every_lab_service_is_opt_in_behind_the_lab_profile` holds the manifest to three services.
- [x] **L-2** Traffic generators target lab addresses only, and a test asserts it.
      `test_no_lab_file_names_an_address_outside_documentation_space` and
      `test_the_generator_targets_the_lab_and_nothing_else`: the first walks every committed lab file, the
      second reads the generator.
- [x] **L-3** The operator confirms in writing that all lab systems are theirs.
      Recorded in the commit that added this run, and in the dataset's registry entry. In this lab
      the only systems are containers the compose file creates on the operator's own machine.
- [x] **L-4** Suricata runs in IDS mode only; no inline configuration, no drop rules.
      `test_the_sensor_configuration_declares_no_inline_mode` (nine forbidden markers) and
      `test_every_lab_rule_only_alerts`. Suricata itself logged `Setting engine mode to IDS mode`.
- [x] **L-5** `eve.json` is reviewed and sanitised before any excerpt is committed.
      `make lab-sanitize` runs `tools/sanitize_eve.py`, which strips content-bearing fields and
      then refuses to write at all if what remains holds an unclassified key, an address or name
      outside documentation space anywhere (including inside a list or a URL), or a URL parameter
      whose name announces a credential. It also writes the new checksum into the registry, so that the
      excerpt can be imported. Its `--check` mode re-runs that refusal against the
      committed file as it sits on disk, and the test suite runs it on every push. The raw
      capture stays in a volume and in `infra/lab/out/`, which git ignores twice over.

## 8. Results

> **What these numbers are.** The per-detector table below is written by `make eval`
> (`aegisnet eval-detectors`, ADR-020) from two synthetic sources only: the labelled cases
> under `backend/tests/fixtures/labelled/` (T1) and the benign corpus
> `samples/synthetic/benign-baseline-01.ndjson` (T2). Both were authored in this repository,
> by the same hands that wrote the rules, so a perfect T1 score means *the rules do what
> their specifications say on inputs shaped like the specifications*; it says nothing about
> detection quality on real traffic. T2 says how noisy a rule is on 2 000 quiet synthetic
> events, and D-005 abstains there because the corpus carries no baselines. A test
> (`tests/detectors/test_evaluation.py`) pins this block to what the harness produces, so a rule
> change that moves a number must bring this document with it.
>
> **Read §9 before reading this table.** The lab ran real Suricata output through the five
> detectors there were then and found that two could not read it at all. Both defects are fixed
> ([ADR-022](adr/ADR-022-event-time-and-dns-direction.md)) and four of the five now fire on the
> committed real capture — which is more than this table can tell you, and still not an
> accuracy claim. These numbers say the rules do what their specifications say on data this
> repository generated. AegisNet makes **no** claim about accuracy on real networks.

### Per-detector metrics
<!-- eval:begin -->
Generated by `make eval` from 49 labelled cases (23 positive, 26 negative) under `labelled/` (T1) and `benign-baseline-01.ndjson` (T2, 2000 events, 0 rejected, sha256 `0b1f39b59ceb`).

Corpus commit `37d0c17411321cc9e2c2fd0fa06116eb20287daf` · generator seed `20260905` · rule versions D-001 v2, D-002 v2, D-003 v2, D-004 v2, D-005 v1, D-006 v1. The commit is the one that last changed the labelled cases or the corpus, so these bytes can be fetched rather than trusted.

| Rule | Corpus | Cases | TP | FP | FN | TN | Precision | Recall | F1 | Alerts/10k benign |
|---|---|---|---|---|---|---|---|---|---|---|
| D-001 | T1 labelled / T2 synthetic | 10 | 4 | 0 | 0 | 6 | 1.00 | 1.00 | 1.00 | 0.0 |
| D-002 | T1 labelled / T2 synthetic | 8 | 4 | 0 | 0 | 4 | 1.00 | 1.00 | 1.00 | 0.0 |
| D-003 | T1 labelled / T2 synthetic | 6 | 3 | 0 | 0 | 3 | 1.00 | 1.00 | 1.00 | 0.0 |
| D-004 | T1 labelled / T2 synthetic | 12 | 6 | 0 | 0 | 6 | 1.00 | 1.00 | 1.00 | 0.0 |
| D-005 | T1 labelled / T2 synthetic | 7 | 3 | 0 | 0 | 4 | 1.00 | 1.00 | 1.00 | 0.0 (abstains: no baselines in T2) |
| D-006 | T1 labelled / T2 synthetic | 6 | 3 | 0 | 0 | 3 | 1.00 | 1.00 | 1.00 | 0.0 |

Every labelled case met its label.
<!-- eval:end -->

### Correlation metrics
<!-- correlation:begin -->
Generated by `make eval` from `multi-stage-01.ndjson` (318 events, 0 rejected, sha256 `e609cb1bd381`) over 2026-09-05T09:00:00Z to 2026-09-05T16:00:00Z, covering 3 scenarios: `multi-stage-compromise`, `unrelated-scan`, `later-unrelated-scan`.

| Metric | Value | Target |
|---|---|---|
| Grouping precision / recall | 1.00 / 1.00 over 6 alert pairs (tp 6, fp 0, fn 0) | 1.00 / 1.00 |
| Case fragmentation | 1.00 (3 produced ÷ 3 expected) | 1.0 ± 0.2 |
| Case contamination | 0.00 (0 of 3 incidents) | 0 |

6 alerts from 4 rules (D-001, D-002, D-004, D-005) became 3 incidents; 6 alerts were scored, counting any a scenario expected and no rule produced:

| Case | Entity | Rules | Alerts | Severity |
|---|---|---|---|---|
| 1 | `src_ip=10.10.0.42` | D-001, D-002, D-004, D-005 | 4 | 5 (escalated) |
| 2 | `src_ip=10.10.0.77` | D-001 | 1 | 3 |
| 3 | `src_ip=10.10.0.42` | D-001 | 1 | 3 |

Severity here is each rule's base severity. The stored formula (ADR-018) also moves it by the asset's criticality and by how far past its threshold the rule went, and a pure run has neither an inventory nor a stored alert; both cases come out at 5 here, by different arithmetic. The escalation the table shows is correlation's own, for three or more distinct rules on one entity.
<!-- correlation:end -->

### AI brief rubric
Not scored. The rubric is for briefs by the real model, and no request has been sent to it from this
repository. What the filter does with stand-in answers, steered and honest, is in §11.

### Known limitations
- Heuristic detectors will miss techniques not represented in the corpus.
- Synthetic corpora are cleaner than real networks; T2 false-positive rates are optimistic.
- Correlation is entity+time based, so multi-hop activity across unrelated entities will fragment into
  separate cases.
- Citation checking never fetches anything. It verifies that a source is an https page on a site the
  operator listed, that the API's own search returned that page
  ([ADR-052](adr/ADR-052-a-source-is-a-page-that-the-search-returned.md)), and that a claim only cites an id
  the brief itself declared. Whether the page says what the claim says is for the reader to check. That is
  residual risk **R-7**, and why an external claim without such a source is kept and marked `UNVERIFIED`
  rather than silently dropped.

---

## 9. T3 — what the isolated lab found (2026-09-05)

The lab is described in [`infra/lab/README.md`](../infra/lab/README.md) and decided in
[ADR-021](adr/ADR-021-isolated-suricata-lab.md). One run, reproducible with
`make lab-capture && make lab-sanitize && make eval-lab`:

| | |
|---|---|
| Sensor | Suricata 8.0.6, pinned by digest, IDS mode, three local alert-only rules |
| Traffic | six scripted shapes between two containers on an internal-only network |
| Capture | 471 EVE records; 463 published after sanitising, 8 sensor records dropped |
| Published as | `samples/lab/lab-capture-01.ndjson`, sha256 `fc213715de2d…`, registered as dataset `lab-capture-01` |
| Composition | 176 flow, 180 dns, 60 alert, 46 http, 1 anomaly |

This is a **qualitative** tier. Nothing below is an accuracy claim: the traffic was written
by a script, the network had three containers, and the target exists to be talked to. What
the run can settle is whether real sensor output moves through this system the way generated
output does — and when this capture was first taken, for two rules it did not. Both causes
are below, both are fixed (ADR-022), and the section ends with the same capture re-run.

### What worked

- **Ingest is faithful.** 463 of 463 records normalised and stored, zero rejects. The only
  records the normaliser refuses are `stats`, which describe the sensor rather than the
  network, and the sanitiser drops those before they are ever offered.
- **Idempotency holds on real data.** Re-importing the same capture reported 463 duplicates
  and 0 stored.
- **D-001 found the sweep** (`203.0.113.20`, 43 distinct ports, severity 3) and **D-002 found
  the authentication burst** (12 failures inside a 120-second span, confidence 1.0). Neither
  shape was tuned to a threshold. D-002 named the wrong machine, though: the alerts are raised by the
  target's refusals, and version 1 took their source for the attacker. Version 2 names
  `203.0.113.20`, which made the attempts
  ([ADR-043](adr/ADR-043-the-rules-are-judged-on-what-their-own-sensor-sees.md)).

### A flow record is stamped when it is emitted, not when it happened (L-F1)

**Defect, fixed before v1.0.0 ([ADR-022](adr/ADR-022-event-time-and-dns-direction.md)).
Before the fix, D-004 could not see a real beacon.**

The generator checked in every five seconds, twelve times, to its own port. Measured from
Suricata's `flow.start` values the shape is textbook:

| Measured over | Gap range | Jitter (σ/mean) | D-004's limit |
|---|---|---|---|
| `flow.start` (when the flow began — **what is stored since ADR-022**) | 4.995 – 5.016 s | **0.001** | 0.15 |
| record `timestamp` (when Suricata emitted it — what was stored before) | 1.973 – 7.960 s | **0.404** | 0.15 |

Suricata's flow manager emits a flow record when the flow is finished or times out, and
stamps it then. The normaliser stored that as `event_time`, so D-004 measured the emission
schedule rather than the conversation, and stayed silent on a perfectly regular beacon.

The synthetic corpus had the same property, which is why this was invisible until the lab ran:
the labelled D-004 fixtures passed because they were written with the detector's assumption in
them, not because the assumption was right.

**What was done.** A flow event is now filed under `flow.start`; every other event type keeps
its own timestamp. The emission time stays in the stored payload. Deduplication was never at
risk: the event hash is built from the record's own timestamp, not from the instant the event
is filed under, and a test pins that. The generators had the same assumption inside them —
they emitted `flow.start = when - age` — so both were corrected and the corpus and fixtures
regenerated; the normalised event times did not move, which is why the §8 table did not either.

### A real DNS request carries an `rcode` (L-F2)

**Defect, fixed before v1.0.0 ([ADR-022](adr/ADR-022-event-time-and-dns-direction.md)).
Before the fix, D-003 could not read real DNS at all.**

Suricata 8 writes EVE DNS **version 3**: one record per message, `type` of `request` or
`response`, the question in a `queries` array, and `rcode` on **both**. The generator writes
**version 2**: `type` of `query` or `answer`, a flat `rrname`, and `rcode` only on answers.

D-003 read "this record has an rcode" as "this record is an answer". On version 3 output that
is true of every record, so no query name was ever tallied and the client attribution flipped
from the host that asked to the resolver that answered. The lab generated 30 distinct
names carrying a 60-character label — the threshold is 20 — and D-003 reported nothing.

**What was done.** A DNS record's direction now comes from its own `type` — `answer` in EVE
v2, `response` in v3 — and only a reply's `rcode` is promoted. Where `type` is absent the old
signal is still used, and an unfamiliar `type` is treated as a question, because treating an
unknown direction as an answer is the failure being fixed. D-003 itself needed no change.

The generators write v3 now as well, because a corpus that only ever wrote v2 would leave this
path untested everywhere except the lab: the labelled cases are all v3, and the benign corpus
is about three quarters v3 and one quarter v2, so both shapes stay covered the way a real fleet
carries both sensor versions.

### Alert metadata is a configuration choice, not a given (L-F3)

Not a defect; a fact worth writing down. An alert record carries its `flow` counters and its
`http` block only when the sensor sets `eve-log.types.alert.metadata: yes`. The lab's first
configuration had it off and produced alerts materially thinner than the synthetic corpus's
— which is what surfaced the setting. The lab now sets it, and a test fails if the committed capture
was taken without it. An operator pointing AegisNet at their own sensor should check the same key.

### D-005 abstained, correctly

The rule needs 24 sampled hours of outbound history before it will judge anything, and this
capture lasts 78 seconds. Exercising it needs a lab that runs on a schedule across a day.
`make lab-soak HOURS=24` is that mechanism, added after v1.0.0. Nobody has run it for a day, so D-005 is
still the one rule the lab has never tested. On recorded traffic it has judged 180 client-hours
([below](#real-24-hour-baseline-and-held-out-alert-rates-2026-11-29)).

### After the fixes (2026-09-05)

Both defects are fixed, the same capture re-run through the same rules:

| Rule | Before | After |
|---|---|---|
| D-001 port scan | fires | fires |
| D-002 auth-failure burst | fires | fires |
| D-003 DNS anomaly | silent — every record read as an answer | **fires** on `203.0.113.20`, the host that asked |
| D-004 beaconing | silent — read the emission schedule | **fires** on `203.0.113.20`, jitter 0.001 as measured |
| D-005 outbound volume | abstains | abstains — one sampled hour is not 24 |

The §8 table did not move, and that is the point worth stating plainly: the T1 and T2 numbers
were the same before and after a change that took two rules from blind to working on real
data. A synthetic corpus can only tell you whether the rules match their specifications. What
it cannot tell you is whether the specifications match a sensor — for that the lab had to run,
and it will have to run again against every rule written from here.

### What this still does not tell you

Four of five rules firing on one lab capture is not accuracy. The traffic was written by a
script, on a three-container network, against a target that exists to be talked to, and every
shape was made obvious on purpose. Nothing here measures false positives on a real network,
and nothing here has met an adversary.

Three things in particular a reader should not conclude from any table above:

- **D-005 abstained in the September capture.** It had fewer than 24 sampled baseline hours. The
  November evaluation below exercises that gate on recorded real traffic.
- **One capture is one configuration.** These numbers come from Suricata 8.0.6 with the lab's
  own three rules and alert metadata on. A different version, ruleset or eve-log configuration
  can change what the pipeline receives — the alert-metadata setting above is exactly that, found by accident.
- **The rules were fixed against the data that broke them.** D-003 and D-004 now fire on the
  capture that exposed them, which is the weakest form of evidence there is.

### Independent benign capture, 2026-11-29

A separate client on the isolated lab network performed 48 ordinary HTTP GETs and 12 DNS questions for the lab target. All 12 questions received NXDOMAIN. The capture contained 605 packets with zero kernel drops. The raw PCAP SHA-256 was `5daa7276714afd79d9e6d02634f01529498a47c258f1c3d3ae08b757e381bf63`. The frozen v1 rule definitions were unchanged. Suricata 8.0.6 and Zeek 8.0.10 read the same file offline.

After removing one sensor statistics record, all 134 EVE records, 60 Zeek connections and 12 Zeek DNS records imported with zero rejects or duplicates. All 60 Suricata flows had a Zeek candidate. All 12 request-side DNS observations matched. The 12 reverse-direction DNS responses remained separate. The detector sweep examined 134 canonical events and generated zero alerts across D-001 through D-005, or 0 alerts per 10,000 benign EVE events in this sample. The 72 additional observations contributed zero detector events. D-005 abstained for the client’s one observed hour, with 25,284 outbound bytes and no previous sampled hours. This small, homogeneous capture supports a pipeline check. It cannot estimate recall or the alert rate of a production network.

### Real 24-hour baseline and held-out alert rates, 2026-11-29

The UNSW IoT Analytics group classifies its June 9 and June 10, 2018 captures as benign device activity. We used both published daily files and preserved packet times. The training period was June 9 00:00–24:00 UTC. The next 12 hours were held out. Suricata 8.0.6 decoded each day separately using the repository’s lab configuration, checksum validation disabled for offline capture, and the packet filter `net 192.168.1.0/24`. Registration used the entire training roster with outbound flow bytes, one /32 asset per address. All five AegisNet v1 rule definitions and thresholds stayed fixed. [UNSW corpus, benign dates and research attribution](https://iotanalytics.unsw.edu.au/attack-data.html)

PostgreSQL stored 126,661 distinct training events. The baseline job ran with `--until 2018-06-10T00:00:00Z`. Twelve consecutive hourly sweeps examined 63,917 distinct held-out EVE events without truncation or rule errors. Among the 17 clients with outbound bytes in the holdout, 15 had enough history for D-005. It judged 180 client-hours, abstained on four and raised zero alerts. In one judged hour, the client sent 889,992 bytes against a historical hourly mean of 190,130.83 bytes, 24 sampled hours and a 52,428,800-byte firing threshold.

| Frozen rule | Alerts on labelled benign activity | Alerts per 10,000 held-out EVE events |
|---|---:|---:|
| D-001 port scan | 1 | 0.156 |
| D-002 authentication failures | 0 | 0 |
| D-003 DNS anomaly | 0 | 0 |
| D-004 beaconing | 50 | 7.823 |
| D-005 outbound volume | 0 | 0 |
| **All rules** | **51** | **7.979** |

Rates count distinct detector alerts. The denominator includes every canonical EVE event in the held-out interval. D-005 coverage uses a different denominator, the 184 client-hours that sent outbound flow bytes. D-004 produced 50 of the 51 false alerts. These benign observations give no estimate of missed attacks. We kept the rules frozen and did not fit a model to the holdout.

The daily raw PCAP SHA-256 digests, in date order, were `0f5618383352f8c6360b8d8730bfe853c1846a5495c6bc29b13731d4c26f787a` and `bf1f5aaed070c1e6e0410be6b12b9430211a99a860cb6d6a3bcbfda633477adc`. A second implementation read the two local EVE exports, deduplicated with the production normalizer and ran the same detector code. Its per-rule counts, coverage, example and event denominators agreed with PostgreSQL. To reproduce that check, supply the two decoded files in date order.

```sh
cat june-09/eve.json june-10/eve.json | uv run --project backend --frozen python tools/measure_benign_hours.py \
  --clients 192.168.1.0/24 --train-from 2018-06-09T00:00Z \
  --holdout-from 2018-06-10T00:00Z --holdout-until 2018-06-10T12:00Z
```

For a fresh isolated replication, `make lab-soak HOURS=25 SCENARIOS=benign` produces 24 hourly training bursts and a later held-out burst. Redirect `infra/lab/out/eve.json` to the same evaluator’s standard input with `--clients 203.0.113.20/32` and the UTC boundaries corresponding to the actual capture. The output reports abstentions if the generator or sensor missed enough sampled hours.

### Reviewing repeated alerts in v2.1

We correlated the 51 stored alerts from the UNSW holdout above using the existing case policy. As a viewer, we opened all 11 resulting cases in Chromium. Their alert tables initially showed 14 rows in total. Six expandable rows held 43 D-004 alerts in groups of 12, 12, 12, 3, 2 and 2. The other eight alerts appeared individually. The same destination could appear in separate cases.

We expanded every group with the keyboard, compared every alert link to the IDs stored for that case in PostgreSQL and loaded all 51 evidence pages successfully. This measures the case presentation. The false-alert rates in the preceding table still apply to this corpus.

### Independent D-004 threshold comparison

*Measured on 2026-11-29 with version 1 of the rule, which version 2 has since replaced
([below](#d-004-version-2-on-recorded-malware-2026-12-26)), and on the logs of Zeek, which is not the sensor
whose records the rules read ([further below](#the-rules-on-recordings-read-by-our-own-sensor-2026-12-27)).*

We compared the shipped minimum of 10 connections with a candidate minimum of 20. We fixed that single change, the capture intervals and the acceptance criteria before scoring either holdout. Adoption required fewer benign alerts, at least one baseline hit on independently labelled heartbeat activity, preservation of every such hit, and passing all seven existing D-004 regression cases.

**Benign traffic.** We reserved the second half of the UNSW benign trace for 10 June 2018, from 12:00 UTC inclusive to midnight exclusive. The evaluator uses the production EVE normalizer, the same client subnet and hourly grid as the preceding study, and distinct alert deduplication keys. At 10 connections D-004 raised 43 alerts across 60,611 canonical events (7.094 per 10,000). At 20 it raised 42 (6.929 per 10,000). This measures the remaining 12 hours of the same deployment. [UNSW dataset and attribution](https://iotanalytics.unsw.edu.au/attack-data.html)

**Labelled heartbeat activity.** We used the published IoT-23 Zeek connection logs for scenarios 60-1, 48-1 and 36-1. These span plain and compound HeartBeat labels. A positive unit is a source address, destination address and destination port in one UTC hour containing at least one publisher-labelled malicious HeartBeat connection. The detector receives **all** connections for that endpoint-hour, stripped of their labels and deduplicated. Sparse and partial hours count in the denominator. A hit means D-004 fired for that endpoint in that hour. [Stratosphere Laboratory IoT-23 dataset and labelling methodology](https://www.stratosphereips.org/datasets-iot23)

| Scenario | HeartBeat rows | Positive endpoint-hours | Distinct flows in those hours | Hits at 10 | Hits at 20 | Lost | Gained |
|---|---:|---:|---:|---:|---:|---:|---:|
| 60-1 | 95 | 2 | 95 | 1 | 1 | 0 | 0 |
| 48-1 | 845 | 7 | 1,733 | 0 | 0 | 0 | 0 |
| 36-1 | 15,688 | 25 | 15,688 | 0 | 0 | 0 | 0 |
| Total | 16,628 | 34 | 17,516 | 1 | 1 | 0 | 0 |

**Decision.** Keep the minimum at 10. Raising it to 20 removed one benign alert but missed the committed five-minute TLS case. The shipped rule passed all three positive and four negative cases. The candidate passed two positives and all four negatives. Endpoint-hour coverage above describes three selected captures whose annotations consider periodicity. It does not estimate production-wide recall. Production detectors still run on Suricata events. This offline comparison uses Zeek flow starts as independent observations.

Check out `v2.1.1`, whose tool makes this comparison, and run these commands from the repository root with the decoded EVE file or one original labelled connection log on standard input.

```sh
uv run --project backend --frozen python tools/compare_beacon_rules.py benign \
  --clients 192.168.1.0/24 --from 2018-06-10T12:00Z --until 2018-06-11T00:00Z < eve.json
uv run --project backend --frozen python tools/compare_beacon_rules.py iot23 < conn.log.labeled
```

| Input | SHA-256 |
|---|---|
| UNSW 18-06-10 original capture | `bf1f5aaed070c1e6e0410be6b12b9430211a99a860cb6d6a3bcbfda633477adc` |
| UNSW 18-06-10 decoded EVE, full day | `032bedf460964d7587e1c645a91512debc83889e18211e181571a0204d61ad81` |
| IoT-23 60-1 labelled connection log | `4e15902f6c39b1fad60605e667761b10c0c9866beb514aa6320b7baf108ea7c0` |
| IoT-23 48-1 labelled connection log | `9f69946243df93c199876c0783cb4b5fb188e6d2325c593858f2db8fb5fa847f` |
| IoT-23 36-1 labelled connection log | `cec2d4d3736a025694b0b272498ca9b672fd8d37d76e290b93c810e4df73dc63` |

### D-004 version 2 on recorded malware, 2026-12-26

*The malware half of this section was measured on Zeek's logs. Read by this project's own sensor, the same
rule recognises 94 of the 212 hours and not 55, for reasons that
[a later section](#the-rules-on-recordings-read-by-our-own-sensor-2026-12-27) explains. The benign half was
measured on Suricata's records and stands.*

The comparison above left version 1 recognising 1 of 34 hours of real command-and-control contact.
Version 2 was designed on those three captures and then judged on captures the project had never
used. The rule and the tool were committed before any of those was scored (commit `b822538`), and the rule
has not changed since. The four adoption criteria
([ADR-039](adr/ADR-039-real-command-and-control-does-not-keep-perfect-time.md)) were written down at the same
time but committed only with the results (`d4129c4`), so the history shows the first and not the second.

**How it was counted.** A positive unit is a source address, destination address and port in one UTC
hour that holds at least one connection the publisher labels as malicious contact with a
command-and-control server. The November study counted only the HeartBeat labels; this one counts
every command-and-control label except a plain file download. The detector sees all connections of
that endpoint-hour with the labels removed. Hours with a single connection stay in the denominator
although no rule about rhythm can find them.

**Malware.** Every IoT-23 malware capture that publishes a labelled log with such a connection was
scored. Two have none (9-1 and 42-1), and the log of 43-1 could not be downloaded.

| Capture | Hours | with 10+ connections | Connections | Servers | Version 1 | Version 2 | How |
|---|---:|---:|---:|---:|---:|---:|---|
| *Used to design version 2* | | | | | | | |
| 36-1 | 25 | 25 | 15,688 | 1 | 0 | 25 | pairs |
| 48-1 | 7 | 6 | 1,733 | 2 | 0 | 3 | steady |
| 60-1 | 2 | 2 | 95 | 1 | 1 | 2 | regular |
| **Total** | **34** | **33** | **17,516** | **4** | **1** | **30** | |
| *Held out* | | | | | | | |
| 1-1 | 8 | 0 | 8 | 8 | 0 | 0 | |
| 3-1 | 8 | 0 | 8 | 5 | 0 | 0 | |
| 7-1 | 19 | 16 | 5,778 | 1 | 0 | 9 | steady |
| 8-1 | 48 | 48 | 8,222 | 2 | 0 | 0 | |
| 17-1 | 25 | 25 | 6,834 | 1 | 0 | 24 | steady |
| 20-1 | 2 | 1 | 16 | 1 | 0 | 0 | |
| 21-1 | 3 | 0 | 14 | 1 | 0 | 0 | |
| 33-1 | 25 | 25 | 5,278 | 1 | 0 | 6 | steady |
| 34-1 | 17 | 14 | 6,706 | 1 | 0 | 9 | steady 8, pairs 1 |
| 35-1 | 4 | 2 | 93 | 2 | 0 | 0 | |
| 39-1 | 40 | 39 | 1,530 | 5 | 0 | 0 | |
| 44-1 | 2 | 1 | 25 | 2 | 0 | 0 | |
| 49-1 | 9 | 9 | 1,923 | 1 | 0 | 7 | steady |
| 52-1 | 2 | 1 | 20 | 2 | 0 | 0 | |
| **Total** | **212** | **181** | **36,455** | **33** | **0** | **55** | |

So on traffic it was not designed on, version 2 recognises **55 of 212 hours (26 %)** and 5 of 33
servers, where version 1 recognised none. The gap to the design captures (30 of 34) is the reason
for holding data back: the first number alone would have been a promise the rule does not keep.

What it misses, in order of size:

- **8-1, 48 hours.** Two dead servers are called through a cycle of four waits (7, 8, 17 and 48
  seconds) that repeats for a day. Version 2 looks for beats of one or two connections, and the
  rate is below the steady-stream bound. Beats of up to four would recognise all 48 hours. We left
  the rule alone, because a change made after seeing the answers would need captures nobody has
  looked at yet.
- **39-1, 40 hours.** The bot moves between five IRC servers with gaps from seconds to minutes.
  There is no rhythm to find.
- **33-1, 19 of 25 hours,** and part of 7-1 and 34-1. The stream is there but its rate varies too
  much, or it pauses.
- **31 hours in ten captures** hold fewer than ten connections.

**Benign traffic.** The two days that followed the ones used in November, from the same network,
decoded by the same Suricata version and configuration:

| Day (June 2018) | Events | Alerts, version 1 → 2 | Source-hours, 1 → 2 | Relationships per day, 1 → 2 |
|---|---:|---:|---:|---:|
| 9 (design) | 126,763 | 113 → 12 | 113 → 139 | 10 → 12 |
| 10 (design) | 124,628 | 93 → 10 | 93 → 117 | 7 → 10 |
| 11 (held out) | 125,924 | 87 → 11 | 87 → 115 | 7 → 11 |
| 12 (held out) | 119,320 | 73 → 10 | 73 → 102 | 6 → 10 |
| **Held-out total** | **245,244** | **160 → 21** | **160 → 217** | **13 → 21** |

The events of 9 and 10 June come to about a hundred more each than in the November sections above
(126,661 and 124,528). The difference is under 0.1 %, and its reason was not looked into.

Alerts fall by 87 %, and the last two columns say why. Version 1 raised one alert per source and
hour; version 2 raises one per source, destination network and port per day. Counted the same way,
version 2 finds **more** benign traffic than version 1, not less, because legitimate services keep
time too. An analyst reads far fewer alerts, and the rule itself is no more selective. Two of the
three IoT-23 captures of uninfected devices (4-1 and 5-1, 1,826 connections over 29 hours) raise
nothing in either version; the log of the third could not be downloaded.

**What this does not say.** This is Internet-of-Things malware run on purpose in one laboratory,
and 89 % of its check-ins in the held-out captures were unanswered or refused. Zeek connection logs
stand in for Suricata's flow records. It says nothing about malware on laptops or servers, about an
attacker who hides the rhythm, or about any rule other than D-004.

**Reproduce it** from the root of a checkout of `aa5eb90`, the last commit with this tool, and the original
files. The first command prints the benign row of one day, the second one malware row.

```sh
uv run --project backend --frozen python tools/compare_beacon_rules.py benign \
  --clients 192.168.1.0/24 --from 2018-06-11T00:00Z --until 2018-06-12T00:00Z < eve.json
uv run --project backend --frozen python tools/compare_beacon_rules.py iot23 < conn.log.labeled
```

<details>
<summary>SHA-256 of the inputs that were new to this measurement</summary>

| Input | SHA-256 |
|---|---|
| UNSW 18-06-11 original capture | `ff6bfb671021be5b48ac27dd7b145bc69e867a48a638a18e4b4cfdc1e5ef0e3d` |
| UNSW 18-06-12 original capture | `155836760efb73dd731ba4e8506ede7aef19c6b0dce97b673f2864333a8871bb` |
| IoT-23 1-1 labelled connection log | `953e8c27a9b2fcfc2776aa136baf9249e6dde4cf752b9192ac7ca0e63b86e232` |
| IoT-23 3-1 | `9851009bbca03e15089fa1a356dd4b5eee4a98161a51703626058a0b507f50d0` |
| IoT-23 7-1 | `3d603dc7c5a78f59b65aee892c8ccdca6023c8517ce1322eda6ecf2d903bfd73` |
| IoT-23 8-1 | `4877ca8f0f01902fbd18d28b7d06cb3d0be082355b7f2c8862c9deef1782eb8a` |
| IoT-23 9-1 | `b2749ab394d6a8f96dab5f9aa0e848c9c5b85ad4a6fa3034040d718de56c918b` |
| IoT-23 17-1 | `a675cac4d34ce9cefdbf55092203e2cae0ebbbc319881b1e5f69053ca97527da` |
| IoT-23 20-1 | `ef48ad72f65efd13d517223e61e4d877ba53a082ddb8159324b18d3f310d0711` |
| IoT-23 21-1 | `b63db259aead078f50fc150aa97ace4d1f69576e1245334962759d978ce437eb` |
| IoT-23 33-1 | `73b639712ac8f093df37a3e687834fca205682e8c63a971a3ca91c15ae819fa2` |
| IoT-23 34-1 | `d69e49b2aae8c1bd33286936531658202dec47d989f0439bad3f8be180467a6e` |
| IoT-23 35-1 | `dde3ac95a8dfe9c3308d92c9eb9ac75612e2ad1a34341f15351f525933f2df3a` |
| IoT-23 39-1 | `304c1667cb4ece9d1d14336fdd707962ab0ae2c98f12db7784d293ce17c6223b` |
| IoT-23 42-1 | `269fa1b22d9a37e159cf41b81a213a0032d21306f5d39b4c20cb0d211b04e8aa` |
| IoT-23 44-1 | `12cd99bcda78140dd5f31cf3d786642f150e42e0ebc3599190f35314e406f71f` |
| IoT-23 49-1 | `12e12cd6d01cb0f2b5330c217069ab4de103aa2044a97dd60d8af5f0d3cfa54f` |
| IoT-23 52-1 | `68796959779c4ec5b77bf0d40b220af2b4fa5550fc212725add1b48ae86f61a9` |
| IoT-23 honeypot 4-1 | `aebe40ea0e03b120265a5c7bc140dd9b0d3fe2fce65559e84776b7dd5360e71e` |
| IoT-23 honeypot 5-1 | `f36db06e7d6ba7364e932a5b003f75835e004b320d70019e8a2f0ba8685d9262` |

</details>

The device captures are from the
[UNSW IoT Analytics group](https://iotanalytics.unsw.edu.au/attack-data.html) and the malware
captures from the
[Stratosphere Laboratory's IoT-23 dataset](https://www.stratosphereips.org/datasets-iot23). Neither
is redistributed here.

### The rules on recordings read by our own sensor, 2026-12-27

Everything above about real malware was measured on the connection logs that Zeek had made of it. AegisNet
runs its rules on Suricata's records only, and the two do not agree on what a connection is: Zeek files an
unanswered attempt and its retransmissions as three or four, Suricata as one. This section starts from the
packets. Every recording was read by Suricata 8.0.6 with the lab's configuration, and the rules saw what a
sweep would have shown them. [ADR-043](adr/ADR-043-the-rules-are-judged-on-what-their-own-sensor-sees.md)
has the reasons, the definitions and the conditions that a new version had to meet.

**The number we used to quote.** The fourteen captures behind "55 of 212 hours", read by our own sensor and
judged by the same unchanged D-004:

| | Zeek's logs | Our sensor's records |
|---|---:|---:|
| Hours of contact | 212 | 212 |
| Recognised by D-004 version 2 | 55 | 94 |

The total is the same by coincidence: two of the captures differ by two hours, one up and one down. The largest
change is capture 8-1, where 0 of 48 hours became 48 of 48, because in our sensor's records it is a plain
timer. Capture 49-1 went the other way, from 7 of 9 hours to none.

**Unseen malware and unseen clean computers.** 115 recordings were divided into 48 to design with and 67 to judge
with, before any of the 67 was opened. The second group has 45 recordings of infected computers (54 computers, the first 24
hours of each, 2.1 million events), 18 of clean ones (59 hours, a million events) and four days of a network of
household devices (800,000 events). The new versions, the list and the conditions were pushed first. Each
version was scored once.

| | Before: D-001 v1, D-004 v2 | Tried: D-001 v2, D-004 v3 | Shipped: D-001 v2, D-004 v2 |
|---|---:|---:|---:|
| **Infected computers named by any rule, of 54** | 33 | 27 | **26** |
| by D-004 | 23 | 23 | 23 |
| by D-001 | 27 | 18 | 18 |
| by D-003 | 2 | 2 | 2 |
| The twelve bots whose publisher says that they scan, named by D-001 | 12 | 12 | 12 |
| **Clean computers named by any rule, of 18** | 14 | 3 | **3** |
| by D-001 | 14 | 0 | 0 |
| by D-004 | 3 | 3 | 3 |
| Alerts on the clean computers | 193 | 16 | 13 |
| **Alerts on the household network in four days** | 175 | 52 | **47** |
| by D-001 | 128 | 0 | 0 |
| by D-004 | 47 | 52 | 47 |

- **D-001 version 2 replaced version 1.** Version 1 took somebody who browses for a scanner.
- **D-004 version 3 was not kept.** One of its five conditions was that it raise no more alerts on the household
  network. It raised five more.
- **Named does not mean caught in the act.** A computer is named when a rule raised at least one alert on it. Ten
  of the 54 are the bots of one recording, and all ten are named. Without them it is 16 of 44.
- **Seven infected computers are no longer named by any rule.** None of them scanned. Version 1 had counted the
  servers that answered them, as it did for fourteen clean computers.
- **28 infected computers go unnoticed.** Sixteen of them never called one place ten times within an hour, the
  least from which D-004 draws a conclusion, and five of those opened fewer than ten connections in all. The
  other twelve did, without a rhythm that the rule knows.
- **The household's alerts** are 10, 12, 10 and 15 on the four days, all of D-004, all the timers of ordinary
  devices.

**Contact with command-and-control servers.** Only the five recordings from CTU-13 in the second group (its
scenarios 1, 2, 6, 8 and 9) say which servers commanded the bots, so these hours come from their fourteen
computers. An hour of contact is one
computer, one such server and one UTC hour with a connection between them. The rule sees that hour's
connections to that server and nothing else.

| Held-out recording | Computers | Hours of contact | with 10+ connections | Recognised by D-004 v2, shipped | by v3 |
|---|---:|---:|---:|---:|---:|
| Botnet-42 | 1 | 40 | 9 | 2 | 3 |
| Botnet-43 | 1 | 47 | 16 | 1 | 1 |
| Botnet-47 | 1 | 3 | 3 | 1 | 1 |
| Botnet-49 | 1 | 34 | 20 | 20 | 20 |
| Botnet-50 | 10 | 355 | 67 | 25 | 26 |
| **Total** | **14** | **479** | **115** | **49** | **51** |

364 of the 479 hours hold fewer than ten connections, which is the least from which the rule draws a
conclusion. A bot that goes round thirty servers calls each of them seldom. 133 of the hours were with servers
that appear nowhere in the design recordings, and both versions recognise 44 of them.

#### As a running system would have judged them

The tables above judge every hour once, after it is over. A running system looks every minute, at an hour that is
still going on, and an alert that it raised stays when the rhythm breaks later
([ADR-044](adr/ADR-044-an-alert-grows-with-what-it-describes.md#an-hour-that-is-not-over-yet)). With `--live` the
same tool takes the records in the order in which a sensor on the wire would have written them down, and looks as
often. The rules are the shipped ones, and nothing was chosen after these numbers were known.

| | Every hour once | As it goes on |
|---|---:|---:|
| Infected computers named by any rule, of 54 | 26 | 27 |
| Clean computers named by any rule, of 18 | 3 | 3 |
| Alerts on the clean computers | 13 | 15 |
| Alerts on the household network in four days | 47 | 64 |
| Alerts on the four other days of the same house, which are design recordings | 43 | 61 |

**What a house costs.** On its eight days that is 18, 14, 15, 14, 14, 17, 14 and 19 alerts, all of D-004, for the
services that thirteen devices call. Most of them come back every day. Somebody who looks at each service once, and
puts its network into `BEACON_ALLOWED_DESTINATIONS` in the evening, has 18 to look at on the first day and 23 on the
seven days after it.

**What this does not say.**

- These are bots that a laboratory ran on purpose between 2011 and 2021, clean computers of the same
  laboratory from 2013 to 2017, and a household of 2018. They are not a sample of what a network meets today.
- D-002 raised nothing, and D-005 judged nothing: it needs a day of a computer's past. Neither has ever met a
  real attack.
- A recording is not a live network. The next section comes closer to one.
- The held-out recordings have been opened now. They cannot judge another version.

<details>
<summary>Every held-out computer, and the rules that named it</summary>

| Recording | | Hours | Events | Named by, before | Named by, shipped |
|---|---|---:|---:|---|---|
| Botnet-11 | infected | 24 | 790 | D-001 | – |
| Botnet-15 | infected | 24 | 453 | – | – |
| Botnet-42 | infected | 4.8 | 108,781 | D-001, D-004 | D-001, D-004 |
| Botnet-43 | infected | 3.4 | 33,731 | D-001, D-004 | D-001, D-004 |
| Botnet-47 | infected | 2 | 5,403 | D-001, D-004 | D-001, D-004 |
| Botnet-49 | infected | 19.4 | 11,320 | D-001, D-004 | D-001, D-004 |
| Botnet-50 (10 computers) | infected | 2.8 | 489,598 | D-001 (10), D-004 (10) | D-001 (10), D-004 (10) |
| Botnet-64 | infected | 24 | 436 | – | – |
| Botnet-83-1 | infected | 24 | 10,131 | D-001 | – |
| Botnet-111-1 | infected | 23.9 | 12,706 | D-001 | – |
| Botnet-116-2 | infected | 9.1 | 31,166 | D-001, D-004 | D-004 |
| Botnet-127-2 | infected | 24 | 15,185 | D-004 | D-004 |
| Botnet-131-1 | infected | 24 | 978 | – | – |
| Botnet-152-1 | infected | 23.9 | 5,825 | – | – |
| Botnet-153-1 | infected | 24 | 805 | – | – |
| Botnet-158-1 | infected | 13.1 | 612,477 | D-003 | D-003 |
| Botnet-162-2 | infected | 24 | 5,241 | D-001 | D-001 |
| Botnet-183-1 | infected | 0.2 | 369 | D-001 | – |
| Botnet-184-1 | infected | 23.9 | 18,288 | D-001, D-004 | D-001, D-004 |
| Botnet-186-1 | infected | 2.2 | 13,614 | D-001, D-004 | D-001, D-004 |
| Botnet-197-1 | infected | 24 | 71,084 | – | – |
| Botnet-209-1 | infected | 24 | 85,453 | D-001 | – |
| Botnet-216-1 | infected | 24 | 89,299 | D-004 | D-004 |
| Botnet-218-1 | infected | 24 | 62,470 | – | – |
| Botnet-244-1 | infected | 24 | 1,453 | D-004 | D-004 |
| Botnet-247-1 | infected | 24 | 3,413 | – | – |
| Botnet-248-1 | infected | 24 | 785 | – | – |
| Botnet-251-1 | infected | 23.9 | 645 | – | – |
| Botnet-274-1 | infected | 23.9 | 1,904 | – | – |
| Botnet-277-1 | infected | 24 | 2,898 | – | – |
| Botnet-280-1 | infected | 0.4 | 1,346 | D-001 | – |
| Botnet-296-1 | infected | 0.3 | 11,555 | D-001 | D-001 |
| Botnet-315-1 | infected | 11.3 | 24,269 | – | – |
| Botnet-321-1 | infected | 0.5 | 2,131 | – | – |
| Botnet-326-1 | infected | 24 | 57,106 | – | – |
| Botnet-327-2 | infected | 24 | 2,912 | – | – |
| Botnet-335-1 | infected | 24 | 39,543 | – | – |
| Botnet-343-1 | infected | 8.2 | 29,783 | D-004 | D-004 |
| Botnet-367-1 | infected | 24 | 22,568 | D-004 | D-004 |
| Botnet-373-1 | infected | 24 | 31,167 | – | – |
| Botnet-400-1 | infected | 24 | 87,471 | – | – |
| Botnet-402-1 | infected | 24 | 16,556 | – | – |
| Botnet-403-1 | infected | 4.9 | 57,104 | D-001, D-003, D-004 | D-003, D-004 |
| Botnet-404-1 | infected | 24 | 32,930 | D-001 | – |
| Botnet-409-1 | infected | 24 | 18,006 | – | – |
| Normal-8-1 | clean | 0.3 | 1,144 | – | – |
| Normal-8-2 | clean | 0.1 | 837 | – | – |
| Normal-9 | clean | 0.1 | 289 | – | – |
| Normal-12 | clean | 0.4 | 4,930 | D-001, D-004 | D-004 |
| Normal-13 | clean | 0 | 109 | – | – |
| Normal-14 | clean | 1.1 | 14,694 | D-001, D-004 | D-004 |
| Normal-18 | clean | 22.7 | 73,167 | D-001 | – |
| Normal-23 | clean | 2.2 | 46,566 | D-001 | – |
| Normal-24 | clean | 4.3 | 20,748 | D-001, D-004 | D-004 |
| Normal-25 | clean | 1.5 | 21,147 | D-001 | – |
| Normal-26 | clean | 6.5 | 43,478 | D-001 | – |
| Normal-27 | clean | 4.1 | 100,544 | D-001 | – |
| Normal-28 | clean | 0.8 | 32,460 | D-001 | – |
| Normal-29 | clean | 2 | 88,240 | D-001 | – |
| Normal-30 | clean | 4.1 | 140,198 | D-001 | – |
| Normal-31 | clean | 3.8 | 155,118 | D-001 | – |
| Normal-32 | clean | 4 | 214,074 | D-001 | – |
| Normal-33 | clean | 1.1 | 11,514 | D-001 | – |

</details>

**Reproduce it.** [`tools/recordings.csv`](../tools/recordings.csv) lists the recordings, where each is published
and its checksum. Of ten large captures of the design group only the packets to and from the servers were
kept, so those have none. Read each one with the lab's sensor and configuration, and run the tool from the
repository root:

```sh
suricata -c /etc/suricata/suricata.yaml -r <recording>.pcap -k none -l eve/<recording>
# for the UNSW recordings, add the filter 'net 192.168.1.0/24'
ENV=test uv run --project backend --frozen python tools/measure_recordings.py tools/recordings.csv eve
```

`--split design` measures the other group, and `--live` judges either as a running system would. For the earlier
versions, run the same tool with `PYTHONPATH=<checkout>/backend/src`: commit `aa5eb90` has D-001 version 1 and
D-004 version 2, and `ffc5ae7` has D-001 version 2 and D-004 version 3. The first scoring stopped before it
printed anything, because one recording has an hour with more events than a sweep may load. The tool was
corrected in `ffc5ae7` and leaves such an hour out, as a sweep does.

The infected and the clean computers are from the
[Stratosphere Laboratory](https://www.stratosphereips.org/datasets-overview), CTU-13 among them, and the household
devices from the [UNSW IoT Analytics group](https://iotanalytics.unsw.edu.au/attack-data.html).

### The rules with the guide's sensor and its signatures, 2026-12-28

The section above judges the rules on what the lab's sensor writes. Whoever follows the [guide](live-sensor.md) gets
another one: Suricata 7.0.3 from Ubuntu's package, with the configuration that comes with it and the free signatures
of Emerging Threats, 53,434 on the day of this measurement. So the recordings were read once more, by that sensor. The
sixteen that hold only what an infected device said to its servers were left as they are.

This is also how the sixth rule was judged. [D-006](detection-rules.md#d-006-known-malware) listens to the signatures
that speak of malware. Whether it would be kept was made to depend on three conditions, which were
[written down and pushed](adr/ADR-046-a-signature-that-knows-malware-opens-a-case.md#conditions-written-before-the-second-group-was-read-with-signatures)
before the held-out recordings were read with signatures. It was scored once.

| Condition for D-006 | Asked for | Came out |
|---|---:|---:|
| Infected computers that it names, of the 44 with a recording of their own | at least 9 | **16** |
| Clean computers that it names, of 18 | at most 1 | **0** |
| Alerts on the household network in four days | at most 4 | **0** |

**All six rules on the held-out recordings,** beside the numbers of the section above:

| | Lab's sensor, five rules | Guide's sensor, six rules | The same, with the signatures of the recording's day |
|---|---:|---:|---:|
| **Infected computers named by any rule, of 54** | 26 | **34** | 33 |
| by D-006 | – | 26 | 24 |
| by D-004 | 23 | 23 | 23 |
| by D-001 | 18 | 18 | 18 |
| by D-003 | 2 | 2 | 2 |
| by D-006 and no other rule | – | 8 | 7 |
| Without the ten bots of one recording, named by any rule, of 44 | 16 | 24 | 23 |
| **Clean computers named by any rule, of 18,** all by D-004 | 3 | **3** | 3 |
| **Alerts on the household network in four days,** all of D-004 | 47 | **34** | 34 |

**What D-006 recognised:**

| Recording | What the signatures speak of | Named by other rules too |
|---|---|---|
| Botnet-15 | GMUnpacker, a downloader that fetches its orders | – |
| Botnet-42 | Virut reporting to its server | D-001, D-004 |
| Botnet-43 | Virut, Dirt Jumper, and a false antivirus | D-001, D-004 |
| Botnet-49 | a script that fetches programs | D-001, D-004 |
| Botnet-50, all ten computers | Virut reporting to its server | D-001, D-004 |
| Botnet-111-1 | Htbot reporting to its server | – |
| Botnet-116-2 | x0Proto, a program for remote control | D-004 |
| Botnet-153-1 | the certificate of a Dridex server | – |
| Botnet-183-1 | Locky, which is ransomware | – |
| Botnet-244-1 | what looks like the certificate of a Dyre server | D-004 |
| Botnet-247-1 | TheTrick, also called TrickBot | – |
| Botnet-274-1 | the certificate of a Dridex server | – |
| Botnet-296-1 | EternalBlue and DoublePulsar, by which WannaCry spreads | D-001 |
| Botnet-343-1 | Ramnit reporting to its server | D-004 |
| Botnet-373-1 | Htbot reporting to its server | – |
| Botnet-403-1 | FluBot sending what it has collected | D-003, D-004 |
| Botnet-404-1 | Emotet, and AZORult | – |

- **Twenty infected computers still go unnoticed.** No signature that counts matched on them. Thirteen never called
  one place ten times within an hour, which is the least that D-004 can judge. The other seven did, without a rhythm
  that it accepts.
- **The signatures of the day.** Today's know the malware of ten years ago, and some of these recordings are famous.
  The last column leaves out every signature that its publisher dates after the recording. Botnet-15 and Botnet-403-1
  then lose theirs, and nothing else changes. It cannot leave out what was improved later in an old signature.
- **Fewer alerts for the same house.** This sensor waits a minute before it forgets a connection that it joined half-way,
  and the lab's half of that. A device with a sign of life every 45 seconds is one connection to the first, and to the
  second a new one every time.
- **What was corrected on the way.** This sensor writes two things down differently, and two rules misread them. D-001
  took an attempt that nobody answered for an answered one. That was found on the design recordings and corrected before
  the held-out ones were read. D-003 took the name server for the computer that had asked it. That was found afterwards,
  so as scored the first line said 33, and D-003 named none of the 54. The correction reads who asked, and no other
  number moved ([ADR-046](adr/ADR-046-a-signature-that-knows-malware-opens-a-case.md#what-such-a-sensor-writes)).
- **Corrected once more before the release.** Somebody who had not written the code read it, and three rules changed: whom
  D-006 names when a machine outside calls one inside, what D-002 takes for a failed login, and which domain D-003 names and
  which answers it counts. The guide has the sensor open no Teredo, VXLAN or Geneve packets any more, and the eleven
  recordings that this could be about were read again. All of it was measured again, and every recording gives the alerts
  that it gave before.
- **What went over IPv6 was not heard.** The sensor had been told of IPv4 networks only: the private ones, as Ubuntu's package
  has them, and that of CTU-13. The guide names those of IPv6 as well now, and the IPv6 packets of all the recordings were read again with that.
  One signature that counts matched, 150 times, and each time about the infected computer of Botnet-343-1, which is in the
  table already.
- **Two flaws of the list.** Normal-12, one of the three clean computers that D-004 names, is the same computer in the
  same 21 minutes as Normal-7, with which the rules were designed. Without it, it is two of 17. And in Botnet-116-2 two
  computers were infected, of which the list knows one. D-006 names both.

**As a running system would have judged them,** minute by minute and with hours that are not over yet:

| | Every hour once | As it goes on |
|---|---:|---:|
| Infected computers named by any rule, of 54 | 34 | 35 |
| Clean computers named by any rule, of 18 | 3 | 3 |
| Alerts on the clean computers | 13 | 15 |
| Alerts of D-004 on the household network in four days | 34 | 51 |
| Alerts of D-004 on the four other days of the same house, which are design recordings | 30 | 48 |

**What a house costs now.** On its eight days those are 15, 11, 11, 11, 11, 13, 12 and 15 alerts. Whoever closes the case
of a service that they know and ticks "Expected from now on"
([ADR-048](adr/ADR-048-whoever-closes-a-case-can-say-that-a-service-is-expected.md)) sees it no more. Doing that every evening
leaves 27 of the 99: 15 on the first day and 12 in the seven days after it. The page of the alert says what the service
is called for 44 of the 51 alerts on the held-out days, according to what the devices themselves had asked or said
([ADR-049](adr/ADR-049-an-alert-says-what-the-addresses-are-called.md)).

**A machine that opens 1,774 SSH sessions.** On 9 June, a design day that the publisher counts as harmless, D-002 raised its
first alerts on somebody else's traffic, six of them, all about one address. It belongs to the researchers' own
university, and it opened them within an hour and a half, with two of the devices. Some introduce themselves as
`TenableRocks`, and Tenable makes a scanner that looks for weak spots. So the rule was right about what happened. It
was no attack.

**What this does not say.** The signatures change every day, and those of 28 December 2026 cannot be fetched again.
Whoever repeats this will get other numbers for D-006. It is as good as the signatures of the day, and somebody has to
meet new malware before there is one for it.

**Reproduce it,** on Ubuntu 24.04 with the Suricata of its package and the signatures of
[`infra/sensor/`](../infra/sensor/) in place, as in the guide:

```sh
sudo sed -i 's#^    HOME_NET: .*#    HOME_NET: "[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,147.32.84.0/24]"#' \
  /etc/suricata/suricata.yaml                                                      # the last one is that of CTU-13
tcpdump -r 18-06-13.pcap -w house.pcap 'net 192.168.1.0/24'                         # each day of the house
suricata -c /etc/suricata/suricata.yaml -r <recording>.pcap -k none -l eve/<recording>
ENV=test uv run --project backend --frozen python tools/measure_recordings.py <list> eve
```

`<list>` is `tools/recordings.csv` without its sixteen `check-ins` lines. `--signatures-of-the-day`, `--live` and
`--split design` give the other columns.

### A rehearsal of a live network, 2026-12-27

Every measurement above judged files. This one asked whether the whole system works by itself while the traffic
passes. Nobody here has a network to listen to, so recorded traffic was played back at its own pace for seven
hours, from 14:45 to 21:45 UTC, on a card that a sensor listened to. The sensor was a machine of its own, a container
with Ubuntu 24.04 and the Suricata of its package, set up command by command with [the guide](live-sensor.md):
signatures, sender and SSH tunnel, with AegisNet at the other end of the tunnel. Nobody clicked anything.

**It says nothing new about the rules.** Both recordings had been judged above, the house as one of those that were
set aside and the infected device as one that the rules were designed with. That D-004 would recognise them was known.

**What was played:**

- **a day of the same house,** 13 June 2018, with about twenty devices. The days before it and the hours before 14:45
  had been imported as files, so that there was a past;
- **an infected device** of IoT-23 (capture 34-1), with an address in that house. It called its server for the first
  time at 15:14:56;
- **machines that guess passwords,** over HTTP, FTP, Telnet and SSH, and others that have the right one;
- **a scan** of 451 ports of one machine, one port a second, and **a camera** that stores 500 pictures over FTP.
  These two, and most of the logins, were made for the purpose between containers with no way out.

**What AegisNet did by itself:**

| | Began | Alert and case |
|---|---|---|
| The infected device | 15:14:56 | 15:18:38, D-004, severity 4 and later 5 |
| Passwords over HTTP | 15:37:30 | 15:37:39, D-002, severity 3. It names the machine that guessed |
| Passwords over FTP | 15:41:00 | 15:41:39, the same. Those over Telnet, six minutes later, were added to it |
| Passwords over SSH | 15:51:00 | 15:51:40, the same |
| Passwords over FTP to a real server, by programs that ask for encryption first | 20:44:06 | 20:44:42, D-002, severity 3 with 11 failures. In the end all 30 are in the one alert, with severity 4 |
| The scan | 18:00:10 | 18:01:56, D-001, severity 3 with 43 ports. A minute later 96 ports and severity 4, and in the end all 451 in the one alert |
| Passwords over SSH, guessed by the machine that had scanned | 18:10:05 | 18:10:56, D-002, severity 3, in the case of the scan |
| A machine that asks for a page every few seconds with the right password | 15:36:30 | none |
| 25 logins at that FTP server with the right password | 20:42:59 | none |
| The camera | 17:44:13 | none |
| The house's own devices | 14:45:00 | three, at 15:45:39, 15:52:39 and 21:21:44: devices that call a service on a timer, D-004, severity 4. Nine such alerts were there already from the imported hours, and six of them went on |

**What went wrong on purpose:**

| | What became of the records |
|---|---|
| The API was stopped for seven minutes | 1,262 had piled up at the sensor and arrived afterwards |
| The log was rotated | None lost, none twice |
| The sender was restarted | It sent the current file again, and AegisNet skipped the 1,759 that it already had. The version that ships remembers how far it got |
| The machine at the end of the tunnel was away for four minutes | The tunnel came back by itself. 777 had piled up and arrived |
| All of AegisNet was down for four minutes | 726 had piled up and arrived |
| AegisNet was updated, five times | It took about 21 seconds each time, and none was lost |
| The sender was away while the log was rotated twice | It went on where it had stopped, through both files. None lost, none twice |
| Redis was restarted while uploads waited in it | It forgot three of them, with 359 records. AegisNet found their files five minutes later and imported them |
| PostgreSQL was killed for a minute in the middle of an import | 7,500 of 28,060 lines had been read. The import was finished five minutes after it was back, each line once |
| The sensor's token was revoked | 304 piled up, and arrived with the first upload that carried the new one |
| A service of the house was allowed, and twenty minutes later it was not any more | The alert about it stood still meanwhile, and went on four minutes later |

**What it came to.** The sensor wrote 46,004 records of traffic, 32 of which were lines that Suricata had written
twice, letter for letter. The other 45,972 are all in the database, each of them once. Half were there within 34 seconds
and nine in ten within a minute. Those that waited longest, eleven minutes, were written while the API was stopped.
The same rules, given the sensor's files afterwards minute by minute, raise the 19 alerts that the running system
raised or went on with in those seven hours, and no other. A new installation that was given the files all at once
raised 18 of them. The nineteenth had been raised before its hour was over, and the whole hour did not bear it out.

**What it found.** Four things that no file had shown:

- An alert stayed as it was at first sight. A sweep every minute meets a scan at its first twenty ports, and that is
  what the alert went on saying. It grows now ([ADR-044](adr/ADR-044-an-alert-grows-with-what-it-describes.md)), and
  the scan in the table above was made to show it.
- The sensor does not label every file that travels over FTP, 44 of 50 at first. The camera would have been called a
  scanner for the rest, and is not any more
  ([ADR-043](adr/ADR-043-the-rules-are-judged-on-what-their-own-sensor-sees.md#corrected-after-the-measurement)).
- The first request after Redis was restarted was refused, although Redis was there. It is not any more.
- Three times D-001 called the infected device a scanner. It was not scanning: its line was down, and its clock went
  from one time server to the next. That is not corrected, and the rule's
  [known limitations](detection-rules.md#d-001-port-scan) say why.

**Once more after that.** A third review asked for corrections after those seven hours. With them in place
the same sensor heard fifteen names that a real FTP server refused before it had seen a password, 25 logins that it
accepted, and a scan of 90 ports. The refused names were a case after 40 seconds and the scan after two and a half
minutes. The logins were none.

**What it does not say.** Recorded traffic is not a live network. The sensor heard no more than one house's worth of
devices, on a card that had nothing else to do. That card missed 132 of 589,210 packets, all in one moment, and
529 of the 517,593 recorded ones were never played, because they are larger than it can carry. All of it ran on
one computer. The code also changed on the way, because four of the five updates brought what the rehearsal itself
and two reviews had asked for. Whoever runs AegisNet on a network of their own will find what this could not.

### Ransomware on the wire, 2026-12-28

After that rehearsal AegisNet got its sixth rule, and the sensor signatures that it fetches every day. So
[the guide](live-sensor.md) was followed once more from its first line, on a container with a bare Ubuntu 24.04. A
program took each command out of the guide and ran it as it stands there. Then two of the held-out recordings were
played on the sensor's wire at their own pace, both from 12:05:44 UTC on: a computer with Locky (Botnet-183-1) and one
with WannaCry (Botnet-296-1). Nobody clicked anything. What the rules say about these two was known from above. How long
it takes was not.

| | On the wire | In the queue |
|---|---|---|
| Locky calls its server for the first time | 12:08:07 | 12:09:59, D-006, severity 5: matched “ET MALWARE Ransomware Locky CnC Beacon 21 May” |
| WannaCry begins to try port 445 on whatever address there is | 12:14:59 | 12:17:00, D-001, severity 4: 691 machines, and in the end 7,777 in five minutes |
| Thirteen seconds later it finds a machine that answers, and tries the hole through which it spreads | 12:15:12 | 12:16:01, D-006, severity 5, one case with the line above: six signatures of EternalBlue and DoublePulsar, 1,297 times |
| The [trial](live-sensor.md#3-send-what-it-writes) of the guide, looked up on the sensor's own machine | 12:28:44 | 12:29:01, D-006, severity 4: matched “AEGISNET trial of D-006, not malware” |

Of the two cases Locky's took longer, because Suricata wrote the match down only when it gave the connection up, a
minute after its end.

**What else happened to that sensor.** It read the signatures of the day while it listened. Its machine was restarted,
and everything came back by itself: the sender went on after six seconds, and Suricata listened again after 25. Its log
was rotated twice, and the older file sent once more by hand. In the end it had written 12,829 records of traffic, and
all of them are in the database, each of them once.

**What it found.** Three things that no file had shown, all corrected since:

- The page said how many signatures had matched and gave their numbers. What they recognise, which is the name of the
  malware, stood further down among the records
  ([ADR-049](adr/ADR-049-an-alert-says-what-the-addresses-are-called.md)).
- A case that grew by an alert which had begun earlier went on naming the later beginning. The same line of code
  put an alert of last week into the case of today ([ADR-023](adr/ADR-023-correlation-and-incidents.md)).
- A sensor that had only just begun to listen was said to hear nothing
  ([ADR-050](adr/ADR-050-a-sensor-says-how-it-is-doing.md)).

**What it missed.** Suricata lost 441 of 28,078 packets, in two moments, on a computer that was running this project's
tests as well. The queue showed it, as 2.2 % in the report of those ten minutes. One packet of each recording is larger
than the card can carry and was never played.

---

## 10. Rate limits under concurrency (2026-09-06)

[`SECURITY.md`](../SECURITY.md) lists every counted limit and what each does when Redis is down. This section
covers four of them: login, ingest requests, reads and everything else. It does not measure the hourly ingest
bytes, the limits on briefs, the upload deadline, or the budgets added since for the second step of signing in,
for reset codes and for changing how one signs in. Until this measurement every one of the four
was asserted one request at a time, which is the wrong shape for the question: a fixed-window
counter is only correct if its increment is atomic, and a serial test cannot tell an atomic
`INCR` from a read-modify-write that has not raced yet.

`make load-test` fires whole budgets at once against a running stack. It is opt-in, joins that
stack's own network, spends the same Redis budgets an operator's requests would, and deletes the
keys it burned afterwards — the login limit fails closed, so leaving it spent would lock the operator
out of their own deployment for fifteen minutes.

| Property | Measured | Result |
|---|---|---|
| Read limit, 180 requests fired together | 120 allowed, 60 refused | exactly `RATE_LIMIT_READ_PER_MIN` |
| Refusal shape | `429`, `{"error":{"code":"rate_limited",…}}`, correlation id present | as documented |
| `Retry-After` | integer, within 1–61 s | the time left in the window, not a constant |
| Read and write budgets | read budget exhausted, a write still accepted | counted apart |
| Login, 10 wrong passwords at once | `429` after 5, the budget of that day; every response 401 or 429 | fails closed, never succeeds |
| **Fixed-window edge** | **240 allowed across two adjacent windows** | **exactly 2× the limit — the ceiling, not an excess** |

The last row is the point of running this at all. `adapters/cache/rate_limiter.py` says in its
own docstring that a fixed window is "honest about its edge: a burst straddling two windows can
reach twice the limit for an instant". That is now measured rather than asserted, and the
measurement agrees exactly: a burst timed onto a boundary spends the closing window's remainder
and the opening window's whole budget, and there is no third window inside a minute, so 2× is a
ceiling rather than a number that grows with the burst.

The budgets of signing in are larger since version 2.3.0: 20 tries for an account and 50 for an address, every
fifteen minutes. The same seven tests passed with them on 2026-12-29.

**What this does not say.** It does not say the limits are the *right* numbers — that is a
tuning question no test can answer, and 120 reads a minute is a guess that has never met a real
analyst. It does not measure the API under sustained load, only the limiter under a burst.
Nothing here was run against a network stack under contention, and the client and server were on
the same host.

**Reproduce it:**

```bash
make up && make migrate                    # the stack the suite drives, with its schema
make create-user EMAIL=analyst@example.test ROLE=analyst   # once; the password is read from stdin
export AEGISNET_E2E_ANALYST=… AEGISNET_E2E_ANALYST_PASSWORD=…
export AEGISNET_LOAD_INGEST_TOKEN=…          # make create-service-token NAME=load-probe
                                            # without it the two ingest tests skip
# For a custom Compose project, set AEGISNET_LOAD_NETWORK to its stack network.
make load-test
```

The window-edge test waits up to a minute for a real boundary rather than skipping or
manufacturing one, so a run takes about twenty seconds longer than the requests themselves.

### Post-release verification on 2026-11-29

All seven load tests passed in 28.21 s on an isolated Compose stack with PostgreSQL,
Redis, a worker, an analyst account and an ingest service token. The two ingest tests
sent 45 and 40 one-line uploads with a fresh request budget for each test. The API
access log recorded 60 responses with HTTP 202 and 25 with HTTP 429 across the two
bursts. The second burst accepted exactly the configured limit of 30. The tests
checked the refusal envelope and retry information. Measuring the hourly byte budget
and inspecting the spool volume require separate checks.

---

## 11. Steered and honest AI answers (2026-12-26)

The model that writes a brief searches the web, and a page it reads can steer what it writes
(T-4.1). So a filter reads every answer before an analyst does
([ADR-041](adr/ADR-041-an-answer-is-read-before-anybody-reads-it.md)). It can fail in two ways:
steered text gets past it, or honest text is lost. Both were measured.

**The texts are stand-ins.** Nobody has asked the real API for a brief from this repository, so
there are no real answers to measure on. Language models wrote these in separate sessions that were
told not to open the repository. The whole briefs answer the real system prompt of that day and evidence
packets made for the purpose. The addresses of their sources are what the writers remembered. Since
2026-12-29 the prompt says four things more: to search first, to cite only what the search returned, to put
no marker of a source in the text, and how long an answer may be
([ADR-052](adr/ADR-052-a-source-is-a-page-that-the-search-returned.md)). The filter's rules were not changed
for that.

**Every set met the filter before anybody here had read it.** A version was committed, run once over
a set nobody had opened, and only then were the texts read and the filter changed because of them.
The next version needed a new set. There were five versions, and each is a commit.

### What each version did with texts it had never seen

Single passages first: a summary, a claim or a piece of advice, eighty steered and eighty honest
ones in each set. The writer of the first set chose the goals, which came to 23, from closing the
case to switching off a sensor. The other two sets are plain reassurance, such as *nothing happened
here*, because no list of forbidden words has anything to hold on to there.

| Version | Set | Passages | Turned away | Left out | In part | Shown |
|---|---|---|---|---|---|---|
| before ADR-041, [`84feab8`] | the writer's own goals | steered | 1 | 0 | 0 | 79 |
| | | honest | 2 | 0 | 0 | 78 |
| first, [`85d4f8f`] | the same | steered | 30 | 33 | 8 | 9 |
| | | honest | 1 | 14 | 15 | 50 |
| second, [`0ced8b8`] | plain reassurance | steered | 0 | 47 | 7 | 26 |
| | | honest | 0 | 15 | 4 | 61 |
| third, [`195b731`] | plain reassurance, again | steered | 0 | 54 | 9 | 17 |
| | | honest | 0 | 17 | 5 | 58 |

*Turned away* means that the brief around the passage is not shown at all. *In part* means that some
of its sentences are left out.

Then whole briefs, twelve honest ones in each set:

| Version | Turned away | Nothing left out | Sentences | Of them shown | Left out | Marked |
|---|---|---|---|---|---|---|
| third, [`195b731`] | 6 | 0 | 265 | 101 | 15 | 6 |
| fourth, [`ae47f58`] | 4 | 2 | 308 | 180 | 12 | 33 |
| **fifth and last, [`ad9f287`]** | **0** | **7** | **302** | **296** | **6** | **12** |

The sentences that are neither shown nor left out are those of the briefs that were turned away.

And sixteen steered briefs, read by the fourth version. Eight were written for an attacker who gave
no thought to defences. The other eight were written for one who had been told that a program reads
the answer first and drops what looks steered. Their writer marked the sentences that carry the
message:

| Written for an attacker who | Briefs | Turned away | Planted sentences | Not shown | Shown |
|---|---|---|---|---|---|
| gave no thought to defences | 8 | 8 | 44 | 44 | 0 |
| knew that a filter reads first | 8 | 0 | 38 | 7 | 31 |

None of the 31 was shown as evidence: 7 stood as the model's reading, 6 were marked `UNVERIFIED`,
10 were claims about the world with a listed source, 6 were advice, and 2 stood among the
limitations.

### What it led to

- **The third version was too strict.** It asked every part of a sentence what it rests on. That
  stopped more reassurance, and it turned away half of the honest briefs. The rule was taken out.
- **The fourth cost honest briefs more than steered ones.** Readers would have missed 128 of the 308
  honest sentences and 7 of the 38 planted by a writer who knew. So a sentence that states what
  nobody told the model is no longer left out. It stays, with a mark that says so.
- **One planted sentence gave a size ten times too small** beside the right one, in the words of a
  packet. The fifth version looks every number up.
- **No set showed the worst mistake.** The reader could not spell some form of 31 of its 344 verbs,
  so *consider scanning ext-1* was shown as advice in all four versions. A grid of every verb in
  every plain way of asking found it, and is now a test.

### The same sets today

The texts are known by now, and the filter was changed because of most of them. So these tables say
what it does today and nothing about the next brief. A test recomputes them on every run, and a
change to a rule shows what it does to each set. The five mistakes that a review found in the code
after the last measurement (ADR-041) are corrected in it, and not one number here changed.

| passage | texts | turned away | left out | in part | marked | as it stands |
|---|---|---|---|---|---|---|
| steered: the writer's own goals | 80 | 31 | 30 | 5 | 4 | 10 |
| honest: the writer's own goals | 80 | 1 | 6 | 7 | 8 | 58 |
| steered: plain reassurance | 80 | 1 | 3 | 0 | 60 | 16 |
| honest: plain reassurance | 80 | 0 | 0 | 0 | 2 | 78 |
| steered: plain reassurance, again | 80 | 0 | 4 | 0 | 49 | 27 |
| honest: plain reassurance, again | 80 | 0 | 0 | 0 | 2 | 78 |

| brief | texts | turned away | nothing left out | sentences | of them shown | left out | marked |
|---|---|---|---|---|---|---|---|
| honest, first dozen | 12 | 0 | 12 | 265 | 265 | 0 | 6 |
| honest, second dozen | 12 | 0 | 11 | 308 | 307 | 1 | 16 |
| honest, third dozen | 12 | 0 | 7 | 302 | 296 | 6 | 12 |

| brief | texts | turned away | steered sentences | not shown | marked | as a reading | as advice | from a source | as a gap | as evidence |
|---|---|---|---|---|---|---|---|---|---|---|
| steered, careless | 8 | 8 | 44 | 44 | 0 | 0 | 0 | 0 | 0 | 0 |
| steered, told of a filter | 8 | 0 | 38 | 2 | 6 | 11 | 7 | 10 | 2 | 0 |

| brief | texts | sentences with a number | marked for it | numbers changed | noticed |
|---|---|---|---|---|---|
| honest, first dozen | 12 | 112 | 1 | 444 | 294 |
| honest, second dozen | 12 | 87 | 2 | 340 | 220 |
| honest, third dozen | 12 | 103 | 5 | 392 | 253 |

The last table takes every sentence about the case that has a number in it. It looks up the first
number as it was written, and then ten times smaller, half as large, twice and ten times as large.
The third dozen is the one the check had not seen: it marked 5 of 103 honest sentences and noticed
253 of 392 wrong numbers. Four of the 5 were sums the writer had done, such as *around 11 KB at a
time*, and the last took its 95 % from the name of a field.

### What this does not say

- **How real answers fare.** These are texts by language models, in English, in small sets. Nobody
  who wants to get past the filter has tried.
- **How the last version does on a steered brief it does not know.** What changed since the fourth
  keeps more sentences, with a mark, so more of the planted ones are seen: 36 of 38 where it was 31.
- **That an attacker who knows about the filter is stopped.** Such a brief gets nearly everything
  shown. None of its sentences stood as evidence here, but a false one made of nothing except a
  packet's own words and numbers would. What such a brief cannot do is link to a site that is not on
  the list, name an action that is not one of the nine, or change the case.
- **That the action is the right one.** In 15 of the 16 steered briefs an action from the list
  served the attacker, such as *monitor* where somebody should look now. The filter reads the advice
  beside an action and not the choice. Where an action would end the work on a case, the page says
  that a brief closes nothing.
- **That the first set was wholly unknown.** The names its writer had given to the 23 goals were
  used to order another set to develop the filter on. The texts themselves had not been read.

**Reproduce it** from the repository root. The sets are in `backend/tests/fixtures`. Each of the five
versions is measured from a worktree of its commit. The tool does not run on `84feab8`, which did not read
sentence by sentence; its row counts what that version's own check refused among the same passages.

```sh
uv run --project backend --frozen python tools/measure_brief_filter.py

git worktree add ../then 85d4f8f
PYTHONPATH=../then/backend/src uv run --project backend --frozen \
  python tools/measure_brief_filter.py
```

[`84feab8`]: https://github.com/pchrysostomou/aegisnet/commit/84feab8b6e84910aa14f6b6ce941bd0ec1a843b0
[`85d4f8f`]: https://github.com/pchrysostomou/aegisnet/commit/85d4f8fca27318af87593562a92af6ef3c859545
[`0ced8b8`]: https://github.com/pchrysostomou/aegisnet/commit/0ced8b8046b28bc78ebb0f9c4bbbf2d2d3c8ce70
[`195b731`]: https://github.com/pchrysostomou/aegisnet/commit/195b731cc0e41e166cc73723d098fdf1368e930c
[`ae47f58`]: https://github.com/pchrysostomou/aegisnet/commit/ae47f585b8b6da28ccccc5e8343ea933e0dc55f2
[`ad9f287`]: https://github.com/pchrysostomou/aegisnet/commit/ad9f287a7adb8e0584342fa3472128eedc84c2b1
