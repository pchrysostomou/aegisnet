# Detection rules

AegisNet has five rules. Each is a pure, versioned, parameterised function over a bounded event window
(`backend/src/aegisnet/domain/detectors/`, ADR-017). This document is the specification that each
implementation and each labelled fixture is checked against; a parameter change is recorded here with the
metric before and after ([`evaluation.md`](evaluation.md) §4).

| Rule | What it sees | Version | Base severity | Window |
|---|---|---|---|---|
| [D-001](#d-001-port-scan) | one source that tries many ports on one host, or one port on many hosts | 2 | 3 | 10 min |
| [D-002](#d-002-auth-failure-burst) | many authentication failures from one source in a burst | 1 | 3 | 10 min |
| [D-003](#d-003-dns-anomaly-or-possible-tunnelling) | DNS that looks like a tunnel or a domain generator | 1 | 3 | 10 min |
| [D-004](#d-004-periodic-beaconing) | one host that calls one outside address on a timer, or goes on calling although nobody answers | 3 | 4 | 1 h |
| [D-005](#d-005-outbound-volume-anomaly) | an asset that sends far more than is normal for it | 1 | 3 | 1 h |

## Shared contract

| Concern | Rule |
|---|---|
| Input | An `EventWindow`: `[start, end)` of at most 24 hours and 200 000 events, sorted by `(event_time, id)`, loaded and bounded outside the detector. Only events of Suricata batches are loaded, for the baselines too: a stored Zeek record never reaches a rule. `event_time` is the data's clock (T-1.7) — the record's own timestamp, except for a **flow** record, which is filed under `flow.start` (ADR-022). A forged timestamp can move an event between windows, never widen one |
| Output | Zero or more `DetectionResult`s, one per `(rule, entity, window bucket)`. `dedup_key = rule_id:entity_type=entity_value:window_bucket`, where the bucket is the window start floored to the rule's `window_seconds`, so a re-sweep over the same interval produces the same key and the alert store can refuse the duplicate. D-004 also puts the destination in the key and uses the UTC day as its bucket (ADR-039) |
| Evidence | Derived and bounded (FR-5.3): scalars and lists of at most 50 scalars, at most 32 keys, strings of at most 128 characters, and never a key named `raw`, `line`, `raw_line`, `raw_excerpt` or `payload`. A raw log line cannot travel in evidence |
| Samples | At most 50 contributing event ids with a role (`first`, `last`, `peak`, `sample`), and every rule here stops at 20; `event_count` carries the total |
| Signal strength | 0..1, how far past its threshold the rule went; feeds severity |
| Confidence | 0..1, how sure the rule is that the pattern is what it looks like; stored with the alert |
| Severity | `clamp(floor(base + 0.5 * (asset_criticality - 3) + 2 * (signal_strength - 0.5) + 0.5), 1, 5)`, computed when the alert is written (asset criticality needs the inventory) and stored with a rationale that reproduces it (`severity.py`, FR-5.2) |
| Purity | No I/O, no clock, no randomness; the same window in any order gives the same results, sorted by entity |
| Fixtures | Each rule has at least three positive and three negative labelled cases under `backend/tests/fixtures/labelled/<rule>/`, rendered by `tools/gen_labelled_fixtures.py` from case definitions and byte-identical on regeneration. At least one negative is the case a naive implementation gets wrong, and it is named below as the reason for a guard |

## How a sweep runs (ADR-018)

`DetectionService.sweep(start, end)` covers at most 24 hours. It syncs the registry from the code
(the operator's `enabled` flag is preserved), loads the interval's events once under the event cap,
and for each rule slices that load into buckets of the rule's `window_seconds`, aligned to the grid
`window_bucket` defines. Each bucket becomes an `EventWindow`; each result becomes an alert whose
severity is computed from the rule's base severity, the result's signal strength and the
criticality of the asset the entity resolves to (default 3 when it resolves to none). The store
refuses keys it already holds, one `detector_runs` row is written per rule (`success`, `error` with
the exception type, or `skipped` with the reason), and a rule that raises never stops the others.
When a refused key was seen again later than before, the stored alert's `last_seen` moves forward,
unless its case is closed, and the sweep changes nothing else about it. Operators trigger a sweep with
`make run-detectors FROM= TO=` (sync, in the api image) or `POST /api/v1/detections/sweeps` (queued to the
worker; admins only).

The worker follows every sweep it runs with correlation over the same interval, so alerts become
cases without anybody asking ([ADR-039](adr/ADR-039-real-command-and-control-does-not-keep-perfect-time.md)).
A sweep run by hand with `make run-detectors` is followed by `make correlate FROM= TO=`.

An interval that holds more than 200,000 events is swept in halves, down to single hours, and finds the same
as it would in one piece: the halves meet on an hour, where a window of every rule begins. An hour that is
over the cap by itself is skipped by every rule, and its rows in `detector_runs` say so.

## What "when" means to a rule (ADR-022)

Every rule here reasons about time, so it matters which instant an event is filed under. For
every event type but one, that is the record's own `timestamp`. A **flow** record is the
exception: Suricata's flow manager emits it when the flow ends or times out and stamps it
*then*, so its timestamp is when the sensor spoke, not when the conversation happened. A flow
event is therefore filed under `flow.start`.

This is not a detail. Before it was fixed, D-004 measured the flow manager's emission
schedule and could not see a beacon that was regular to the millisecond — on real sensor
output, in the lab, which is where it was found (`docs/evaluation.md` §9).

The end of a connection is read from the same record (`flow.end`), and so is whether anybody
answered it. The sensor writes down which TCP flags it saw in each direction, and
`detectors/flows.py` reads them:

| Sent | Came back | What happened |
|---|---|---|
| only `SYN` | nothing | nobody answered |
| only `SYN` | a reset | the connection was refused |
| `SYN` | `SYN` and `ACK` | answered, however little was said afterwards |
| nothing seen | nothing seen | the sensor joined half-way; nothing is claimed |

The first two are **unanswered**. Counting packets or bytes instead gets this wrong: a refusal is a
packet, and a connection that was opened and closed without a word weighs as little as one. Without
flags, which is the case for UDP and for records that carry none, a flow is unanswered when no
packet came back. The end and the flags are not columns. The sweep reads the three values out of the
stored record, so events imported by an earlier version answer too
([ADR-043](adr/ADR-043-the-rules-are-judged-on-what-their-own-sensor-sees.md)).

The same section records the other half: a DNS record's direction comes from its own `type`,
not from whether it carries an `rcode`, because EVE v3 puts an `rcode` on requests too.

## When a sweep runs without being asked (ADR-020)

Three things make the worker run a sweep. All of them run the same code, correlation included, and the
dedup key makes any overlap harmless.

| Trigger | Interval | Who sends it |
|---|---|---|
| `POST /api/v1/detections/sweeps`, `make run-detectors MODE=async` | whatever the operator asked, at most 24 h | the API or the CLI |
| `scheduled_sweep`, every `SWEEP_CADENCE_MINUTES` (10) | `[end − SWEEP_LOOKBACK_MINUTES, end)`, `end` = now floored to the cadence grid; 60 minutes by default | the `scheduler` service (periodiq) |
| the post-ingest sweep, when a Suricata batch completes | the hours that the good lines of its file fall in, whether they are new or were already stored, split at 24 h | the worker after an import or an upload that it finished, the API after a `mode=sync` upload. A Zeek batch queues none, and neither does an import that the CLI runs itself (`make demo-ingest` without `MODE=async`). `POST_INGEST_SWEEP=false` turns it off |

The lookback is why late events are not missed: an event that reaches the store within
`lookback − cadence` minutes of its timestamp is inside the next scheduled interval. For a
**flow** event the instant that counts is `flow.start`, which precedes the record's own
timestamp by the flow's age (ADR-022), so the real margin is `lookback − cadence − age`. A
flow long enough to exhaust it is swept by its own batch's post-ingest sweep, which covers the
hours of the events in the file rather than a window off the wall clock. Lines that were already stored
count too: they can be what an import that was cut off left behind, before any rule had looked at them.
Rules
with a one-hour window (D-004, D-005) are re-evaluated on the current partial hour bucket
each tick; the first tick that finds the pattern creates the alert, later ticks hit the same
dedup key. For D-004 that key lasts the UTC day, so a beacon that goes on is one alert whose
`last_seen` keeps up with it. A scheduled message that waited more than `SCHEDULE_SKIP_DELAY_SECONDS` (300) on
the queue is skipped; the next tick's lookback covers the gap. The nightly
`nightly_baselines` actor recomputes `asset_baselines` at `BASELINE_RECOMPUTE_HOUR` (02:00 on
the scheduler's clock, UTC in the image) over `BASELINE_WINDOW_DAYS` (7).

## How the rules are scored (`make eval`)

`aegisnet eval-detectors` runs every labelled case under `backend/tests/fixtures/labelled/`
through its own rule (T1) and every rule over `samples/synthetic/benign-baseline-01.ndjson`
on that rule's grid (T2), and rewrites the marked block in `docs/evaluation.md` §8. A positive
case counts as a true positive only when the rule alerts on exactly the expected entity, at
or above the expected severity, and on nothing else; a negative case counts as a false
positive on any alert. A test pins the document to the harness, so change a rule, run
`make eval`, commit both. The table measures conformance to these specifications on
synthetic data; it is not a measurement of detection quality on real traffic.

## D-001 Port scan

**Behaviour detected.** One source tries many ports on one host (vertical scan) or one port on many
hosts (horizontal scan) inside a ten-minute window. Version 1 counted every server and every port a
machine reached, whether it answered or not, and a web page reaches dozens: it called ordinary
computers scanners whenever somebody browsed
([ADR-043](adr/ADR-043-the-rules-are-judged-on-what-their-own-sensor-sees.md)).

| | |
|---|---|
| Rule id / version | `D-001` / 2 |
| Base severity | 3 |
| Window | 600 s |
| Entity | `src_ip` (the scanning address) |
| Events considered | `flow` records with a source address, a destination address and a destination port. Suricata `alert` records are ignored: a scan signature firing is the IDS's opinion, this rule forms its own from the flows |
| MITRE hint | T1046 Network Service Discovery (informational only) |

**Parameters** (`PortScanParams`, per source, per window; each 2 to 100 000):

| Parameter | Default | Meaning |
|---|---|---|
| `distinct_ports` | 20 | ports tried on one host at which the rule fires |
| `distinct_hosts` | 15 | hosts tried on one port at which the rule fires |
| `min_flows` | 20 | flows to counted targets a source must have in the window before it is considered at all |

**Algorithm.** Group a source's flows by target, a target being one `(host, port)`. Which targets
count depends on where they are:

- **inside the network** ([internal addresses](#d-004-periodic-beaconing)) every target counts,
  answered or not. Few machines have a reason to visit many of their neighbours;
- **outside it** a target counts only when *every* attempt at it was
  [unanswered](#what-when-means-to-a-rule-adr-022). Reaching servers that answer is what browsing is.

From the targets that count, take the most hosts any one port was tried on and the most ports any
one host was tried on. A source fires when it has at least `min_flows` flows to them and reaches
either threshold. Both thresholds are inclusive.

- `signal_strength = min(1, max(ports / distinct_ports, hosts / distinct_hosts) / 3)`: 0.33 at the
  threshold, 1.0 at three times it.
- `confidence = 0.5 + 0.5 * unanswered / flows`: a scan that gets nowhere is the textbook shape;
  answered probes inside the network still count but are trusted less.
- Evidence: `distinct_dest_ports` (on the host that was tried most), `distinct_dest_hosts` (on the
  port that was tried most), `distinct_targets`, `flows` and `unanswered_flows` of the targets that
  count, both thresholds, the 20 ports and the 10 hosts tried most, `window_start`, `window_end`.
- Samples: the first and last of those flows plus up to 18 evenly spaced ones.

**Guards and the hard negatives behind them.**

| Guard | Hard negative that motivates it (fixture) |
|---|---|
| Outside the network, a server that answered once is no part of a scan | `negative/browsing-dozens-of-servers`: sixty web servers in ten minutes, two of them dead. Version 1 fires on it |
| One port on many hosts, or many ports on one host; a pile of unrelated targets is neither | `negative/file-sharing-peers`: 180 peers, each on a port of its own, a third of them gone. Version 1 fires on it |
| The unit is the distinct `(host, port)` target, never the connection: a source on a single target cannot fire however many flows it opens | `negative/backup-client-one-port`: 200 SSH connections to one host. A naive "many connections in a short window" rule flags it |
| Both thresholds are absolute counts of distinct ports and hosts, not ratios of flows | `negative/lb-health-checks`: a load balancer probing 4 backends on 3 ports every two minutes; 60 flows, 12 targets, 4 hosts, 3 ports |
| `min_flows` keeps a handful of unrelated connections from being weighed | `negative/service-discovery-within-threshold`: 8 hosts × 2 ports twice, 32 flows, well under both thresholds |
| Only `flow` records count, and only per source: high-volume traffic to one service is one target | `negative/dns-client-bursts`: 300 DNS queries to the resolver |

**Positive cases.** `vertical-40-ports` (one host, 40 ports, no replies), `horizontal-30-hosts-445`
(30 hosts, port 445, no replies), `mixed-with-noise` (25 hosts × 2 ports spread over eight minutes,
buried in 60 answered web and DNS flows from three other workstations; only the scanner may alert)
and `worm-leaving-the-network` (telnet on 90 outside addresses, a few of which answer or refuse).
All label `expected_min_severity: 3`, which is what the formula yields for base 3, default
criticality and a signal of 0.56 or more.

**Known limitations (version 2).** A scan slower than the window (fewer than 20 flows in ten minutes, or fewer
than 20 ports and fewer than 15 hosts) is not detected; a distributed scan from many sources is not detected
(each source is tallied alone); a scan that spoofs its source address is attributed to the spoofed address.
A sweep of outside hosts that *all* answer looks like browsing and is not reported, and neither is malware
that talks to dozens of living peers. The other way round, an honest machine with many dead contacts can trip
the rule: a device whose list of time servers is out of date, a resolver whose name servers are gone, a mail
server with many dead recipients.
These are recorded rather than patched: each would need a different rule or a longer window and its own
false-positive study.

## D-002 Auth-failure burst

**Behaviour detected.** One source produces many authentication-failure indicators, and they come
as a burst rather than a trickle.

| | |
|---|---|
| Rule id / version | `D-002` / 1 |
| Base severity | 3 |
| Window | 600 s |
| Entity | `src_ip` (the source of the failures) |
| Events considered | Suricata `alert` records whose signature or category contains one of the configured patterns, matched case-insensitively (`brute`, `login fail`, `authentication fail`, `auth fail`, `invalid user`, `failed password`, `password guess`, `privilege gain`). Suricata is the sensor of record for auth failures: AegisNet keeps no column for an HTTP status or an SSH outcome |
| MITRE hint | T1110 Brute Force (informational only) |

**Parameters** (`AuthBurstParams`):

| Parameter | Default | Meaning |
|---|---|---|
| `failures` | 10 | indicators from one source in the window (2 to 100 000) |
| `burst_seconds` | 120 | the densest span of this length must hold all `failures` (1 to 3600) |
| `signature_patterns` | the eight above | lower-cased substrings, 1 to 32 entries of at most 64 characters |

**Algorithm.** Tally matching alerts per source in time order. A source fires when it has at least
`failures` indicators **and** the densest `burst_seconds` span among them holds at least
`failures` (a two-pointer sweep over the sorted times).

- `signal_strength = min(1, max_burst / failures / 3)`.
- `confidence = 0.5 + 0.5 * max_burst / failures_in_window`: all failures inside one burst is the
  textbook shape; failures spread across the window are trusted less.
- Evidence: `failures`, `max_burst`, `burst_seconds`, `threshold`, `distinct_targets`, up to ten
  `sample_targets` (`host:port`), up to ten `signature_ids`, up to five `sample_categories`
  (64 characters each), `window_start`, `window_end`. Signature *names* are never copied into
  evidence: they are sensor text.
- Samples: the first and last indicator plus up to 18 evenly spaced ones.

**Guards and the hard negatives behind them.**

| Guard | Hard negative that motivates it (fixture) |
|---|---|
| The densest `burst_seconds` span must hold the whole threshold, not just the window | `negative/monitoring-probe-steady`: a probe with an invalid credential once a minute reaches ten failures in ten minutes, the threshold count, but never more than three in any two-minute span. A rule that counts the window alone flags it |
| The count is absolute | `negative/fat-finger-three-then-success`: three failures, then a normal session; `negative/eight-failures-under-threshold`: a real burst, under the count |
| Only alerts whose text reads like an auth failure count | `negative/unrelated-alerts-volume`: 100 informational alerts from one source |

**Positive cases.** `ssh-brute-200-in-90s`, `http-login-failures-60`, `spray-two-services-with-noise`
(12 SSH and 12 RDP failures inside a minute from one source, among 70 unrelated records from other
hosts; the targets are aggregated per source so a spray is one alert, not two). All label
`expected_min_severity: 3`.

**Known limitations (version 1).** The rule sees what Suricata's ruleset labels; a service whose
failures produce no signature is invisible to it. A slow attack with more than about thirteen
seconds between failures never bursts. Distributed attempts from many sources against one account are not
correlated (each source is tallied alone).

## D-003 DNS anomaly or possible tunnelling

**Behaviour detected.** Per querying client, one of three shapes: many distinct high-entropy names
under one base domain (the tunnelling shape), an NXDOMAIN storm by count and ratio, or a stream of
over-long labels.

| | |
|---|---|
| Rule id / version | `D-003` / 1 |
| Base severity | 3 |
| Window | 600 s |
| Entity | `src_ip` (the client). Question records are attributed to their source; replies — those whose normalised `dns_rcode` is set, which since ADR-022 means the record's own `type` said `answer` or `response` — travel resolver → client and are attributed to their destination |
| Events considered | `dns` records. Distinct names are counted from query records so a query/answer pair is one name; NXDOMAIN is counted from answer records |
| MITRE hint | T1071.004 Application Layer Protocol: DNS (informational only) |

**Parameters** (`DnsAnomalyParams`):

| Parameter | Default | Meaning |
|---|---|---|
| `unique_subdomains` | 50 | distinct names under one base domain from one client at which the tunnel signal fires, provided at least half of them look random |
| `entropy_threshold` | 3.5 | bits per character of the longest subdomain label (at least 16 characters long) before a name counts as random |
| `long_label_chars` | 40 | a label of this length or more makes a name over-long |
| `long_queries` | 20 | distinct over-long names at which the long-label signal fires |
| `nxdomain_failures` | 50 | NXDOMAIN answers at which the storm signal may fire |
| `nxdomain_ratio` | 0.5 | share of the client's answers that must be NXDOMAIN |
| `allowed_suffixes` | 19 CDN, cloud and reverse-lookup suffixes | names under them never feed the tunnel or long-label signals |

**Algorithm.** Per client: the set of distinct names, the names grouped by base domain (the last
two labels), the count of query records, of answers and of NXDOMAIN answers. Signals:

- `tunnel`: a non-allow-listed base domain with at least `unique_subdomains` names of which at
  least half have a longest subdomain label of 16 or more characters and entropy at or above the
  threshold. Ratio = names / `unique_subdomains`.
- `nxdomain`: at least `nxdomain_failures` NXDOMAIN answers **and** NXDOMAIN share at or above
  `nxdomain_ratio`. Ratio = NXDOMAIN / `nxdomain_failures`.
- `long_labels`: at least `long_queries` distinct non-allow-listed names carrying a label of
  `long_label_chars` or more. Ratio = count / `long_queries`.

`signal_strength = min(1, max(ratios) / 3)`; `confidence = 0.6, 0.8, 1.0` for one, two or three
signals. Evidence: `signals`, `distinct_names`, `query_records`, `answers`, `nxdomain_answers`,
`nxdomain_ratio`, `top_domain` (the non-allow-listed base domain with most names, 128 characters
at most), `top_domain_names`, `top_domain_suspicious`, `long_names`, the three thresholds,
`window_start`, `window_end`. Query names are never copied into evidence.

**Guards and the hard negatives behind them.**

| Guard | Hard negative that motivates it (fixture) |
|---|---|
| The tunnel signal needs at least half of a domain's names to be long, high-entropy labels, not just many of them | `negative/resolver-high-volume`: a resolver forwarding 400 queries for 150 hosts of one organisation (`svc000` … `svc149`). 150 distinct subdomains would trip a unique-subdomain count on its own |
| CDN and cloud suffixes are allow-listed for the tunnel and long-label signals | `negative/cdn-cloud-hostnames`: 120 queries cycling through eight random-looking CDN and cloud hostnames |
| The storm signal needs both a count and a share; volume alone never fires | `negative/resolver-high-volume` again (5 % NXDOMAIN over 400 answers); `negative/dnssec-txt-heavy`: 100 DMARC, DKIM, DNSKEY and DS lookups, TXT-heavy but low entropy and never NXDOMAIN |

**Positive cases.** `tunnel-random-subdomains-txt` (300 distinct 40-hex-character labels under one
domain; the tunnel and long-label signals both fire), `nxdomain-storm-dga` (120 random domains,
110 NXDOMAIN), `long-labels-c2` (40 distinct 48-character labels under one domain). All label
`expected_min_severity: 3`.

**Known limitations (version 1).** The base domain is the last two labels, so `co.uk`-style
suffixes group as one domain; the allow-list is static; a tunnel that spreads its names over many
domains or keeps labels short and low-entropy is not detected by the tunnel signal (the storm and
long-label signals may still fire); a resolver asset that forwards a real tunnel is attributed to
the resolver, which is correct for the entity but hides the origin behind it.

## D-004 Periodic beaconing

**Behaviour detected.** One host contacts one outside destination the way a machine does: on a
timer, or by trying again and again although nobody answers. Both are what command-and-control
traffic looks like in recorded malware, read through the sensor this project uses. Version 3 was
written against those recordings
([ADR-043](adr/ADR-043-the-rules-are-judged-on-what-their-own-sensor-sees.md),
[measurements](evaluation.md#9-t3--what-the-isolated-lab-found-2026-09-05)).

| | |
|---|---|
| Rule id / version | `D-004` / 3 |
| Base severity | 4 |
| Window | 3600 s |
| Entity | `src_ip` (the beaconing host) |
| One alert per | source, destination network (/24, or /48 for IPv6), port and UTC day |
| Events considered | `flow` records with a source, a destination and a destination port, to destinations that are not internal (see below) |
| MITRE hint | T1071 Application Layer Protocol (informational only) |

**Parameters** (`BeaconingParams`):

| Parameter | Default | Meaning |
|---|---|---|
| `min_connections` | 10 | connections from one host to one `address:port` in the window (3 to 100 000), and beats a timer among other connections must have |
| `min_interval_seconds` | 5 | the typical gap must be at least this; a burst is not a beacon |
| `max_jitter` | 0.15 | how far the gaps may vary |
| `min_regular_share` | 0.8 | the share of gaps that must lie within `max_jitter` of the median gap when their deviation as a whole is too large |
| `among_others_min_share` | 0.33 | the share of all the connections that must belong to a timer among others: a check-in may open two or three |
| `among_others_max_missed` | 0.1 | the share of its beats such a timer may skip |
| `unanswered_min_attempts` | 15 | attempts that got nowhere |
| `unanswered_min_slots` | 3 | different five-minute slots in which they must fall |
| `unanswered_min_share` | 0.3 | the share of the host's connections to that destination they must be |
| `allowed_ports` | 53, 67, 68, 123, 1900, 5353 | destination ports that are periodic by nature (DNS, DHCP, NTP, SSDP, mDNS) |
| `allowed_app_protos` | dns, dhcp, ntp, mdns | the same, by Suricata's application protocol |
| `allowed_destinations` | none | addresses or networks from `BEACON_ALLOWED_DESTINATIONS`: a push service, a vendor's update endpoint |
| `include_internal` | false | count internal destinations too; off because beaconing is outbound |

"Internal" is the rule's own list (`domain/detectors/addresses.py`): RFC 1918, loopback,
link-local, carrier-grade NAT, unspecified, multicast and reserved space. The RFC 5737
documentation ranges the synthetic corpus uses are deliberately external.

**Algorithm.** Group flows by source and `address:port`, skipping excluded destinations. A group of
at least `min_connections` is a beacon when it passes one of four tests, tried in this order:

| Pattern | Test | What produces it |
|---|---|---|
| `regular` | the gaps from the start of one connection to the start of the next deviate by at most 15 % of their mean, or at least 80 % of them lie within 15 % of the median gap | a timer. The second form is for a timer that misses beats: a lost check-in moves the deviation a long way and the median not at all |
| `regular_pauses` | the same, for the pauses from the *end* of one connection to the start of the next | a program that sleeps once an attempt is over. An attempt that lasted eight seconds moves the next by eight |
| `regular_among_others` | at least ten connections follow one another at one interval through 80 % of the time the server was contacted, skip at most one beat in ten, and are at least a third of all the connections | a check-in that opens a second connection half a minute later, or two programs that talk to one server |
| `unanswered` | at least 15 attempts in three or more five-minute slots got [no answer or a refusal](#what-when-means-to-a-rule-adr-022), and they are at least 30 % of the connections | a bot that outlived its server and goes on knocking. There is no rhythm to find, and none is claimed |

In the third test a beat has to fall within half of `max_jitter` of the mean gap between *all* the
connections, so the busier the hour the nearer it has to be, and below one second the test does not
apply. A tolerance measured from the interval itself finds a timer in nearly every hour that holds a
hundred connections at random moments.

Beacons to neighbouring addresses on one port are one relationship, because cloud services answer
from several. The destination with the lowest jitter leads and up to three are listed.

- `signal_strength = min(1, n / threshold / 3)`, where `n` is the connections, the beats or the
  failed attempts that the test counted.
- `confidence` is 1.0 for a perfect clock, or for a server that never answered, and falls to 0.5 at
  the bound of the test that was passed. For a timer among others it is 0.5 plus half the share of
  the connections that keep the time.
- Evidence: `destination`, `connections`, `unanswered_connections`, `pattern`,
  `mean_interval_seconds`, `jitter`, `regular_share` (the share of gaps near the median; for a timer
  among others, the share of connections on the beat), `bytes_out`, `app_proto`, up to three
  `beaconing_destinations`, two of the thresholds (`threshold_connections`, `max_jitter`),
  `window_start`, `window_end`. Samples: the first and last flow to the leading destination plus up
  to 18 evenly spaced ones; `event_count` covers every beaconing destination of the relationship.

Alerts raised by version 2 are kept as they are. Two of the words they can carry, `regular_pairs`
and `steady_rate`, belong to tests that no longer exist.

**One alert a day.** The alert keeps the evidence of the hour that raised it, and its `last_seen`
moves forward while the beacon goes on. After an analyst closes its case as a false positive or as
benign, the relationship stays quiet for the rest of that UTC day; `BEACON_ALLOWED_DESTINATIONS` in
`.env` settles it for good. After a closure as a true positive, later activity raises a new alert.

**Guards and the hard negatives behind them.**

| Guard | Hard negative that motivates it (fixture) |
|---|---|
| Internal destinations never count | `negative/monitoring-heartbeat-internal`: a 30-second heartbeat to an internal collector, perfectly regular. Regularity alone would flag it |
| Periodic protocols are excluded by port and application protocol | `negative/ntp-sync-every-minute` |
| The jitter bound, and a timer needs ten beats | `negative/update-check-jittered`: intervals alternating between three and seven minutes average five, but vary by 40 %. Every other connection is ten minutes after the last, and an hour holds only six of those. The same alternation at a faster pace is reported |
| The typical gap must be at least `min_interval_seconds` | a rapid burst of connections is D-001's or D-002's business, not a beacon (`tests/detectors/test_beaconing.py`) |
| A timer among others has to be nearer to its beat in a busier hour | `negative/busy-client`: 150 connections at random moments, in which a tolerance of 5 % of the interval finds ten beats |
| Failed attempts have to be spread over the hour | `negative/page-that-does-not-load`: a dead web site visited twice, 31 attempts in two bursts |
| Only the sensor's flags say that nobody answered | `negative/probe-that-opens-and-closes`: availability checks that shake hands and leave, as slight as a refusal and answered every time |
| Irregular traffic to one address is not a beacon | `negative/browsing-irregular`, `negative/dashboard-watched-in-bursts`, `negative/traffic-that-ramps-up` |

**Positive cases.** `beacon-60s-low-jitter` (58 connections, 2 % jitter), `beacon-5min-tls` (11
connections five minutes apart), `beacon-among-noise` (a 45-second beacon buried in a hundred
irregular web flows from the same host to forty hosts), `beacon-missed-check-ins` (a one-minute
beacon that loses four), `beacon-waits-after-each-attempt` (fifteen seconds of sleep after attempts
that last from nothing to fifteen seconds), `beacon-with-follow-ups` (a check-in every five minutes
with a second connection after each and six more besides), `beacon-through-timeouts` (35 minutes of
attempts that nobody answers, through five different timeouts) and `beacon-turned-away` (20 minutes
of attempts that are all refused). All label `expected_min_severity: 3`.

**Known limitations (version 3).**

- **Rhythm does not say who is on the other end.** A push service or a cloud keep-alive passes the
  same tests as a command-and-control server. Listing those services is the operator's part.
- **Neither does silence.** A vendor's cloud that was switched off, or a firewall that drops what a
  device sends, looks like a dead command-and-control server. So does a file-sharing client whose
  peers have gone.
- A beacon slower than one connection per six minutes does not reach ten in every hour, and one slower
  than six minutes and forty seconds never does. Malware that rotates through many servers is slow
  towards each of them.
- One connection that is kept open all day is one flow. This rule has nothing to count in it.
- An attacker who varies the interval by more than 15 % at a low rate, towards a server that answers,
  evades it, and so does one who spreads check-ins over several networks.

## D-005 Outbound volume anomaly

**Behaviour detected.** An asset sends far more in one hour than its own rolling history says
is normal.

| | |
|---|---|
| Rule id / version | `D-005` / 1 |
| Base severity | 3 |
| Window | 3600 s |
| Entity | `src_ip` (the asset's address) |
| Events considered | `flow` records with `bytes_toserver`, from an address that has a baseline on the window, to a destination that is not internal |
| Baseline | `asset_baselines` rows with metric `outbound_bytes_per_hour`, written by the baseline job (ADR-019) and mapped to the addresses present in the window by the sweep |
| MITRE hint | T1041 Exfiltration Over C2 Channel (informational only) |

**Parameters** (`VolumeAnomalyParams`):

| Parameter | Default | Meaning |
|---|---|---|
| `stddev_multiplier` | 3.0 | bound one: `mean + 3 · stddev` |
| `p95_multiplier` | 2.0 | bound two: `2 · p95` |
| `min_bytes` | 50 MiB | bound three: an absolute floor, so a quiet asset's tiny baseline cannot make a normal download an alert |
| `min_samples` | 24 | sampled hours a baseline needs before the rule will use it |
| `full_confidence_samples` | 168 | sampled hours at which confidence reaches 1.0 |

**Algorithm.** The threshold is the largest of the three bounds. Per source address with a
usable baseline, sum `bytes_toserver` over external-bound flows in the window; fire when the
sum reaches the threshold.

- `signal_strength = min(1, (bytes / threshold) / 3)`.
- `confidence = 0.5 + 0.5 · min(1, sample_count / full_confidence_samples)`.
- Evidence: `bytes_out`, `threshold_bytes`, `ratio`, the baseline's mean, stddev, p95, sample
  count and window, `flows`, `distinct_destinations`, up to ten `sample_destinations`,
  `window_start`, `window_end`. Samples: first, last, the largest flow as `peak`, and up to 17
  evenly spaced ones.

**Guards and the hard negatives behind them.**

| Guard | Hard negative that motivates it (fixture) |
|---|---|
| No baseline, no judgement: the rule abstains for an address without a row | `negative/no-baseline-abstain`: 300 MiB from an address the job has never summarised. The hard negative named in the evaluation plan |
| A baseline with fewer than `min_samples` hours is not used | `negative/few-samples-abstain` |
| The threshold is relative to the asset's own history | `negative/nightly-backup-within-baseline`: 650 MiB from an asset whose backups put its p95 at 700 MiB |
| Only `bytes_toserver` to external destinations count | `negative/inbound-download-not-outbound`: 500 MiB downloaded, 500,000 bytes sent |

**Positive cases.** `exfil-10x-baseline` (400 MiB against a 30 MiB p95), `spike-on-quiet-asset`
(120 MiB from a 1 MiB-an-hour asset; the 50 MiB floor is what it must clear),
`slow-drip-above-p95` (250 MiB in a hundred small flows against an 80 MiB p95). All label
`expected_min_severity: 3`.

**Known limitations (version 1).** The baseline is per asset and per hour: an exfiltration
spread evenly across a day at just under the hourly threshold is not seen; an asset with a
noisy history gets a wide threshold; a new asset is not judged until its baseline holds 24 sampled
hours (by design); the job attributes traffic to assets by the inventory's networks, so an
address outside every asset never gets a baseline.
