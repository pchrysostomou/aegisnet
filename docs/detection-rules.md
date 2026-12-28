# Detection rules

AegisNet has six rules. Each is a pure, versioned, parameterised function over a bounded event window
(`backend/src/aegisnet/domain/detectors/`, ADR-017). This document is the specification that each
implementation and each labelled fixture is checked against; a parameter change is recorded here with the
metric before and after ([`evaluation.md`](evaluation.md) §4).

| Rule | What it sees | Version | Base severity | Window |
|---|---|---|---|---|
| [D-001](#d-001-port-scan) | one source that tries many ports on one host, or one port on many hosts | 2 | 3 | 10 min |
| [D-002](#d-002-auth-failure-burst) | many authentication failures from one source in a burst | 2 | 3 | 10 min |
| [D-003](#d-003-dns-anomaly-or-possible-tunnelling) | DNS that looks like a tunnel or a domain generator | 2 | 3 | 10 min |
| [D-004](#d-004-periodic-beaconing) | one host that calls one outside address at a machine's rhythm | 2 | 4 | 1 h |
| [D-005](#d-005-outbound-volume-anomaly) | an asset that sends far more than is normal for it | 1 | 3 | 1 h |
| [D-006](#d-006-known-malware) | a machine whose traffic one of the sensor's signatures recognises as malware's | 1 | 4 | 1 h |

## Shared contract

| Concern | Rule |
|---|---|
| Input | An `EventWindow`: `[start, end)` of at most 24 hours and 200 000 events, sorted by `(event_time, id)`, loaded and bounded outside the detector. Only events of Suricata batches are loaded, for the baselines too: a stored Zeek record never reaches a rule. `event_time` is the data's clock (T-1.7) — the record's own timestamp, except for a **flow** record, which is filed under `flow.start` (ADR-022). A forged timestamp can move an event between windows, never widen one |
| Output | Zero or more `DetectionResult`s, one per `(rule, entity, window bucket)`. `dedup_key = rule_id:entity_type=entity_value:window_bucket`, where the bucket is the window start floored to the rule's `window_seconds`, so a re-sweep over the same interval produces the same key and the alert store can refuse the duplicate. D-004 also puts the destination in the key, D-006 the kind of threat and whether somebody outside had called, and both use the UTC day as their bucket (ADR-039, ADR-046) |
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
When a refused key was seen again later than before, the stored alert's `last_seen` moves forward. When
the new result covers more events and is no milder, the alert takes over its evidence, count, confidence
and severity, and its case becomes as severe
([ADR-044](adr/ADR-044-an-alert-grows-with-what-it-describes.md)): traffic that arrives live is swept every
minute, so a rule meets a scan at its beginning. The alerts of a closed case stay as they were. An alert of
D-004 about a service that an analyst called expected is stored and opens no case
([ADR-048](adr/ADR-048-whoever-closes-a-case-can-say-that-a-service-is-expected.md)). Operators trigger a sweep with `make run-detectors FROM= TO=` (sync, in the api image) or
`POST /api/v1/detections/sweeps` (queued to the worker; admins only).

Each time it is examined, one bucket of one rule raises 200 alerts at most: those of the inventory's machines
first, then the most severe, then those with the most events. A single forged packet can be enough for an alert, and
thousands of them would bury the one that is true. An alert that is there already goes on growing, whatever the others
do. How many were left out is on the row of the run, and the queue says that some were
([ADR-051](adr/ADR-051-a-flood-of-alerts-neither-buries-the-queue-nor-stops-it.md)).

The worker follows every sweep it runs with correlation, so alerts become cases without anybody asking
([ADR-039](adr/ADR-039-real-command-and-control-does-not-keep-perfect-time.md)). It looks back a week for alerts that
have no case yet, in case the worker was stopped before it got to them. A sweep run by hand with
`make run-detectors` is followed by `make correlate FROM= TO=`.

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

The same section records the other half: a DNS record's direction comes from its own `type`,
not from whether it carries an `rcode`, because EVE v3 puts an `rcode` on requests too.

Nor does the source of an answer say who gave it. Suricata 8 writes the answer down from the name server's
side, and Suricata 7, which Ubuntu installs, from the side of whoever asked. The server is the one at port 53, or
else the one with the lower port.

## Whether anybody answered, and who spoke (ADR-043)

The sensor writes down which TCP flags it saw in each direction of a connection, and
`detectors/flows.py` reads them:

| Sent | Came back | What happened |
|---|---|---|
| `SYN`, with or without `ACK` | nothing | nobody answered |
| `SYN`, with or without `ACK` | a reset | the connection was refused |
| `SYN` | `SYN` and `ACK` | answered, however little was said afterwards |
| no `SYN` | no `SYN` | the sensor joined half-way, or somebody probes without opening; nothing is claimed |

The first two are **unanswered**. An `ACK` beside the `SYN` says nothing: a sensor with many signatures ends its
own record of a connection with a packet that it makes up, and Suricata 7 adds the `ACK` of that one to what the
client sent ([ADR-046](adr/ADR-046-a-signature-that-knows-malware-opens-a-case.md#what-such-a-sensor-writes)).
A word or a goodbye from the client still says that somebody had answered. Counting packets or bytes instead gets this wrong: a refusal is a
packet, and a connection that was opened and closed without a word weighs as little as one. Without
flags, which is the case for UDP and for records that carry none, a flow is unanswered when no
packet came back. D-001 asks this question.

A connection that the sensor joined half-way does not even say who called whom, because whichever side spoke
next is written down as the client. D-001 leaves it out. A FIN, NULL, Xmas or ACK scan shows no `SYN` either
and does count: each of its probes is one packet with nothing in it, and a conversation says something. One kind
of empty packet does not count, the one that a service sends to a client: from a port below 32768 to one from
there up. That is how a server gives up a connection which nobody used any more, or asks whether the client is
still there.

An `alert` record is written from the side of the packet that raised it, and its `direction` says which
side that was. After `to_client` the packet was the server's, so the record's source is the
server and its destination the client. D-002 asks this one, and then whether the packet turned a login down.

Somebody outside can make the sensor write down what nobody inside has done, in two ways, and no rule may accuse a
machine because of it:

- **An answer that nobody had asked for.** When something that looks like a name server's answer comes to port 53,
  Suricata takes whoever sent it for the server and the machine there for the client. From then on it writes that
  conversation down the wrong way round. Its version 8 does the same with LDAP at port 389. Whoever really asks is given
  a port of their own, so D-002 and D-006 leave out a match whose client sits at one of these two. Some old name servers
  do ask from port 53, and they are believed when nobody had spoken before them. D-003 counts an answer only when its
  client was seen asking for the same name.
- **A packet inside a packet.** Suricata opens VXLAN, Geneve, Teredo, GRE and IP in IP, and names the addresses that it
  finds inside, which are whatever the sender wrote there. An `alert` record says who had sent the outer packet and to
  whom. When it came from outside to a machine inside, D-002 and D-006 leave the alert out. A public address of yours
  they know only from `HOME_NETWORKS`. With IPv6 the prefix of your network belongs there, and so does the router's own
  address when the sensor listens in front of it. Some providers wrap all the traffic of a house (DS-Lite, 6in4). Once
  the router's address is on the list, theirs has to be as well, or what they bring counts as a stranger's. The records
  of connections and of DNS do not say that they came out of another packet, and that is why
  [the guide](live-sensor.md#2-install-the-sensor) has the sensor open none of the first three. The other two hardly
  ever get past a home router.

Neither the flags nor the direction are columns. Nor are the two ends of the outer packet, nor what D-006 asks: how bad
and how sure the publisher of a signature calls it, and with which status a web server answered. The sweep reads these
eight values out of the stored record, so events imported by an earlier version answer too
([ADR-043](adr/ADR-043-the-rules-are-judged-on-what-their-own-sensor-sees.md)).

## What is inside the network (ADR-046)

Every rule but D-003 asks whether an address belongs to the network that is watched. Two kinds do:

- what `domain/detectors/addresses.py` lists: private addresses (RFC 1918, and `fc00::/7` of IPv6), loopback, link-local,
  carrier-grade NAT, unspecified, multicast and reserved space. The RFC 5737 documentation ranges that the synthetic
  corpus uses are deliberately outside;
- the public networks that the operator names in `HOME_NETWORKS`. A network with IPv6 has some, and so has a rented
  server. While they are not named, D-004 and D-005 take a neighbour at such an address for a server on the internet,
  D-001 counts it only when it does not answer, and D-006 names whoever knocks at it from outside.

The sensor has a line of its own for the same question, `HOME_NET` in `suricata.yaml`. A program that
[the guide](live-sensor.md#2-install-the-sensor) installs writes it.

## When a sweep runs without being asked (ADR-020)

Three things make the worker run a sweep. All of them run the same code, correlation included, and the
dedup key makes any overlap harmless.

| Trigger | Interval | Who sends it |
|---|---|---|
| `POST /api/v1/detections/sweeps`, `make run-detectors MODE=async` | whatever the operator asked, at most 24 h. A rule sees nothing outside of it, so an interval of full hours is best | the API or the CLI |
| `scheduled_sweep`, every `SWEEP_CADENCE_MINUTES` (10) | `[start, end)`: `end` = now floored to the cadence grid, `start` = the full hour at or before `end − SWEEP_LOOKBACK_MINUTES`, which is 60 by default | the `scheduler` service (periodiq) |
| the post-ingest sweep, when a Suricata batch completes | the hours that the good lines of its file fall in, whether they are new or were already stored, neighbours joined into at most 24 h. More than a hundred separate stretches are swept by whole days | the worker after an import or an upload that it finished, the API after a `mode=sync` upload. A Zeek batch queues none, and neither does an import that the CLI runs itself (`make demo-ingest` without `MODE=async`). `POST_INGEST_SWEEP=false` turns it off |

The lookback is why late events are not missed: an event that reaches the store within
`lookback − cadence` minutes of its timestamp is inside the next scheduled interval. For a **flow**
event the instant that counts is `flow.start`, which precedes the record's own timestamp by the flow's
age (ADR-022), so the real margin is `lookback − cadence − age`. A flow long enough to exhaust it is
swept by its own batch's post-ingest sweep, which covers the hours of the events in the file rather than
a window off the wall clock, and only those: a connection that was open for a month brings back the hour
in which it began, and not the month ([ADR-045](adr/ADR-045-what-was-accepted-is-imported.md)). Lines
that were already stored count too: they can be what an import that was cut off left behind, before any
rule had looked at them. Rules with a one-hour window (D-004, D-005, D-006) are re-evaluated on the current
partial hour bucket each tick; the first tick that finds the pattern creates the alert, later ticks hit
the same dedup key. An hour that would have been quiet as a whole can therefore raise an alert while it
goes on ([ADR-044](adr/ADR-044-an-alert-grows-with-what-it-describes.md#an-hour-that-is-not-over-yet)).
For D-004 that key lasts the UTC day, so a beacon that goes on is one alert whose `last_seen` keeps up
with it. A scheduled message that waited more than `SCHEDULE_SKIP_DELAY_SECONDS` (300) on the queue is
skipped; the next tick's lookback covers the gap. The nightly `nightly_baselines` actor recomputes
`asset_baselines` at `BASELINE_RECOMPUTE_HOUR` (02:00 on the scheduler's clock, UTC in the image) over
`BASELINE_WINDOW_DAYS` (7).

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
| Events considered | `flow` records with a source address, a destination address and a destination port, except a conversation that the sensor [joined half-way](#whether-anybody-answered-and-who-spoke-adr-043) and one whose port the two sides had agreed on: it is labelled `ftp-data`, or it was answered on a port from 1024 up between two machines that the sensor saw in an FTP session in the same window. Suricata `alert` records are ignored: a scan signature firing is the IDS's opinion, this rule forms its own from the flows |
| MITRE hint | T1046 Network Service Discovery (informational only) |

**Parameters** (`PortScanParams`, per source, per window; each 2 to 100 000):

| Parameter | Default | Meaning |
|---|---|---|
| `distinct_ports` | 20 | ports tried on one host at which the rule fires |
| `distinct_hosts` | 15 | hosts tried on one port at which the rule fires |
| `min_flows` | 20 | flows to counted targets a source must have in the window before it is considered at all |

**Algorithm.** Group a source's flows by target, a target being one `(host, port)`. Which targets
count depends on where they are:

- **[inside the network](#what-is-inside-the-network-adr-046)** every target counts,
  answered or not. Few machines have a reason to visit many of their neighbours;
- **outside it** a target counts only when *every* attempt at it was
  [unanswered](#whether-anybody-answered-and-who-spoke-adr-043). Reaching servers that answer is what browsing is.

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
| A conversation that the sensor joined half-way is no attempt | twenty-five open connections to a database, the server of which speaks first, or ends them because nobody used them (`tests/detectors/test_port_scan.py`) |
| A port agreed on inside an FTP login is no attempt, and one that stays shut was never agreed on | a camera that stores its pictures over FTP, each on a port of its own, not all of which the sensor labels (the same file) |

**Positive cases.** `vertical-40-ports` (one host, 40 ports, no replies), `horizontal-30-hosts-445`
(30 hosts, port 445, no replies), `mixed-with-noise` (25 hosts × 2 ports spread over eight minutes,
buried in 60 answered web and DNS flows from three other workstations; only the scanner may alert)
and `worm-leaving-the-network` (telnet on 90 outside addresses, a few of which answer or refuse).
All label `expected_min_severity: 3`, which is what the formula yields for base 3, default
criticality and a signal of 0.56 or more.

**Known limitations (version 2).** A scan slower than the window (fewer than 20 flows in ten minutes, or fewer
than 20 ports and fewer than 15 hosts) is not detected, and neither is one that tries 15 to 19 hosts once each;
a distributed scan from many sources is not detected
(each source is tallied alone); a scan that spoofs its source address is attributed to the spoofed address.
A sweep of outside hosts that *all* answer looks like browsing and is not reported, and neither is malware
that talks to dozens of living peers. A FIN, NULL, Xmas or ACK scan that comes from the port of a service, which
some do to get past a firewall, is judged on the ports below 32768 alone.

The other way round, some honest machines trip the rule:

- **one whose work is to visit its neighbours:** monitoring, a backup server, a vulnerability scanner. Inside the
  network a door counts whether it opens or not, and fifteen neighbours on one port in ten minutes are enough;
- **one with many dead contacts:** a device whose list of time servers is out of date, a resolver whose name
  servers are gone, a mail server with many dead recipients;
- **every machine in use while the line to the outside is down,** because then no door opens. Leaving out a machine
  that nobody answers would leave out worms: in 63 of the 68 alerts on a recorded one nothing outside had answered
  it either;
- **a device that stores many files over FTP with encryption,** because the sensor cannot read which ports were
  agreed on.

These are recorded rather than patched: each would need a different rule or a longer window and its own
false-positive study.

## D-002 Auth-failure burst

**Behaviour detected.** One source produces many authentication-failure indicators, and they come
as a burst rather than a trickle. The source is whoever tried to log in. Most signatures of a failed
login match the server's refusal, and version 1 took such an alert at its word and named the server:
the machine that was being attacked
([ADR-043](adr/ADR-043-the-rules-are-judged-on-what-their-own-sensor-sees.md)).

| | |
|---|---|
| Rule id / version | `D-002` / 2 |
| Base severity | 3 |
| Window | 600 s |
| Entity | `src_ip` (whoever tried to log in) |
| Events considered | Suricata `alert` records whose signature or category contains one of the configured patterns, matched case-insensitively (`brute`, `login fail`, `authentication fail`, `auth fail`, `invalid user`, `failed password`, `password guess`, `unsuccessful user privilege gain`). The last is the class of a failed login in full: those of attacks on programs end in the same two words, and an attack is not a login. Two things are left out: alerts of the classes that [D-006](#d-006-known-malware) reads, because a trojan that reports to its server is no login though it may be called Brute Ratel, and the word `user-agent`, because an invalid one is a browser and not a user. Suricata is the sensor of record for auth failures: AegisNet keeps no column for an HTTP status or an SSH outcome |
| MITRE hint | T1110 Brute Force (informational only) |

**Parameters** (`AuthBurstParams`):

| Parameter | Default | Meaning |
|---|---|---|
| `failures` | 10 | indicators from one source in the window (2 to 100 000) |
| `burst_seconds` | 120 | the densest span of this length must hold all `failures` (1 to 3600) |
| `signature_patterns` | the eight above | lower-cased substrings, 1 to 32 entries of at most 64 characters |

**Algorithm.** Tally matching alerts per source in time order. The source of an alert and its target
are the record's own, except when the server's packet raised it (`"direction": "to_client"`). That packet turned a
login down, and the two are [the other way round](#whether-anybody-answered-and-who-spoke-adr-043). A packet that
somebody outside had wrapped in one of their own does not count. A source fires
when it has at least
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
| Malware that is known by name is not a failed login | a machine that reports to a Brute Ratel server (`tests/detectors/test_auth_burst.py`) |
| Nobody outside can have a machine inside named | twelve failures within a minute that came wrapped in a stranger's packets (the same tests) |

**Positive cases.** `ssh-brute-200-in-90s`, `http-login-failures-60`, `password-refused-by-a-camera`
(30 refusals by a camera's web page, each of which names the camera as its source; version 1 blames
the camera) and `spray-two-services-with-noise`
(12 SSH and 12 RDP failures inside a minute from one source, among 70 unrelated records from other
hosts; the targets are aggregated per source so a spray is one alert, not two). All label
`expected_min_severity: 3`.

**Known limitations (version 2).** The rule sees what the sensor's signatures label; a service whose
failures raise no alert is invisible to it, and a sensor without signatures gives it nothing to read.
[`infra/sensor/aegisnet.rules`](../infra/sensor/aegisnet.rules) has signatures for failed logins over
HTTP, FTP and Telnet and for repeated SSH sessions, and [`live-sensor.md`](live-sensor.md) installs them. Over
HTTP they read the Basic method and no other: with Digest and NTLM a `401` is also a step of a login that
succeeds, and a page with a form of its own answers as it likes.
An alert that carries no `direction` is read from its own source and destination. A slow attack with more
than about thirteen seconds between failures never bursts. Distributed attempts from many sources against
one account are not correlated (each source is tallied alone).

## D-003 DNS anomaly or possible tunnelling

**Behaviour detected.** Per querying client, one of three shapes: many distinct high-entropy names
under one base domain (the tunnelling shape), an NXDOMAIN storm by count and ratio, or a stream of
over-long labels. Version 1 took the destination of every answer for the client. On the records of
Suricata 7 that is [the name server](#what-when-means-to-a-rule-adr-022), which it blamed for the storm
of whoever had asked.

| | |
|---|---|
| Rule id / version | `D-003` / 2 |
| Base severity | 3 |
| Window | 600 s |
| Entity | `src_ip` (whoever asked). A question is attributed to its source. An answer, a record whose normalised `dns_rcode` is set because its own `type` said `answer` or `response` (ADR-022), is attributed to the side that is not at port 53, or else to the one with the higher port |
| Events considered | `dns` records. Distinct names are counted from query records so a query/answer pair is one name; NXDOMAIN is counted from answer records, and only when the same client asked for the same name in the same window |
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
`nxdomain_ratio`, `top_domain` (the non-allow-listed base domain that looks like a tunnel, or else the one with
the most names, 128 characters at most), `top_domain_names`, `top_domain_suspicious`, `long_names`, the three thresholds,
`window_start`, `window_end`. Query names are never copied into evidence.

**Guards and the hard negatives behind them.**

| Guard | Hard negative that motivates it (fixture) |
|---|---|
| The tunnel signal needs at least half of a domain's names to be long, high-entropy labels, not just many of them | `negative/resolver-high-volume`: a resolver forwarding 400 queries for 150 hosts of one organisation (`svc000` … `svc149`). 150 distinct subdomains would trip a unique-subdomain count on its own |
| CDN and cloud suffixes are allow-listed for the tunnel and long-label signals | `negative/cdn-cloud-hostnames`: 120 queries cycling through eight random-looking CDN and cloud hostnames |
| The storm signal needs both a count and a share; volume alone never fires | `negative/resolver-high-volume` again (5 % NXDOMAIN over 400 answers); `negative/dnssec-txt-heavy`: 100 DMARC, DKIM, DNSKEY and DS lookups, TXT-heavy but low entropy and never NXDOMAIN |
| An answer counts only when somebody had asked | a stranger who sends 60 NXDOMAIN answers to a machine that never asked for those names (`tests/detectors/test_dns_anomaly.py`) |

**Positive cases.** `tunnel-random-subdomains-txt` (300 distinct 40-hex-character labels under one
domain; the tunnel and long-label signals both fire), `nxdomain-storm-dga` (120 random domains,
110 NXDOMAIN), `long-labels-c2` (40 distinct 48-character labels under one domain). All label
`expected_min_severity: 3`.

**Known limitations (version 2).** The base domain is the last two labels, so `co.uk`-style
suffixes group as one domain; the allow-list is static; a tunnel that spreads its names over many
domains or keeps labels short and low-entropy is not detected by the tunnel signal (the storm and
long-label signals may still fire); a resolver asset that forwards a real tunnel is attributed to
the resolver, which is correct for the entity but hides the origin behind it.

## D-004 Periodic beaconing

**Behaviour detected.** One host contacts one outside destination at a machine's rhythm: the shape
of a command-and-control check-in. Version 2 was written against recorded malware traffic, where
version 1 recognised almost nothing
([ADR-039](adr/ADR-039-real-command-and-control-does-not-keep-perfect-time.md)). Read by this
project's own sensor, it names 23 of 54 infected computers it had never seen, and 3 of 18 clean ones
([measurements](evaluation.md#the-rules-on-recordings-read-by-our-own-sensor-2026-12-27)). A version 3 was
written, judged on the same recordings and
[not adopted](adr/ADR-043-the-rules-are-judged-on-what-their-own-sensor-sees.md#d-004-version-3-tried-and-not-adopted).

| | |
|---|---|
| Rule id / version | `D-004` / 2 |
| Base severity | 4 |
| Window | 3600 s |
| Entity | `src_ip` (the beaconing host) |
| One alert per | source, destination network (/24, or /48 for IPv6), port and UTC day |
| Events considered | `flow` records with a source, a destination and a destination port, to destinations that are not [internal](#what-is-inside-the-network-adr-046) |
| MITRE hint | T1071 Application Layer Protocol (informational only) |

**Parameters** (`BeaconingParams`):

| Parameter | Default | Meaning |
|---|---|---|
| `min_connections` | 10 | beats from one host to one `address:port` in the window (3 to 100 000) |
| `min_interval_seconds` | 5 | the typical gap must be at least this; a burst is not a beacon |
| `max_jitter` | 0.15 | how far the gaps may vary |
| `min_regular_share` | 0.8 | the share of gaps that must lie within `max_jitter` of the median gap when their deviation as a whole is too large |
| `steady_slot_seconds` | 300 | the slot length of the steady-stream test |
| `steady_min_slots` | 6 | full slots the stream must last, none of them empty |
| `steady_min_connections` | 20 | connections per slot, on average |
| `steady_max_variation` | 0.25 | standard deviation of the counts per slot over their mean, at most |
| `allowed_ports` | 53, 67, 68, 123, 1900, 5353 | destination ports that are periodic by nature (DNS, DHCP, NTP, SSDP, mDNS) |
| `allowed_app_protos` | dns, dhcp, ntp, mdns | the same, by Suricata's application protocol |
| `allowed_destinations` | none | addresses or networks from `BEACON_ALLOWED_DESTINATIONS`: a push service, a vendor's update endpoint |
| `include_internal` | false | count internal destinations too; off because beaconing is outbound |

**Algorithm.** Group flows by source and `address:port`, skipping excluded destinations. A group is
a beacon when it passes one of three tests, tried in this order:

| Pattern | Test | What produces it |
|---|---|---|
| `regular` | the gaps deviate by at most 15 % of their mean, or at least 80 % of them lie within 15 % of the median gap | a timer. The second form is for a timer that misses beats: a lost check-in moves the deviation a long way and the median not at all |
| `regular_pairs` | the same for the time from each connection to the next but one, with the bound divided by √2. A pair counts as one beat | a program that connects twice each time, so the gaps alternate. The rule was written on the records of Zeek, which also files the retransmission of an unanswered attempt as a second connection. Suricata does not |
| `steady_rate` | at least six full five-minute slots, none empty, 20 or more connections in each on average, and counts that vary by at most 25 % | attempts separated by a mixture of timeouts. No gap repeats, but the stream never pauses and never speeds up |

Beacons to neighbouring addresses on one port are one relationship, because cloud services answer
from several. The destination with the lowest jitter leads and up to three are listed.

- `signal_strength = min(1, beats / min_connections / 3)`.
- `confidence` is 1.0 for a perfect clock and 0.5 at the bound of the test that was passed. A
  steady stream is always 0.5.
- Evidence: `destination`, `connections`, `pattern`, `mean_interval_seconds`, `jitter`,
  `regular_share` (the share of gaps near the median), `bytes_out`, `app_proto`, up to three
  `beaconing_destinations`, two of the thresholds (`threshold_connections`, `max_jitter`),
  `window_start`, `window_end`. Samples: the first and last flow to the leading destination plus up
  to 18 evenly spaced ones; `event_count` covers every beaconing destination of the relationship.

**One alert a day.** The alert shows the evidence of the hour that held the most connections, and its
`last_seen` moves forward while the beacon goes on. After an analyst closes its case as a false positive or as
benign, the relationship stays quiet for the rest of that UTC day. Whoever closes it as benign can also make it a
[known service](adr/ADR-048-whoever-closes-a-case-can-say-that-a-service-is-expected.md): the alert is still stored
on every later day and opens no case. `BEACON_ALLOWED_DESTINATIONS` in `.env` leaves a network out for every device.
After a closure as a true positive, later activity raises a new alert.

**Guards and the hard negatives behind them.**

| Guard | Hard negative that motivates it (fixture) |
|---|---|
| Internal destinations never count | `negative/monitoring-heartbeat-internal`: a 30-second heartbeat to an internal collector, perfectly regular. Regularity alone would flag it |
| Periodic protocols are excluded by port and application protocol | `negative/ntp-sync-every-minute` |
| The jitter bound, and a pair counts as one beat | `negative/update-check-jittered`: intervals alternating between three and seven minutes average five, but vary by 40 %. Taken in pairs they are perfectly regular, but an hour holds only four pairs and the rule needs ten. The same alternation at a faster pace is reported |
| The typical gap must be at least `min_interval_seconds` | a rapid burst of connections is D-001's or D-002's business, not a beacon (`tests/detectors/test_beaconing.py`) |
| Irregular traffic to one address is not a beacon | `negative/browsing-irregular` |
| A steady stream has no empty slot | `negative/dashboard-watched-in-bursts`: four bursts of 25 requests and one request more, with three to nine minutes of silence between them |
| A steady stream keeps its rate | `negative/traffic-that-ramps-up`: 261 connections that arrive faster and faster over 36 minutes |

**Positive cases.** `beacon-60s-low-jitter` (58 connections, 2 % jitter), `beacon-5min-tls` (11
connections five minutes apart), `beacon-among-noise` (a 45-second beacon buried in a hundred
irregular web flows from the same host to forty hosts), `beacon-unanswered-pairs` (a check-in every
11 seconds to a dead server), `beacon-missed-check-ins` (a one-minute beacon that loses four) and
`beacon-through-timeouts` (35 minutes of attempts through five different timeouts). All label
`expected_min_severity: 3`.

**Known limitations (version 2).**

- **Rhythm does not say who is on the other end.** A push service or a cloud keep-alive passes the
  same tests as a command-and-control server. On eight days of a network of household devices the
  rule raises 11 to 15 alerts a day with the sensor that the guide sets up, and 14 to 19 with the lab's, which
  forgets a quiet connection sooner. All of them are benign. Saying once for each service that it is expected is
  the operator's part.
- **The severity says how clear the rhythm is, not who is at the other end.** Ordinary devices keep time
  very well, so most of those benign alerts are of severity 5, like that of an infected device.
- **Ten connections in an hour are the least it can judge.** In the five unseen recordings that say which
  servers commanded the bots, 364 of the 479 hours of contact held fewer. Malware that rotates through many
  servers is slow towards each of them.
- A beacon slower than one connection per six minutes does not reach ten in every hour, and one slower
  than six minutes and forty seconds never does.
- Three shapes of recorded malware are missed below the steady-stream rate: a program that sleeps for
  a fixed time after each attempt *ends*, a timer with other connections to the same server in between,
  and endless attempts at a dead server with no rhythm in them. Version 3 looked for all three. On unseen
  malware that gained two hours in 479, and it cost five more false alarms in four days.
- Command and control without a rhythm, such as the bot in capture 39-1 that moves between five
  IRC servers at no fixed interval, is not this rule's subject.
- An attacker who varies the interval by more than 15 % at a low rate evades it, and so does one
  who spreads check-ins over several networks.

## D-005 Outbound volume anomaly

**Behaviour detected.** An asset sends far more in one hour than its own rolling history says
is normal.

| | |
|---|---|
| Rule id / version | `D-005` / 1 |
| Base severity | 3 |
| Window | 3600 s |
| Entity | `src_ip` (the asset's address) |
| Events considered | `flow` records with `bytes_toserver`, from an address that has a baseline on the window, to a destination that is not [internal](#what-is-inside-the-network-adr-046) |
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
spread evenly across a day at just under the hourly threshold is not seen; the bytes of a connection count
in the hour in which it began, however long it stayed open, for the baseline as for the sum; an asset with a
noisy history gets a wide threshold; a new asset is not judged until its baseline holds 24 sampled
hours (by design); the job attributes traffic to assets by the inventory's networks, so an
address outside every asset never gets a baseline.

## D-006 Known malware

**Behaviour detected.** A machine opened a connection, asked for a name, or answered somebody outside, in a way that one
of the sensor's signatures recognises as malware's. The other rules judge how a machine behaves. This one listens to
somebody who has seen the malware before ([ADR-046](adr/ADR-046-a-signature-that-knows-malware-opens-a-case.md)).

| | |
|---|---|
| Rule id / version | `D-006` / 1 |
| Base severity | 4 |
| Window | 3600 s, and one alert per machine and kind of threat a UTC day, with another for what the machine answers somebody outside |
| Entity | `src_ip`: the machine that opened the connection, [whichever side's packet matched](#whether-anybody-answered-and-who-spoke-adr-043). When that one is [outside](#what-is-inside-the-network-adr-046), the machine inside that answered it |
| Events considered | Suricata `alert` records of a signature in one of the five classes below |
| MITRE hint | T1071 Application Layer Protocol (command and control) (informational only) |

| Class of the signature | `threat` in the evidence |
|---|---|
| A Network Trojan was detected | `malware` |
| Malware Command and Control Activity Detected, Domain Observed Used for C2 Detected | `command_and_control` |
| Targeted Malicious Activity was Detected | `targeted_attack` |
| Crypto Currency Mining Activity Detected | `coin_mining` |

**Parameters** (`KnownMalwareParams`):

| Parameter | Default | Meaning |
|---|---|---|
| `min_matches` | 1 | matches at which the rule fires (1 to 100 000) |
| `ignored_severities` | `informational`, `minor` | signatures whose publisher says that what they match may be harmless |
| `ignored_confidences` | `low` | signatures whose publisher says that they are wrong more often than not |

**Algorithm.** Tally the matches by machine and kind of threat, and fire at `min_matches`. What a machine answers somebody
outside has a tally of its own. Whoever asks decides how often it answers, and many answers would otherwise hide the few
calls that it makes unasked. Four kinds of match are left out:

- what a machine outside sends to one inside, also when it looks like the answer to a question that nobody had asked;
- what somebody outside had [wrapped in a packet of their own](#whether-anybody-answered-and-who-spoke-adr-043) and sent
  to a machine inside, whichever machines it names;
- the answer that it gets, when that is known to repeat the question. A name server's answer holds the name that was
  asked for, and a ping comes back with what it carried. The same goes for what the sensor recognises as SMTP, IMAP,
  POP3, FTP or SIP, and for a web server's redirects and errors (any status from 300 up);
- a DNS question that another machine asks this one in the same window, for the same signature. Such questions are followed
  from a machine that nobody asked, so a circle of them excuses nobody, and a question from outside does not either.

- `signal_strength = min(1, matches / min_matches / 3)`: one match is severity 4 at the default criticality, and
  three are 5. For answers to somebody outside it is that of one match, however many there are.
- `confidence` is the publisher's word on the surest signature that matched: 0.83 for *High*, and 0.5 for *Medium*
  and for one that says nothing. For answers to somebody outside it is 0.5 at most.
- Evidence: `threat`, `opened_by` (`itself`, or `outsider` for those answers), `matches`, `threshold_matches`,
  `distinct_signatures`, up to ten `signature_ids`, `distinct_targets`, up to ten `sample_targets` (`host:port`),
  `window_start`, `window_end`. Signature *names* are never copied into evidence: they are sensor text.
- Samples: the first and the last match, then the first one of every other signature, up to 20 in all. A signature
  that shows up after the alert was raised adds its first match
  ([ADR-044](adr/ADR-044-an-alert-grows-with-what-it-describes.md)).
- Once its case is closed as benign or as a false positive, the signatures that had matched stay quiet on that machine
  for the rest of the UTC day. Any other one raises a new alert. What a machine does by itself and what it answers
  somebody outside are judged apart, so the same signature raises a new one there too.

**Guards and the hard negatives behind them.**

| Guard | Hard negative that motivates it (fixture) |
|---|---|
| Whoever knocks from outside accuses nobody inside | `negative/knocking-from-outside`: a worm on the internet tries a web server fifty times and is recognised each time. Counting every match would accuse the server |
| An answer that is known to repeat the question accuses nobody | the same case: the server's redirect names the page that the worm had asked for, and a signature that looks at answers alone finds it there. In `tests/detectors/test_known_malware.py`, a ping from outside that carries what a worm's ping carries |
| What somebody outside made up accuses nobody | the last two records of the same case: an answer that the server had never asked for, and a packet of the worm's with a question inside that names the server's neighbour as the one who asks |
| Any other answer to somebody outside is an alert of its own, less sure and no worse for being asked again | a database that turns somebody away by name, in a protocol that the sensor does not know, when that name holds the words of a signature. Nothing in the record tells it from a back door (the same tests) |
| The publisher of a signature is taken at their word | `negative/harmless-by-their-publishers-own-words`: 180 matches in a class that speaks of trojans, by signatures that their publisher calls informational, minor or of low confidence |
| Only the classes that speak of malware count | `negative/signatures-about-other-things`: 200 matches about remote support and an installer with extras |

**Positive cases.** `one-question-for-the-commander` (a single DNS question, which the home's own name server passes
on; only the machine that asked may be named), `payload-in-the-answer` (the packet that matched is the server's, and
the record names the server as its source) and `checks-in-among-noise` (seven matches in twenty minutes among 40
informational alerts and 30 ordinary connections). The last one labels `expected_min_severity: 5`, the others 4.

**Known limitations (version 1).** The rule knows what the authors of the signatures have seen. Malware that nobody
has described yet goes past it, and so does most of what HTTPS hides. Without signatures on the sensor it stays
silent. A wrong signature is a wrong alert, and it is switched off on the sensor, by its number. A name server is
named when nobody else was seen to ask, and beside whoever asked when it is asked over IPv6 and asks on over IPv4:
nothing says that the two addresses are one machine. One that asks from port 53 itself is judged by the first question
of each conversation. A mail server is named when the address of a caller claims a name
that belongs to malware, because it looks that name up. A back door that answers in the payload of a ping, in a mail
server's words or with an HTTP error is not named, because an innocent machine answers with what it was sent. The answers
that do count can be innocent as well: a page that shows what strangers wrote, a database that turns somebody away by
name, or the second of two web requests in one packet, beside which the sensor may write down the status of the first.
Somebody inside the network who forges the address of another machine has that one named ([T-1.14](../THREAT_MODEL.md)).
