# ADR-043 — The rules are judged on what their own sensor sees

- Status: proposed. The rules, the recordings and the conditions below were fixed first; the results
  follow in a later commit
- Date: 2026-12-27
- Amends [ADR-017](ADR-017-detector-interface-and-labelled-fixtures.md) (what a detection window
  carries), [ADR-022](ADR-022-event-time-and-dns-direction.md) (what is read from a flow
  record) and [ADR-039](ADR-039-real-command-and-control-does-not-keep-perfect-time.md) (the tests
  of D-004, and how it was measured)

## Context

Version 2.2.0 was going to be published with a plain statement about its limits: on malware the
project had never seen, D-004 recognised 55 of 212 hours of contact with a command-and-control
server. Trying to improve on that number showed that it did not describe this project.

**It was measured on another sensor's records.** The IoT-23 dataset publishes connection logs made by
Zeek, and ADR-039 was designed and scored on them. AegisNet runs its rules on Suricata's records only.
The same packets, read by the sensor this project ships, give different records:

- Zeek files one unanswered `connect()` and its retransmissions as three or four connections.
  Suricata files it as **one**. The alternating gaps that `regular_pairs` was built to recognise are
  Zeek's bookkeeping. A device that calls a dead server through our sensor simply keeps its timer.
- Capture 8-1, the largest miss of the published table with 0 of 48 hours, is a plain timer in
  Suricata's records. The same rule recognises 48 of 48.

**D-001 had never met an ordinary computer.** It counted every server and every port that a machine
reached. A web page reaches dozens. On three clean computers recorded for four hours it raised 25
alerts. The labelled cases had not shown it, because nobody had written down what browsing looks like.

## Decision

### Every measurement starts from packets

A recording is read by the project's own sensor, the sensor's records go through the project's own
reader, and the rules see what a sweep would have shown them. `tools/measure_recordings.py` does the
second half; `tools/recordings.csv` names every recording that was used and says what for. Labels come
from whoever published the recording. The Zeek logs of a dataset are no longer used to judge a rule.

### Whether anybody answered is read, not guessed

Suricata writes down which TCP flags it saw in each direction. A `SYN` that got nothing back met
silence, a `SYN` that got a reset was refused, and anything that got a `SYN` back was answered, however
small it was. The two rules below rest on that distinction. It could not be made from sizes or packet
counts. Windows tries a refused connection three times, so a refusal can be three packets and 180 bytes
back, and 555 of the 3,934 answered connections of one clean computer are lighter than that.

These flags and the end of a flow are not columns. The window loader reads the three values out of the
stored record. That needs no migration, and events imported by an earlier version answer as well as new
ones. Nothing else of the payload is loaded, as before.

### D-001 version 2: a scan is told by the doors that stay shut

Inside the network every host and port that a machine tries still counts, answered or not: few
machines have a reason to visit fifteen of their neighbours. Outside it a target counts only when no
attempt at it was answered, because reaching servers that answer is what browsing is. The rule also
asks for the shape of a scan, one port on many hosts or many ports on one, instead of adding unrelated
ports and hosts together. The thresholds did not change.

### D-004 version 3: a timer, or a door that never opens

Two tests of version 2 are gone. `regular_pairs` and `steady_rate` described how another sensor files
a retransmission. On the design recordings version 3 finds every hour that either of them found, for a
reason that is true of the malware, and 52 hours more. In their place:

- **`regular_pauses`.** Some malware sleeps for a fixed time once a connection is *over*. The bot of
  capture 49-1 always waits 15 seconds, its lost packets make attempts last up to 15 more, and its
  starts keep no time at all.
- **`regular_among_others`.** The bot of CTU-13 scenario 54 asks for work every 300 seconds and
  connects again half a minute later to report. The gaps between neighbouring connections never agree,
  and the timer is perfect.
- **`unanswered`.** Malware outlives its servers. A host that has tried the same dead or refusing
  address in three different five-minute slots, fifteen times or more, is doing what no person does.

[`docs/detection-rules.md`](../detection-rules.md) has the full specification of both rules.

### The recordings that judge the rules were set aside first

Which recordings were used to design the rules and which were held back was decided before either was
opened. Of the thirteen CTU-13 scenarios the design got five of the eight that their authors set aside
for training, and the test got all five of theirs. The infected Windows machines were drawn by lot from
the numbered experiments of the same laboratory: 60 of them, 20 for the design and 40 for the test.

| | Design | Held out |
|---|---|---|
| Infected devices, only their contact with command-and-control servers | 16 captures of IoT-23 | |
| Infected computers | 5 CTU-13 scenarios and 20 Windows experiments | 5 CTU-13 scenarios (14 machines) and 40 Windows experiments |
| Clean computers | 3 | 18 |
| A network of ordinary household devices | UNSW, 9 to 12 June 2018 | UNSW, 13 to 16 June 2018 |

The two sides are not wholly independent. Of the 47 servers that command the bots of the held-out
scenarios, 29 also appear in the design recordings, the one that suggested
`regular_among_others` among them. It is other traffic, from another day, with the same servers. The
results are therefore given for the servers that were new as well.

What is counted:

- An **hour of contact** is one infected machine, one server that the publisher labels as command and
  control, and one UTC hour with a connection between them. The rule sees that hour's connections to
  that server and nothing else. Hours with a single connection stay in the count. Only the captures of
  IoT-23 and the CTU-13 scenarios carry such labels, so in the held-out set these hours come from the
  14 machines of five scenarios.
- A machine is **named** by a rule that raises at least one alert on it during the first 24 hours of
  its recording. The machine is the one the publisher names. Where the publisher names none, it is the
  address that opened the most connections to the outside.
- An **alert** is counted as a sweep would store it, so a beacon is one alert a day.

The captures of IoT-23 are counted whole. Of every other recording only the first 24 hours are. An hour
that holds more than 200,000 events is examined by no rule, as in a sweep, and is reported.

On the recordings that were used for the design, which prove nothing, the count is:

| | D-001 v1, D-004 v2 | D-001 v2, D-004 v3 |
|---|---:|---:|
| Hours of contact recognised, of 325 | 127 | 179 |
| Infected computers named by D-004, of 25 | 9 | 11 |
| Infected computers named by D-001, of 25 | 11 | 6 |
| Infected computers named by any rule, of 25 | 15 | 14 |
| Clean computers named by any rule, of 3 | 3 | 1 |
| Alerts on the household network in four days | 54 | 39 |

The five computers that D-001 no longer names did not scan. They fetched web pages, talked to peers that
answered, or tried fourteen dead servers, which is one short of the threshold. Four of them are named by
another rule. The clean computer that is still named runs a file-sharing program whose peers have gone.

### Conditions, written before the held-out recordings were opened

Version 2 of D-001 replaces version 1 only if, on the held-out recordings,

1. it names at most half as many clean computers;
2. it raises no more alerts on the household network;
3. of the twelve bots whose publisher says that they scan ports (CTU-13 scenarios 6, 8 and 9), it
   loses at most one that version 1 named. One, and not none, because version 1 also names a machine
   that only browsed.

Version 3 of D-004 replaces version 2 only if, on the held-out recordings,

1. it recognises no fewer hours of contact;
2. it names no fewer infected machines;
3. it raises no more alerts on the household network;
4. it names no more clean computers;
5. at least one of these four gets better.

Each rule is scored once. If a condition is not met the earlier version stays, and the numbers are
published either way.
