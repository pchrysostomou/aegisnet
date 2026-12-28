# ADR-043 — The rules are judged on what their own sensor sees

- Status: accepted. D-001 version 2 replaced version 1 and D-002 version 2 replaced version 1. Version 3
  of D-004 failed its conditions, and version 2 stays
- Date: 2026-12-27
- Amends [ADR-017](ADR-017-detector-interface-and-labelled-fixtures.md) (what a detection window
  carries), [ADR-022](ADR-022-event-time-and-dns-direction.md) (what is read from a sensor's
  record) and [ADR-039](ADR-039-real-command-and-control-does-not-keep-perfect-time.md) (how D-004 is
  measured)
- Amended by [ADR-046](ADR-046-a-signature-that-knows-malware-opens-a-case.md): the sensor that the guide installs
  writes some things down differently, and the rules were judged on its records as well

## Context

Version 2.2.0 was going to be published with a plain statement about its limits: on malware the
project had never seen, D-004 recognised 55 of 212 hours of contact with a command-and-control
server. Trying to improve on that number showed three things that were wrong, and the number itself was
one of them.

**It was measured on another sensor's records.** The IoT-23 dataset publishes connection logs made by
Zeek, and ADR-039 was designed and scored on them. AegisNet runs its rules on Suricata's records only.
The same packets, read by the sensor this project ships, give different records:

- Zeek files one unanswered `connect()` and its retransmissions as three or four connections.
  Suricata files it as **one**. The alternating gaps that `regular_pairs` was built to recognise are
  Zeek's bookkeeping. A device that calls a dead server through our sensor simply keeps its timer.
- Capture 8-1, the largest miss of the published table with 0 of 48 hours, is a plain timer in
  Suricata's records. The same rule recognises 48 of 48.
- Of the 14 captures behind that statement, read by our own sensor, the same unchanged rule recognises
  94 of 212 hours.

**D-001 had never met an ordinary computer.** It counted every server and every port that a machine
reached. A web page reaches dozens. On three clean computers recorded for four hours it raised 25
alerts. The labelled cases had not shown it, because nobody had written down what browsing looks like.

**D-002 accused the victim.** Most signatures of a failed login match the server's refusal, and
Suricata writes an alert down from the side of the packet that raised it. The source of such a record is
the server. The rule took it at its word. It did so in the project's own lab capture as well, where a
test recorded "the target answered the failures" and nobody asked what an analyst would make of it.

## Decision

### Every measurement starts from packets

A recording is read by the project's own sensor, the sensor's records go through the project's own
reader, and the rules see what a sweep would have shown them. `tools/measure_recordings.py` does the
second half; `tools/recordings.csv` names every recording that was used and says what for. Labels come
from whoever published the recording. The Zeek logs of a dataset are no longer used to judge a rule.

### Whether anybody answered is read, not guessed

Suricata writes down which TCP flags it saw in each direction. A `SYN` that got nothing back met
silence, a `SYN` that got a reset was refused, and anything that got a `SYN` back was answered, however
small it was. D-001 rests on that distinction now. It could not be made from sizes or packet
counts. Windows tries a refused connection three times, so a refusal can be three packets and 180 bytes
back, and 555 of the 3,934 answered connections of one clean computer are lighter than that.

These flags are not columns, and neither is the direction of an alert, which D-002 needs. The window
loader reads the three values out of the stored record. That needs no migration, and events imported by an
earlier version answer as well as new ones. Nothing else of the payload is loaded, as before.

### D-001 version 2: a scan is told by the doors that stay shut

Inside the network every host and port that a machine tries still counts, answered or not: few
machines have a reason to visit fifteen of their neighbours. Outside it a target counts only when no
attempt at it was answered, because reaching servers that answer is what browsing is. The rule also
asks for the shape of a scan, one port on many hosts or many ports on one, instead of adding unrelated
ports and hosts together. The thresholds are the same numbers, but `min_flows` is now compared with the
connections to targets that count: fifteen dead hosts tried once each stay under its twenty, however busy the
machine is besides.

### D-002 version 2: whoever tried to log in

An alert record that says `"direction": "to_client"` was raised by the server's packet. When that packet
turned a login down, whoever tried to log in is the record's destination, and the target is its source. An
alert that says nothing about its direction is read as before.

The count, the burst and the thresholds are as they were, but they are counted for another machine, so it also
changes when the rule fires. A server that turns down two guesses from each of many addresses was one alert
that named the server, and is none now, because no address reaches ten. An address that is turned away once by
each of twelve servers was none, and is one now. This was not put to the conditions below, because no recording
could judge it: they were read without signatures for logins, and D-002 had nothing to read in any of them.

Suricata's package brings no signatures, and without them D-002 has nothing to read.
[`infra/sensor/aegisnet.rules`](../../infra/sensor/aegisnet.rules) has some for failed logins over HTTP, FTP
and Telnet and for repeated SSH sessions.

### D-004 version 3, tried and not adopted

`regular_pairs` and `steady_rate`, two of the three tests of version 2, describe how another sensor files a
retransmission. Version 3 dropped them and had three others, each taken from a recording of the design set:

- **`regular_pauses`.** Some malware sleeps for a fixed time once a connection is *over*. The bot of
  capture 49-1 always waits 15 seconds, its lost packets make attempts last up to 15 more, and its
  starts keep no time at all.
- **`regular_among_others`.** The bot of recording Botnet-54 (CTU-13 scenario 13) asks for work every 300 seconds and
  connects again half a minute later to report. The gaps between neighbouring connections never agree,
  and the timer is perfect.
- **`unanswered`.** Malware outlives its servers. A host that has tried the same dead or refusing
  address in three different five-minute slots, fifteen times or more, is doing what no person does.

On the design recordings it found every hour that version 2 found and 52 more. On the held-out ones it
found two more, and its third condition failed. The code is in commit `ffc5ae7` for anybody who wants to
repeat the measurement or start from it.

### The recordings that judge the rules were set aside first

Which recordings were used to design the rules and which were held back was decided before any of those held
back was opened. Of the thirteen CTU-13 scenarios the design got five of the eight that their authors set aside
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

### What the held-out recordings said

The rules, the list of recordings, the tool and the conditions above were pushed in commits `3bbe4e6` and
`ee32077`. The first run stopped before it printed anything, because one recording has an hour with more
events than a sweep may load. The tool was changed to leave such an hour out, as a sweep does (`ffc5ae7`),
and both versions were then scored, once.

| | D-001 v1, D-004 v2 | D-001 v2, D-004 v3 | Shipped: D-001 v2, D-004 v2 |
|---|---:|---:|---:|
| Infected computers named by any rule, of 54 | 33 | 27 | **26** |
| by D-004 | 23 | 23 | 23 |
| by D-001 | 27 | 18 | 18 |
| by D-003 | 2 | 2 | 2 |
| The twelve bots that scan, named by D-001 | 12 | 12 | 12 |
| Clean computers named by any rule, of 18 | 14 | 3 | **3** |
| by D-001 | 14 | 0 | 0 |
| by D-004 | 3 | 3 | 3 |
| Alerts on the clean computers in 59 hours | 193 | 16 | 13 |
| Alerts on the household network in four days | 175 | 52 | 47 |
| by D-001 | 128 | 0 | 0 |
| by D-004 | 47 | 52 | 47 |
| Hours of contact recognised, of 479 | 49 | 51 | 49 |
| from servers new to the design, of 133 | 44 | 44 | 44 |

**D-001 version 2 is adopted.** It met all three conditions: no clean computer named instead of fourteen,
no alert on the household network instead of 128, and none of the twelve scanning bots lost.

**D-004 version 3 is not.** It met four conditions of five. It recognised two more hours, named as many
infected and as many clean computers, and raised 52 alerts on the household network where version 2 raised
47. The third condition says no more. It was not made softer afterwards, and there was no second attempt
on the same recordings.

Seven infected computers are named by no rule any more. None of them scanned: in no ten minutes did any of
them try more than nine addresses on one port without an answer, and the rule needs fifteen. What version 1
had counted was the servers that answered them. It named fourteen of eighteen clean computers for the same
reason, so being named had said nothing.

[The evaluation](../evaluation.md#the-rules-on-recordings-read-by-our-own-sensor-2026-12-27) has the tables by
recording and the commands.

### Corrected after the measurement

An independent review read the rules once more after they had been scored. It found four cases that no recording
had shown, and each was tried with real packets and both versions of Suricata that this project supports:

- **D-001 counted the middle of an old conversation.** When the sensor has just been started, or has given up a
  quiet connection, it writes down whichever side speaks next as the client. A database that answers on
  twenty-five connections of one application had thus tried twenty-five ports of it. Such a record has no
  `SYN` in either direction and says something, and it is left out now. A FIN, NULL, Xmas or ACK scan has no
  `SYN` either, but each of its probes is one empty packet, and it is still reported.
- **D-001 counted the ports of FTP.** Every file travels to a port of its own that the two sides have just
  agreed on, so a camera that stores a picture every few seconds was a scanner. The sensor labels such a
  connection `ftp-data`, and it is left out. The [rehearsal](../evaluation.md#a-rehearsal-of-a-live-network-2026-12-27)
  showed that it does not label all of them, 44 of 50 there: a file may set out before the sensor has read which
  port was agreed on. So between two machines that it saw in an FTP session, an answered connection to a port from
  1024 up is left out as well. A door that stays shut still counts, and that is what a scan mostly finds.
- **D-002 turned every alert around that the server's packet had raised.** A page that attacks a browser is the
  server's packet as well, its class "Attempted User Privilege Gain" is on the rule's list, and the owner of
  the browser was named. Only a refusal is turned around now: an alert whose class says that something was
  unsuccessful, or whose signature speaks of a login.
- **The signatures for HTTP counted logins that succeed,** because with Digest and NTLM a `401` is one step
  of them. They read the Basic method only.

A second review, a day's work later, found two more:

- **D-001 counted a service that says goodbye.** With one empty packet a server gives up a connection that nobody
  has used for hours, and with another it asks whether the client is still there. Both look like the probe of an
  ACK scan, and a server that gave up twenty-five connections of one machine was a scanner. An empty packet from a
  port below 32768 to one from there up is no attempt now: those are the ports that clients get, and hardly
  anything listens there.
- **The signature for FTP counted logins that succeed.** FileZilla asks for encryption twice before every login,
  and a server that has none answers with 530, the number of a wrong password. That answer counts only once a login
  has begun, which it does with a name. The first correction waited for the password, and a third review found what
  that missed: a server that knows whom it lets in refuses the name before it has seen one. Of nine such refusals
  by a real server it had counted two.

A review of the whole project on 28 December, when the sensor had fifty thousand signatures more
([ADR-046](ADR-046-a-signature-that-knows-malware-opens-a-case.md)), found another:

- **D-002 took attacks on programs for logins.** Its list had "privilege gain", the last words of the class of a
  failed login. The classes of almost three thousand other signatures end in the same words, so a machine that
  tried one hole of forty web servers was said to have tried to sign in forty times. The class is asked for in full
  now, "Unsuccessful User Privilege Gain". That leaves no attack among what the rule reads, so each packet of a
  server among it is a refusal, and the distinction above between two kinds of them is gone. In all recordings the
  rule had spoken on one day only, about real logins, and raises the same six alerts.

The recordings can no longer judge a rule, and they were not asked to. They were asked whether these corrections
change what is published above. They do not. In the 7.4 million connections of the 99 recordings that D-001 is
scored on, 40,959 were joined half-way and 210 more are such a last word, and each of the 432 alerts is the same,
evidence included.

## Consequences

- Somebody who browses the web is no longer a scanner. On the household network the rules raise about
  twelve alerts a day instead of 44, all of them D-004's, all of them the timers of ordinary devices. A running
  system raises about sixteen, because it does not wait until an hour is over
  ([ADR-044](ADR-044-an-alert-grows-with-what-it-describes.md#an-hour-that-is-not-over-yet)).
- A machine that is cut off from the outside can look like a scanner, because no door opens for it. The
  [rehearsal](../evaluation.md#a-rehearsal-of-a-live-network-2026-12-27) met one that went from one time server to
  the next. It cannot be told from a worm that is kept in: in 63 of the 68 alerts on a recorded one nothing outside
  had answered it either.
- Malware that talks to dozens of living servers is not D-001's business any more. When its rhythm does not
  give it away either, no rule names it. In all, 28 of the 54 infected computers go unnamed. Ten of the 26
  that are named are the bots of one recording; without that recording it is 16 of 44.
- The case of a password burst names the attacker, so its severity follows the attacker's machine, and the
  targets are in the evidence.
- A sweep adds alerts and updates them, and never removes one. What version 1 raised before the update stays
  until somebody closes its case.
- The held-out recordings have been opened. They can no longer judge anything, and the next version of a rule
  needs recordings that nobody here has looked at.
- Judging a rule now takes the packets of 115 recordings, which are not redistributed here.
  `tools/recordings.csv` says where each one is. It gives the checksum of all but ten large captures of the
  design set, of which only the packets to and from the labelled servers were ever stored.
- The published "55 of 212 hours" is still true of Zeek's logs, and is no longer quoted as what this project
  does.
