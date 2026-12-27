# ADR-039 — Real command and control does not keep perfect time

- Status: accepted; amended by
  [ADR-043](ADR-043-the-rules-are-judged-on-what-their-own-sensor-sees.md): the
  recordings are read by the project's own sensor, which changes the numbers below and not the rule; and by
  [ADR-044](ADR-044-an-alert-grows-with-what-it-describes.md): a stored alert's evidence may grow
- Date: 2026-12-26
- Amends [ADR-018](ADR-018-detection-sweep-alert-storage-and-failure-isolation.md) (point 3: what a
  re-sweep may change), [ADR-020](ADR-020-schedule-post-ingest-sweep-and-evaluation-harness.md)
  (what happens after a sweep) and [ADR-023](ADR-023-correlation-and-incidents.md) (how a case that
  grows is described)

## Context

D-004 looks for a host that contacts one server at regular intervals. Version 1 asked one question:
do the gaps between connections deviate by at most 15 % of their average? The measurements of
November 2026 ([evaluation](../evaluation.md#independent-d-004-threshold-comparison)) showed that
it did badly at both of its jobs. On three recorded malware captures it recognised **1 of 34**
labelled hours of contact with a command-and-control server. On ordinary traffic it raised 50 of the
51 false alerts.

Reading the traffic it missed explains why. The servers in those captures are mostly dead, and a
device calling a dead server does not produce one connection per check-in:

- The first attempt goes unanswered, the sensor closes it, and the retransmission is filed as a
  second connection. The gaps then alternate, for example between 7 and 4 seconds. No single gap
  is regular, although every pair of them is.
- Other bots wait through a mixture of timeouts. No gap repeats at all, but the attempts never
  pause and never speed up, for hours.
- One lost check-in doubles one gap. That moves a standard deviation a long way.

The noise had a simpler cause. The rule raised one alert per host **per hour**, so one push service
that a doorbell keeps in touch with was reported twenty-four times a day.

## Decision

### Three rhythms instead of one

A series of connections is a beacon when it passes one of three tests, tried in this order:

1. **`regular`.** The gaps deviate by at most 15 %, as before, or at least 80 % of them lie within
   15 % of the *median* gap. A missed beat moves the median not at all.
2. **`regular_pairs`.** The same, for the time from each connection to the next but one, with the
   bound divided by √2. Two independent gaps added together vary by less than either did, so without
   the division a pair would quietly be allowed more jitter than a single gap.
3. **`steady_rate`.** Half an hour or more in which every five-minute slot holds connections,
   twenty or more on average, and the count varies by at most 25 % between slots.

The alert says which test it passed, and its confidence is lowest for the third.
[`docs/detection-rules.md`](../detection-rules.md#d-004-periodic-beaconing)
has the full specification.

### The rule was fixed before it was judged

The three captures that showed the problem were used to design the solution, so they cannot also
prove it. The rule and the measuring tool were committed (`b822538`) before any other capture was
scored. The four criteria were written down at the same time but committed only with the results
(`d4129c4`), so the history shows the first and not the second:

| Adopt version 2 only if, on captures the project had never used | Result |
|---|---|
| benign alerts fall by at least half | 160 → 21 |
| no capture has fewer recognised hours than version 1, and the total is higher | 0 → 55 of 212, none lost |
| no server version 1 recognised is missed | none missed |
| all seven committed D-004 cases still meet their labels | they do |

The rule has not been touched since. The held-out captures also show what it still misses, and one
of those misses is tempting: capture 8-1 repeats a cycle of *four* gaps for 24 hours, which the
pair test would catch if a beat could be four connections long. Adding that now would tune the rule
on the data that judges it. It is written down as a known limitation instead, for whoever has a
fresh capture to test it on.

### One alert per relationship per day, kept current

An alert is about a source, a destination **network** (/24, or /48 for IPv6) and a port, because
cloud services answer from neighbouring addresses. It is raised once per UTC day. While the beacon
goes on, later sweeps move the alert's `last_seen` forward and leave its evidence as it was. That
is the one thing a re-sweep may now change about a stored alert, and it applies to every rule.

What an analyst decided is respected. After a closure as a false positive or as benign, the same
relationship stays quiet for the rest of the day. After a closure as a **true positive**, activity
seen later is news, and a new alert is raised for it.

This is where the drop in alerts comes from, and it should be read that way. Counted alike, version
2 finds something in *more* benign hours than version 1 (217 against 160 in the held-out days),
because the two new tests also recognise legitimate services that keep time. `D-004` cannot tell a
push service from a command-and-control server by its rhythm. `BEACON_ALLOWED_DESTINATIONS` is how
an operator tells it once, and a typo or a network as wide as `0.0.0.0/0` there stops the start-up
instead of being ignored.

### A case is described by everything in it

Reading how a day-long alert would travel through correlation exposed a defect that had nothing to
do with beacons. Correlation loads only the alerts no case has claimed. When a later run added one
to an existing case, the case was described again **from that alert alone**: a case of three rules at
severity 5 became one rule at severity 3, title included. The store now derives the title, the
severity and the rule count from every alert the case holds, inside the transaction that adds the
new one. The unit suite had not seen it because the fake store never marked an alert as claimed; it
does now.

An open case also follows its alerts: when `last_seen` moves, so does the end of the case, up to the
24-hour span ADR-023 gives it.

### Cases open by themselves

Until now sweeps ran on a schedule and correlation did not. The incident queue, which is the first
page an analyst sees, stayed empty until somebody typed `make correlate`. The worker now correlates
the interval it has just swept.

That makes concurrent runs ordinary, and the first test of it opened four cases for one host, three
of them empty. The database constraint does keep an alert in one case, but whether to *open* a case
is a question about what is already there, and four runs asking at once are all told that nothing
is. Runs therefore take turns under a PostgreSQL advisory lock that belongs to a transaction, so it
is released however the run ends, a killed worker included. An interval with too many alerts to
correlate is logged and does not make the sweep look like a failure.

## Consequences

- D-004 is at version 2, and existing alerts keep the version that raised them. The first day after
  an upgrade can hold alerts of both kinds.
- It recognises 5 of the 33 command-and-control servers in the held-out captures and none of the
  others. A bot that checks in a few times an hour, or at no fixed interval, is outside what a rule
  about rhythm can see. The
  [evaluation](../evaluation.md#d-004-version-2-on-recorded-malware-2026-12-26) lists every capture.
- `make correlate` still exists, for an interval that was swept by hand.
- Five labelled cases were added: the three new rhythms, and two look-alikes that must stay silent.
