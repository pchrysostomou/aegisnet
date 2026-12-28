# ADR-044 — An alert grows with what it describes

- Status: accepted
- Date: 2026-12-27
- Amends [ADR-018](ADR-018-detection-sweep-alert-storage-and-failure-isolation.md) (point 3: what a
  re-sweep may change), [ADR-020](ADR-020-schedule-post-ingest-sweep-and-evaluation-harness.md) (where a
  scheduled sweep begins), [ADR-023](ADR-023-correlation-and-incidents.md) (when a case is described
  again) and [ADR-039](ADR-039-real-command-and-control-does-not-keep-perfect-time.md) (what stays of
  a stored alert)

## Context

Almost everything that had ever been swept was a finished file. A sensor that hands over its log once a
minute is different. The worker sweeps the hours that a batch touches as soon as the batch is stored, so
a rule meets a scan at its first twenty ports and a beacon at its tenth call. The alert is written then.
Every later sweep of the same window finds the same `dedup_key`, and since ADR-018 the first version
stayed as it was.

The [rehearsal of a live network](../evaluation.md#a-rehearsal-of-a-live-network-2026-12-27) showed what
that comes to. An infected device called its server every ten seconds for hours, and its alert went on
saying "14 connections" at severity 4. The same traffic imported as a file says some three hundred an
hour, at severity 5. A scan of a whole network would have been told as a scan of fifteen machines.

## Decision

1. **A stored alert takes over what a later sweep measured** when that covers more events and is no
   milder: the evidence, the count, the confidence, the severity with its rationale, and the version of
   the rule. They move together, because a severity that its own evidence does not reproduce cannot be
   explained to anybody. Otherwise only `last_seen` moves, as before.
2. **What an alert is does not change:** its id, its key, when it was first seen and raised, its asset and
   its samples. One thing is added: the first match of each signature that it has no sample of
   ([ADR-046](ADR-046-a-signature-that-knows-malware-opens-a-case.md)). The evidence has the numbers of the signatures, and only
   a sample says what a number means.
3. **The conditions are in the `UPDATE` itself.** Of several sweeps at the same moment the largest finding
   stays, in whatever order they finish.
4. **An open case becomes as severe as its alerts have become.** No new alert would explain why it moved up
   the queue, so its timeline gets a line that does.
5. **What an analyst has judged stays as it was judged.** Neither the alerts of a closed case nor the case
   change. When a sweep is writing to one of its alerts at the moment in which somebody closes the case, the closure
   waits for it, and the case is first made as severe as its alerts have become. A sweep that comes second waits
   for the closure, and then leaves the alert alone. A signature that had not matched by then was not judged, and
   raises a new alert ([ADR-046](ADR-046-a-signature-that-knows-malware-opens-a-case.md)).
6. **Whoever writes to several alerts takes them in the order of their keys.** Two that each held an alert that
   the other one was waiting for would never finish, and PostgreSQL would cancel one of them. If that was the
   correlation of an old recording, its alerts would never get a case, because nobody looks at those hours again.
   A sweep lets go of them after every hundred, so that nobody who closes a case has to wait for long.

### An hour that is not over yet

D-004 and D-005 judge hours of the clock, and a live system asks them every minute about one that is still
going on. That makes an alert quick, and it has a price: a rhythm that holds for a quarter of an hour and
breaks afterwards is an alert, and an alert that was raised stays. On
[eight recorded days of a house](../evaluation.md#as-a-running-system-would-have-judged-them) the rules raise 90
alerts when every hour is judged once, after it is over, and 125 when it is judged while it goes on.

Another seven had no such excuse. The scheduled sweep covered the last sixty minutes. At twenty past ten those
begin at twenty past nine, and the rules were shown the hour from nine without its first twenty minutes, as if
that were all of it. **A scheduled sweep begins at a full hour now.**

## Consequences

- An analyst can look at an alert twice and read two numbers. Both were true, and the evidence names the
  window that it counted.
- A D-004 alert stands for a day. It shows the hour that held the most connections, and no longer the
  one that raised it.
- The samples are the ones from the moment the alert was raised, and one for each signature that matched later.
  The application's role cannot delete a link, and twenty more with every sweep would pass the limit of fifty
  within minutes.
- A brief and an exported report describe the case as it was when they were made.
- Nothing changes for a file that is imported whole, because its first sweep sees all of it. No
  migration is needed.

## Alternatives

- **Wait until the window is over.** It would spare a house about four alerts a day. A scan would be told up to
  ten minutes late and a beacon up to an hour, and hearing sooner is what a live sensor is for.
- **Raise another alert each time it has grown.** One scan would fill its case with alerts that differ in
  a number.
- **Keep the first numbers beside the current ones.** Two sets of evidence would need explaining, and
  nobody has a use for the smaller one. `created_at` says when the alert was raised.
