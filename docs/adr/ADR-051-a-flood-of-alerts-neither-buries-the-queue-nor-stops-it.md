# ADR-051 — A flood of alerts neither buries the queue nor stops it

- Status: accepted
- Date: 2026-12-28
- Amends [ADR-018](ADR-018-detection-sweep-alert-storage-and-failure-isolation.md) (how many alerts one window of a rule
  raises), [ADR-023](ADR-023-correlation-and-incidents.md) (what one run of the correlation takes, and from which days) and
  [ADR-050](ADR-050-a-sensor-says-how-it-is-doing.md) (what is said above the queue)

## Context

One packet that a signature knows is enough for an alert of D-006, and the sender of a packet is whatever the packet says.
An independent review sent 6,000 packets with 6,000 senders. The sweep stored 6,000 alerts. The correlation refused more
than 5,000 at once, and refused them again after every sweep that followed. For the rest of the day no machine had a case,
an infected one included, and only a line in the log said so.

The same day a second way to the same end was found, and it needs no attacker. The sweep stores its alerts and then the
correlation opens the cases. When the power fails between the two, the alerts are there and have no case. D-006 has one alert
a day for each machine, and it begins in an hour that no later sweep looks at. So it grew until midnight and nobody was told.

## Decision

1. **One window of one rule raises 200 alerts at most**, each time that it is examined. Machines of the inventory come first,
   then the most severe alerts, then those with the most events. An alert about a service that somebody expects
   ([ADR-048](ADR-048-whoever-closes-a-case-can-say-that-a-service-is-expected.md)) takes nobody's place. One that an
   earlier run has raised is not left out. It goes on growing, whoever looks worse by now. Up to a thousand of these grow in
   one run, because each is written on its own and the next run is near. Their order changes from run to run, so that each
   has its turn. One whose case is closed never changes again, and a thousand of those would block any fixed order.
2. **What was left out is said.** The number is on the row of the run. The queue names the rule and the newest hours in which
   that happened, for a day or until a later run leaves out none.
3. **The correlation takes what fits.** One run files 5,000 alerts, the newest first, and the next run goes on with the rest. A
   case that cannot be stored is passed over. The run still fails in the end, but only when all the others have their case.
4. **Every run looks back a week** for alerts without a case, and not only over the hours of its own sweep. One that has a case is
   not read again, so this costs next to nothing.
5. **The queue says when an alert has waited for a case for more than an hour**, whatever the reason may be.

## Consequences

- 200 forged senders are still 200 cases, and more when the flood goes on: an hour that a live sensor is filling is examined
  about once a minute, and each time others can be the clearest. Somebody has to close them.
- Whoever sends the flood can hide in it. If 200 others look worse, a machine that is not in the inventory is left out. The
  page says that something was left out, and the records themselves are all there.
- With 8,000 forged senders that each send something once more, a run takes about seven seconds. The eighth of them has
  brought every alert up to date.
- An ordinary network does not come near the limit. A house with about twenty devices has 11 to 21 alerts a day, of all
  rules together. On the [recordings](../evaluation.md#the-rules-with-the-guides-sensor-and-its-signatures-2026-12-28) the
  most that one rule raised for one window is 46, about ten infected computers side by side.
- An alert that was left out is not stored anywhere. The records behind it are, and so is the number of those left out.

## What was not done

- **Telling forged senders from real ones.** The sensor sees a packet, and not who sent it.
- **One case for the whole flood.** It would be a case about nobody, and the machine that is in trouble would be a line in it.
- **A setting for the number.** Whoever needs another one has a different question: which signature is it, and why does it match
  so much?
