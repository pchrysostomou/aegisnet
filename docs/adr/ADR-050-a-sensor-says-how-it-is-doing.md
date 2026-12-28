# ADR-050 — A sensor says how it is doing, and the queue says when it does not

- Status: accepted; amended by [ADR-051](ADR-051-a-flood-of-alerts-neither-buries-the-queue-nor-stops-it.md) (alerts that were
  left out, and alerts without a case)
- Date: 2026-12-28
- Amends [ADR-016](ADR-016-authentication-rbac-audit-and-rate-limits.md) (what a service token may do, and that it can be
  renewed)

## Context

A queue with nothing in it looks the same on a quiet day and on a day on which the sensor has died. And a sensor dies
without a sound: its token runs out after ninety days, somebody pulls a cable, a new switch has no mirror port, an update
gives the network card another name. Suricata may be running and hear nothing at all, or hear everything and have no
signatures.

The rules can stop as well. Without the worker nobody runs them, and an hour with more records than they read at once is
left out. That was written into a table which only a command in the terminal shows.

## Decision

1. **The sensor reports every ten minutes**: how many packets it heard and how many it lost since the last report, and how
   many signatures it knows. Suricata writes these numbers about itself into the same file as everything else, so
   `tools/send_events.py` takes them from there. Nothing new runs on the sensor.
2. **A report belongs to the token that sends it.** There is one row for each token, written over every time. No person can
   send one, an administrator included.
3. **AegisNet decides what a problem is**, and the page only words it: nothing heard for an hour, no packets, more than 5 % of
   at least 1,000 packets lost, no signatures, none of the records of the last hour that could be used, a token that has ended
   or that ends within two weeks. What a sensor heard in its first five minutes is not judged: it has only just begun to
   listen. (A sensor whose clock is two days ahead is heard every minute, and nothing it says can be used: AegisNet takes no
   record from the future.)
4. **It is said above the queue, to everybody who may read the queue.** One line while all is well. One sentence for each
   problem, with what it means for the reader and what to do about it.
5. **The rules are in the same place**: when they last did their work, and the newest hours of the last day that one of them
   could not examine and that no later run has made good.
6. **A token is renewed by its name**, `make renew-service-token NAME=sensor-1`. It keeps its row and gets a new secret, and the
   old one ends at that moment. Until now the guide asked for a second token under a second name.

## Consequences

- Only `tools/send_events.py` reports. A sensor whose files are uploaded by hand is not on the page, and is not missed there.
- A report that AegisNet does not take is not sent again, and never holds up the records. The next one covers its time too.
- A report says what the holder of the token wants it to say. This finds a cable that was pulled out. It does not find
  somebody who has taken the sensor over and lets it say that all is well (THREAT_MODEL T-1.11).
- Nobody is told outside the page. Whoever does not open it does not learn that the sensor is silent.

## What was not done

- **Mail or a message to a phone.** It needs an account somewhere else and its password here, in a system from which
  nothing leaves on its own ([ADR-029](ADR-029-nothing-leaves-that-was-not-named.md)).
- **A history of the reports.** How a sensor did last month is in its own log.
- **A program of its own on the sensor.** There would be one more thing that can die in silence.
