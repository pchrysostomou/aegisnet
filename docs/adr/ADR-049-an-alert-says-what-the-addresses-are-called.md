# ADR-049 — An alert says what the addresses are called, and what it measured

- Status: accepted
- Date: 2026-12-28
- Amends [ADR-024](ADR-024-incident-api-workflow-enforcement-and-analyst-text.md) (what a case and an alert say)

## Context

"10.10.0.42 calls 52.193.63.241 every minute." Whoever reads that has to find out what the address is before they can
say whether it is the smart plug or something that should not be there. They look the address up somewhere else, and
usually learn only which cloud provider it belongs to.

The device has mostly said it already. It asked a name server for a name and got that address, or it gave the name
while it was connecting. Those records are in the database. They were shown nowhere.

The alert page had a second gap. Two of the rules had a table of their numbers. The other four showed JSON or nothing,
so the reader of a port scan could not see how many ports, or how many the rule asks for.

## Decision

1. **The names are looked up when somebody opens the alert**, from the name in the inventory, the TLS handshake, the
   HTTP request and the answers of the name server. They have to come from the same device, and from one day before the
   alert at the earliest. Three names an address, thirty addresses an alert.
2. **Only the exact address counts.** A neighbour in the same network belongs to another customer of the same provider.
3. **They are kept apart from the evidence.** The evidence is what the rule measured and what a model may be asked about
   ([ADR-029](ADR-029-nothing-leaves-that-was-not-named.md)). A name is text that the owner of a server or the author of
   malware chose, so it is never sent anywhere, and the page says that it does not prove who answered.
4. **The first contact is shown beside it:** when this device first called this network and port, and since when the
   device is on record at all. The second date is needed to read the first. Once old events are deleted, it is the date
   from which on the device's records are whole. The few older ones that alerts have kept would make every service look
   newer than the device.
5. **A case is called what happened and who did it**, `Port scan and beaconing from ws-42.lab.example.test
   (10.10.0.42)`. The name of the machine comes from the inventory, when the inventory knows it.
6. **Every rule says what it found in one sentence**, and every number behind it stands next to the number that the rule
   asks for. A test compares the names that the page reads with the ones that each rule writes, in both directions.
7. **Known malware is called by its name.** The evidence of D-006 holds the numbers of the signatures
   ([ADR-046](ADR-046-a-signature-that-knows-malware-opens-a-case.md)), and a number tells nobody anything. What each of
   them recognises, in the words of its publisher, is looked up with the names of the addresses and stands in the
   sentence of the alert, on the case and in the report. It is somebody else's text as well, and is not sent anywhere.
8. **An alert opens without its names rather than not at all.** Each of the three lookups is given up after two seconds.
   A device that floods its network fills the tables that they read, and that is when somebody opens its alert.

## Consequences

- In the four held-out days of the recorded house, 44 of the 51 alerts of D-004 get a name. The other seven went to four
  addresses that no device asked for by name.
- On a database with two of these days, 302,212 events, the lookups for the addresses take 53 ms for the typical alert
  and 0.41 s for the slowest one. The one for the signatures reads only the samples of the alert, fifty at most.
- Names go when the events go: after 90 days, once retention is turned on. The alert, its numbers and the case stay,
  and so do the names of signatures, which are read from the samples that an alert keeps. A report that is exported
  after that names no address, and so differs from one that was exported before.
- A server that uses a new address every hour has a new name entry every hour. The names are those that lead to *this*
  address, not all that a service has.
- Browsers and devices begin to hide the name they connect to (Encrypted Client Hello) and the names they look up (DNS
  over HTTPS). There will be fewer names, and never a wrong one because of that.

## What was not done

- **Ask the network who owns an address** (reverse DNS, whois, a reputation service). The machine would have to be
  allowed out, and whoever runs the name server of a bad address would learn that somebody is looking.
- **Keep the names with the alert.** It would then hold text that an attacker chose, forever, in the one part of the
  database that may be sent to a model.
