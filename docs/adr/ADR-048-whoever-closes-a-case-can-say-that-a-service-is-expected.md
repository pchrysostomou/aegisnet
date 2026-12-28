# ADR-048 — Whoever closes a case can say that a service is expected

- Status: accepted
- Date: 2026-12-28
- Amends [ADR-039](ADR-039-real-command-and-control-does-not-keep-perfect-time.md) (how an expected service is
  settled) and [ADR-024](ADR-024-incident-api-workflow-enforcement-and-analyst-text.md) (what a closure does)

## Context

D-004 finds a rhythm, and a rhythm does not say who is at the other end. In a house with about twenty devices it
raises eleven to nineteen alerts a day, all of them about televisions, cameras and plugs that call their makers.
Most of them come back every day.

The only answer to that was `BEACON_ALLOWED_DESTINATIONS`: a line in a file on the machine that runs AegisNet, for
every device at once, in force after a restart. Whoever closes a case does so in a browser and may have no access to
that machine, and the file does not say who added a network or why. So the same case is closed every morning, until
nobody opens it any more. An alert that nobody reads finds nothing.

## Decision

1. **A service is one device, the network it calls and the port.** That is what D-004 raises one alert a day for: the
   `/24` around an IPv4 server, the `/48` around an IPv6 one.
2. **It is said where it is known, with the closure of the case.** "Closed (benign)" offers a box that writes out what
   will be hidden and is never ticked for anybody. The other two closures do not offer it: "false positive" is about
   the rule, and "true positive" is about an attack. The closure and the service are one transaction.
   **Whoever closes a case judges what the page showed.** When an alert has joined the case since then, another
   signature has matched or an alert has become more severe, nothing is closed and nothing becomes known. The page shows
   what is new beside the words that were typed, and the box is empty again.
3. **The rule goes on, and its alert is kept.** It is stored as `suppressed`, together with the service that it is quiet
   for, and opens no case. The database takes no suppressed alert without that reason. The list of known services
   says when each one was last at work and leads to that alert.
4. **Nothing else becomes quiet.** The other five rules judge the same device and the same server as before. Another
   port, another network or another device is another service, and opens a case.
5. **It can be taken back**, in the list or by opening the case again. The next sweep that sees the service raises an
   alert, on the same day. What happened before that moment is not raised afterwards.
6. **Everybody can read the list; analysts change it, and every change is audited** with the device, the network and
   the port written out.

`BEACON_ALLOWED_DESTINATIONS` stays, for a network that no device needs to be judged for.

## Consequences

- In the four held-out days of the recorded house D-004 raises 51 alerts as a running system judges them. Whoever
  looks at each service once and has it known by the evening sees 21: eleven on the first day, then four, two and four.
- **Malware on that device that calls a server in the same network on the same port is not reported by D-004.** Large
  providers put many customers into one network. D-006 and the volume rule still look, and the alert is on record.
- **A device is its address here.** If the router gives that address to another device, the quiet goes with it, so
  devices need fixed addresses. The guide says how.
- A maker who moves to another network opens a case again. That is the price of the second point under 4.
- A known service does not expire. A date would bring every one of them back at once, on a day on which nobody
  expects it, and the list shows which ones have not been seen for a long time.

## What was not done

- **Leave the alert out altogether.** Then nobody could say afterwards how often the service was at work, or notice
  that it has been quiet for weeks.
- **Quieten a rule for a device.** That would also hide the first contact with a server that nobody knows.
- **Learn what is normal by itself.** A machine that was infected before AegisNet came would be learned with it.
