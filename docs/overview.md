# AegisNet in two minutes

The short version, for somebody deciding whether the [README](../README.md) is worth their time.

## What it is

A defensive network threat-detection lab that runs on one machine with `docker compose`. It reads the logs
of a Suricata sensor, with Zeek's as further evidence. Six deterministic rules look for port scans, bursts
of failed logins, odd DNS, a machine that calls the same place at steady intervals, one that sends out far
more than is normal for it, and malware that the sensor's signatures know. Alerts about one address that come
close together become one case, and an analyst works it on a dashboard. A case exports as a Markdown document,
the same bytes for as long as the case and the records behind it stay the same.

It does not scan, probe, block or respond to anything, and it never will. Every published port
binds to loopback.

<p align="center">
  <a href="screenshots/incident-queue.png"><img src="screenshots/incident-queue.png" width="760" alt="The incident queue with three cases. One is critical, because four rules agree about one machine. The other two are port scans."></a>
</p>

<p align="center"><sub>The queue. <a href="screenshots/incident-case.png">The critical case, opened</a>, shows its alerts, its
timeline, the brief and the notes.</sub></p>

## What is worth looking at

- **Every conclusion is explainable.** A detector is a pure, versioned function; an alert
  stores the evidence it was derived from and the arithmetic behind its severity. There is no
  model in the detection path.
- **The security model is tested rather than described.** `THREAT_MODEL.md` maps each of its
  forty-two threats to the tests that hold the mitigation up, and a checker in the suite fails
  when a test is renamed, a row is deleted or a status claims more than its evidence.
- **Least privilege is in the grants.** The runtime database role cannot run DDL, cannot edit
  the audit log or a stored brief, and cannot delete what the retention policy deletes — that
  is a third role which can delete and cannot write.
- **The AI part is a witness, not an authority.** The optional investigation brief receives
  derived numbers and opaque tokens, never addresses or log text; what comes back can recommend
  only from a fixed list of things a person does, and has no field through which it could
  change a severity or a status. It is off by default, and **nobody has asked the real model for a
  brief from this repository**: the one in [the screenshot](screenshots/incident-case.png) is a
  committed offline sample.
- **More than forty ADRs**, each written when the decision was made, several of them recording a
  decision that was later found to be wrong and what replaced it.

## What it does not claim

Accuracy on a real network. On recordings that no rule had been designed with, the rules name 34 of 54
infected computers and 3 of 18 clean ones, and a house full of ordinary devices costs 11 to 15 alerts a
day about regular connections until somebody says which services are expected. The rules for failed logins
and for unusual volume have never met a real attacker. [Results and denominators](evaluation.md)

## Try it

```bash
git clone https://github.com/pchrysostomou/aegisnet.git && cd aegisnet
make bootstrap && make up && make migrate
make demo-scenario
make create-user EMAIL=admin@example.test ROLE=admin
```

The demonstration opens three cases: one that four rules escalated, a bystander, and the first host again later.
The last command asks for a password, without echo.

Then sign in at <http://127.0.0.1:3000>. [`demo-script.md`](demo-script.md) walks through it in three
minutes, and [`live-sensor.md`](live-sensor.md) connects a network of your own. [`STATUS.md`](STATUS.md) says
what was verified and what was not, [`evaluation.md`](evaluation.md) holds the measurements, and the
[evidence log](history/status-log.md#evidence) the rest up to 2026-12-25.
