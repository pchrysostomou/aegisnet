# AegisNet — Planning Package Index (M0)

Defensive network threat detection lab. **This was the planning package, written before any code
existed.** All six milestones have since shipped: read [README.md](README.md) for what the project does
today and [docs/STATUS.md](docs/STATUS.md) for what was verified. The documents below are listed in the
order to read them in. Numbers 1, 7 and 10 are the original plan and have not been kept up to date; the
others describe the project as it is.
Last updated: 2026-12-26

## Read in this order

| # | Document | What it answers |
|---|---|---|
| 1 | [docs/PRD.md](docs/PRD.md) | What was to be built, for whom, what is explicitly out of scope, and the v1.0 Definition of Done |
| 2 | [ARCHITECTURE.md](ARCHITECTURE.md) | Components, layers, how each piece of work flows through them, the first seven decisions, and what happens when a part fails |
| 3 | [THREAT_MODEL.md](THREAT_MODEL.md) | Assets, six trust boundaries, STRIDE threats with verification tests, thirteen accepted residual risks, and the §6 coverage matrix the suite parses |
| 4 | [docs/repo-structure.md](docs/repo-structure.md) | What is in every directory, and the conventions that keep detectors pure and testable |
| 5 | [docs/data-model.md](docs/data-model.md) | PostgreSQL schema, ER diagram, indexes, retention |
| 6 | [docs/api-milestone-1.md](docs/api-milestone-1.md) | The conventions of the API, sign-in, accounts, ingest, assets, events and audit, with limits and errors |
| 7 | [docs/delivery-plan.md](docs/delivery-plan.md) | The original six milestones, each with deliverables, risks, acceptance criteria and commands |
| 8 | [docs/evaluation.md](docs/evaluation.md) | How the rules are measured without touching anybody's network, and every result |
| 9 | [docs/STATUS.md](docs/STATUS.md) | What was built, what was measured, and what was not |
| 10 | [docs/milestone-1-implementation-prompt.md](docs/milestone-1-implementation-prompt.md) | The instruction the first milestone was built from |

## Safety charter

AegisNet is **defensive only**. It does not scan, probe, enumerate, exploit, or attack anything. It performs no
automated blocking, containment, firewall changes, or account changes — ever. All demonstrations use isolated
Docker lab traffic the operator owns, or synthetic/public offline datasets. AI output is advisory narrative for
human review and can never change detection state.
