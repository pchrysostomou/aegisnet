# Screenshots

Generated, not taken: on a running stack, `make demo-scenario` and `make brief REF=AEG-2026-0001`, then
`cd frontend && pnpm e2e:shots` with an analyst's credentials in the environment
([how](../../frontend/README.md#commands)). The data is the committed multi-stage scenario (ADR-025), so
what they show is something a reviewer can reproduce rather than a moment from somebody's laptop.

| File | What it shows |
|---|---|
| `incident-queue.png` | The queue: the three cases correlation opened from the scenario, with severity as a number and a word, and the filters |
| [Phone queue](incident-queue-mobile.png) | The same cases reflowed at 390 CSS pixels |
| [Sign in](login.png) | Public entry to the dashboard |
| `incident-case.png` | `AEG-2026-0001` as somebody begins to work on it — four alerts from four rules, the timeline and a note with the name of whoever is behind them, the status control offering the workflow's legal moves, the investigation brief with its claims and sources, and the Markdown download |
| `assets.png` | The asset inventory the detectors attribute traffic to |

Everything in them is synthetic: RFC 1918 and RFC 5737 addresses, `.test` hostnames, and
accounts created for the run. The brief in `incident-case.png` is the committed offline sample
(`samples/briefs/`), labelled as such on the page — no model wrote it and no call was made.
