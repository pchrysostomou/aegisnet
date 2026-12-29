# ADR-047 — The sample brief stands on sample data only

- Status: accepted
- Date: 2026-12-28
- Amends [ADR-031](ADR-031-a-brief-is-append-only-and-a-failure-is-a-brief.md) (what an ask gets while
  the feature is off)

## Context

ADR-031 wanted a reviewer without an API key to see what a brief looks like. So while the feature is off, an
ask gets the brief that is committed to this repository. It says that `asset-A` contacted `ext-1` fourteen
times in fourteen minutes, which is true of the demonstration's own case.

It got the same words on every other case. Somebody who runs AegisNet at home and presses the button on a
case of their own reads fourteen connections that nobody made, below a badge that calls them a sample. A brief
can be neither edited nor deleted, so the sample stays there, in the timeline and in the exported report as
well. The badge is honest, and the page is still wrong about somebody's network.

## Decision

1. **The sample is stored only on a case whose evidence came with a registered dataset**, all of it. The store
   answers that from the import that each sampled event belongs to. A case without a single event on record
   is not called a demonstration.
2. **Any other ask is refused while nobody can be asked**: `409`, with the two settings that would change it,
   and nothing is stored. "Nobody was asked" is no failure of an answer, so it is no failed brief either.
   Every way in which a real call goes wrong is stored as before.
3. **The case says beforehand what an ask would bring.** `brief_offer` in the case is `perplexity`,
   `offline_fixture` or null, and the page shows a request, the sample under its own name, or the sentence that
   briefs are switched off.

## Consequences

- The demonstration shows what it showed before. `make demo-scenario` imports a registered dataset.
- A sample that an earlier version stored on a real case stays there, marked as a sample, because no brief is
  ever deleted.
- A public recording that is imported as a registered dataset counts as sample data as well. It is a real network,
  and nobody's own.

## Added on 29 December 2026

The demonstration has three cases, and the sample tells of one. On the other two it still said what had not happened there.
And on its own case it was not right either: it said eighty times the usual volume and a jitter of 1.6 % below alerts that
said 69 times and 2.2 %. Nothing noticed, because the sample was the one brief that was admitted without the evidence it was
about.

Now it is admitted like any other answer, with the packet of the case it is stored on. On its own case every figure holds, and a
test compares it with what the rules find in the scenario. On another case the figures come out marked `[UNVERIFIED]`, which is
what an answer about the wrong case would look like.
