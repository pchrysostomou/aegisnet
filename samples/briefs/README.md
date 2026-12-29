# The offline brief

`offline-brief.json` is a committed, hand-written `InvestigationBrief` about the attack in four steps of
the scenario in [`samples/scenarios/`](../scenarios). It exists so a reviewer with no Perplexity key
still sees what the feature does, end to end, without anything leaving the deployment.

It is stored only while briefs are off, and only on a case whose evidence came with a registered
dataset ([ADR-047](../../docs/adr/ADR-047-the-sample-brief-stands-on-sample-data-only.md)). A brief made
from it has `source = offline_fixture`, never `perplexity`. Nothing may present it as something a model said.

It passes the same admission as an answer of the model: the shape, the https citations, the safety filter and the
evidence of the case it is stored on. Its figures are those of `AEG-2026-0001`, the attack itself, and a test
compares them with what the rules find in the scenario. On the demonstration's other two cases they are marked
`[UNVERIFIED]`, because those cases do not bear them out.
