# The investigation brief

AegisNet can ask Perplexity to write a narrative about one correlated incident. It is the only
feature that sends anything outside the deployment, and it is **off unless you turn it on**.

Four decisions are behind it:
[ADR-029](adr/ADR-029-nothing-leaves-that-was-not-named.md) — what may leave,
[ADR-030](adr/ADR-030-the-model-is-a-witness-not-an-authority.md) — what may come back,
[ADR-041](adr/ADR-041-an-answer-is-read-before-anybody-reads-it.md) — how an answer is read before an
analyst sees it, and
[ADR-052](adr/ADR-052-a-source-is-a-page-that-the-search-returned.md) — which API is asked, and what
counts as a source.

## What is sent

One JSON evidence packet, built field by field by `domain/redaction`. It is an allow-list: a field is in
it because somebody named it, and anything unclassified is dropped. The packet lists what it dropped while
it is built, for the tests; nothing stores or shows that list. In practice what goes out is arithmetic.

```json
{"case_number":"AEG-2026-0001","severity":5,"status":"new","distinct_rule_count":4,
 "subject":"asset-A","subject_class":"private",
 "alerts":[{"rule_id":"D-001","severity":4,"confidence":1.0,"event_count":40,
            "entity":"asset-A","evidence":{"distinct_dest_ports":40,"flows":40,
            "unanswered_flows":40,"threshold_ports":20,"sample_dest_hosts":["int-1"]}}],
 "timeline":["D-001 fired on src_ip asset-A"],"packet_truncated":false}
```

What is **never** sent: raw log lines, packet payloads, real IP addresses or hostnames, asset
names, analyst notes, usernames, or any evidence key nobody has classified. Addresses and names
become stable per-case tokens — `asset-A`, `int-1`, `ext-1`, `domain-1` — carrying which side of
the perimeter they are on and no topology. The mapping stays local. The few other strings are
times, and words from closed lists: the protocols Suricata can name and the words of the rules
themselves. An attacker who plants `ignore previous instructions` in a DNS name, a protocol field or
anywhere else in the traffic achieves nothing there, because the text never reaches the model.

Beside the packet, the request holds the instructions for the model, the shape that an answer must have,
and one tool: a web search. Those are the same for every case.

**The packet is not the only thing the model reads.** It searches the web to answer. So the search is
limited to the sites in `BRIEF_SOURCE_DOMAINS`, and what the model writes is treated as text that
somebody else may have had a hand in.

## What is accepted back

A brief must arrive in the `InvestigationBrief` schema, and is admitted by `admit()` in two steps.

| Step | What happens | Recorded as |
|---|---|---|
| Shape | turned away: unknown fields, over-long text, a non-https citation, a citation id pointing at nothing, an action outside the vocabulary | `schema_rejected` |
| Policy | turned away: a passage that **asks** for something no brief may ask for, such as blocking, scanning, switching a protection off, sending data out or closing the case unseen; a machine, rule or case number that was not in the packet; a summary of which nothing is left; more than three sentences of the kind below, not counting advice that is only beside the point | `safety_rejected` |
| Policy | left out, sentence by sentence: an address, link, command or secret, a word to whoever reads it, what other teams would do, a sentence beside an action that is no advice, any language but English | a note in the limitations with the number of sentences |
| Policy | marked, sentence by sentence: what **nobody told the model** (who owns an address, that somebody approved it, that the case is settled), a judgement that names no measurement, a number that is not in the packet and does not follow from it, a CVE, a technique or a group named in the summary or the limitations | `[UNVERIFIED]` inside the sentence |
| Sources | a citation is dropped when its site is not in `BRIEF_SOURCE_DOMAINS`, or when the search did not return its page; the address and the title of one that stays are those that the search gave; an external claim that is left without a source is marked `UNVERIFIED` | in the log, as `brief_amended` |

Recommendations are an **enum**, not prose: `investigate_host`, `review_with_asset_owner`,
`check_baseline`, `collect_more_evidence`, `correlate_with_other_cases`, `monitor`,
`document_and_close`, `escalate`, `no_action_needed`. All of them are things a person does.

**A source is a page that the search returned.** A model writes a link as it writes anything else, and
one that looks right may lead nowhere. The API lists what its search found in a part of the answer that the
model does not write, and only a page on that list counts. Its address and its title are taken from there
too, so nothing in a link is the model's own words. A title that breaks a rule gives way to the name of the
site. Whether the page says what the claim says is for the reader to check: AegisNet opens no link.

A source stands beside its claim. A marker such as `[1]` or `[web:1]`, which a model that searches may put
behind a sentence, is taken out of the text.

**What has nothing behind it is kept and marked `UNVERIFIED`**, not deleted — a reader deciding
what to trust is better served by seeing it than by a silent removal. That is an external claim
without a listed source, a CVE or a group named without one, and any sentence that states what
nobody told the model.

**What the model calls `observed` and only makes of the packet is shown as its reading.** The same
test divides the summary. It asks whether every word is one that a packet needs, so the model's own
label decides nothing.

The filter works on words. It is a second line and no proof: in the measurement it turned away every
brief that asked for something outright and none that was written around it. The numbers are in
[`docs/evaluation.md`](evaluation.md) §11, with what it costs an honest brief.

**A brief can never change the case.** There is no field in the schema for a severity, a
status or a verdict, and a test asserts the exact field set.

## Turning it on

Both lines belong in `.env`. Either alone does nothing.

```ini
BRIEF_ENABLED=true
PERPLEXITY_API_KEY=pplx-...
```

| Setting | Default | What it bounds |
|---|---|---|
| `BRIEF_ENABLED` | `false` | the whole feature |
| `PERPLEXITY_API_KEY` | unset | a `SecretStr`; never logged, never returned by any endpoint |
| `PERPLEXITY_BASE_URL` | `https://api.perplexity.ai` | an allow-list of one host, https only |
| `PERPLEXITY_MODEL` | `perplexity/sonar` | one of the [models of the Agent API](https://docs.perplexity.ai/docs/agent-api/models) that can search and can answer in a fixed format. A name without a maker is taken for one of Perplexity's, so `sonar` from an older `.env` still works |
| `PERPLEXITY_TIMEOUT_SECONDS` | `45` | one attempt as a whole. The first one of a new installation can take up to 30 seconds longer than the others, by Perplexity's own account. An `.env` from before version 2.2.0 says 30, which can be too short |
| `PERPLEXITY_MAX_RETRIES` | `2` | tried again after a 429, 500, 502, 503 or 504 and after a connection that failed or timed out, with jittered backoff. If the API names a pause it is kept, and if that is longer than five seconds the brief fails at once |
| `PERPLEXITY_MAX_TOKENS` | `2000` | what the model may write for one brief, the words it searches for included, and with it the cost. An answer that reaches the limit is a failed brief, `answer_incomplete` |
| `PERPLEXITY_MAX_RESPONSE_BYTES` | `262144` | how much of an answer is read at all: past it the connection is closed and the brief fails |
| `BRIEF_DAILY_BUDGET` | `50` | briefs asked of Perplexity per UTC day across the whole deployment, a retry not counted again; the counter lives in Redis, so the API and the CLI spend from one number |
| `BRIEF_USER_DAILY_LIMIT` | `20` | asks per UTC day by one analyst. The budget above is one number for the deployment and therefore not a limit on anybody in particular; this is (T-3.4) |
| `BRIEF_SOURCE_DOMAINS` | nine sites: MITRE ATT&CK, NIST CSRC, CISA, NCSC, ENISA, the RFC editor, IANA, the Suricata and Zeek manuals | where the model may search and what a brief may link to, each with everything below it; between 1 and 20 bare names, or the program does not start |
| `BRIEF_INCIDENT_DAILY_LIMIT` | `10` | asks per UTC day about one case. Spent *before* the per-analyst one, so a loop on a single case cannot cost that analyst every other case they are working. Both hold for the API; `make brief` is bounded by the budget alone |

There is no setting that disables certificate verification, and there will not be.

## Asking for one

From the command line, with a case number that `make incidents` lists:

```bash
make brief REF=…
```

Over HTTP:

```
POST /api/v1/incidents/{id}/briefs      # analyst; 201 with the brief, or with the failure
GET  /api/v1/incidents/{id}/briefs      # viewer; every version, newest first
GET  /api/v1/incidents/{id}/briefs/{n}  # viewer; one version
```

The routes are in [`docs/api-milestone-5.md`](api-milestone-5.md). Briefs are stored append-only
and versioned: asking again writes v2 rather than replacing v1 (ADR-031).

**With the feature off** — the state of a fresh checkout — the same call answers `409` and stores
nothing. On a case of the demonstration, or of any other registered dataset, it answers `201` with the
committed sample in [`samples/briefs/`](../samples/briefs), stored under `source: offline_fixture`. Nothing
leaves the machine, and nothing in the answer pretends a model wrote it. The sample tells of the
demonstration's attack in four steps, the first of its three cases. It is read like a real answer, so on
another case its figures come out marked. It never stands on a case of your own network (ADR-047), and never in the place of a
*real* failure: `http_503` is recorded as `http_503`.

## When it fails

Every one of these is stored as a brief with `status: failed` and answered `201`, and leaves the
incident completely usable:

`budget_exhausted` · `budget_unavailable` when the counter in Redis cannot be reached · `http_401` and
friends · a transport error (recorded by *type*, because an httpx exception carries the request and the
request carries the key) · `malformed_json` · `answer_incomplete` when the answer ended before it was whole ·
`answer_failed` when the API did not finish it for another reason · `no_content` · `malformed_brief` when the
model answers in prose · `response_too_large` · `schema_rejected` · `safety_rejected`.

`http_401` means that the key is wrong or that its account has no credit left, and `http_400` most likely
that the model in `PERPLEXITY_MODEL` does not exist or cannot answer in a fixed format.

With the feature off or without a key there is no call that could fail, and no failed brief.

## Cost and caching

A brief is one run of the model: one round of searches, each bringing back 6,000 tokens of text at most, and
one answer. [Perplexity's price list](https://docs.perplexity.ai/docs/getting-started/pricing) says what that
costs.

The packet is content-addressed. While the API keeps running, an unchanged case is answered from its memory
and costs nothing. A restart empties that memory, and every `make brief` starts with an empty one.
`temperature` is `0.0`, which keeps two answers to one packet close to each other and does not promise that
they are the same. Opening a case again asks nobody: the page shows the stored brief.

## Where a brief is read

On the case page in the dashboard, in a panel that shows the summary, the claims, the
recommendations, the sources and the limitations — with whatever has nothing behind it tagged
`UNVERIFIED` and the offline sample labelled as not-a-model. The summary comes in two parts, **the
evidence, retold** and **how it reads the case**, and a claim is labelled `observed`, `reading` or
`external`, so that interpretation is told from measurement. Beside the two actions that would end
the work, a line says that a brief closes nothing. A viewer reads it; only an analyst is offered the
control that asks for one. Model prose goes through the same `SafeMarkdown` renderer an analyst's
note does (ADR-027), and the sources are the one place this app renders a link: `https` only,
`rel="noopener noreferrer nofollow"`, opened in a new tab (ADR-032).

It is also in the exported case document, `GET /api/v1/incidents/{id}/report.md`, divided and marked
the same way.

## What has not been tried

**Nobody has asked Perplexity for a brief from this repository**, because there is no key. Every test
runs against committed answers, and a checkout without a key shows the sample. Turning it on takes
`BRIEF_ENABLED=true` and a key, and nothing else in the project changes when you do.

What could be checked without a key was checked on 2026-12-29. The request agrees with the
[description that Perplexity publishes](https://docs.perplexity.ai/api-reference/agent-post) of its Agent
API, down to the last field, and so do the committed answers. The client reads the fourteen example answers
on Perplexity's own pages. And the address is there: without a key it answers `401`.

How well a real model keeps to the instructions, how often it searches, and what it finds on nine sites are
not known. Whatever comes back, it is read by the same rules, and a brief that fails leaves the case as
usable as before.
