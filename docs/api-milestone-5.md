# Briefs API: investigation briefs and the Markdown export

Conventions, the error envelope, sign-in and rate limits are those of
[`api-milestone-1.md`](api-milestone-1.md). Permissions: `briefs.read` (viewer and above),
`briefs.generate` (analyst and above), and `incidents.read` for the export. What may leave the deployment is
[ADR-029](adr/ADR-029-nothing-leaves-that-was-not-named.md); what may come back is
[ADR-030](adr/ADR-030-the-model-is-a-witness-not-an-authority.md), and how it is read before it is
stored is [ADR-041](adr/ADR-041-an-answer-is-read-before-anybody-reads-it.md); how a brief is stored
and served is [ADR-031](adr/ADR-031-a-brief-is-append-only-and-a-failure-is-a-brief.md); the export is
[ADR-032](adr/ADR-032-the-report-changes-nothing-and-escapes-everything.md).

### Three things to know before reading the endpoints

**It is off by default.** `BRIEF_ENABLED` is false and there is no key in a fresh checkout. In
that state `POST` answers `409` and stores nothing. The one exception is a case whose evidence came
with a registered dataset, as the demonstration's does: there it answers `201` with the committed
sample in `samples/briefs/` and `"source": "offline_fixture"`. Nothing leaves the machine, and nothing
in the response pretends a model wrote it. The sample tells of the demonstration's attack in four steps and is
held to the case it is stored on, so on any other case its figures are marked `[UNVERIFIED]`
([ADR-047](adr/ADR-047-the-sample-brief-stands-on-sample-data-only.md)).

**A failure is stored, not raised.** Every way the call itself can go wrong — the daily budget is
spent, a 503, an answer that would not parse, an answer the safety filter refused — is a row with
`"status": "failed"` and a short `failure_reason`, answered `201`. Three things are refused before
anything is stored: an unknown case, which is `404`, an ask past a daily limit, which is `429`, and
an ask while nobody can be asked, which is the `409` above.

**A brief never changes the case.** It appends one `brief_generated` timeline entry and one
`brief.generated` audit row. It cannot move a severity, a status or an alert; there is no field
in the response through which it could try.

### Briefs

**`POST /api/v1/incidents/{id}/briefs`** — `briefs.generate` · no body. Builds the redacted
evidence packet, asks, and stores the outcome as the next version. `201` with the brief;
`404 not_found` if there is no such case; `409 conflict` while briefs are off, except on sample data.
Before anybody asks, `brief_offer` in [the case](api-milestone-3.md) says which it would be:
`perplexity`, `offline_fixture` or null. Rate limited as a default-class write, and by two daily
limits: `BRIEF_INCIDENT_DAILY_LIMIT` (10 for one case) and `BRIEF_USER_DAILY_LIMIT` (20 for one
analyst). Past either, or when Redis cannot count it, the answer is `429` and nothing is written.

**`GET /api/v1/incidents/{id}/briefs`** — `briefs.read` · every version ever written about the
case, newest first. Not paginated: through this API at most `BRIEF_INCIDENT_DAILY_LIMIT` a day are
written about one case.

**`GET /api/v1/incidents/{id}/briefs/{version}`** — `briefs.read` · one version, `1`-indexed.
`404 not_found` for an unknown case or an unwritten version; `422` for a version below 1 or
above 10 000.

A brief is:
```json
{ "id": "…", "incident_id": "…", "version": 1,
  "status": "complete", "source": "offline_fixture",
  "packet_hash": "5f2c…", "packet_truncated": false, "model": null,
  "summary": "Asset-A contacted ext-1 fourteen times. An updater could do that too.",
  "summary_evidence": "Asset-A contacted ext-1 fourteen times.",
  "summary_reading": "An updater could do that too.",
  "limitations": "The packet carries no process or user context …",
  "claims": [ { "text": "asset-A contacted ext-1 fourteen times in fourteen minutes.",
                "kind": "observed", "citations": [], "verified": true },
              { "text": "Regular low-variance intervals are a common beaconing signature.",
                "kind": "external", "citations": [1], "verified": true } ],
  "recommendations": [ { "action": "investigate_host",
                         "detail": "Confirm what on asset-A opened the connections." } ],
  "citations": [ { "id": 1, "url": "https://attack.mitre.org/techniques/T1071/", "title": "…" } ],
  "has_unverified": false, "failure_reason": null, "created_at": "…" }
```

`status` is `complete` or `failed`. `source` is `perplexity` or `offline_fixture` — the second
is the committed sample and never anything a model said. `model` is null unless a model
actually answered.

`packet_hash` is the SHA-256 of exactly what was sent. It is the record of *which* question was
asked, and it is what the audit trail carries; the packet itself is written nowhere.
`packet_truncated` is true when the packet does not hold the whole case: alerts were left out, because
there are more than twelve or because the packet passed its size limit, or the timeline was longer than
twenty lines. That is worth seeing next to a thin summary. The lists inside one alert are samples of at
most eight, each beside its full count, and do not set it.

`summary_evidence` and `summary_reading` are the same summary in two parts: the sentences that
only retell what a packet holds, and the ones that say more. Both are worked out from `summary` when
the brief is read, so versions stored before the fields existed have them too. A client that shows a
summary should show them apart.

A claim's `kind` is `observed` (it retells the packet), `reading` (it says what the model makes of
the packet) or `external` (the model's own research, which must cite a source). The model only says
`observed` or `external`; which of its observed claims are readings is worked out when the brief is
read. A client should show the kind beside the claim.

`verified` is false when something that should be behind the claim is missing: an external one
without an accepted source, one that names a CVE, a technique or a group without one, or one that
states what nobody told the model. It says no more than that, so a `reading` can be `true`. Such a
claim is kept and marked, never silently dropped. Where a single sentence is in doubt, the text
itself has `[UNVERIFIED]` in it, and that can be in the summary, a claim, a recommendation's
`detail` or the limitations. The summary and the limitations have no place for a source, so a sentence
of theirs that names a CVE, a technique or a group is always marked. `has_unverified` is the summary of all this for a client that wants to
badge the whole brief. Every citation `url` is `https`, checked in the domain and again by the
database. In an answer from the model it leads to a site that `BRIEF_SOURCE_DOMAINS` named when the
brief was written, and to a page that the model's search returned
([ADR-052](adr/ADR-052-a-source-is-a-page-that-the-search-returned.md)). Its `url` and `title` are the
ones that the search gave, or the site's name where a title breaks a rule. The offline sample is held
to neither, and neither is a brief from before 2.2.0.

Sentences that are out of place are left out before a brief is stored. `limitations` then ends with
*AegisNet left out 2 sentences of this answer. A brief carries no address, link or command, and
advises only on what to look at.* An answer that needs more than three left out, not counting advice that
is only beside the point, is refused whole.

`recommendations[].action` is one of `investigate_host`, `review_with_asset_owner`,
`check_baseline`, `collect_more_evidence`, `correlate_with_other_cases`, `monitor`,
`document_and_close`, `escalate`, `no_action_needed`. There is no vocabulary for acting on a
system, and an answer that asks for one in its prose is refused whole. The one exception is an
`external` claim that is not about the case: there only the sentence is left out.

`failure_reason` is short and machine-readable: `budget_exhausted`, `budget_unavailable` (Redis could
not count it), `response_too_large` (more than 256 KiB), `malformed_json` (the HTTP body),
`answer_incomplete` (it ended before it was whole), `answer_failed` (the API did not finish it), `no_content`,
`malformed_brief` (the model's own answer), `schema_rejected`, `safety_rejected`, `http_<status>`
for a status the API returned, or an exception's class name (`ConnectTimeout`,
`ConnectError`, `TimeoutError`, …) when the request never completed: the exception's *type* and
never the exception, because an httpx error carries the request, and the request carries the
`Authorization` header. Briefs that a version before 2.2.0 stored can also say `disabled` or
`unconfigured`.

### What it records

The timeline gains one entry per attempt:
```json
{ "entry_type": "brief_generated", "summary": "Investigation brief v1 generated",
  "detail": { "version": 1, "status": "complete", "source": "offline_fixture" } }
```
On a failure the detail also has `reason`, and it has `has_unverified` when something in the brief is
marked.

The audit log gains one `brief.generated` row, `success` or `error`, whose detail carries the version,
the status, the source, `has_unverified`, the `packet_hash` and, on a failure, the reason. Never the
packet and never the answer.

### The Markdown export

**`GET /api/v1/incidents/{id}/report.md`** — `incidents.read` · the whole case as a Markdown
document: the case and how its severity was derived, the assets the inventory matched, every
alert with the evidence its rule recorded, the timeline, the notes, every investigation brief
with its claims and sources, what the document does not cover, and an appendix naming the
ingest batches the evidence rests on (FR-9.1). `404 not_found` for an unknown case.

Answers `text/markdown; charset=utf-8` with
`Content-Disposition: attachment; filename="AEG-2026-0001.md"`, `Cache-Control: no-store` and
`X-Content-Type-Options: nosniff`. Errors are the ordinary JSON envelope: only a `200` is
Markdown.

**The same case gives the same bytes** — the same case *and the same permission*, precisely.
Two exports can be compared, and a difference means that the case changed, or the inventory entry of
one of its assets, or the records behind its names, rather than the renderer.
Four things follow, and are worth knowing:

- **The export writes nothing to the case.** No timeline entry — one would change the case the
  next export renders — so `report_exported` is a timeline type this project does not write.
- **There is no "generated at" line.** The document dates the case; the export is dated by the
  file it lands in.
- **It is still audited.** `report.exported` records who took a copy, of which case, and how
  many bytes — never the document. The audit log is not rendered by the report, so recording
  the export cannot move the bytes (FR-10.3).
- **The provenance appendix needs `ingest.read`.** It names the ingest batches behind the case —
  source label, dataset, line counts — and those are an analyst's to read. A viewer's export
  carries every other section and says the appendix was withheld, rather than being a way around
  the permission.

**Nothing in it can become markup.** A rule id, an entity value, an analyst's note and a
model's summary are all strings this project did not write, and a Markdown viewer is a renderer
like any other. Every untrusted value is backslash-escaped or fenced, so it renders as itself:
a note containing `# ` is a note about a hash, not a heading. Citation URLs are printed rather
than linked, so reading the document cannot navigate anywhere on its own. The guarantee is
checked against a real CommonMark parser with GFM tables; the one thing outside it is GFM's
literal autolink extension, which re-scans text after escapes resolve and can still turn a bare
email address into a `mailto:` link.

**It is not redacted.** The document carries the case as it is — real addresses, real
hostnames, the analyst's own words — because it is written for the operator, who can already
read all of it through this API. `domain/redaction` is for the other direction (ADR-029). The
document says so in its first paragraph.

A viewer may export, because everything in the document is something a viewer can already read
as JSON.

### The daily budget

`BRIEF_DAILY_BUDGET` (50) caps how many briefs may be asked of the model per UTC day, across the whole
deployment: the counter lives in Redis, so the API and the CLI spend from one number rather than two.
An attempt past the cap is a stored brief with `failure_reason: budget_exhausted`. While the feature is
off nothing is spent. An identical packet that the same process has already had answered is served from
its cache without spending any of the budget; it still counts towards the two daily limits.

### From the command line

```bash
make brief REF=…
make export REF=… > case.md
```
The first prints the brief as JSON, the second writes the case as the document above. `REF` is a case number that
`make incidents` lists, or an id. Both use the services behind the routes and write the same audit entries, with
`via: cli` in the detail. They ask for no permission, and the two daily limits do not apply to them; the daily
budget does.
`export` writes the document to stdout rather than through the CLI's usual JSON wrapper, because the
point of it is the bytes: running it twice with nothing changed in between produces two identical files.
