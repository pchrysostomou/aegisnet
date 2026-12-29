# ADR-052 — A source is a page that the search returned

- Status: accepted
- Date: 2026-12-29
- Amends [ADR-030](ADR-030-the-model-is-a-witness-not-an-authority.md) (how the model is asked, and what a citation is
  worth) and [ADR-041](ADR-041-an-answer-is-read-before-anybody-reads-it.md) (where a brief may link to)

## Context

Perplexity ended support for Sonar chat completions, the API that briefs were asked for with, on 27 September 2026. Old
requests are still answered, because they are rewritten into requests to its successor, the Agent API. There is no date for
when that stops. The client had been left as it was, because nobody could have tried the new API without a key.

Two things spoke for moving it all the same. Perplexity publishes a description of the new API that a program can read,
field by field, so a request can be checked against it without a key. And its
[page on answers in a fixed format](https://docs.perplexity.ai/docs/agent-api/output-control#structured-outputs) warns of
something that this project had only written down as a limit: a link that a model puts into such an answer can be made up,
and the ones to use are those that the search returned.

Until now a link in a brief was checked for where it leads, and not for whether anybody had seen the page.

## Decision

1. **The client asks the Agent API.** It sends one request to `/v1/agent`, with a model that is named and one tool: a web
   search that is limited to `BRIEF_SOURCE_DOMAINS`.
2. **A source is a page that this search returned.** The answer lists what was found, in a part that the API writes and the
   model does not. A citation counts when its page is on that list and its site is on the operator's. Any other is dropped,
   and the claim that rested on it is marked `UNVERIFIED`. A model that did not search has no sources. The address and the
   title that a reader sees are the search's too. The title used to be the model's, so a model that was steered could say in a
   link to a trusted site what would have been marked in a claim.
3. **The shape of a brief is sent as a JSON schema**, and not only described in words. It is made from the type that admits
   a brief, so the two cannot come to differ. The longest lengths are not in it, because the API's description does not say
   which words of a schema it knows. The prompt says them now, and until now nothing did.
4. **One round of searches, and a limit on each side.** A search brings back 6,000 tokens at most, and the model writes 2,000 at
   most. That bounds the bill and the wait, and also the size of the answer, which carries what the search found.
5. **An answer that the API did not finish is not read.** It arrives with a `200` and can look whole. It is a failed brief,
   `answer_incomplete` or `answer_failed`.
6. **A marker such as `[1]` is taken out of the text.** Perplexity's models are used to putting one behind a sentence. Here the
   source stands beside the claim, and the filter would take each marker for a number that is not in the packet.
7. **`PERPLEXITY_MODEL=sonar` goes on working.** Every `.env` from before 2.2.0 says that, and the new API refuses it. A name
   without a maker is taken for one of Perplexity's own.

## What was checked without a key

- The request that the client sends agrees with the published description, down to the last field: a name that the description
  does not know would have counted as an error. So do the committed answers that the tests are run on.
- The client's own functions read the fourteen example answers on Perplexity's pages.
- The address is there. Without a key it answers `401`, and an address that does not exist answers `404`.

Nobody has seen a real answer. How well the model keeps to the prompt, how often it searches, what it finds on nine sites, and
what a brief costs in the end are not known.

## Consequences

- A link in a brief leads to a page that a search has just returned, and not only to an address that looks right. Whether the
  page says what the claim says is still for the reader to check ([`THREAT_MODEL.md`](../../THREAT_MODEL.md) R-7).
- An honest brief can lose a source by it. A model that remembers the right page without having looked for it gets the same
  mark as one that made it up, because from here the two look the same. So does one that spells the address of a found page in
  another way, without its `.html` or with another version of a manual in it. Only `www.`, a slash at the end and whatever
  follows a `?` or a `#` make no difference.
- The request says `store: false`. By Perplexity's own documentation that keeps the answer from being fetched again and does
  not keep it from being stored, so what is sent has to be thought of as kept (TB-3).
- The measurement of the filter ([`docs/evaluation.md`](../evaluation.md) §11) was made with the prompt of 26 December. The
  filter's rules were not changed for this, and a test finds the same numbers on every run. The prompt has four things more in
  it: to search first, to cite only what was found, to put no marker of a source in the text, and how long an answer may be.
- Whoever has another model in `.env` has to name one that can search and can answer in a fixed format. With any other, a brief
  fails with the status that the API answers.

## What was not done

- **One of the API's own set-ups.** An *effort level* brings a model, a prompt and tools with it, and changes when Perplexity
  changes it. What reaches the model and what it may use is for this project to say.
- **Perplexity's own library.** It would be one more dependency for one request, and nothing updates the dependencies here any
  more.
- **Opening the page.** That would be a second way out of the deployment, to an address that a model chose.
