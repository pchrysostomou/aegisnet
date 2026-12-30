# ADR-042 — A session ends where it is stored, and an outage is not a sign-out

- Status: accepted
- Date: 2026-12-26
- Amends [ADR-016](ADR-016-authentication-rbac-audit-and-rate-limits.md) (where a signed-out access
  token is remembered, and what happens without Redis), [ADR-026](ADR-026-the-dashboard-holds-the-session-and-the-browser-holds-nothing.md)
  (what the dashboard does when a renewal fails) and
  [ADR-036](ADR-036-two-bounds-that-live-inside-the-application.md) (which database errors are a `503`)

## Context

The documents said that without Redis the password step and ingest refuse, and that whoever is
signed in goes on reading. Nobody had tried it with a real session. With Redis stopped, every
request that carried an access token answered `500`, because signing out put the token's `jti` on a
list in Redis and every request asked that list. The tests had only taken the rate limiter away.

Trying the same paths on the running stack showed two more things.

- **The dashboard signed people out.** An access token lasts fifteen minutes. After a quiet quarter
  of an hour a browser sends several requests at once, all with the same spent pair, and each one
  renewed it. The API takes a refresh token once and treats a second use as theft (ADR-016), so the
  second request ended the session for all of them.
- **The API could miss the theft it looks for.** Two uses of one refresh token at the same moment
  both read it before either had spent it. Both got a session and nothing was reported.

A restart of the API while an analyst's token ran out had the same end as a stolen token: the
dashboard took any failed renewal for a refusal, deleted the cookies and asked for the password.

## Decision

### PostgreSQL knows whether a session is going, and nothing else is asked

An access token's `jti` is now the id of the refresh-token row that was issued with it. A request is
accepted while the chain that row belongs to is still open, which is one indexed read next to the one
that already loads the user. So an access token dies with its session, however the session ends:
signing out, a replayed refresh token, a new password. Until now a replay ended the refresh tokens
and left the access token its last minutes.

Redis is no longer asked who is signed in. It still remembers which sign-in challenges have been used,
for the five minutes a challenge lives, and signing in is closed without Redis anyway.

### A refresh token is spent by one statement

`rotate` changes the row only if nobody has spent it, and says whether it did. Of two uses at the same
moment one gets the new pair and the other is the replay, which ends the session. Signing out locks
the rows it walks, so it waits for a renewal that is under way and ends the token that comes out of it.

### The dashboard renews once and passes the answer round

The first request to find the access cookie gone asks the API. The others wait for the same answer,
and it is kept for ten more seconds for a request that was already on its way with the old cookie. A
map in memory is enough, because the dashboard is one process and nothing else holds these cookies.
*(Amended in v2.3.1: the same map answers every call that works only once, such as one with a reset
code or a code from the phone (`requestOnce`). Before the scripts of a page are there, a second press
on a button sends its form again, and the browser shows the second answer only.)*

### Only a refusal is a sign-out

Only the API can say that a session is over, and it says so with a `401`. After any other failure the
dashboard keeps the cookies and answers `503` with a page that tries again by itself.
*(Amended in v2.3.1: a form reaches its action then as well, because a script cannot show such a page.
`Sign out` drops the cookies whether the API answers or not, and the other forms say that it could not be
reached.)*

### What is typed on a case stays until it is stored

A page can be read again, and a note that somebody has worked on for ten minutes cannot. React empties a
form when its action is over, whatever the answer was. When there was no answer, because the line was
down, the dashboard was restarting or the session had ended, Next replaced the whole page with an error.

The three forms on a case are therefore sent by hand (`use-case-form.ts`). That empties nothing, and a
request without an answer ends like one that was refused, with a sentence in the form that says so. A
session that has ended is said there as well instead of leading to the sign-in page, because signing in
again in another tab is enough. For that the proxy lets a form through to its action when the session is
over. The API refuses an action like any other caller, and every form elsewhere then leads to the sign-in
page.
*(Amended in v2.3.1: a brief is asked for with a request of its own, `use-brief.ts`. Until a form has its
answer, no link and no other form of the page goes through, and a model can take minutes.)*

### What cannot be reached is a `503`

PostgreSQL that is stopped, starting or full, a connection that broke off in the middle of a
statement, and a job that cannot be queued all answer `503 service_unavailable` with `Retry-After`.
ADR-036 kept `500` for all of these. That was right about the words it had, which told the caller to
ask for less, and wrong about the status: nothing is broken in the API and the same request will work
in a moment. A constraint that fails is still a `500`.

A request that cannot be handed to the worker leaves nothing that looks as if it were waiting: the
batch is closed as `failed` and the uploaded file is removed. An inline upload whose events are stored
is not refused because its sweep could not be queued. The log and the audit entry say so, and
`run-detectors` sweeps the interval later.

### A `500` can be found again

The message of a `500` asks the reader to quote the correlation id, and the id was `null` in the body,
the header and the log line, because the handler runs after the middleware that sets it. It is kept on
the request now. The log line also carries the lines of this package that the exception came through,
by module, number and function. It still leaves out the message, which may quote what a stranger sent.

## Consequences

- Positive: with Redis stopped an analyst reads, writes, renews and signs out. With PostgreSQL stopped
  every request says to try again. Both come back without a restart of anything else. This was tried
  on the running stack, one service at a time, and `tests/integration/test_without_redis.py`,
  `tests/unit/test_engine.py` and `frontend/src/proxy.test.ts` hold it.
- Positive: one place decides whether a session is over, so there is no list to keep in step.
- Positive: `frontend/e2e/forms.spec.ts` takes the answer, the line and the session away from a form
  in a real browser, and finds in it what was typed.
- Negative: one more read per request. It follows the rows after the token's own, and those are the
  renewals since the token was issued, one or two.
- Negative: whoever is signed in while this version is installed may be asked for the password once,
  because the tokens in their browser name no session.
- Negative: a renewal whose answer is lost on the way back has spent the token, and the next one is a
  replay. The session ends and its owner signs in again. A grace period would close that gap and open
  one for a thief.
- Neutral: with more than one dashboard process the renewals would have to be shared some other way.
