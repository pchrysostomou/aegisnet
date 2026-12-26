# ADR-040 — A second step the database cannot give away

- Status: accepted
- Date: 2026-12-26
- Amends [ADR-016](ADR-016-authentication-rbac-audit-and-rate-limits.md) (the login flow, what a
  session is checked against, and the list of routes without a credential)

## Context

Signing in took a password and nothing else, and a forgotten password had no way back: an operator
could unlock an account but not let its owner in again. `SECURITY.md` listed both as missing. The
deployment is one machine without a mail server, so the usual answers, a code by SMS or a link by
email, are not available, and adding a service to send them would open the outbound path this
project keeps to one pinned host.

## Decision

### A code from an authenticator app, and nothing stored that makes one

Two-step sign-in uses time-based one-time codes (RFC 6238), which any authenticator app computes
offline. It is each user's own choice, on the account page.

The usual implementation stores the shared secret, so whoever copies the `users` table can compute
everybody's codes. Here the secret is **derived**: HMAC-SHA256 over the user id and a random salt,
under a key that comes from `SECRET_KEY`. The table holds the salt, which is worth nothing by
itself. Whoever has both the database and `.env` has everything anyway.

The price is that changing `SECRET_KEY` changes every derived secret, so every enrolled phone stops
working. Recovery codes do not depend on the key and still do, and `make reset-mfa` turns the second
step off for one account. `.env.example` says so next to the key.

### Two steps, and no session between them

`POST /auth/login` with a right password answers with a **challenge** instead of tokens when the
account has the second step on. The challenge is a signed statement that the password was right, good
for five minutes. It opens nothing: it is signed with its own derived key, so it can never pass for
an access token, and it is spent by the sign-in it completes.

- A code works once. The time step it belongs to is recorded in the same statement that accepts it,
  so a code somebody watched being typed is useless, and so are two requests that arrive together.
- Wrong codes count towards the same lock as wrong passwords, and the count is cleared only when
  **both** steps have succeeded. Clearing it after the first would hand whoever knows the password a
  fresh set of guesses each time they typed it.
- A right password that no code follows is what a stolen password looks like from here, so the
  challenge has its own audit entry, `auth.mfa_challenged`.

Ten recovery codes are shown once, when the second step is turned on. They are 80 random bits each
and stored as SHA-256 digests, which is enough for a value nobody chose.

### A change to how you sign in signs you out everywhere

Turning the second step on or off, changing the password and resetting it all end **every** session
of that user, the one that made the change included. Whoever was already inside, invited or not, has
to pass the new way in.

Refresh tokens are rows and could be revoked one by one. Access tokens are not stored anywhere and
could not. So every session carries the user's `session_epoch`, a number that is raised in the same
transaction as the change and compared on every request. One update ends them all.

A signed-in user gives the password again before any of these changes, and a wrong one counts
towards the lock, so a browser left open is not enough to take an account over.

### An operator can let you back in, and never learns your password

`make reset-password EMAIL=…` prints a one-time code, good for an hour unless `TTL_MINUTES` says
otherwise, a day at most. The operator hands it over by whatever means the two already trust, and its
owner chooses the password at `/reset`. The operator cannot choose it and is not shown it. A new code
replaces the previous one, and using it leaves the second step on, because a forgotten password is no
reason to drop it. Losing the phone *and* the recovery codes is a separate request with its own
command and its own audit entry.

`POST /account/password/reset` is one more route without a session, and its credential is the code.
It is limited per address and answers a wrong, used or expired code in the same words.

### The page that shows the codes asks nobody anything

Turning the second step on ends the session that is showing the recovery codes. Next.js can draw a
page again in the same answer as the action, and does so whenever the action's response carries a
rotated cookie. Every other page would find its session gone at that moment and become the sign-in
form, and the only copy of the codes would go with it.

So `/account/two-step` fetches nothing and its action writes no cookie. The browser test removes the
access cookie just before the last step to force that second drawing. A build of the page that reads
the session, as every other page does, fails it.

## Consequences

- An access token without an epoch is refused. After the upgrade a signed-in user is asked to sign in
  again, once.
- Migration `0008_account_security` adds four columns to `users`, one to `refresh_tokens`, and two
  tables of single-use codes. The runtime role cannot delete from either; a used code is stamped.
- The dashboard signs everybody in from one address, so a sign-in with two steps draws twice on that
  address's budgets (R-9). They are separate budgets of the same size, so nobody gets fewer sign-ins
  than before.
- There is still no way for an administrator to **require** the second step of every account, no list
  of sessions, no hardware keys, and no user administration over HTTP. New recovery codes need the
  second step turned off and on again.
