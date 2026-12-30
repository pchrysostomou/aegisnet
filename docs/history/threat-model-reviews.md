# Reviews of the threat model

The [threat model](../../THREAT_MODEL.md) was gone through at every milestone gate, and again for v2.2.0,
v2.3.0 and v2.3.1.
This page keeps what each review found, in the order they happened. Every entry says
what was true when it was written: a count of unfinished rows in one of them is true as at that
review and nowhere else. The current answer is §6 of the threat model, which the test suite checks.

"This file", "this document" and a section number (§3, §4, §6) mean the threat model itself.

## 2026-09-05 and 2026-09-06, up to v1.0.0

- New endpoints since the planning model: the whole first API (auth, ingest, batches, assets, events,
  audit). Each carries a permission (T-2.2) and is covered by the route-enumeration and matrix tests; the
  routes that accept files or ids are covered by T-1.4, T-1.6 and T-1.8.
- The incident API added six routes and two permissions (`incidents.read` for viewers, `incidents.write`
  for analysts). T-2.3 now has named tests rather than a plan. Two new rendered fields carry analyst free
  text — a note body and a case's `closure_reason` — and both are cleaned by `domain/incidents`
  (control characters stripped, tab and newline kept, refused rather than truncated at 8 000 and 500
  characters) before storage and are returned as stored. Neither reaches the audit log, a log line or a
  second mutable copy; the dashboard that renders them arrives later, under T-1.3 and T-4.4.
- Then the dashboard opened. Its session model is the T-2.4 answer for the browser: the API's
  access token and refresh cookie are held in the Next server's own `HttpOnly`, `SameSite=Lax` cookies
  and never reach a script, and `AEGISNET_API_URL` is a server variable so the browser does not learn
  the API's address either (ADR-026). T-1.3's first mitigation is in place ahead of the content it
  protects: `dangerouslySetInnerHTML`, `innerHTML` and `outerHTML` are banned by an ESLint rule, proven
  by a component written to trip it. The rendering itself — alert evidence, note bodies through
  `SafeMarkdown` — and the Playwright stored-XSS fixture arrive next.
- The next step rendered that content. T-4.4's renderer exists ahead of the AI feature it was written
  for: `components/safe-markdown.tsx` parses a small fixed grammar straight into React elements and
  never produces an HTML string, so there is no sanitiser to keep current and no
  `dangerouslySetInnerHTML` anywhere (ADR-027). Links and images are unsupported on purpose — a link
  takes a reader elsewhere, and a rendered image is a tracking pixel in an incident record. Fifteen
  hostile inputs are pinned in the suite, asserted on the tags emitted rather than on forbidden
  substrings, because a note whose text reads `onerror=alert(1)` is what an analyst investigating an
  attack writes and it must render. T-2.2's UI half is covered too: a viewer is drawn no mutation
  control and the API answers `403` to a forged one, both verified on the running stack. The
  Playwright stored-XSS fixture and the committed screenshots remain for the next step.
- That step finished the analyst dashboard. The stored-XSS fixture T-1.3 asks for now runs in a real browser against a
  real stack (`frontend/e2e/xss.spec.ts`, ADR-028): a note carrying a script tag, an `onerror`
  image, a `javascript:` link and an `<svg/onload>` must render *visibly, as text*, with no dialog
  opened, no global set and no `script`/`img`/`svg`/`a`/`iframe` in the notes list. T-2.2's UI half
  is asserted in the same suite, including the API's `403` to a forged request. The admin-only
  audit viewer is drawn for nobody else, though the API is what enforces that.
- New egress: none. No Perplexity call exists; TB-3 and TB-4 remain planning-phase rows until the Perplexity brief is built.
- The brief work began by building TB-3's outbound half **without a client**: `domain/redaction/` is pure and nothing in
  the repository can make a request. T-3.1 (allow-list serialisation, default-deny recorded), T-3.2
  (stable pseudonyms, no topology), T-3.5 (byte and collection caps, explicit truncation) and the
  structural half of T-4.1 (what is sent is arithmetic, not prose, so an attacker's text never reaches
  the model) all have named tests in `tests/security/test_redaction.py` (ADR-029). T-3.3, T-3.4, T-3.6
  and the rest of TB-4 arrive with the client in the next step. The suite found a real leak on its first
  run: a timeline summary this project writes quotes the entity, so addresses are now substituted
  inside sentences and not merely scanned for.
- The client closed the rest of TB-3 and the schema half of TB-4 (ADR-030), still **without making a
  call**: T-3.3 (key in a `SecretStr`, header-only, in `secret_values()`, exception *types* logged
  rather than exceptions), T-3.4 (content-addressed cache, daily budget, `max_tokens`), T-3.6 (one
  https host, and no setting exists that could disable verification — a test greps for one), T-4.2
  (https citations, dangling ids refused, uncited external claims kept and marked `UNVERIFIED`),
  T-4.3 (recommendations are an enum; a denylist of operational verbs behind it), and T-4.5 (a
  response byte cap checked before parsing). T-4.1's narrative-only property is asserted at the
  type: `InvestigationBrief` has no field for a severity, a status or a verdict. T-4.4's renderer
  already exists from the dashboard work. The feature is off by default and every test uses a mock transport
  over committed fixtures.
- The next step wired the two halves to a case and stored the result (ADR-031), still **without making
  a call**. T-4.1 moves from a type-level property to an asserted one: a test generates a brief and
  compares the case before and after — severity, status, title, rule count and the linked alerts —
  and the only thing that changed is one appended timeline line. T-3.4's budget moved from process
  memory into Redis, because the API, the worker and the CLI each build their own client and three
  private counters are not a cap; a refused attempt still increments, so a broken endpoint cannot be
  retried without limit. Two new append-only tables carry the same `SELECT, INSERT` grant as
  `audit_log` and the same reason (T-2.5, T-5.3): a brief records what a model said next to a hash of
  exactly what was asked, and one that can be edited afterwards is evidence of nothing. The packet
  itself is stored nowhere — the audit row and the brief carry its SHA-256 and no more, which keeps
  T-3.1's boundary from acquiring a second, quieter copy of the evidence. A checkout with no key is
  served a committed fixture stored under a distinct `source`, so nothing can present it as
  something a model said.
- The report export and the brief panel added the two places this project's own text meets a renderer it does not control
  (ADR-032). **The exported report** is a Markdown document opened in whatever viewer the operator
  has: a rule id, an entity value, an analyst's note and a model's summary all reach it, so every
  untrusted value is backslash-escaped or fenced and the *structure* is the report's alone. The
  test renders the document with a real CommonMark parser and asserts on the tokens rather than on
  absent substrings, given a case poisoned in every string field at once — and it found a defect on
  its first run: a code span inside a GFM table cell is broken by a pipe, which turned a
  `javascript:` URL two cells later into a link (T-1.3, T-4.4). **The dashboard's brief panel** is
  the first place model-written prose is shown to a person; it renders through `SafeMarkdown` like
  an analyst's note, and `CitationList` is the first and only anchor to an external origin this app
  has ever drawn — https only, parsed rather than prefix-matched, `rel="noopener noreferrer
  nofollow"`, `target="_blank"`, and anything else printed as text with a line saying why (T-4.4).
  The report is **not** redacted and says so in its own first paragraph: ADR-029's boundary is for a
  third party, and this document is for the operator who can already read all of it (TB-1, not
  TB-3). The export writes no timeline entry — one would change the case the next export renders —
  but does write `report.exported`, which the report does not render (FR-10.3, T-2.5).
- The next step gave the database a retention policy without weakening the property three earlier
  records rest on (ADR-033). `audit_log`, `investigation_briefs` and `brief_citations` are still
  `SELECT, INSERT` for the runtime role (T-2.5, T-5.3); deletion belongs to a **third role** that
  holds `SELECT, DELETE` on the four tables with a period, `SELECT` on `alert_events`, and no
  ability to write a row anywhere. The run's own audit entry is written by the app role, which
  cannot delete — so a deletion that left no trace would need two credentials. Two things the
  database suite proved rather than assumed: the retention role is refused on `incidents`,
  `alerts` and both brief tables, and the runtime role is still refused `DELETE` and `UPDATE` on
  `audit_log`. The suite also **found a real gap**: the rule that keeps any event an alert still
  points at could not be expressed, because the role had no read on `alert_events` — the prune
  failed rather than silently dropping the exclusion, which is the right way round. T-2.6 gains a
  bound it did not have: the audit log now has a maximum age, which matters more since the report export
  added a read that writes to it. The policy is **off by default** and the CLI defaults to a dry
  run, because this is the only irreversible thing in the project.
- Then this document stopped asserting things about itself. §6 is a coverage matrix — one row
  per threat, the tests named as node ids, titles and CI jobs — and
  `backend/tests/security/test_threat_coverage.py` parses it against §3 and §4 (ADR-034). The
  *Verified by* column above stays, because prose is what a reader wants; §6 is what a machine can
  hold to. Writing the rows is what mattered: **three rows were claiming more than the code did.**
  T-3.4's mitigation names per-user and per-incident rate limits on brief generation and neither
  exists — one deployment-wide daily number is the whole cap. T-5.6's names an image scan and there
  is none; both audits read lockfiles, so nothing looks inside a base image. And T-4.4: nothing in a
  brief or a note can *run*, which the browser suite asserts, but `SafeMarkdown` renders bidi
  overrides and zero-width characters as themselves, so text can still be made to *read* in an order
  it is not stored in — the exported report writes them out as `<U+202E>` and the renderer does not.
  None is a new weakness; all three are gaps between what this file said and what the suite proves,
  which is the failure a coverage matrix exists to find. Twenty-eight rows are verified and eight are
  `partial`, and those eight are the whole of what is owed before `v1.0.0`.
- The next step closed three of the eight rows §6 had marked `partial`, and each was a place this
  document claimed more than the code did rather than a new weakness. **T-1.4**: every ingest
  limit bounded a size, and a body delivered one byte at a time reaches no size cap — there is now
  a deadline over the body read, and the refusal is `408` with the partial upload discarded.
  **T-3.4**: this file had claimed per-user and per-incident brief limits since the planning phase
  and neither existed; one deployment-wide number is not a limit on anybody in particular. Both
  now exist, over the same UTC day the budget uses, and the case's share is spent *before* the
  analyst's so that a loop on one case cannot cost that analyst every other case they are working.
  **T-4.4**: nothing in a brief or a note could ever *run*, and that was asserted in a real
  browser — but text could still be made to *read* wrongly, because `SafeMarkdown` rendered bidi
  overrides as themselves while the exported report wrote them out. The dashboard now writes them
  out too, from the same list, and a test compiles both lists and fails if they diverge. Finding
  that also fixed a defect nobody was looking for: the block grammar matched `\s`, which in
  JavaScript includes `U+FEFF`, so a line beginning with one was read as a quote and the character
  was *eaten by the marker* — invisible in the output and absent from it. Five rows remain
  `partial` and they are the whole of what is owed before `v1.0.0`.
- The next step closed the two remaining rows that were about application code, leaving three that are
  about how the deployment is built. **T-2.1**: the lockout was flat, so it was a fixed price an
  attacker paid per batch of guesses. Each lock past the threshold is now twice the last to an
  hour's ceiling — an hour rather than a day for a concrete reason, that there is no unlock
  command and it is therefore also the longest an operator can be shut out of their own
  deployment. A lock nobody has touched for a day is forgotten, or the escalation would be
  permanent for an account that never manages a successful login; the anchor for that decay is
  `locked_until` rather than `updated_at`, because a role change must not silently reset a
  security decision. The second half of the gap — that everyone behind one NAT shares one
  per-address budget — is **R-9**, a consequence of not trusting proxy headers; what changed is
  that the address and account budgets are separate settings, so a deployment can raise one
  without widening the other. **T-2.6**: nothing bounded what the database spent on a query that
  got past the page, window and rate bounds. There are now two budgets rather than one, because
  the API, the four actors and the CLI all connect as the same role and no single number can
  serve both a request and a sweep over 200 000 events — and **none** for the migrator, asked for
  explicitly, because a migration that builds a GIST index over a populated table must never be
  cancelled half way. A cancelled statement is a `503` and not a `500`: it means the query asked
  for too much, and a narrower one is worth trying.
- The step after that closed the last three, and they were the three about how the deployment is built.
  **T-5.1**: every service now runs on a read-only root filesystem. The writable paths were not
  guessed — `docker diff` against a stack that had been up seven hours said db writes only its
  socket directory, api, worker and scheduler write only under `/tmp` (that measurement was taken when dramatiq kept Prometheus counters there; 2.x removed Prometheus entirely, so the api's multipart rollover is what remains), and
  redis and web write nothing at all. That measurement also caught a defect a manifest-only change
  would have shipped: `/app/samples` did not exist in the api image, so Docker was creating it at
  container start, which is a write to the container layer and exactly what `read_only` forbids.
  Verified by rebuilding and starting the stack rather than by reading the file: six healthy
  containers, a refused `touch`, a 1.9 MB multipart upload accepted through the api's tmpfs, and
  no rootfs writes afterwards. **T-5.6**: an image scan exists, gates *and* reports on an image
  this project builds, scans and prints the two it only pulls without filing alerts against this
  project, and ignores unfixed findings — a gate nobody can pass is a gate people learn to switch
  off. (This row has been wrong twice: first about the repository's visibility (§4 R-12), then by
  publishing the pulled images' 74 alerts, which nobody here could close; see
  [ADR-038](../adr/ADR-038-the-security-tab-said-two-things-and-both-were-wrong.md).)
  **T-5.5**: the pre-flight that asks a *running* container whether it has a default route now
  runs in CI, which is what earns the row; a check that lives only in a Makefile recipe is a check
  nobody runs.
- Two of the eight were closed by deciding rather than building, and both are written down as
  residual risks instead of quietly dropped. **R-10**: digest pinning was re-examined and not
  applied; §4 R-10 gives the reasoning and what the image scan, the compensating control, does not
  cover. **R-11**: L-3, the operator's
  attestation that the systems are theirs, cannot be automated and never will be.
- Findings from external analysis were folded in during the first API work ([evidence log](status-log.md#evidence)): an upload's
  bytes no longer influence any file name, and the bootstrap script creates `.env` with mode 0600 in one call.

## 2026-12-26 to 2026-12-29, for v2.2.0

- **2026-12-26, two-step sign-in and password resets** (ADR-040). Six routes under `/api/v1/account` and
  the second step of the login. Five of the seven need the caller's own session; the two that cannot
  have one are on the allowlist, each checking a credential of its own. T-2.1 and T-2.4 gained a
  mitigation each, **T-2.8** is new and is about the way back in, and **R-13** says what stays a
  choice. New rendered fields: the setup key with its QR code, and the recovery codes, each shown
  once to the person who asked. No new egress: nothing here sends a message to anybody.
- **2026-12-26, cases that open by themselves** (ADR-039). No route and no field. Correlation now runs
  in the worker after each sweep, over the interval the sweep used (TB-5), one run at a time under a
  database lock.
- **2026-12-26, what goes to the model and what comes back** (ADR-041). One hole closed on the way
  out: a protocol field had room for a sentence, and now holds a word from a closed list or nothing
  (T-3.1, T-4.1). What comes back is read sentence by sentence before it is stored (T-4.3), its
  numbers are looked up in the packet and its links lead only to sites the operator lists (T-4.2),
  and the characters written out went from twenty to the ones Unicode itself calls ignorable
  (T-4.4). New rendered fields: the two halves of a summary, made of text that was shown before. No
  new egress; the one request carries one more field, the list of sites. **R-3** says what still
  gets past. On the way in, one bad line no longer costs a whole upload (T-1.5), and what no
  query can carry is refused instead of failing (T-2.7).
- **2026-12-26, where a session ends** (ADR-042). An access token names the stored session it was
  issued with, and every request looks that session up, so a sign-out or a replayed refresh token ends
  it at once and Redis is no longer asked who is signed in (T-2.4). Of two uses of one refresh token at
  the same moment only one counts. A `500` has the correlation id that leads to its log line (T-2.7).
- **2026-12-26, this document against the code.** Every sentence was compared with what the code does.
  Where the document was right and the code was not, the code changed: an address nobody has is now
  answered as slowly as a wrong password (T-2.1), an answer without end is given up at 256 KiB instead
  of being received whole and measured afterwards (T-4.5), a timeline that was cut says so (T-3.5), a
  name from outside is marked in a summary too (T-4.2), and a brief or an export asked for on the
  command line is in the audit log (T-2.5). Where the document was wrong, the document changed: the
  thresholds of the rules are constants and not settings (R-12), nothing sends a public address (T-3.2),
  and the application's role may delete from one table (T-5.3).
- **2026-12-27, a sensor on a network of one's own** (ADR-043). The repository now has things that run
  outside the stack: a sender, two systemd services and signatures of failed logins. **T-1.11** is new and is about the
  machine they run on. Trying the guide against an OpenSSH server showed that the line it gave for the
  tunnel's key still let that key run commands, and open ports on AegisNet's machine; the line has a forced
  command and a `permitlisten` now, and a test holds the guide to it. **R-6** used to be about timestamps
  only, and says now that a sensor is believed altogether. No new route, no new egress of AegisNet itself
  and no new rendered field. D-001 and D-002 read three more values out of the stored record, through a
  constant query (T-1.2), and take a value of any other shape for none.
- **2026-12-28, signatures that somebody else writes** (ADR-046). The guide has the sensor fetch the free signatures
  of Emerging Threats once a day. AegisNet itself contacts nobody new; the sensor does. **T-1.12** is new, and **R-6**
  says that a signature is believed as well. Trying it on Ubuntu 24.04 found two things. A day without a connection
  left 7 of 53,434 signatures, so the service keeps the old ones when it cannot fetch new ones. And a signature may ask
  Suricata to cut a connection, which it does even while it only listens. None of the free ones asks for that, and a
  line in `modify.conf` makes an alert of any that ever does. A script in a signature, and a file outside Suricata's own
  directory, were refused there without any setting of ours.
- **2026-12-28, services that are expected** (ADR-048). One route to read the list and one to take a service off it, and
  one more field in the closure of a case. **T-2.9** is new: somebody could make the system quiet about an attacker.
- **2026-12-28, what an address is called** (ADR-049). Two routes answer with more fields: the names that a device
  looked up or was told, and the text of a signature. All of it was chosen by strangers, so it is shown as text, with
  every character that does not show written out, and never reaches a model (T-1.3, T-3.1). Both are read by constant
  queries (T-1.2) that give up after two seconds.
- **2026-12-28, how a sensor is doing** (ADR-050). A sensor may report on itself and on no other, which is all that its
  role gained (T-1.11). Everybody who may read the queue may read the reports. A sensor that lies about itself is
  believed (R-6). A token can be renewed under its name, on the command line only, and the old one ends at that moment.
- **2026-12-28, the code read by somebody who had not written it.** **T-1.13** and **T-1.14** are new, and both are about
  what a stranger can do with a few packets. A burst of them with forged senders kept every machine without a case for
  the rest of the day. One forged question in each direction excused two machines that both had malware. And a web server
  or a mail server whose answer repeats what a stranger had sent it was accused of that malware. So was any machine that
  a stranger named in a packet wrapped inside another one, or sent an answer that it had never asked for. The first is
  bounded now, and the queue says what was left out (ADR-051). The answers that are known to repeat a question accuse
  nobody, and any other is an alert of its own, which says so and is less sure. What a stranger can still bring about is
  written down (R-6). A case that had grown since its page was opened could be closed with what nobody had read, and the
  closure is held to the page now (T-2.3). The daily job on the sensor may write to one directory more, the one with
  Suricata's configuration, because the sensor did not listen to the network's own public addresses (T-1.12).
- **2026-12-29, which API is asked** (ADR-052). Perplexity ended support for the old one. The request goes to the same
  host with the same packet, and what is new in it is the same for every case: the shape that an answer must have, and
  one tool, a search that is limited to the listed sites. What comes back says which pages that search found and what they
  are called. So a link that the model made up is no longer shown, and what a source is called is no longer the model's to
  say (T-4.2). **R-7** used to say that nobody checks whether a page exists. It is only about what the page says now. An
  answer that was cut short is not read (T-4.5). By Perplexity's own account `store: false` hides an answer and does not
  delete it, so TB-3 goes on assuming that whatever is sent is kept.

## 2026-12-29, for v2.3.0

- **Who worked on a case** (ADR-053). Two routes answer with one more field, the name of an account, and so do the
  timeline and the exported document. An operator chose it, one line without invisible characters, and it is shown as text
  (T-1.3). It never reaches a model (T-3.1). A name proves nothing about who somebody is, so the audit page keeps the id.
- **A page that is out of date** (ADR-024). The status that the page showed comes with a move, and a move from another one
  is refused (T-2.3). Until then the sentence in T-2.3 was true of two requests in the same moment and of nothing longer.
  A choice that was made before the case changed is dropped, and has to be made again.
- **The budgets for signing in** (ADR-036). 20 for an account and 50 for an address, in place of five each. The lock
  still counts to five, so nobody gets more guesses at an account, and **R-9** says what one address may try now (T-2.1).
- **Guesses that arrive together** (ADR-036). An independent review of these changes sent twenty passwords in one moment, and
  the right one among them was let in. The lock had only ever counted attempts that came one after another, and the narrow
  budget had hidden it. Every password and every code is settled on the account as it is at that time now (T-2.1).
- **A content policy on every page** (ADR-054). Behind the escaping of hostile text stands a second wall, and a test takes
  the first one away to see that it holds (T-1.3, T-4.4). It cannot forbid that a page leads its reader to another address.
  No new route and no new egress in any of this.

## 2026-12-30, for v2.3.1

- **Patches that arrive** (T-5.6). **R-10** accepts base images that are pinned by tag, because their patches arrive in
  that way. They did not: `make up` starts what is there, so an installation kept the PostgreSQL, the Redis and the base
  images of its first day. `make build` fetches what the tags point at by then, and it is a step of an update.
- **What leaves no trace** (T-2.5). A deletion of old rows that the database refused, or that was stopped from outside,
  was not in the audit log. `retention.started` is written before the first row goes.
- **A disk that fills up.** Nothing limited what Docker keeps of what a container prints. It is 100 MB for each.
- **A browser that somebody has left** (T-2.4). Signing out ended the session, and yet Safari could show pages again when
  the next person pressed Back: the list of cases, a note that was being written, and the recovery codes. Such a page
  asks first who is signed in. Unless it is whoever it was drawn for, it is loaded anew and nothing typed stays on it.
  Recovery codes are not shown a second time to anybody. And signing out while the API was away failed after a quiet
  quarter of an hour. It drops the session in the browser now. The API learns of it only when it can be asked, so a
  copy of the cookies would last until the session ends by itself.
- **Forms that are sent before the scripts of their page have come.** They do what they say now, a note is stored once
  however often it is sent, and the server judges every one of them as it judges the others (T-2.2, T-2.3).
- **A code that is sent twice** (T-2.4). The API takes a reset code, a code from the phone and a refresh token once, as
  before. The dashboard remembers its answer for ten seconds, for the same session and the same words only, and keeps
  what was asked as a hash.
- **Files that the containers read** (T-5.1). Where a umask had closed the folders that are mounted, `make` opens them for
  reading, and where SELinux had, Docker does. They hold files of this repository and the list of one's own machines.
  The checkout above them stays as it was, and `.env` is not among them.
- **An exported case** holds real addresses, and Git would have taken `case.md` along. It is ignored now.
- **Two new routes in the dashboard.** `POST /incidents/<id>/brief` asks the API as the form did before, and the API
  decides who may (T-2.2). A page from elsewhere cannot use it: its request carries no session, because the cookies are
  `SameSite=Lax`, and the route wants a header that no other page may send. `GET /api/whoami` tells whoever is signed
  in their own id. The API has no new route, and nothing new leaves the machine in any of this.
