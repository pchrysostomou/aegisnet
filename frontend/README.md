# AegisNet — analyst dashboard

Next.js App Router, React 19, TypeScript. The decision it rests on is
[ADR-026](../docs/adr/ADR-026-the-dashboard-holds-the-session-and-the-browser-holds-nothing.md).

## What is here today

- **Sign in and sign out.** The API's access token and refresh token are kept in this app's own
  `HttpOnly` cookies. No script in the page can read them, and the browser never learns the API's address.
- **Your account** ([ADR-040](../docs/adr/ADR-040-a-second-step-the-database-cannot-give-away.md)):
  turn two-step sign-in on or off and change the password. `/reset` is for somebody who has
  forgotten theirs and has a code from an administrator. The QR code is one SVG path drawn by
  React; nothing is fetched from elsewhere to make it.
- **The incident queue**: every case correlation opened, newest first, filtered by status,
  minimum severity and open-only, paginated by the API's keyset cursor. Above it stands how the sensors
  are doing ([ADR-050](../docs/adr/ADR-050-a-sensor-says-how-it-is-doing.md)), and what to do when one is not.
- **The boundary**: `src/lib/api/schemas.ts` restates the API's DTOs as zod schemas and every
  response is parsed before a component sees it. That happens on the server, so a component that runs in the
  browser imports types from there and nothing else.
- **The case view**: the linked alerts, the timeline, and the notes analysts wrote. Repeated D-004
  alerts about one destination share one row that opens.
  An analyst also gets a status control — offering exactly the moves the API listed in
  `allowed_transitions`, never a list computed here — and a note form. A viewer gets neither,
  and is told why.
- **Known services** (`/known-services`,
  [ADR-048](../docs/adr/ADR-048-whoever-closes-a-case-can-say-that-a-service-is-expected.md)): the regular
  connections that somebody expected when they closed a case. They open no other, until an analyst takes them
  off the list.
- **The evidence behind one alert** (`/alerts/[id]`): what happened in one sentence, what the rule measured
  beside what it asks for, what the addresses are called
  ([ADR-049](../docs/adr/ADR-049-an-alert-says-what-the-addresses-are-called.md)), and the Suricata samples
  that the rule kept, each with up to five matching Zeek records ([sensor evidence](../docs/sensor-evidence.md)).
- **`SafeMarkdown`** ([ADR-027](../docs/adr/ADR-027-markdown-is-parsed-into-elements-never-into-html.md)):
  a small markdown grammar parsed straight into React elements. No HTML string is produced
  anywhere, so hostile markdown cannot become markup. No links and no images, on purpose.
- **The asset inventory** and the **admin-only audit viewer**.
- **The investigation brief panel**
  ([ADR-032](../docs/adr/ADR-032-the-report-changes-nothing-and-escapes-everything.md),
  [ADR-041](../docs/adr/ADR-041-an-answer-is-read-before-anybody-reads-it.md)): the summary, claims,
  recommendations and sources of the newest brief, with whatever has nothing behind it tagged
  `UNVERIFIED` and the committed offline sample labelled as not-a-model. The summary comes in two
  parts, the evidence and how the brief reads it, and a claim says which of the two it is. Model
  prose goes through `SafeMarkdown` like an analyst's note. Only an analyst is offered the control
  that asks for one.
- **`CitationList`**: the first and only anchor to somewhere else this app draws. A source is a
  link when it is `https` — parsed with `new URL`, not prefix-matched — and carries
  `rel="noopener noreferrer nofollow"` and `target="_blank"`; anything else is printed as text
  with a line saying why.
- **The Markdown export**: `/incidents/[id]/report.md` is a route handler in this app, not a
  link to the API. The browser never learns the API's address, so the bytes come through here.
- **A browser suite** ([ADR-028](../docs/adr/ADR-028-a-browser-suite-for-what-the-other-tests-cannot-see.md)):
  Playwright against a running stack, covering what the unit tests cannot — a stored payload rendering
  inert, a viewer offered no control and refused by the API when the request is forged, keyboard
  operation, the queue at phone width, an alert traced to the records of both sensors, a brief generated
  and shown as the offline sample it is, one case exported twice to the same bytes, a tab left open past
  its token, a note that is still in its box after everything that can go wrong with saving it, a case that
  is closed as expected and undone again, a sensor that says how it is doing, and an account taken from its
  first reset code through two-step sign-in and back.

## Layout

| Path | What it is |
|---|---|
| `src/app/login/`, `src/app/reset/` | Signing in, in one step or two, and choosing a new password with a reset code |
| `src/app/account/` | The signed-in user's own settings, and the page that sets two-step sign-in up |
| `src/app/incidents/` | The queue and its filters, server-rendered |
| `src/app/incidents/[id]/` | The case view, its server actions, the three controls an analyst gets, and two route handlers: `report.md`, and `brief`, which asks for one beside the forms, so that nothing on the page waits for a model |
| `src/app/alerts/[id]/` | The evidence behind one alert |
| `src/app/known-services/` | The services that open no case, and the button that has one reported again |
| `src/components/` | What the pages draw with: badges, timestamps, the alert table of a case, what a rule measured, what the sensor saw, how the sensors are doing, why a page has nothing to show, `SafeMarkdown`, the brief panel, the citation list, the new-password fields, the section links, the button of a form and the word that it worked. All display only except `masthead`, which asks the API who is signed in, and `restored`, which asks the same when the browser shows a page that it had kept |
| `src/lib/api/` | The one module that talks to the API, and the schemas it parses with |
| `src/lib/session.ts` | Cookie names, lifetimes, when a cookie needs https, and the role check the UI draws controls from |
| `src/lib/` (the rest) | `session-ended.ts` (back to `/login` when the API has ended the session), `safe-path.ts` (where a sign-in may land), `visible.ts` (writes out characters that do not show), `case-status.ts` (which statuses close a case), `form.ts`, `qr.ts`, `evidence.ts` (one reader per rule: what it measured, in a sentence and a table), `names.ts`, `service-text.ts`, `beacon-evidence.ts` |
| `src/app/assets/`, `src/app/audit/` | The inventory, and the audit trail an admin reads |
| `src/app/api/health/`, `src/app/api/whoami/` | What Compose's healthcheck calls, and what a page asks that the browser had kept: who is signed in now |
| `src/proxy.ts` | Renews an expired session before the render, redirects signed-out users to `/login`, and answers `503` with a page that tries again when the API cannot be reached. It also puts the content policy on every answer: a script, a font or a picture from somewhere else has to be named there (ADR-054) |
| `e2e/` | The browser suite; `playwright/.auth/` holds live sessions and is gitignored |

## Commands

| Command | What it does |
|---|---|
| `pnpm install` | installs the locked set |
| `pnpm dev` | serves <http://localhost:3000>, and expects the API at `AEGISNET_API_URL` |
| `pnpm typecheck` | `tsc --noEmit` |
| `pnpm lint` | eslint, including the ban on `dangerouslySetInnerHTML` (T-1.3) |
| `pnpm test` | vitest |
| `pnpm build` | `next build` (standalone, for the container) |
| `pnpm e2e:install` | fetches Chromium, once; nothing else installs it, and CI runs this step |
| `pnpm e2e` | Playwright against a running stack (see below) |
| `pnpm e2e:shots` | makes `docs/screenshots/` again from the committed scenario |

The browser suite needs a stack with cases in it — `make up && make migrate && make demo-scenario`,
which is the chain the `e2e` CI job runs, because nearly every spec opens a case by clicking an `AEG-`
link and `make up` alone neither migrates nor loads anything. It also needs Chromium, once:
`pnpm e2e:install`. Then three accounts, whose credentials it takes from the
environment with no default — a misconfigured run should fail with a sentence, not silently
test an anonymous session:

```bash
AEGISNET_E2E_ANALYST=analyst@lab.example.test AEGISNET_E2E_ANALYST_PASSWORD=... \
AEGISNET_E2E_VIEWER=viewer@lab.example.test  AEGISNET_E2E_VIEWER_PASSWORD=... \
AEGISNET_E2E_MFA=spare@lab.example.test  AEGISNET_E2E_MFA_RESET_CODE=... \
  pnpm e2e
```

The third is an account nobody uses: the suite sets its password, with a fresh code from
`make reset-password EMAIL=...` each time it runs. With `AEGISNET_E2E_INGEST_TOKEN`, a token from
`make create-service-token NAME=e2e-sensor`, the suite also sends a sensor's report to the API at
`AEGISNET_API_URL` and looks for it above the queue; without one it skips that test.

It signs in **once per role** and reuses the session: the API allows 20 sign-ins per account and 50 per
address in fifteen minutes and fails closed there, and every sign-in through the page comes from the web
container's one address, so a suite that signed in per test would be measuring the rate limiter. Two of the
viewer's tests sign in again, one straight at the API to send a request the page would never offer, and one for
a session it can use up. The account test signs in four times as its own user. The suite turns pages faster than
a person does, so set `RATE_LIMIT_READ_PER_MIN=600` in `.env` on a stack you run this against, as CI does.

`AEGISNET_API_URL` defaults to `http://localhost:8000`; Compose sets it to `http://api:8000`.
It is a **server** variable on purpose — see ADR-026.

## Rules this app is held to

- `dangerouslySetInnerHTML`, `innerHTML` and `outerHTML` are banned by the linter (T-1.3).
  Every string rendered here came from a packet somebody else sent.
- Markdown is parsed into elements, never into HTML, and supports no links or images (T-4.4).
- Severity is a number and a word, and a status is a word, never colour alone; contrast is computed against WCAG AA
  in `src/app/contrast.test.ts` rather than asserted in a document.
- No script in the browser may be able to read a token, and no API address may reach it (T-2.4).
- The API decides what a role may do. This app only decides which controls to draw.
