# AegisNet — analyst dashboard

Next.js App Router, React 19, TypeScript. Built in Milestone 4 and extended in Milestone 5
(the brief panel and the Markdown export); the decision it rests on is
[ADR-026](../docs/adr/ADR-026-the-dashboard-holds-the-session-and-the-browser-holds-nothing.md).

## What is here today (Chunks 18 – 20 and 24)

- **Sign in and sign out.** The API's access token and refresh cookie are kept in this app's own
  `HttpOnly` cookies. The browser never holds a credential and never learns the API's address.
- **The incident queue**: every case correlation opened, newest first, filtered by status,
  minimum severity and open-only, paginated by the API's keyset cursor.
- **The boundary**: `src/lib/api/schemas.ts` restates the API's DTOs as zod schemas and every
  response is parsed before a component sees it.
- **The case view** (Chunk 19): the linked alerts, the timeline, and the notes analysts wrote.
  An analyst also gets a status control — offering exactly the moves the API listed in
  `allowed_transitions`, never a list computed here — and a note form. A viewer gets neither,
  and is told why.
- **`SafeMarkdown`** ([ADR-027](../docs/adr/ADR-027-markdown-is-parsed-into-elements-never-into-html.md)):
  a small markdown grammar parsed straight into React elements. No HTML string is produced
  anywhere, so hostile markdown cannot become markup. No links and no images, on purpose.

- **The asset inventory** and the **admin-only audit viewer** (Chunk 20).
- **The investigation brief panel** (Chunk 24,
  [ADR-032](../docs/adr/ADR-032-the-report-changes-nothing-and-escapes-everything.md)): the
  summary, claims, recommendations and sources of the newest brief, with every uncited external
  claim tagged `UNVERIFIED` and the committed offline sample labelled as not-a-model. Model
  prose goes through `SafeMarkdown` like an analyst's note. Only an analyst is offered the
  control that asks for one.
- **`CitationList`**: the first and only anchor to somewhere else this app draws. A source is a
  link when it is `https` — parsed with `new URL`, not prefix-matched — and carries
  `rel="noopener noreferrer nofollow"` and `target="_blank"`; anything else is printed as text
  with a line saying why.
- **The Markdown export**: `/incidents/[id]/report.md` is a route handler in this app, not a
  link to the API. The browser never learns the API's address, so the bytes come through here.
- **A browser suite** (Chunk 20, [ADR-028](../docs/adr/ADR-028-a-browser-suite-for-what-the-other-tests-cannot-see.md)):
  twenty-one Playwright tests against a running stack, covering what the unit tests cannot —
  a stored payload rendering inert, a viewer offered no control, keyboard operation, a brief
  generated and shown as the offline sample it is, and one case exported twice to the same bytes.

## Layout

| Path | What it is |
|---|---|
| `src/app/login/` | The form, its server actions, and the only client component here |
| `src/app/incidents/` | The queue and its filters, server-rendered |
| `src/app/incidents/[id]/` | The case view, its server actions, the three controls an analyst gets, and the `report.md` route handler |
| `src/components/` | Badges, timestamps, `SafeMarkdown`, the brief panel and the citation list — display only, no data access |
| `src/lib/api/` | The one module that talks to the API, and the schemas it parses with |
| `src/lib/session.ts` | Cookie names, lifetimes and the role check the UI draws controls from |
| `src/app/assets/`, `src/app/audit/` | The inventory, and the audit trail an admin reads |
| `e2e/` | The browser suite; `playwright/.auth/` holds live sessions and is gitignored |
| `src/proxy.ts` | Rotates an expired session before the render and redirects signed-out users to `/login` |

## Commands

```bash
pnpm install          # the locked set
pnpm dev              # http://localhost:3000, expects the API at AEGISNET_API_URL
pnpm typecheck        # tsc --noEmit
pnpm lint             # eslint, including the dangerouslySetInnerHTML ban (T-1.3)
pnpm test             # vitest
pnpm build            # next build (standalone, for the container)
pnpm e2e:install      # Chromium, once — nothing else installs it, and CI runs this step
pnpm e2e              # Playwright against a running stack (see below)
pnpm e2e:shots        # regenerate docs/screenshots/ from the committed scenario
```

The browser suite needs a stack with cases in it — `make up && make migrate && make demo-scenario`,
which is the chain the `e2e` CI job runs, because every spec opens a case by clicking an `AEG-`
link and `make up` alone neither migrates nor loads anything. It also needs Chromium, once:
`pnpm e2e:install`. Then two accounts, whose credentials it takes from the
environment with no default — a misconfigured run should fail with a sentence, not silently
test an anonymous session:

```bash
AEGISNET_E2E_ANALYST=analyst@lab.example.test AEGISNET_E2E_ANALYST_PASSWORD=... \
AEGISNET_E2E_VIEWER=viewer@lab.example.test  AEGISNET_E2E_VIEWER_PASSWORD=... \
  pnpm e2e
```

It signs in **once per role** and reuses the session: the API allows five logins per account
per fifteen minutes and fails closed there, so a suite that signed in per test would be
measuring the rate limiter.

`AEGISNET_API_URL` defaults to `http://localhost:8000`; Compose sets it to `http://api:8000`.
It is a **server** variable on purpose — see ADR-026.

## Rules this app is held to

- `dangerouslySetInnerHTML`, `innerHTML` and `outerHTML` are banned by the linter (T-1.3).
  Every string rendered here came from a packet somebody else sent.
- Markdown is parsed into elements, never into HTML, and supports no links or images (T-4.4).
- Severity is a number and a word, never colour alone; contrast is computed against WCAG AA
  in `src/app/contrast.test.ts` rather than asserted in a document.
- No token, and no API address, may reach the browser (T-2.4).
- Severity and status are shown as words as well as colour; contrast meets WCAG AA.
- The API decides what a role may do. This app only decides which controls to draw.
