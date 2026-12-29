# ADR-054 — A page runs only what was sent with it

- Status: accepted
- Date: 2026-12-29
- Adds to [ADR-027](ADR-027-markdown-is-parsed-into-elements-never-into-html.md) (text that somebody else wrote never becomes
  markup) what is left when that fails

## Context

Nearly everything on a case was written by somebody else: the names a device asked for, the text of a signature, a note, a
model's words. None of it becomes markup. React writes it as text, Markdown is parsed into elements, and the linter refuses
the one way around both.

That is one wall. The day a change opens a hole in it, the browser runs whatever comes through, as whoever is looking. Such a
script could not read the session, which is in cookies that no script can read
([ADR-026](ADR-026-the-dashboard-holds-the-session-and-the-browser-holds-nothing.md)). It could close cases. A review of the
published version named this on 29 December 2026.

## Decision

1. **Every page of the dashboard says what it may run**, in a `Content-Security-Policy` with a random word that is
   another one each time (a nonce). `src/proxy.ts` makes it, because every page passes there, and Next.js puts the word on the
   scripts that it writes itself. A script without the word does not run. That goes for one that was written into the page, for
   a handler in an attribute and for a `javascript:` link. Only the files that the sign-in page is drawn with pass by, and
   their names are written to the end. An address that merely began like one of them brought a "not found" page without a policy.
2. **Nothing is allowed that no page uses.** The policy begins with `default-src 'none'` and then names scripts, styles,
   pictures, fonts, requests and forms, each from the dashboard's own address only. Markup that got in loads nothing from
   another machine and sends no form to one. The part of Next.js that resizes pictures is off, because no page has a picture
   for it.
3. **Every browser test watches over it.** The suite writes down what the browser refused, and a test that leaves something
   there has failed. One test puts hostile markup into a page on its way to the browser, as if the first wall had fallen, and
   looks that none of it ran, that nothing was loaded from another machine and that no form was sent. Another asks for
   addresses that lead nowhere and looks that the page that comes back has a policy as well.
4. **The dashboard draws "not found" and "something went wrong" itself.** Next.js has pages for both, with their styles written
   into the elements, and the policy refuses exactly that.

## Consequences

- A page has to be drawn when somebody asks for it. One that was made at build time could not carry the word. This changed
  nothing, because every page says who is signed in and was drawn that way already.
- Whoever adds a script, a font or a picture from somewhere else has to name the place in `src/proxy.ts`. Until then a browser
  test fails and says what was refused.
- What reads the API's answers stays on the server. The library that checks them tries `eval` as soon as a browser loads
  it, goes on without it when that is refused, and is 116 kB that no page needs. So a component that runs in the browser
  takes types from `src/lib/api/schemas.ts` and nothing else, or a browser test fails.
- While somebody develops the dashboard, React needs `eval` and the error overlay of Next.js brings its own styles, so
  `pnpm dev` allows both. The built one allows neither.

## What was not done

- **Forbidding that a page leads away.** Markup that got in could still be a link, or an instruction to open another address
  by itself (`<meta http-equiv="refresh">`), and what is there could look like the sign-in page. It could take something along
  as well. A form may lead back to the page it stands on, which puts what somebody types there into the page's address, and
  markup can say that this address goes along: `<meta name="referrer">` counts for more than the header that forbids it. A
  trial of both in Chromium did exactly that, and the policy had nothing to refuse. No directive forbids it. This wall keeps
  markup from acting as whoever is looking. The first one has to keep it out.
- **Being told of a refusal.** A browser can report what it refused. That takes a route which anybody may write to, and one
  more log that somebody has to read.
- **`upgrade-insecure-requests`.** The dashboard is served over plain http on one's own machine, which is where most people
  have it.
