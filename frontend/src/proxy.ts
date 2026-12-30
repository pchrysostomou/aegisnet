/**
 * Keeps a session alive, and keeps everything else behind one.
 *
 * A server component cannot write a cookie, so a token that expires mid-render has nowhere to
 * put its replacement. The proxy runs before the render, renews the pair when the
 * short-lived access cookie has gone and the session cookie has not, and hands the refreshed
 * request on. The alternative — bouncing an analyst to the login form every fifteen minutes —
 * would teach them to keep a password manager open on the incident queue.
 *
 * Only the API can say that a session is over, and it says so with a `401`. An API that is
 * restarting has said nothing, so the cookies stay and the browser tries again (ADR-042).
 *
 * This is a convenience, not the boundary. The API refuses every request on its own
 * permissions; a forged or edited cookie buys nothing, and no page trusts what this file says.
 *
 * Two things here are written the long way on purpose, because both handle attacker-controlled
 * input. The redirect target is assembled from a cloned URL whose path and query this file
 * sets, so no part of the request's own path reaches the `Location` header unexamined. And the
 * onward cookie header is rebuilt from parsed name/value pairs rather than by echoing the
 * header the browser sent.
 */
import { NextResponse, type NextRequest } from "next/server";

import { ApiError } from "@/lib/api/client";
import { BY_SCRIPT } from "@/lib/form";
import { isWorthRemembering, safeNext } from "@/lib/safe-path";
import {
  ACCESS_COOKIE,
  SESSION_COOKIE,
  addressOf,
  cookieOptions,
  renew,
  type SessionCookie,
} from "@/lib/session";

/** Reachable without a session. Everything else redirects to the login form. */
const PUBLIC_PATHS = ["/login", "/reset", "/api/health"];

/** `/login` on this same origin, carrying where the analyst was going — rebuilt by `safeNext`,
 * never copied. `search` is cleared first so nothing the caller appended survives. */
function loginUrl(request: NextRequest, pathname: string, expired: boolean): URL {
  const login = request.nextUrl.clone();
  login.pathname = "/login";
  login.search = "";
  if (expired) login.searchParams.set("expired", "1");
  if (isWorthRemembering(pathname)) login.searchParams.set("next", safeNext(pathname));
  return login;
}

/** Whether a script of the page is sending something: a form, or the question for a brief. It goes
 * on also when the session is over or could not be renewed: the script cannot follow a redirect or
 * show another page, and everything typed on this one would be lost. Whatever takes it in asks the
 * API, is refused like anybody else, and says so. Signing out needs no answer from the API. */
function isForm(request: NextRequest): boolean {
  const { headers, method } = request;
  return method === "POST" && (headers.has("next-action") || headers.has(BY_SCRIPT));
}

/** The cookie header for the onward request: every cookie the browser sent, with this app's
 * two replaced by the new pair. Built from parsed pairs, so the browser's raw header is
 * never spliced into an outgoing one. */
function renewedCookieHeader(request: NextRequest, renewed: readonly SessionCookie[]): string {
  const replaced = new Map(renewed.map((cookie) => [cookie.name, cookie.value]));
  const pairs = request.cookies
    .getAll()
    .filter((cookie) => !replaced.has(cookie.name))
    .map((cookie) => [cookie.name, cookie.value] as const);
  return [...pairs, ...replaced].map(([name, value]) => `${name}=${value}`).join("; ");
}

const RETRY_SECONDS = 10;

/** What a page may load and run, sent with every one of them (T-4.4, ADR-054).
 *
 * Text from a log is drawn as text, and this is for the day somebody gets that wrong. A script runs
 * when it carries the word of this one answer, or when such a script loaded it. Text that became
 * markup knows no such word, and it loads nothing from another machine and sends no form to one. It
 * could still lead the reader to another address, and no policy can forbid that. */
function contentPolicy(nonce: string): string {
  // `pnpm dev` alone: React rebuilds stack traces with `eval`, and Next's error overlay brings its
  // own styles.
  const developing = process.env.NODE_ENV === "development";
  return [
    "default-src 'none'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${developing ? " 'unsafe-eval'" : ""}`,
    `style-src 'self' ${developing ? "'unsafe-inline'" : `'nonce-${nonce}'`}`,
    "img-src 'self'",
    "font-src 'self'",
    "connect-src 'self'",
    "form-action 'self'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
  ].join("; ");
}

/** Written out here and not a page of the app: a rewrite loses its status, and a page would ask
 * the API who is reading it. Nothing of the request is in it. */
const unavailablePage = (nonce: string) => `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="${RETRY_SECONDS}">
<link rel="icon" type="image/svg+xml" href="/icon.svg">
<title>Not available — AegisNet</title>
<style nonce="${nonce}">
:root { color-scheme: light dark; }
body { max-width: 34rem; margin: 18vh auto 0; padding: 0 1.25rem; font: 1rem/1.6 system-ui, sans-serif; }
</style>
</head>
<body>
<main>
<h1>AegisNet is not available right now</h1>
<p role="status">You are still signed in. This page tries again every ${RETRY_SECONDS} seconds.</p>
<p><a href="">Try again now</a></p>
</main>
</body>
</html>
`;

function unavailable(nonce: string): NextResponse {
  return new NextResponse(unavailablePage(nonce), {
    status: 503,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "Retry-After": String(RETRY_SECONDS),
    },
  });
}

export async function proxy(request: NextRequest) {
  const nonce = crypto.randomUUID();
  const policy = contentPolicy(nonce);
  // Next reads the policy from the request it renders, and gives its own scripts the nonce.
  const headers = new Headers(request.headers);
  headers.set("content-security-policy", policy);
  const response = await answer(request, headers, nonce);
  response.headers.set("Content-Security-Policy", policy);
  return response;
}

/** The answer to a request, or the request handed on to its page with these `headers`. */
async function answer(request: NextRequest, headers: Headers, nonce: string) {
  const onward = () => NextResponse.next({ request: { headers } });
  const pathname = request.nextUrl.pathname;
  if (PUBLIC_PATHS.some((path) => pathname === path || pathname.startsWith(`${path}/`))) {
    return onward();
  }

  if (request.cookies.has(ACCESS_COOKIE)) return onward();

  const session = request.cookies.get(SESSION_COOKIE)?.value;
  if (!session) {
    if (isForm(request)) return onward();
    return NextResponse.redirect(loginUrl(request, pathname, false));
  }

  let renewed: SessionCookie[];
  try {
    renewed = await renew(session);
  } catch (error) {
    // A refresh token the API will not honour is a session that is over — including the case
    // where it was replayed and the API revoked the whole chain on purpose.
    const over = error instanceof ApiError && error.isUnauthenticated;
    if (isForm(request)) {
      // Without the session if that is over, so that the two can be told apart
      // (`requireAccessToken`). The browser keeps its cookies until the next page is asked for,
      // because taking them away here would draw this one again.
      if (over) request.cookies.delete(SESSION_COOKIE);
      headers.set("cookie", request.cookies.toString());
      return onward();
    }
    if (!over) return unavailable(nonce);
    const response = NextResponse.redirect(loginUrl(request, pathname, true));
    response.cookies.delete(ACCESS_COOKIE);
    response.cookies.delete(SESSION_COOKIE);
    return response;
  }

  // The new cookies go on both the onward request and the response: the former so this render
  // sees them, the latter so the browser keeps them.
  headers.set("cookie", renewedCookieHeader(request, renewed));
  const response = onward();
  const address = addressOf(request.headers);
  for (const cookie of renewed) {
    response.cookies.set(cookie.name, cookie.value, cookieOptions(cookie.maxAge, address));
  }
  return response;
}

export const config = {
  // Everything but the files that the sign-in page is drawn with. The names are written to their
  // end, because whatever else begins like one of them is a page, and no page goes without a policy.
  matcher: ["/((?!_next/static/|icon\\.svg$).*)"],
};
