/**
 * Who is logged in, and how this app keeps that true (T-2.4).
 *
 * The API issues a short-lived bearer token and a rotating refresh cookie. Next keeps both in
 * its own `HttpOnly`, `SameSite=Lax` cookies: the browser sends them back, and no script in it
 * can read them. The page itself therefore carries no credential, and an XSS bug — what a
 * dashboard of attacker-written text is most exposed to — cannot exfiltrate one.
 *
 * The access cookie goes a second before its token does, so "no access cookie" and "the token
 * is spent" are the same condition and there is nothing to keep in step. When it goes and the
 * refresh cookie remains, `proxy.ts` renews the pair before the page renders.
 */
import { cookies } from "next/headers";

import { apiRequest, refreshCookieFrom, type ApiResponse } from "./api/client";
import {
  currentUser,
  loginAnswer,
  tokenResponse,
  type CurrentUser,
  type TokenResponse,
} from "./api/schemas";

export const ACCESS_COOKIE = "aegisnet_access";
export const SESSION_COOKIE = "aegisnet_session";
/** Between the two steps of signing in: proof that the password was right. It opens nothing on
 * its own, and like the other two it stays out of reach of script. */
export const CHALLENGE_COOKIE = "aegisnet_challenge";

/** Long enough to outlive a shift, short enough that a forgotten tab does not stay live for
 * ever. The API's own refresh token is the real authority; this only bounds the cookie. */
const SESSION_MAX_AGE_SECONDS = 12 * 60 * 60;

/** A second of slack, so a token is never presented in the instant it expires. */
const EXPIRY_SKEW_SECONDS = 1;

export interface SessionCookie {
  name: string;
  value: string;
  maxAge: number;
}

export function sessionCookies(accessToken: string, expiresIn: number, refresh: string | null) {
  const written: SessionCookie[] = [
    {
      name: ACCESS_COOKIE,
      value: accessToken,
      maxAge: Math.max(1, expiresIn - EXPIRY_SKEW_SECONDS),
    },
  ];
  if (refresh) {
    written.push({ name: SESSION_COOKIE, value: refresh, maxAge: SESSION_MAX_AGE_SECONDS });
  }
  return written;
}

/** The names a browser has for the machine it runs on. */
const THIS_MACHINE = /^(?:localhost|127(?:\.\d{1,3}){3}|\[::1\])(?::\d+)?$/i;

/** Where the browser was sent, which is not where a proxy in front of this app sends it on. */
export function addressOf(headers: Pick<Headers, "get">): string {
  return headers.get("x-forwarded-host") ?? headers.get("host") ?? "";
}

export function cookieOptions(maxAge: number, address: string) {
  return {
    httpOnly: true,
    sameSite: "lax" as const,
    // The stack is served over http on this machine. Not every browser keeps a `Secure` cookie from
    // there (older versions of Safari do not), and one that does not could never sign in. Nothing
    // crosses a network on the way. Every other address gets the flag.
    secure: !THIS_MACHINE.test(address),
    path: "/",
    maxAge,
  };
}

export async function readAccessToken(): Promise<string | null> {
  return (await cookies()).get(ACCESS_COOKIE)?.value ?? null;
}

export async function readSessionToken(): Promise<string | null> {
  return (await cookies()).get(SESSION_COOKIE)?.value ?? null;
}

export class NotAuthenticated extends Error {
  constructor() {
    super("no session");
    this.name = "NotAuthenticated";
  }
}

/** The token for a call that makes no sense without one. */
export async function requireAccessToken(): Promise<string> {
  const accessToken = await readAccessToken();
  if (!accessToken) throw new NotAuthenticated();
  return accessToken;
}

function fromTokens({ data, setCookie }: ApiResponse<TokenResponse>): SessionCookie[] {
  return sessionCookies(data.access_token, data.expires_in, refreshCookieFrom(setCookie));
}

/** What a right password earns: a session, or for an account with two-step sign-in the
 * challenge that a code has to follow. The caller writes the cookies either way. */
export interface PasswordStep {
  signedIn: boolean;
  cookies: SessionCookie[];
}

export async function login(email: string, password: string): Promise<PasswordStep> {
  const { data, setCookie } = await apiRequest("/api/v1/auth/login", {
    schema: loginAnswer,
    method: "POST",
    body: { email, password },
  });
  if ("access_token" in data) {
    return { signedIn: true, cookies: fromTokens({ data, setCookie }) };
  }
  const challenge = { name: CHALLENGE_COOKIE, value: data.challenge, maxAge: data.expires_in };
  return { signedIn: false, cookies: [challenge] };
}

/** The second step: a code from the phone, or a recovery code. */
export async function finishLogin(challenge: string, code: string): Promise<SessionCookie[]> {
  return fromTokens(
    await apiRequest("/api/v1/auth/login/mfa", {
      schema: tokenResponse,
      method: "POST",
      body: { challenge, code },
    }),
  );
}

/** How long the answer to a renewal is kept for requests that were already on their way with the
 * old cookie. Well inside the thirty seconds for which the API still takes an expired token. */
const RENEWAL_KEPT_MS = 10_000;

const renewals = new Map<string, Promise<SessionCookie[]>>();

/** A new pair for a spent one, asked for once however many requests need it.
 *
 * A refresh token counts once. A second use is what a stolen token looks like, and the API ends
 * the session for everybody who holds it (ADR-016). A browser sends several requests at a time,
 * and after a quiet quarter of an hour every one of them carries the same spent pair. The first
 * asks; the others get its answer. This is the only process that holds these cookies, so its
 * memory is enough. */
export function renew(sessionToken: string): Promise<SessionCookie[]> {
  const asked = renewals.get(sessionToken);
  if (asked) return asked;
  const renewal = apiRequest("/api/v1/auth/refresh", {
    schema: tokenResponse,
    method: "POST",
    refreshCookie: sessionToken,
  }).then(fromTokens);
  const forget = () => renewals.delete(sessionToken);
  renewals.set(sessionToken, renewal);
  renewal.then(() => setTimeout(forget, RENEWAL_KEPT_MS).unref(), forget);
  return renewal;
}

/** Ask the API to revoke the chain. Best effort: the cookies are cleared either way, because a
 * logout that leaves a live cookie behind because the network hiccuped is not a logout. */
export async function revoke(accessToken: string | null, sessionToken: string | null) {
  if (!accessToken) return;
  try {
    await apiRequest("/api/v1/auth/logout", {
      schema: tokenResponse.optional(),
      method: "POST",
      accessToken,
      refreshCookie: sessionToken,
    });
  } catch {
    // Nothing to tell the analyst: their session is over on this side regardless.
  }
}

export async function currentUserOrNull(): Promise<CurrentUser | null> {
  const accessToken = await readAccessToken();
  if (!accessToken) return null;
  try {
    const { data } = await apiRequest("/api/v1/auth/me", { schema: currentUser, accessToken });
    return data;
  } catch {
    return null;
  }
}

/** Analyst and admin may change a case; a viewer may not (SECURITY.md, ADR-024). The server
 * enforces it — this only decides whether to draw a control the API would refuse. */
export function canWrite(user: CurrentUser | null): boolean {
  return user?.role === "analyst" || user?.role === "admin";
}
