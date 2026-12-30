import { beforeEach, describe, expect, it, vi } from "vitest";

import { ACCESS_COOKIE, CHALLENGE_COOKIE, SESSION_COOKIE } from "@/lib/session";

const jar = vi.hoisted(() => {
  const held = new Map<string, string>();
  return {
    held,
    get: (name: string) => (held.has(name) ? { value: held.get(name) } : undefined),
    set: vi.fn((name: string, value: string, options: { secure: boolean }) => {
      held.set(name, value);
      return options;
    }),
    delete: (name: string) => held.delete(name),
  };
});
const sentTo = vi.hoisted(() => ({ host: "localhost:3000" }));
vi.mock("next/headers", () => ({
  cookies: () => Promise.resolve(jar),
  headers: () => Promise.resolve(new Headers(sentTo)),
}));
vi.mock("next/navigation", () => ({
  redirect: (to: string) => {
    throw new Error(`redirect ${to}`);
  },
}));

import { start } from "./state";

const { signIn, signOut } = await import("./actions");

const CREDENTIALS = { step: "password", email: "ana@example.test", password: "correct horse" };
const TOKENS = { access_token: "access", token_type: "bearer", expires_in: 900 };

function form(fields: Record<string, string>): FormData {
  const data = new FormData();
  for (const [key, value] of Object.entries(fields)) data.set(key, value);
  return data;
}

/** The API's next answer, as it would arrive. */
function answer(status: number, body: unknown, cookie?: string) {
  const headers = new Headers({ "content-type": "application/json" });
  if (cookie) headers.append("set-cookie", cookie);
  vi.mocked(fetch).mockResolvedValueOnce(new Response(JSON.stringify(body), { status, headers }));
}
const refuse = (status: number, code: string) =>
  answer(status, { error: { code, message: "", correlation_id: null, details: [] } });
const sent = () => JSON.parse(vi.mocked(fetch).mock.lastCall?.[1]?.body as string) as unknown;

beforeEach(() => {
  jar.held.clear();
  vi.stubGlobal("fetch", vi.fn());
});

describe("signing in with a password alone", () => {
  it("writes the session and goes where the analyst was heading, if this app has such a place", async () => {
    for (const [next, to] of [
      ["/assets", "/assets"],
      ["//evil.test", "/incidents"],
    ]) {
      answer(200, TOKENS, "aegisnet_refresh=refresh; HttpOnly");
      await expect(signIn(start, form({ ...CREDENTIALS, next }))).rejects.toThrow(`redirect ${to}`);
      expect(Object.fromEntries(jar.held)).toEqual({
        [ACCESS_COOKIE]: "access",
        [SESSION_COOKIE]: "refresh",
      });
    }
  });

  it("writes cookies that every browser keeps on this machine, and that need https anywhere else", async () => {
    for (const [host, secure] of [
      ["localhost:3000", false],
      ["aegisnet.example.test", true],
    ] as const) {
      sentTo.host = host;
      jar.set.mockClear();
      answer(200, TOKENS, "aegisnet_refresh=refresh; HttpOnly");
      await expect(signIn(start, form(CREDENTIALS))).rejects.toThrow("redirect");
      expect(jar.set.mock.calls.map((call) => call[2].secure)).toEqual([secure, secure]);
    }
    sentTo.host = "localhost:3000";
  });

  it("says the same for a wrong password, an unknown account and a locked one (T-2.1)", async () => {
    refuse(401, "invalid_credentials");
    const state = await signIn(start, form(CREDENTIALS));
    expect(state).toEqual({
      step: "password",
      error: "Those credentials were not accepted.",
      email: CREDENTIALS.email,
    });
    refuse(429, "rate_limited");
    expect((await signIn(start, form(CREDENTIALS))).error).toContain("Too many attempts");
    expect(jar.held.size).toBe(0);
  });
});

describe("signing in with a second step", () => {
  const code = (value: string) => form({ step: "code", code: value, next: "/audit" });

  async function givePassword() {
    answer(200, { mfa_required: true, challenge: "signed.challenge", expires_in: 300 });
    return signIn(start, form(CREDENTIALS));
  }

  it("keeps the challenge in a cookie and signs nobody in yet", async () => {
    expect(await givePassword()).toMatchObject({ step: "code", error: null });
    expect([...jar.held.keys()]).toEqual([CHALLENGE_COOKIE]);
  });

  it("trades the challenge and a code for a session, once however often they are sent", async () => {
    const state = await givePassword();
    answer(200, TOKENS, "aegisnet_refresh=refresh; HttpOnly");
    await expect(signIn(state, code(" 123456 "))).rejects.toThrow("redirect /audit");
    expect(sent()).toEqual({ challenge: "signed.challenge", code: "123456" });
    expect(jar.held.get(ACCESS_COOKIE)).toBe("access");
    expect(jar.held.get(SESSION_COOKIE)).toBe("refresh");

    vi.mocked(fetch).mockClear();
    await expect(signIn(state, code("123456"))).rejects.toThrow("redirect /audit");
    expect(fetch).not.toHaveBeenCalled();
    expect(jar.held.get(SESSION_COOKIE)).toBe("refresh");
  });

  it("lets somebody try the next code after a wrong one", async () => {
    const state = await givePassword();
    refuse(401, "invalid_credentials");
    const after = await signIn(state, code("000000"));
    expect(after.step).toBe("code");
    expect(after.error).toContain("works once");
    expect(jar.held.has(CHALLENGE_COOKIE)).toBe(true);
  });

  it("goes back to the password when the challenge is no longer good", async () => {
    const state = await givePassword();
    refuse(401, "challenge_expired");
    const again = await signIn(state, code("654321"));
    expect(again).toMatchObject({ step: "password", email: CREDENTIALS.email });
    expect(jar.held.size).toBe(0);

    vi.mocked(fetch).mockClear();
    expect((await signIn(state, code("654321"))).step).toBe("password");
    expect(fetch).not.toHaveBeenCalled();
  });
});

it("signing out drops the session here also when the API is not there to be told", async () => {
  vi.mocked(fetch).mockRejectedValue(new TypeError("fetch failed"));
  for (const names of [[ACCESS_COOKIE, SESSION_COOKIE], [SESSION_COOKIE]]) {
    for (const name of names) jar.held.set(name, "still good");
    await expect(signOut()).rejects.toThrow("redirect /login");
    expect(jar.held.size).toBe(0);
  }
});

it("an unreachable API is not reported as a wrong password", async () => {
  vi.mocked(fetch).mockRejectedValueOnce(new TypeError("fetch failed"));
  expect((await signIn(start, form(CREDENTIALS))).error).toContain("could not be reached");
});
