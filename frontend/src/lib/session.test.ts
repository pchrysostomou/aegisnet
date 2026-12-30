import { describe, expect, it, vi } from "vitest";

import {
  ACCESS_COOKIE,
  NotAuthenticated,
  SESSION_COOKIE,
  addressOf,
  canWrite,
  cookieOptions,
  requireAccessToken,
  sessionCookies,
} from "./session";

const jar = vi.hoisted(() => new Map<string, { value: string }>());
vi.mock("next/headers", () => ({ cookies: () => Promise.resolve(jar) }));

describe("session cookies", () => {
  it("expires the access cookie with its token, a second early", () => {
    const [access] = sessionCookies("tok", 900, null);
    expect(access.name).toBe(ACCESS_COOKIE);
    expect(access.maxAge).toBe(899);
  });

  it("never writes a zero or negative lifetime", () => {
    expect(sessionCookies("tok", 1, null)[0].maxAge).toBe(1);
    expect(sessionCookies("tok", 0, null)[0].maxAge).toBe(1);
  });

  it("writes the session cookie only when the API rotated one", () => {
    expect(sessionCookies("tok", 900, null)).toHaveLength(1);
    const both = sessionCookies("tok", 900, "refresh-value");
    expect(both.map((cookie) => cookie.name)).toEqual([ACCESS_COOKIE, SESSION_COOKIE]);
    expect(both[1].maxAge).toBeGreaterThan(900);
  });

  it("keeps every cookie out of reach of script (T-2.4)", () => {
    const options = cookieOptions(900, "localhost:3000");
    expect(options.httpOnly).toBe(true);
    expect(options.sameSite).toBe("lax");
    expect(options.path).toBe("/");
  });

  it.each(["localhost:3000", "LOCALHOST", "127.0.0.1:3000", "127.0.0.1", "[::1]:3000"])(
    "can be kept by every browser on the machine that serves them, at %s",
    (address) => {
      expect(cookieOptions(900, address).secure).toBe(false);
    },
  );

  it.each([
    "aegisnet.example.test",
    "192.168.1.20:3000",
    "localhost.example.test",
    "127.0.0.1.example.test:3000",
    "localhost, aegisnet.example.test",
    "",
  ])("cross no network without https, at %j (T-2.4)", (address) => {
    expect(cookieOptions(900, address).secure).toBe(true);
  });

  it("go by where the browser was sent, not by where a proxy sent it on", () => {
    const behind = { host: "127.0.0.1:3000", "x-forwarded-host": "aegisnet.example.test" };
    expect(addressOf(new Headers(behind))).toBe("aegisnet.example.test");
    expect(addressOf(new Headers({ host: "localhost:3000" }))).toBe("localhost:3000");
    expect(addressOf(new Headers())).toBe("");
  });
});

describe("a call that needs a token", () => {
  it("is told apart when the session is over and when the API did not renew it", async () => {
    await expect(requireAccessToken()).rejects.toBeInstanceOf(NotAuthenticated);
    jar.set(SESSION_COOKIE, { value: "refresh" });
    await expect(requireAccessToken()).rejects.not.toBeInstanceOf(NotAuthenticated);
    jar.set(ACCESS_COOKIE, { value: "access" });
    expect(await requireAccessToken()).toBe("access");
  });
});

describe("canWrite", () => {
  it("lets an analyst and an admin act, and nobody else", () => {
    const base = { id: "1", email: "a@b.test", display_name: "A" };
    expect(canWrite({ ...base, role: "analyst" })).toBe(true);
    expect(canWrite({ ...base, role: "admin" })).toBe(true);
    expect(canWrite({ ...base, role: "viewer" })).toBe(false);
    expect(canWrite(null)).toBe(false);
  });
});
