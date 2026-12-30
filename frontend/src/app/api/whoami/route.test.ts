import { beforeEach, expect, it, vi } from "vitest";

import { ACCESS_COOKIE } from "@/lib/session";

const jar = vi.hoisted(() => new Map<string, { value: string }>());
vi.mock("next/headers", () => ({ cookies: () => Promise.resolve(jar) }));

const { GET } = await import("./route");

const MARIA = {
  id: "7f1c5b0e-3a52-4d6b-9c1e-2f8a4b6d0c11",
  email: "maria@example.test",
  display_name: "Maria P.",
  role: "analyst",
};

beforeEach(() => {
  jar.clear();
  vi.stubGlobal("fetch", vi.fn());
});

it("says who is signed in, and tells nobody apart from an API that is away", async () => {
  expect((await GET()).status).toBe(401);
  expect(fetch).not.toHaveBeenCalled();

  jar.set(ACCESS_COOKIE, { value: "access" });
  vi.mocked(fetch).mockResolvedValueOnce(Response.json(MARIA));
  const maria = await GET();
  expect([maria.status, await maria.text()]).toEqual([200, MARIA.id]);
  expect(maria.headers.get("cache-control")).toBe("no-store");

  vi.mocked(fetch).mockResolvedValueOnce(Response.json({}, { status: 401 }));
  expect((await GET()).status).toBe(401);
  vi.mocked(fetch).mockResolvedValueOnce(Response.json({}, { status: 503 }));
  expect((await GET()).status).toBe(503);
  vi.mocked(fetch).mockRejectedValueOnce(new TypeError("fetch failed"));
  expect((await GET()).status).toBe(503);
});
