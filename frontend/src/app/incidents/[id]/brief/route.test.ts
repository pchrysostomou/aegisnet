import { beforeEach, describe, expect, it, vi } from "vitest";

import { ApiError } from "@/lib/api/client";
import { BY_SCRIPT } from "@/lib/form";
import { NotAuthenticated } from "@/lib/session";

const generateBrief = vi.hoisted(() => vi.fn());
vi.mock("@/lib/api/incidents", () => ({ generateBrief }));

const { POST } = await import("./route");

const ID = "5a4419f6-af88-4b2b-bdab-672f20331af7";
const OURS = { [BY_SCRIPT]: "fetch" };

const ask = (id = ID, headers: Record<string, string> = OURS) =>
  POST(new Request("http://localhost:3000/", { method: "POST", headers }), {
    params: Promise.resolve({ id }),
  });

beforeEach(() => {
  generateBrief.mockReset();
});

describe("asking for a brief", () => {
  it("begins its answer before the brief is there, so that new cookies do not wait", async () => {
    let theBriefIsThere = () => {};
    generateBrief.mockReturnValue(
      new Promise<void>((resolve) => {
        theBriefIsThere = resolve;
      }),
    );
    const reader = (await ask()).body?.pipeThrough(new TextDecoderStream()).getReader();
    const first = await reader?.read();
    expect(first?.value).toBe(" ");
    expect(generateBrief).toHaveBeenCalledWith(ID);

    theBriefIsThere();
    const rest = await reader?.read();
    expect(JSON.parse(`${first?.value ?? ""}${rest?.value ?? ""}`)).toEqual({
      error: null,
      ok: true,
    });
  });

  it("is refused to a page from elsewhere, which cannot send our header (T-2.4)", async () => {
    const response = await ask(ID, { origin: "http://localhost:8080" });
    expect(response.status).toBe(403);
    expect(generateBrief).not.toHaveBeenCalled();
  });

  it("refuses a case reference that is not one", async () => {
    for (const id of ["", "../../etc", "not-a-uuid", `${ID}/x`]) {
      expect(await (await ask(id)).json(), id).toEqual({
        error: "That case reference is not valid.",
        ok: false,
      });
    }
    expect(generateBrief).not.toHaveBeenCalled();
  });

  it("says that a daily limit was reached, because only the next day helps", async () => {
    const words = "Too many requests. Retry after the indicated number of seconds.";
    generateBrief.mockRejectedValueOnce(new ApiError(429, "rate_limited", words));
    expect(await (await ask()).json()).toEqual({
      error: expect.stringMatching(/only so many in one day.*Tomorrow it works again\.$/) as string,
      ok: false,
    });
  });

  it("says that the session has ended, or that it was refused, and not why (T-2.7)", async () => {
    const refusals: [Error, string][] = [
      [new NotAuthenticated(), "Sign in again in another tab"],
      [new ApiError(401, "not_authenticated", "Authentication is required."), "Sign in again"],
      [new ApiError(500, "internal_error", "psycopg: relation x"), "could not be requested."],
      [new TypeError("fetch failed"), "AegisNet did not answer."],
    ];
    for (const [refusal, said] of refusals) {
      generateBrief.mockRejectedValueOnce(refusal);
      expect(await (await ask()).json()).toEqual({
        error: expect.stringContaining(said) as string,
        ok: false,
      });
    }
  });
});
