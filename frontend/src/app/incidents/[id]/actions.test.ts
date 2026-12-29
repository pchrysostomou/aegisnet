import { beforeEach, describe, expect, it, vi } from "vitest";

import { ApiContractError, ApiError } from "@/lib/api/client";
import { NotAuthenticated } from "@/lib/session";

const revalidatePath = vi.hoisted(() => vi.fn());
vi.mock("next/cache", () => ({ revalidatePath }));
const changeStatus = vi.hoisted(() => vi.fn());
const addNote = vi.hoisted(() => vi.fn());
const generateBrief = vi.hoisted(() => vi.fn());
vi.mock("@/lib/api/incidents", () => ({ changeStatus, addNote, generateBrief }));

import { idle } from "./action-state";

const { moveStatus, requestBrief, writeNote } = await import("./actions");

const ID = "5a4419f6-af88-4b2b-bdab-672f20331af7";

function form(fields: Record<string, string>): FormData {
  const data = new FormData();
  data.set("from_status", "new");
  data.set("revision", "3");
  for (const [key, value] of Object.entries(fields)) data.set(key, value);
  return data;
}

beforeEach(() => {
  changeStatus.mockReset();
  addNote.mockReset();
  revalidatePath.mockReset();
});

describe("moveStatus", () => {
  it("passes a legal move to the API and reports success", async () => {
    changeStatus.mockResolvedValue({});
    const state = await moveStatus(idle, form({ id: ID, status: "triaging" }));
    expect(state).toEqual({ error: null, ok: true });
    expect(changeStatus).toHaveBeenCalledWith(
      ID,
      { from: "new", to: "triaging" },
      { reason: "", rememberServices: false, revision: 3 },
    );
  });

  it("sends a closure reason only with a closing status", async () => {
    changeStatus.mockResolvedValue({});
    await moveStatus(idle, form({ id: ID, status: "closed_benign", closure_reason: " known " }));
    expect(changeStatus).toHaveBeenCalledWith(
      ID,
      { from: "new", to: "closed_benign" },
      { reason: "known", rememberServices: false, revision: 3 },
    );
  });

  it("asks for silence only when somebody ticked the box", async () => {
    changeStatus.mockResolvedValue({});
    await moveStatus(idle, form({ id: ID, status: "closed_benign", remember_services: "on" }));
    expect(changeStatus).toHaveBeenCalledWith(
      ID,
      { from: "new", to: "closed_benign" },
      { reason: "", rememberServices: true, revision: 3 },
    );
  });

  it("refuses a closure reason on a move that closes nothing, before calling the API", async () => {
    const state = await moveStatus(idle, form({ id: ID, status: "triaging", closure_reason: "x" }));
    expect(state.ok).toBe(false);
    expect(state.error).toContain("closing status");
    expect(changeStatus).not.toHaveBeenCalled();
  });

  it("refuses a status the workflow does not have", async () => {
    const state = await moveStatus(idle, form({ id: ID, status: "resolved" }));
    expect(state.ok).toBe(false);
    expect(changeStatus).not.toHaveBeenCalled();
  });

  it("refuses a case reference that is not one", async () => {
    for (const id of ["", "../../etc", "not-a-uuid", `${ID}/x`]) {
      const state = await moveStatus(idle, form({ id, status: "triaging" }));
      expect(state.ok, id).toBe(false);
    }
    expect(changeStatus).not.toHaveBeenCalled();
  });

  it("repeats the workflow's own words when it refuses a move (409)", async () => {
    changeStatus.mockRejectedValue(
      new ApiError(409, "conflict", "new may become investigating, triaging, not contained"),
    );
    const state = await moveStatus(idle, form({ id: ID, status: "contained_recommended" }));
    expect(state.ok).toBe(false);
    expect(state.error).toContain("may become");
  });

  it.each([
    ["case_has_grown", "this case has grown since you opened it"],
    ["status_changed_concurrently", "this case has been moved since you opened it"],
  ])("shows the case as it is now when it answers %s", async (code, said) => {
    changeStatus.mockRejectedValue(new ApiError(409, code, said));
    const closing = form({ id: ID, status: "closed_benign" });
    const shown = `T${said.slice(1)}.`;
    expect(await moveStatus(idle, closing)).toEqual({ error: shown, ok: false });
    expect(revalidatePath).toHaveBeenCalledWith(`/incidents/${ID}`);

    revalidatePath.mockReset();
    changeStatus.mockRejectedValue(new ApiError(409, "conflict", "already the status"));
    await moveStatus(idle, closing);
    expect(revalidatePath).not.toHaveBeenCalled();
  });

  it("does not move a case without saying what was on the page", async () => {
    const wrong = [
      ...["", "0", "-1", "1.5", "three"].map((revision) => ({ revision })),
      ...["", "resolved"].map((from_status) => ({ from_status })),
    ];
    for (const shown of wrong) {
      const state = await moveStatus(idle, form({ id: ID, status: "closed_benign", ...shown }));
      expect(state.ok, JSON.stringify(shown)).toBe(false);
    }
    expect(changeStatus).not.toHaveBeenCalled();
  });

  it("does not repeat an unexpected server message back to the analyst", async () => {
    changeStatus.mockRejectedValue(new ApiError(500, "internal_error", "psycopg: relation x"));
    const state = await moveStatus(idle, form({ id: ID, status: "triaging" }));
    expect(state.error).toBe("The case could not be moved.");
    expect(state.error).not.toContain("psycopg");
  });

  it("explains a forbidden move in the role's terms", async () => {
    changeStatus.mockRejectedValue(new ApiError(403, "forbidden", "This action is not permitted."));
    const state = await moveStatus(idle, form({ id: ID, status: "triaging" }));
    expect(state.error).toContain("may not change a case");
  });
});

describe("writeNote", () => {
  it("sends the body as typed, whitespace and markdown intact", async () => {
    addNote.mockResolvedValue({});
    const body = ["line one", "", "- a", "- b", "", "`ioc`"].join("\n");
    const state = await writeNote(idle, form({ id: ID, body }));
    expect(state.ok).toBe(true);
    expect(addNote).toHaveBeenCalledWith(ID, body);
  });

  it("refuses an empty note without troubling the API", async () => {
    for (const body of ["", "   ", "\n\n"]) {
      const state = await writeNote(idle, form({ id: ID, body }));
      expect(state.ok).toBe(false);
    }
    expect(addNote).not.toHaveBeenCalled();
  });

  it("names the field when the server refuses the body (422)", async () => {
    addNote.mockRejectedValue(
      new ApiError(422, "validation_failed", "Request failed validation.", null, [
        { field: "body", issue: "a note needs something in it" },
      ]),
    );
    // A body this app is willing to send: only the server can know it is too long, or empty
    // once its own cleaning has run.
    const state = await writeNote(idle, form({ id: ID, body: "\u0007\u0007 x" }));
    expect(addNote).toHaveBeenCalled();
    expect(state.error).toBe("A note needs something in it.");
  });
});

describe("a request without an answer", () => {
  it("may have been carried out, and is not called a failure", async () => {
    for (const error of [
      new TypeError("fetch failed"),
      new DOMException("The operation was aborted due to timeout", "TimeoutError"),
      new ApiContractError("/notes", "shape"),
    ]) {
      addNote.mockRejectedValueOnce(error);
      const state = await writeNote(idle, form({ id: ID, body: "half a note" }));
      expect(state.ok).toBe(false);
      expect(state.error).toContain("see whether that was saved");
    }
    addNote.mockRejectedValueOnce(new ApiError(503, "service_unavailable", ""));
    const refused = await writeNote(idle, form({ id: ID, body: "half a note" }));
    expect(refused.error).toBe("The note could not be saved.");
  });
});

describe("a session that has ended", () => {
  it("is said on the case, because the sign-in page would replace a half-written note", async () => {
    const refused = new ApiError(401, "not_authenticated", "Authentication is required.");
    for (const error of [refused, new NotAuthenticated()]) {
      for (const call of [changeStatus, addNote, generateBrief]) call.mockRejectedValueOnce(error);
      for (const state of [
        await moveStatus(idle, form({ id: ID, status: "triaging" })),
        await writeNote(idle, form({ id: ID, body: "half a note" })),
        await requestBrief(idle, form({ id: ID })),
      ]) {
        expect(state.ok).toBe(false);
        expect(state.error).toContain("Sign in again in another tab");
      }
    }
  });
});
