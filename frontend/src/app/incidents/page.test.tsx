import { renderToStaticMarkup } from "react-dom/server";
import { expect, it, vi } from "vitest";

import IncidentsPage from "./page";

vi.mock("@/lib/api/incidents", () => ({
  listIncidents: () => Promise.resolve({ items: [], next_cursor: null }),
  getSensorHealth: () => Promise.reject(new Error("not asked here")),
}));
vi.mock("@/lib/session-ended", () => ({ signInAgainIfEnded: () => {} }));

const shown = async (search: Record<string, string>) =>
  renderToStaticMarkup(await IncidentsPage({ searchParams: Promise.resolve(search) }));

it("does not blame filters that nobody set for an empty queue", async () => {
  const html = await shown({});
  expect(html).toContain("No case yet.");
  expect(html).not.toContain("No case matches these filters.");
});

it.each([
  ["status", "new"],
  ["severity_min", "4"],
  ["open", "1"],
  ["cursor", "abc"],
])("says that nothing matches when %s is set", async (name, value) => {
  expect(await shown({ [name]: value })).toContain("No case matches these filters.");
});
