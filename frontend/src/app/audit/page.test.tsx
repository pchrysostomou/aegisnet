import { renderToStaticMarkup } from "react-dom/server";
import { expect, it, vi } from "vitest";

import type { AuditRow } from "@/lib/api/schemas";

import AuditPage from "./page";

const read = vi.hoisted(() => ({ listAudit: vi.fn() }));
vi.mock("@/lib/api/inventory", () => read);
vi.mock("@/lib/session", () => ({ currentUserOrNull: () => Promise.resolve({ role: "admin" }) }));

const ACTOR = "0c1f7b8e-4a39-4a3e-9f1d-6f3f6a2f8b11";
const ROW: AuditRow = {
  id: 7,
  occurred_at: "2026-09-05T09:00:00Z",
  action: "incident.status_changed",
  target_type: "incident",
  target_id: "5e0b1a52-7a0c-4a5e-8a55-0d8a8d9c2f10",
  result: "success",
  detail: { to: "closed_benign" },
  actor_user_id: ACTOR,
  actor_token_id: null,
  actor_name: "Maria P.",
  actor_ip: null,
  correlation_id: null,
};

async function shown(...items: AuditRow[]) {
  read.listAudit.mockResolvedValue({ items, next_cursor: null });
  return renderToStaticMarkup(await AuditPage({ searchParams: Promise.resolve({}) }));
}

it("names whoever acted, and keeps the id that says which account it was", async () => {
  const html = await shown(ROW);
  expect(html).toContain("<strong>Maria P.</strong>");
  expect(html).toContain(ACTOR);
  const nobody = await shown({ ...ROW, actor_user_id: null, actor_name: null });
  expect(nobody).toContain('<span class="actor-id mono">—</span>');
  expect(nobody).not.toContain("<strong>");
});

it("shows a name that hides something as it is", async () => {
  expect(await shown({ ...ROW, actor_name: "Ana\u202ebank" })).not.toContain("\u202e");
});

it("lets a narrow column end the line between the two parts of an action's name", async () => {
  expect(await shown(ROW)).toContain('incident.<wbr aria-hidden="true"/>status_changed');
});

it("gives every value its heading, for the phone, where the row of headings is gone", async () => {
  const html = await shown(ROW);
  const headings = [...html.matchAll(/<th scope="col">([^<]+)<\/th>/g)].map((match) => match[1]);
  const labels = [...html.matchAll(/<td[^>]* data-label="([^"]+)"/g)].map((match) => match[1]);
  expect(labels).toEqual(headings);
  expect(html).toContain('<table class="stacks">');
});
