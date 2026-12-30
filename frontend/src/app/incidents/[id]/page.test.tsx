import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, expect, it, vi } from "vitest";

import type { IncidentDetail, Note, TimelineEntry } from "@/lib/api/schemas";

import IncidentPage from "./page";

const read = vi.hoisted(() => ({
  getIncident: vi.fn(),
  listNotes: vi.fn(),
  listBriefs: vi.fn(),
  listRules: vi.fn(),
}));
vi.mock("@/lib/api/incidents", () => read);
vi.mock("@/lib/session", () => ({
  currentUserOrNull: () => Promise.resolve({ role: "viewer" }),
  canWrite: () => false,
}));
vi.mock("@/lib/session-ended", () => ({ signInAgainIfEnded: () => {} }));
vi.mock("./actions", () => ({ moveStatus: vi.fn(), writeNote: vi.fn(), askForBrief: vi.fn() }));

const ID = "5e0b1a52-7a0c-4a5e-8a55-0d8a8d9c2f10";
const MARIA = "0c1f7b8e-4a39-4a3e-9f1d-6f3f6a2f8b11";
const AT = "2026-09-05T10:00:00Z";

const CASE: IncidentDetail = {
  id: ID,
  case_number: "AEG-2026-0001",
  title: "Port scan from 10.10.0.42",
  status: "closed_benign",
  severity: 3,
  severity_rationale: {},
  correlation_key: "src_ip=10.10.0.42",
  window_start: AT,
  window_end: AT,
  distinct_rule_count: 1,
  primary_asset_id: null,
  assigned_to: null,
  closed_at: AT,
  closure_reason: "a planned test",
  created_at: AT,
  updated_at: AT,
  services: [],
  names: [],
  signatures: [],
  alerts: [],
  timeline: [],
  timeline_truncated: false,
  revision: 3,
  allowed_transitions: ["investigating"],
  brief_offer: null,
};
const MOVED: TimelineEntry = {
  id: "9d6a3c5e-90bb-4f0e-8f2b-1f0f0f6d1c01",
  occurred_at: AT,
  entry_type: "status_change",
  summary: "Status changed from new to closed_benign",
  detail: { from: "new", to: "closed_benign", closure_reason: "a planned test" },
  alert_id: null,
  actor_user_id: MARIA,
  actor_name: "Maria P.",
  created_at: AT,
};

type Shown = { timeline?: TimelineEntry[]; notes?: Note[]; older?: string };

async function shown({ timeline = [], notes = [], older }: Shown) {
  read.getIncident.mockResolvedValue({ ...CASE, timeline });
  read.listNotes.mockResolvedValue({ items: notes, next_cursor: older ?? null });
  return renderToStaticMarkup(await IncidentPage({ params: Promise.resolve({ id: ID }) }));
}

beforeEach(() => {
  read.listBriefs.mockResolvedValue([]);
  read.listRules.mockResolvedValue([]);
});

it("says who closed a case and why, once and in words", async () => {
  const html = await shown({ timeline: [MOVED] });
  expect(html).toContain("Status changed from new to closed (benign)");
  expect(html).toContain('<span class="by">by Maria P.</span>');
  expect(html).toContain("because: a planned test");
  expect(html).not.toContain("closed_benign<");
});

it("lets a narrow window end the line in front of the address that a case is about", async () => {
  expect(await shown({})).toContain('src_ip=<wbr aria-hidden="true"/>10.10.0.42');
});

it("names nobody for what the system did by itself", async () => {
  const fired: TimelineEntry = {
    ...MOVED,
    entry_type: "alert_fired",
    summary: "D-001 fired on src_ip 10.10.0.42\u202e",
    detail: { rule_id: "D-001" },
    actor_user_id: null,
    actor_name: null,
  };
  const html = await shown({ timeline: [fired] });
  expect(html).toContain("D-001 fired on src_ip 10.10.0.42");
  expect(html).not.toContain('class="by"');
  expect(html).not.toContain("\u202e");
});

it("puts the author above a note", async () => {
  const note: Note = {
    id: "1b1f0a52-7a0c-4a5e-8a55-0d8a8d9c2f33",
    incident_id: ID,
    author_id: MARIA,
    author_name: "Maria P.",
    body: "Called the owner.",
    created_at: AT,
  };
  const html = await shown({ notes: [note] });
  expect(html).toMatch(/<strong>Maria P\. <\/strong>.*Called the owner\./);
  expect(html).not.toContain("more notes than are shown");
  expect(await shown({ notes: [note], older: "a-cursor" })).toContain("more notes than are shown");
  expect(await shown({ notes: [{ ...note, author_id: null, author_name: null }] })).toContain(
    "Called the owner.",
  );
});
