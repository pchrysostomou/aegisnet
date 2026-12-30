import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";

import { SeverityBadge, STATUS_WORDS, StatusBadge } from "@/components/badges";
import { CaseAlerts } from "@/components/case-alerts";
import { CaseTitle } from "@/components/case-title";
import { BriefPanel } from "@/components/brief-panel";
import { LoadError } from "@/components/load-error";
import { NetworkText } from "@/components/network-text";
import { SafeMarkdown } from "@/components/safe-markdown";
import { Timestamp } from "@/components/timestamp";
import { ApiError } from "@/lib/api/client";
import { getIncident, listBriefs, listNotes, listRules } from "@/lib/api/incidents";
import { incidentStatus, type TimelineEntry } from "@/lib/api/schemas";
import { canWrite, currentUserOrNull } from "@/lib/session";
import { serviceText } from "@/lib/service-text";
import { signInAgainIfEnded } from "@/lib/session-ended";

import { BriefForm } from "./brief-form";
import { NoteForm } from "./note-form";
import { StatusControl } from "./status-control";
import { visible } from "@/lib/visible";

export const metadata: Metadata = { title: "Case — AegisNet" };
export const dynamic = "force-dynamic";

/** A status is stored by its key, and everywhere else on this page it stands in words. */
function entrySummary({ entry_type, summary, detail }: TimelineEntry): string {
  const from = incidentStatus.safeParse(detail.from);
  const to = incidentStatus.safeParse(detail.to);
  return entry_type === "status_change" && from.success && to.success
    ? `Status changed from ${STATUS_WORDS[from.data]} to ${STATUS_WORDS[to.data]}`
    : visible(summary);
}

/** What somebody gave as their reason. The rest of `detail` is in the sentence already. */
function entryReason({ detail }: TimelineEntry): string | null {
  const reason = detail.closure_reason;
  return typeof reason === "string" && reason !== "" ? `because: ${visible(reason)}` : null;
}

export default async function IncidentPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;

  let incident;
  let notes;
  let briefs;
  let rules;
  try {
    [incident, notes, briefs, rules] = await Promise.all([
      getIncident(id),
      listNotes(id),
      listBriefs(id),
      listRules(),
    ]);
  } catch (error) {
    signInAgainIfEnded(error, `/incidents/${id}`);
    if (error instanceof ApiError && (error.isNotFound || error.status === 422)) notFound();
    return (
      <main>
        <h2>Case</h2>
        <LoadError error={error} what="This case" forbidden="This account may not read incidents." />
      </main>
    );
  }

  const user = await currentUserOrNull();
  const mayWrite = canWrite(user);
  const known = incident.services.filter((service) => service.known_since !== null);

  return (
    <main>
      <p className="crumb">
        <Link href="/incidents">← Incidents</Link>
      </p>

      <header className="case-head">
        <h2>
          <span className="case-ref mono">{incident.case_number}</span>{" "}
          <CaseTitle title={incident.title} />
        </h2>
        <p className="badges">
          <SeverityBadge value={incident.severity} />
          <StatusBadge value={incident.status} />
          <span className="badge status mono">
            <NetworkText text={incident.correlation_key} />
          </span>
        </p>
        <dl className="facts">
          <div>
            <dt>Activity</dt>
            <dd>
              <Timestamp value={incident.window_start} /> – <Timestamp value={incident.window_end} />
            </dd>
          </div>
          <div>
            <dt>Distinct rules</dt>
            <dd>{incident.distinct_rule_count}</dd>
          </div>
          <div>
            <dt>Opened</dt>
            <dd>
              <Timestamp value={incident.created_at} />
            </dd>
          </div>
          {incident.closed_at ? (
            <div>
              <dt>Closed</dt>
              <dd>
                <Timestamp value={incident.closed_at} />
              </dd>
            </div>
          ) : null}
        </dl>
        <p className="case-actions">
          {/* Same-origin on purpose: the browser never learns the API's address (ADR-026). */}
          <a className="button secondary" href={`/incidents/${incident.id}/report.md`}>
            Download the case as Markdown
          </a>
        </p>
        {incident.closure_reason ? (
          <p className="closure">
            <strong>Closed because:</strong> {visible(incident.closure_reason)}
          </p>
        ) : null}
      </header>

      <nav className="case-nav" aria-label="In this case">
        <a href="#alerts-heading">Alerts</a>
        <a href="#timeline-heading">Timeline</a>
        <a href="#brief-heading">Brief</a>
        <a href="#notes-heading">Notes</a>
      </nav>

      {mayWrite ? (
        <StatusControl
          id={incident.id}
          status={incident.status}
          revision={incident.revision}
          allowed={incident.allowed_transitions}
          services={incident.services}
        />
      ) : (
        <p className="notice">
          You are signed in as a viewer. Cases are read-only for this role.
        </p>
      )}

      <section aria-labelledby="alerts-heading">
        <h3 id="alerts-heading">Alerts in this case</h3>
        <CaseAlerts
          alerts={incident.alerts}
          names={incident.names}
          signatures={incident.signatures}
          rules={rules}
        />
        {known.length === 0 ? null : (
          <p className="notice">
            Known, so later alerts about it open no case:{" "}
            <span className="mono">{known.map(serviceText).join("; ")}</span>.{" "}
            <Link href="/known-services">Known services</Link>
          </p>
        )}
      </section>

      <section aria-labelledby="timeline-heading">
        <h3 id="timeline-heading">Timeline</h3>
        {incident.timeline_truncated ? (
          <p className="notice">
            This case has more history than is shown; the most recent {incident.timeline.length}{" "}
            entries are here.
          </p>
        ) : null}
        <ol className="timeline">
          {incident.timeline.map((entry) => {
            const reason = entryReason(entry);
            return (
              <li key={entry.id} className={`entry entry-${entry.entry_type}`}>
                <Timestamp value={entry.occurred_at} />
                <span className="badge status">{entry.entry_type.replace(/_/g, " ")}</span>
                <span className="summary">{entrySummary(entry)}</span>
                {entry.actor_name ? (
                  <span className="by">by {visible(entry.actor_name)}</span>
                ) : null}
                {reason ? <span className="detail">{reason}</span> : null}
              </li>
            );
          })}
        </ol>
      </section>

      <section aria-labelledby="brief-heading">
        <h3 id="brief-heading">Investigation brief</h3>
        {/* A viewer reads a brief; only an analyst may ask for one (ADR-031). */}
        <BriefPanel briefs={briefs} />
        {mayWrite ? (
          <BriefForm id={incident.id} existing={briefs.length} offer={incident.brief_offer} />
        ) : null}
      </section>

      <section aria-labelledby="notes-heading">
        <h3 id="notes-heading">Notes</h3>
        {notes.next_cursor ? (
          <p className="notice">
            This case has more notes than are shown; the most recent {notes.items.length} are here,
            and the downloaded case has the older ones as well.
          </p>
        ) : null}
        {notes.items.length === 0 ? (
          <p className="empty">Nobody has written on this case yet.</p>
        ) : (
          <ol className="notes">
            {notes.items.map((note) => (
              <li key={note.id}>
                <p className="note-meta">
                  {note.author_name ? <strong>{visible(note.author_name)} </strong> : null}
                  <Timestamp value={note.created_at} />
                </p>
                {/* Analyst free text: rendered by the allow-list renderer, never as HTML. */}
                <SafeMarkdown source={note.body} />
              </li>
            ))}
          </ol>
        )}
        {mayWrite ? <NoteForm id={incident.id} /> : null}
      </section>
    </main>
  );
}
