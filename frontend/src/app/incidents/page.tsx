import type { Metadata } from "next";
import Link from "next/link";

import { SeverityBadge, StatusBadge } from "@/components/badges";
import { CaseTitle } from "@/components/case-title";
import { LoadError } from "@/components/load-error";
import { NetworkText } from "@/components/network-text";
import { Pager } from "@/components/pager";
import { SensorHealth } from "@/components/sensor-health";
import { SeverityProfile } from "@/components/severity-profile";
import { Timestamp } from "@/components/timestamp";
import { getSensorHealth, listIncidents, type IncidentFilters } from "@/lib/api/incidents";
import { incidentStatus, type IncidentStatus } from "@/lib/api/schemas";
import { signInAgainIfEnded } from "@/lib/session-ended";

import { Filters } from "./filters";

export const metadata: Metadata = { title: "Incidents — AegisNet" };
// The queue is a live view of what the API holds; nothing here may be pre-rendered.
export const dynamic = "force-dynamic";

type Search = Record<string, string | string[] | undefined>;

const one = (value: string | string[] | undefined): string | undefined =>
  typeof value === "string" && value !== "" ? value : undefined;

/** Anything the API would refuse is dropped here rather than sent: a filter typed into the
 * address bar is caller-controlled, and the queue should answer, not error. */
function readFilters(params: Search): IncidentFilters & { status?: IncidentStatus } {
  const status = incidentStatus.safeParse(one(params.status));
  const severity = Number(one(params.severity_min));
  return {
    status: status.success ? status.data : undefined,
    open: one(params.open) === "1",
    severityMin: Number.isInteger(severity) && severity >= 1 && severity <= 5 ? severity : undefined,
    cursor: one(params.cursor),
  };
}

export default async function IncidentsPage({ searchParams }: { searchParams: Promise<Search> }) {
  const params = await searchParams;
  const filters = readFilters(params);

  let page;
  let health;
  try {
    [page, health] = await Promise.all([
      listIncidents(filters),
      getSensorHealth().catch(() => null), // the queue is worth showing without it
    ]);
  } catch (error) {
    signInAgainIfEnded(error);
    return (
      <main>
        <h2>Incidents</h2>
        <LoadError
          error={error}
          what="The incident queue"
          forbidden="This account may not read incidents."
        />
      </main>
    );
  }

  return (
    <main>
      <header className="queue-head">
        <div>
          <h2>Incidents</h2>
          <p className="lede">Alerts about one entity that lie within an hour of each other are one case.</p>
        </div>
        {page.items.length > 0 && <SeverityProfile values={page.items.map((item) => item.severity)} />}
      </header>

      <SensorHealth health={health} now={new Date()} />

      <Filters
        status={filters.status}
        openOnly={Boolean(filters.open)}
        severityMin={filters.severityMin}
      />

      {page.items.length === 0 ? (
        <p className="empty">
          {filters.status || filters.open || filters.severityMin || filters.cursor
            ? "No case matches these filters."
            : "No case yet. One opens by itself when a rule finds something in the logs."}
        </p>
      ) : (
        <table className="queue-table stacks">
          <caption>
            {page.items.length} case{page.items.length === 1 ? "" : "s"}
            {page.next_cursor || filters.cursor ? " on this page" : ""} · newest case first
          </caption>
          <thead>
            <tr>
              <th scope="col">Case</th>
              <th scope="col">Severity</th>
              <th scope="col">Status</th>
              <th scope="col">Entity</th>
              <th scope="col">Rules</th>
              <th scope="col">Last activity</th>
            </tr>
          </thead>
          <tbody>
            {page.items.map((incident) => (
              <tr key={incident.id}>
                <td className="case-cell wide">
                  <Link href={`/incidents/${incident.id}`}>
                    <span className="case-number mono">{incident.case_number}</span>
                    <span className="case-title"><CaseTitle title={incident.title} /></span>
                  </Link>
                </td>
                <td>
                  <SeverityBadge value={incident.severity} />
                </td>
                <td>
                  <StatusBadge value={incident.status} />
                </td>
                <td className="mono address" data-label="Entity">
                  <NetworkText text={incident.correlation_key} />
                </td>
                <td className="numeric" data-label="Rules">{incident.distinct_rule_count}</td>
                <td className="wide" data-label="Last activity">
                  <Timestamp value={incident.window_end} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <Pager
        path="/incidents"
        filters={{
          status: filters.status,
          open: filters.open ? "1" : undefined,
          severity_min: filters.severityMin?.toString(),
        }}
        cursor={page.next_cursor}
      >
        Older cases
      </Pager>
    </main>
  );
}
