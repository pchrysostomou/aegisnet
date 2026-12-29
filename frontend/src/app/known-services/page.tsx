import type { Metadata } from "next";
import Link from "next/link";

import { LoadError } from "@/components/load-error";
import { NetworkText } from "@/components/network-text";
import { Pager } from "@/components/pager";
import { Timestamp } from "@/components/timestamp";
import { listKnownServices } from "@/lib/api/inventory";
import { serviceText } from "@/lib/service-text";
import { canWrite, currentUserOrNull } from "@/lib/session";
import { signInAgainIfEnded } from "@/lib/session-ended";
import { visible } from "@/lib/visible";

import { ReportAgain } from "./report-again";

export const metadata: Metadata = { title: "Known services — AegisNet" };
export const dynamic = "force-dynamic";

type Search = Record<string, string | string[] | undefined>;

export default async function KnownServicesPage({ searchParams }: { searchParams: Promise<Search> }) {
  const { cursor } = await searchParams;
  let page;
  try {
    page = await listKnownServices(typeof cursor === "string" ? cursor : undefined);
  } catch (error) {
    signInAgainIfEnded(error, "/known-services");
    return (
      <main>
        <h2>Known services</h2>
        <LoadError error={error} what="The list" forbidden="This account may not read incidents." />
      </main>
    );
  }
  const mayWrite = canWrite(await currentUserOrNull());

  return (
    <main>
      <h2>Known services</h2>
      <p className="lede">
        Regular connections that somebody expects. Their alerts are kept and open no case; every
        other rule still watches the device.
      </p>
      {/* A row that is reported again leaves without a word. Whoever hears the page hears this. */}
      <p role="status" className="unseen">
        {`Known services on this page: ${page.items.length}`}
      </p>
      {page.items.length === 0 ? (
        <p className="empty">
          None yet. A case about a regular connection offers to remember it when it is closed as
          benign.
        </p>
      ) : (
        <div className="table-scroll" role="region" aria-label="Known services" tabIndex={0}>
          <table className="stacks">
            <thead>
              <tr>
                <th scope="col">Device</th>
                <th scope="col">Calls</th>
                <th scope="col">Known because</th>
                <th scope="col">Known since</th>
                <th scope="col">Last seen</th>
                {mayWrite ? <th scope="col">Undo</th> : null}
              </tr>
            </thead>
            <tbody>
              {page.items.map((row) => (
                <tr key={row.id}>
                  <td data-label="Device" className="mono address">{row.device}</td>
                  <td data-label="Calls" className="mono address">
                    <NetworkText text={`${row.network}, port ${row.port}`} />
                  </td>
                  <td data-label="Known because" className="wide">
                    {row.closure_reason ? `${visible(row.closure_reason)} — ` : ""}
                    <Link className="whole" href={`/incidents/${row.incident_id}`}>
                      {row.case_number}
                    </Link>
                  </td>
                  <td data-label="Known since">
                    <Timestamp value={row.created_at} />
                  </td>
                  <td data-label="Last seen">
                    {row.last_seen && row.last_alert_id ? (
                      <Link href={`/alerts/${row.last_alert_id}`}>
                        <Timestamp value={row.last_seen} />
                      </Link>
                    ) : (
                      "Not since then"
                    )}
                  </td>
                  {mayWrite ? (
                    <td className="wide">
                      <ReportAgain id={row.id} service={serviceText(row)} />
                    </td>
                  ) : null}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <Pager path="/known-services" filters={{}} cursor={page.next_cursor}>
        More services
      </Pager>
    </main>
  );
}
