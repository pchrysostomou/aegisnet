import type { Metadata } from "next";

import { LoadError } from "@/components/load-error";
import { NetworkText } from "@/components/network-text";
import { Pager } from "@/components/pager";
import { Timestamp } from "@/components/timestamp";
import { listAssets } from "@/lib/api/inventory";
import { assetEnvironments } from "@/lib/api/schemas";
import { signInAgainIfEnded } from "@/lib/session-ended";
import { visible } from "@/lib/visible";

export const metadata: Metadata = { title: "Assets — AegisNet" };
export const dynamic = "force-dynamic";

type Search = Record<string, string | string[] | undefined>;
const one = (v: string | string[] | undefined) => (typeof v === "string" && v !== "" ? v : undefined);

export default async function AssetsPage({ searchParams }: { searchParams: Promise<Search> }) {
  const params = await searchParams;
  const q = one(params.q);
  const environmentRaw = one(params.environment);
  const environment = assetEnvironments.find((value) => value === environmentRaw);
  const cursor = one(params.cursor);

  let page;
  try {
    page = await listAssets({ q, environment, cursor });
  } catch (error) {
    signInAgainIfEnded(error, "/assets");
    return (
      <main>
        <h2>Assets</h2>
        <LoadError
          error={error}
          what="The inventory"
          forbidden="This account may not read the asset inventory."
        />
      </main>
    );
  }

  return (
    <main>
      <h2>Assets</h2>
      <p className="lede">Inventory by hostname, owner and network. Criticality contributes to alert severity.</p>

      <form className="filters" method="get" action="/assets">
        <div className="field grow">
          <label htmlFor="q">Hostname or owner contains</label>
          <input id="q" name="q" type="text" defaultValue={q ?? ""} maxLength={64} />
        </div>
        <div className="field">
          <label htmlFor="environment">Environment</label>
          <select id="environment" name="environment" defaultValue={environment ?? ""}>
            <option value="">Any</option>
            {assetEnvironments.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
        </div>
        <button type="submit">Apply</button>
        <a className="button secondary" href="/assets">
          Clear
        </a>
      </form>

      {page.items.length === 0 ? (
        <p className="empty">No asset matches.</p>
      ) : (
        <div className="table-scroll" role="region" aria-label="Asset inventory" tabIndex={0}>
          <table className="stacks">
            <caption>
              {page.items.length} asset{page.items.length === 1 ? "" : "s"}
              {page.next_cursor || cursor ? " on this page" : ""}
            </caption>
            <thead>
              <tr>
                <th scope="col">Hostname</th>
                <th scope="col">Environment</th>
                <th scope="col">Criticality</th>
                <th scope="col">Owner</th>
                <th scope="col">Networks</th>
                <th scope="col">Tags</th>
                <th scope="col">Updated</th>
              </tr>
            </thead>
            <tbody>
              {page.items.map((row) => (
                <tr key={row.id} className={row.is_active ? undefined : "inactive"}>
                  <td className="mono host wide">
                    <NetworkText text={row.hostname ?? "—"} />
                  </td>
                  <td data-label="Environment">{row.environment}</td>
                  <td data-label="Criticality" className="numeric">{row.criticality}</td>
                  <td data-label="Owner">{visible(row.owner ?? "—")}</td>
                  <td data-label="Networks" className="mono address">
                    <NetworkText text={row.networks.map(({ cidr }) => cidr).join(", ") || "—"} />
                  </td>
                  <td data-label="Tags">{row.tags.join(", ") || "—"}</td>
                  <td data-label="Updated">
                    <Timestamp value={row.updated_at} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <Pager path="/assets" filters={{ q, environment }} cursor={page.next_cursor}>
        More assets
      </Pager>
    </main>
  );
}
