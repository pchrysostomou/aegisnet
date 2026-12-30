import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";

import { AddressNames, AlertEvidence, SignatureNames } from "@/components/alert-evidence";
import { SeverityBadge } from "@/components/badges";
import { LoadError } from "@/components/load-error";
import { NetworkText } from "@/components/network-text";
import { SensorObservations } from "@/components/sensor-observations";
import { Timestamp } from "@/components/timestamp";
import { ApiError } from "@/lib/api/client";
import { getAlert, listRules } from "@/lib/api/incidents";
import { evidenceOf } from "@/lib/evidence";
import { nameFinder } from "@/lib/names";
import { serviceText } from "@/lib/service-text";
import { signInAgainIfEnded } from "@/lib/session-ended";
import { visible } from "@/lib/visible";

export const metadata: Metadata = { title: "Alert — AegisNet" };
export const dynamic = "force-dynamic";

export default async function AlertPage({ params }: Readonly<{ params: Promise<{ id: string }> }>) {
  const { id } = await params;
  let alert;
  let rules;
  try {
    [alert, rules] = await Promise.all([getAlert(id), listRules()]);
  } catch (error) {
    signInAgainIfEnded(error, `/alerts/${id}`);
    if (error instanceof ApiError && (error.isNotFound || error.status === 422)) notFound();
    return (
      <main>
        <h2>Alert</h2>
        <LoadError error={error} what="This alert" forbidden="This account may not read alerts." />
      </main>
    );
  }
  const { rule_id: ruleId, known_service: known } = alert;
  const rule = rules.find((each) => each.rule_id === ruleId);
  const called = nameFinder(alert.names)(alert.entity_value);
  return (
    <main>
      <p className="crumb">
        {alert.incident_id && alert.case_number ? (
          <Link href={`/incidents/${alert.incident_id}`}>← {alert.case_number}</Link>
        ) : (
          <Link href="/incidents">← Incidents</Link>
        )}
      </p>

      <header className="case-head">
        <h2>
          <span className="case-ref mono">{ruleId}</span> {rule?.name ?? "Alert"}
        </h2>
        <p className="finding">
          <strong>
            <NetworkText text={alert.entity_value + (called ? ` (${called})` : "")} />
          </strong>{" "}
          <NetworkText text={`${evidenceOf(alert, alert.names, alert.signatures).finding}.`} />
        </p>
        <p className="badges">
          <SeverityBadge value={alert.severity} />
          <span className="badge status">confidence {Math.round(alert.confidence * 100)} %</span>
        </p>
        <dl className="facts">
          <div>
            <dt>First seen</dt>
            <dd><Timestamp value={alert.first_seen} /></dd>
          </div>
          <div>
            <dt>Last seen</dt>
            <dd><Timestamp value={alert.last_seen} /></dd>
          </div>
          <div>
            <dt>Events behind it</dt>
            <dd>{alert.event_count.toLocaleString("en-GB")}</dd>
          </div>
        </dl>
      </header>

      {known ? (
        <p className="notice">
          This alert opened no case, because <span className="mono">{serviceText(known)}</span> is
          a <Link href="/known-services">known service</Link>:{" "}
          <Link href={`/incidents/${known.incident_id}`}>{known.case_number}</Link> was closed as
          benign on <Timestamp value={known.created_at} />
          {known.closure_reason ? ` (“${visible(known.closure_reason)}”)` : ""}.
          {known.removed_at ? (
            <>
              {" "}It has been reported again since <Timestamp value={known.removed_at} />.
            </>
          ) : null}
        </p>
      ) : null}

      <AlertEvidence alert={alert} names={alert.names} firstContact={alert.first_contact} />
      <SignatureNames signatures={alert.signatures} />
      <AddressNames names={alert.names} />

      {rule ? (
        <section aria-labelledby="rule-heading">
          <h3 id="rule-heading">What this rule looks for</h3>
          <p className="prose">{rule.description}</p>
          {rule.mitre_hint ? <p className="control-note">MITRE ATT&amp;CK: {rule.mitre_hint}</p> : null}
        </section>
      ) : null}

      <SensorObservations rows={alert.observations} bySize={ruleId === "D-005"} />
    </main>
  );
}
