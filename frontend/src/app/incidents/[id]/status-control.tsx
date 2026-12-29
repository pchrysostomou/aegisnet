"use client";

import { useState } from "react";

import { STATUS_MEANS, STATUS_WORDS } from "@/components/badges";
import { isClosed, type CaseService, type IncidentStatus } from "@/lib/api/schemas";

import { moveStatus } from "./actions";
import { RememberServices } from "./remember-services";
import { useCaseForm } from "./use-case-form";

/** The moves the *server* says are legal, drawn from `allowed_transitions` on the case. The
 * list is never computed here: a client that keeps its own copy of the workflow is a client
 * that will one day disagree with the server about what a case may do (ADR-024). */
export function StatusControl({
  id,
  revision,
  allowed,
  services,
}: {
  id: string;
  revision: number;
  allowed: readonly IncidentStatus[];
  services: readonly CaseService[];
}) {
  const { state, pending, form } = useCaseForm(moveStatus);
  const [target, setTarget] = useState<IncidentStatus | "">("");
  // Kept here, because its box comes and goes with the status that is chosen.
  const [reason, setReason] = useState("");
  const closing = target !== "" && isClosed(target);

  if (allowed.length === 0) {
    return <p className="notice">This case has no move available from its current status.</p>;
  }

  return (
    <form {...form} className="filters" aria-labelledby="move-heading">
      <h3 id="move-heading" className="control-heading">
        Move this case
      </h3>
      {state.error ? (
        <p className="error" role="alert">
          {state.error}
        </p>
      ) : null}
      <input type="hidden" name="id" value={id} />
      <input type="hidden" name="revision" value={revision} />
      <div className="field">
        <label htmlFor="status">New status</label>
        <select
          id="status"
          name="status"
          value={target}
          onChange={(event) => {
            setTarget(event.target.value as IncidentStatus | "");
          }}
          aria-describedby={target === "" ? undefined : "status-means"}
          required
        >
          <option value="">Choose…</option>
          {allowed.map((status) => (
            <option key={status} value={status}>
              {STATUS_WORDS[status]}
            </option>
          ))}
        </select>
      </div>
      {closing ? (
        <div className="field grow">
          <label htmlFor="closure_reason">Why (optional, kept in the timeline)</label>
          <input
            id="closure_reason"
            name="closure_reason"
            type="text"
            maxLength={500}
            placeholder="confirmed with the owner"
            value={reason}
            onChange={(event) => {
              setReason(event.target.value);
            }}
          />
        </div>
      ) : null}
      {target === "" ? null : (
        <p id="status-means" className="control-note status-means">
          {STATUS_MEANS[target]}
        </p>
      )}
      {/* The key takes the tick out again when the list beside it has changed. */}
      {target === "closed_benign" ? (
        <RememberServices key={revision} services={services} />
      ) : null}
      <button type="submit" disabled={pending || target === ""}>
        {pending ? "Moving…" : "Move"}
      </button>
    </form>
  );
}
