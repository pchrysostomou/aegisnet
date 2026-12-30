"use client";

import { useEffect, useRef, useState } from "react";

import { STATUS_MEANS, STATUS_WORDS } from "@/components/badges";
import { Done } from "@/components/done";
import type { CaseService, IncidentStatus } from "@/lib/api/schemas";
import { isClosed } from "@/lib/case-status";

import { idle } from "./action-state";
import { moveStatus } from "./actions";
import { RememberServices } from "./remember-services";
import { useCaseForm } from "./use-case-form";

/** The moves the *server* says are legal, drawn from `allowed_transitions` on the case. The
 * list is never computed here: a client that keeps its own copy of the workflow is a client
 * that will one day disagree with the server about what a case may do (ADR-024). */
export function StatusControl({
  id,
  status,
  revision,
  allowed,
  services,
}: {
  id: string;
  status: IncidentStatus;
  revision: number;
  allowed: readonly IncidentStatus[];
  services: readonly CaseService[];
}) {
  const { state, pending, done, form } = useCaseForm(moveStatus);
  // A choice is about the case that was on the page when it was made. If a colleague has moved it
  // since, or something has joined it, the choice is made again. "Investigating" is a step onward
  // for an open case, and the same word opens a closed one.
  const seen = `${status} ${revision}`;
  const [chosen, setChosen] = useState<{ seen: string; to: IncidentStatus | "" }>({ seen, to: "" });
  // Kept here, because its box comes and goes with the status that is chosen.
  const [reason, setReason] = useState("");
  // Only a move that worked empties the form, and only a closure takes the reason with it.
  const [answered, setAnswered] = useState(state);
  if (state !== answered) {
    setAnswered(state);
    if (state.ok) {
      if (chosen.to !== "" && isClosed(chosen.to)) setReason("");
      setChosen({ seen, to: "" });
    }
  }
  // What was chosen while the scripts of the page were on their way stands in the list, and no
  // event has told of it. An event of our own would empty the list for a moment, and whoever was
  // choosing just then would lose what they chose.
  const list = useRef<HTMLSelectElement>(null);
  useEffect(() => {
    const early = list.current?.value;
    if (early) setChosen({ seen, to: early as IncidentStatus });
  }, [seen]);
  const target = chosen.seen === seen ? chosen.to : "";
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
      <input type="hidden" name="from_status" value={status} />
      <input type="hidden" name="revision" value={revision} />
      <div className="field">
        <label htmlFor="status">New status</label>
        <select
          ref={list}
          id="status"
          name="status"
          // A browser that comes back to the page would put an earlier choice in again.
          autoComplete="off"
          value={target}
          onChange={(event) => {
            setChosen({ seen, to: event.target.value as IncidentStatus | "" });
          }}
          aria-describedby={target === "" ? undefined : "status-means"}
          required
        >
          <option value="">Choose…</option>
          {allowed.map((move) => (
            <option key={move} value={move}>
              {STATUS_WORDS[move]}
            </option>
          ))}
        </select>
      </div>
      {/* A reason that nobody has sent stays in sight, also when a colleague was faster. */}
      {closing || (target === "" && reason !== "") ? (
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
      {target === "closed_benign" ? <RememberServices services={services} /> : null}
      {/* Off until something is chosen, but not under the hand that has just used it. */}
      <button
        type="submit"
        disabled={target === "" && state === idle}
        aria-disabled={pending || target === ""}
      >
        {pending ? "Moving…" : "Move"}
      </button>
      <Done when={done}>The case is moved.</Done>
    </form>
  );
}
