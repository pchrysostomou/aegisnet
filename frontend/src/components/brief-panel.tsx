/**
 * An investigation brief on the case page (Milestone 5, Chunk 24; ADR-030, ADR-031, ADR-032).
 *
 * Everything shown here is prose a language model wrote after reading a redacted summary of
 * attacker-influenced input, which makes it the most hostile text this dashboard renders. It
 * all goes through `SafeMarkdown` for that reason — the same renderer an analyst's note uses,
 * parsing a fixed grammar straight into React elements so no markup can form (ADR-027). The
 * one thing it cannot render is a link, and the one thing a brief needs is links to its
 * sources; that is what `CitationList` is for, and it is deliberately a separate component
 * that never sees a markdown string.
 *
 * Four things the panel is obliged to say plainly, because a brief that is read as fact is
 * worse than no brief at all:
 *
 * - **Where it came from.** `offline_fixture` is the sample committed to this repository,
 *   shown when the feature is off. Nothing here may let it read as something a model said.
 * - **What is interpretation.** The API tells the sentences of a summary apart: the ones that
 *   retell the evidence, and the ones that need words no evidence has. They are shown apart, so
 *   that "this is nothing to worry about" can never stand among the measurements, and a claim
 *   that does the same is called a reading (ADR-041).
 * - **What is unverified.** What neither the evidence nor an accepted source backs is kept and
 *   marked, never dropped — it is still worth reading, precisely because it is marked. The mark
 *   stands behind a claim or, put there by the API, inside the sentence it is about.
 * - **That it decided nothing.** A brief cannot move a severity, a status or an alert; it is
 *   a reading of the case, and the case is what it is with or without one. It says so a second
 *   time beside the two suggestions that would end the work, which is what somebody who had
 *   steered the model would want most.
 */
import { CitationList } from "@/components/citation-list";
import { SafeMarkdown } from "@/components/safe-markdown";
import { Timestamp } from "@/components/timestamp";
import type { Brief } from "@/lib/api/schemas";

/** The nine things a brief may suggest, in the words an analyst uses. The vocabulary has no
 * word for blocking, scanning or taking anything down, and that is the point (ADR-030). */
const ACTION_WORDS: Record<string, string> = {
  investigate_host: "Investigate the host",
  review_with_asset_owner: "Review with the asset owner",
  check_baseline: "Check the baseline",
  collect_more_evidence: "Collect more evidence",
  correlate_with_other_cases: "Correlate with other cases",
  monitor: "Keep monitoring",
  document_and_close: "Document and close",
  escalate: "Escalate",
  no_action_needed: "No action needed",
};

/** Why an answer did not arrive, in a sentence rather than a reason code. An unfamiliar code
 * is shown as itself: a brief that failed for a new reason should say so, not say nothing. */
const FAILURE_WORDS: Record<string, string> = {
  disabled: "Brief generation is turned off for this deployment.",
  unconfigured: "No API key is configured, so nothing could be asked.",
  budget_exhausted: "The daily budget for briefs is spent.",
  budget_unavailable: "The daily budget could not be counted, so nothing was asked.",
  response_too_large: "The answer was too large to read safely.",
  malformed_json: "The API's answer was not readable.",
  malformed_brief: "The model did not answer in the required shape.",
  no_content: "The API answered with nothing in it.",
  answer_incomplete:
    "The answer ended before it was whole. PERPLEXITY_MAX_TOKENS says how long one may be.",
  answer_failed: "The API began an answer and did not finish it.",
  schema_rejected: "The answer did not match the shape a brief must have.",
  safety_rejected: "The answer said something a brief may not say, so it was refused.",
};

/** The suggestions that would end the work on a case. */
const ENDS_THE_WORK: ReadonlySet<string> = new Set(["document_and_close", "no_action_needed"]);

/** What the API writes behind a sentence that states what nobody could have told the model. */
const MARK = "[UNVERIFIED]";

export function UnverifiedTag() {
  return (
    <span
      className="badge unverified"
      title="Neither the evidence nor an accepted source backs what is marked"
    >
      UNVERIFIED
    </span>
  );
}

/** `Object.hasOwn`, never `in`: `in` walks the prototype chain, so a reason called `toString`
 * would find a function and render as nothing, and one called `__proto__` would find an object
 * and throw — blanking the whole case page from a server component with no boundary above it.
 * `failure_reason` is deliberately an unconstrained string so a new code shows itself, and this
 * is the one path where a new code has to. */
function look(table: Record<string, string>, key: string): string | null {
  return Object.hasOwn(table, key) ? table[key] : null;
}

function failureSentence(reason: string | null): string {
  if (!reason) return "The brief could not be generated.";
  const known = look(FAILURE_WORDS, reason);
  if (known !== null) return known;
  if (reason.startsWith("http_")) return `The API answered ${reason.slice(5)}.`;
  return `The request did not complete: ${reason}.`;
}

function Origin({ brief }: { brief: Brief }) {
  if (brief.source === "offline_fixture") {
    return (
      <p className="notice">
        This is the <strong>offline sample</strong> committed to this repository, not something
        a model wrote. It tells of the demonstration&apos;s attack in four steps, and what this case
        does not bear out is marked. It is shown because brief generation is off or unconfigured,
        so the feature can be seen without sending anything anywhere.
      </p>
    );
  }
  return (
    <p className="notice">
      Written by <span className="mono">{brief.model ?? "an unnamed model"}</span> from a
      redacted summary of this case: counts, times and stand-in names. It has spoken to nobody,
      so it cannot know who approved something or whose an address is. It is a reading, not a
      finding: it did not change the severity, the status or any alert.
    </p>
  );
}

function Claims({ claims }: { readonly claims: Brief["claims"] }) {
  return (
    <>
      <h4>What it says</h4>
      <ul className="claims">
        {claims.map((claim) => (
          <li key={claim.text} className={`claim claim-${claim.kind}`}>
            <span className="badge status">{claim.kind}</span>{" "}
            <SafeMarkdown source={claim.text} className="prose inline-prose" />
            {claim.citations.length > 0 ? (
              <span className="mono citation-ref"> [{claim.citations.join(", ")}]</span>
            ) : null}
            {/* A sentence that is marked in the text needs no second mark behind the claim. */}
            {claim.verified || claim.text.includes(MARK) ? null : (
              <>
                {" "}
                <UnverifiedTag />
              </>
            )}
          </li>
        ))}
      </ul>
      <p className="empty">
        An observed claim retells the evidence, a reading is what the model makes of it, and an
        external one is about the world outside and needs a source.
      </p>
    </>
  );
}

function Summary({ brief }: { readonly brief: Brief }) {
  return (
    <>
      {brief.summary_evidence ? (
        <>
          <h4>The evidence, retold</h4>
          <SafeMarkdown source={brief.summary_evidence} />
        </>
      ) : null}
      {brief.summary_reading ? (
        <>
          <h4>How it reads the case</h4>
          <SafeMarkdown source={brief.summary_reading} />
          <p className="empty">
            This part is interpretation: the evidence by itself does not say it. Hold it against
            the alerts themselves.
          </p>
        </>
      ) : null}
    </>
  );
}

function BriefBody({ brief }: { brief: Brief }) {
  if (brief.status === "failed") {
    return (
      <>
        <p className="error" role="alert">
          {failureSentence(brief.failure_reason)}
        </p>
        <p className="empty">
          The case is unaffected. A brief is a narrative about it, never a part of it.
        </p>
      </>
    );
  }

  return (
    <>
      <Origin brief={brief} />
      {brief.has_unverified ? (
        <p className="notice">
          <UnverifiedTag /> stands behind what neither the evidence nor an accepted source backs
          as it is worded. A program puts it there, by words and numbers, so a statement without
          it can be wrong as well.
        </p>
      ) : null}
      {brief.packet_truncated ? (
        <p className="notice">
          This case was larger than one evidence packet holds, so the brief was written from
          part of it.
        </p>
      ) : null}

      <Summary brief={brief} />

      {brief.claims.length > 0 ? <Claims claims={brief.claims} /> : null}

      {brief.recommendations.length > 0 ? (
        <>
          <h4>What a person could do next</h4>
          <ul className="advice">
            {brief.recommendations.map((item, index) => (
              <li key={index}>
                <strong>{look(ACTION_WORDS, item.action) ?? item.action}</strong>
                {item.detail ? (
                  <>
                    <span aria-hidden="true"> — </span>
                    <SafeMarkdown source={item.detail} className="prose inline-prose" />
                  </>
                ) : null}
              </li>
            ))}
          </ul>
          {brief.recommendations.some((item) => ENDS_THE_WORK.has(item.action)) ? (
            <p className="notice">
              A brief cannot close a case, and this one was written from a summary. Decide that
              from the alerts themselves.
            </p>
          ) : null}
          <p className="empty">
            These are things to look at, not things to do to a system. There is no vocabulary
            here for blocking, scanning or taking anything down.
          </p>
        </>
      ) : null}

      {brief.citations.length > 0 ? (
        <>
          <h4>Sources</h4>
          <CitationList citations={brief.citations} />
          <p className="empty">
            Nobody has checked that a page says what the brief says it does.
          </p>
        </>
      ) : null}

      {brief.limitations ? (
        <>
          <h4>What it could not see</h4>
          <SafeMarkdown source={brief.limitations} />
          <p className="empty">A brief names the gaps it noticed. There can be others.</p>
        </>
      ) : null}
    </>
  );
}

export function BriefPanel({ briefs }: { briefs: readonly Brief[] }) {
  if (briefs.length === 0) {
    return <p className="empty">No brief has been generated for this case.</p>;
  }

  // Newest first is how the API returns them; the first is the one an analyst wants.
  const [latest, ...older] = briefs;
  return (
    <div className="brief">
      <p className="badges">
        <span className="badge status">v{latest.version}</span>
        {/* Status first: a failed brief was not generated by anything, and a badge saying
          it was, directly above the sentence saying it could not be, is the one place the
          page states provenance (ADR-031). */}
        <span className={`badge status brief-${latest.status === "failed" ? "failed" : latest.source}`}>
          {latest.status === "failed"
            ? "not generated"
            : latest.source === "offline_fixture"
              ? "offline sample"
              : "generated"}
        </span>
        {latest.has_unverified ? <UnverifiedTag /> : null}
        <span className="note-meta">
          <Timestamp value={latest.created_at} />
        </span>
      </p>

      <BriefBody brief={latest} />

      {older.length > 0 ? (
        <p className="empty">
          {older.length === 1 ? "One earlier version" : `${older.length} earlier versions`} of
          this brief {older.length === 1 ? "was" : "were"} written and kept. A brief is never
          edited or replaced; asking again writes a new one.
        </p>
      ) : null}
    </div>
  );
}
