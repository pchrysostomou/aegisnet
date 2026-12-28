import type { ReactNode } from "react";

import type { Sensor, SensorHealth as Health, SensorProblem, Unfinished } from "@/lib/api/schemas";
import { visible } from "@/lib/visible";

import { formatUtc, Timestamp } from "./timestamp";

const whole = new Intl.NumberFormat("en-GB");
const plural = (value: number, one: string) => `${whole.format(value)} ${one}${value === 1 ? "" : "s"}`;

/** How long ago in one unit, because nobody needs the seconds. */
function span(milliseconds: number): string {
  const minutes = Math.max(1, Math.round(milliseconds / 60_000));
  if (minutes < 120) return plural(minutes, "minute");
  const hours = Math.round(minutes / 60);
  return hours < 48 ? plural(hours, "hour") : plural(Math.round(hours / 24), "day");
}

function share({ lost, packets }: Sensor["report"]): string {
  return `${((100 * lost) / Math.max(lost, packets, 1)).toFixed(1)} %`;
}

const renewal = (name: string) => <code>make renew-service-token NAME={visible(name)}</code>;

/** What each problem means for whoever reads the queue, and what to do about it. */
const explanations: Record<SensorProblem, (sensor: Sensor) => ReactNode> = {
  access_ended: ({ name, token_expires_at }) => (
    <>
      The token of {visible(name)} ended on {formatUtc(token_expires_at)}, and AegisNet has refused
      its records since then. {renewal(name)} gives it a new one.
    </>
  ),
  silent: ({ name, heard_at }) => (
    <>
      Nothing has been heard from {visible(name)} since {formatUtc(heard_at)}. What has happened on
      its network since then is missing here. Its own log says more:{" "}
      <code>journalctl -u aegisnet-sender</code>
    </>
  ),
  refused: ({ name }) => (
    <>
      AegisNet could use none of the records that {visible(name)} has sent in the last hour. Is the
      clock of its machine right? <code>timedatectl</code> shows it.
    </>
  ),
  hears_nothing: ({ name }) => (
    <>
      {visible(name)} is running and hears no traffic at all. Look at its cable, at the mirror port
      of the switch, and at the name of the network card in its configuration.
    </>
  ),
  loses_packets: ({ name, report }) => (
    <>
      {visible(name)} lost {share(report)} of the packets of the last {span(report.seconds * 1000)}.
      The connections they belong to can be missing here. Its machine may be too slow for this much
      traffic.
    </>
  ),
  no_signatures: ({ name }) => (
    <>
      {visible(name)} has no signatures loaded, so D-002 and D-006 cannot find anything.
      docs/live-sensor.md shows how to give it some.
    </>
  ),
  access_ends_soon: ({ name, token_expires_at }) => (
    <>
      The token of {visible(name)} ends on {formatUtc(token_expires_at)}. {renewal(name)} gives it a
      new one.
    </>
  ),
};

const unfinishedWork: Record<Unfinished, (rule: string, time: string) => ReactNode> = {
  failed: (rule, time) => (
    <>
      {rule} failed while it was examining {time}. What it would have found there is missing.
    </>
  ),
  too_many_records: (_, time) => (
    <>
      Nobody has examined {time}: there are more records in that time than the rules read at once.
    </>
  ),
  too_many_alerts: (rule, time) => (
    <>
      {rule} found far too much in {time}, so only the clearest of it is here. A flood of forged
      packets looks like this, and so does a signature that matches what is harmless.
    </>
  ),
};

/** What the rules did not do, for the same reader. */
function aboutTheRules({ ran_at, stopped, unfinished, without_case }: Health["rules"]): ReactNode[] {
  const found: ReactNode[] = [];
  if (stopped) {
    found.push(
      <>
        The rules have not examined anything {ran_at ? `since ${formatUtc(ran_at)}` : "yet"}, and
        without them no case opens. Are the worker and the scheduler running?{" "}
        <code>make compose-ps</code>
      </>,
    );
  }
  if (unfinished) {
    const time = `${formatUtc(unfinished.window_start)} to ${formatUtc(unfinished.window_end)}`;
    found.push(unfinishedWork[unfinished.why](visible(unfinished.rule_id), time));
  }
  if (without_case > 0) {
    found.push(
      <>
        {plural(without_case, "alert")} of the last week {without_case === 1 ? "has" : "have"} no
        case after more than an hour, and this queue shows only cases.{" "}
        <code>make compose-logs</code> says what keeps the worker from opening one, and{" "}
        <code>make correlate FROM=… TO=…</code> does it by hand.
      </>,
    );
  }
  return found;
}

function summary({ sensors, rules }: Health, now: Date): string {
  const since = (iso: string) => span(now.getTime() - new Date(iso).getTime());
  const quietest = sensors.reduce((a, b) => (a.heard_at < b.heard_at ? a : b)).heard_at;
  const heard =
    sensors.length === 1
      ? `1 sensor, heard ${since(quietest)} ago`
      : `${whole.format(sensors.length)} sensors, all heard in the last ${since(quietest)}`;
  return rules.ran_at ? `${heard}. The rules ran ${since(rules.ran_at)} ago.` : `${heard}.`;
}

/**
 * Whether the queue can be believed (ADR-050). A queue with nothing in it looks the same on a quiet
 * day and on a day on which the sensor has died.
 */
export function SensorHealth({ health, now }: Readonly<{ health: Health | null; now: Date }>) {
  if (!health) {
    return <p className="notice">How the sensors are doing could not be loaded.</p>;
  }
  const { sensors, rules } = health;
  const problems = [
    ...sensors.flatMap((sensor) =>
      sensor.problems.map((problem) => ({
        key: `${sensor.id}/${problem}`, text: explanations[problem](sensor),
      })),
    ),
    ...aboutTheRules(rules).map((text, index) => ({ key: `rules/${String(index)}`, text })),
  ];
  if (sensors.length === 0 && problems.length === 0) return null;
  return (
    <section aria-label="Sensors" className="sensors">
      {problems.length > 0 ? (
        <ul className="warnings">
          {problems.map(({ key, text }) => (
            <li key={key}>{text}</li>
          ))}
        </ul>
      ) : null}
      {sensors.length > 0 ? (
        <details>
          <summary>{summary(health, now)}</summary>
          <div className="table-scroll">
            <table className="stacks">
              <thead>
                <tr>
                  <th scope="col">Sensor</th>
                  <th scope="col">Last heard</th>
                  <th scope="col">Packets in its last report</th>
                  <th scope="col">Lost</th>
                  <th scope="col">Signatures</th>
                  <th scope="col">Token ends</th>
                </tr>
              </thead>
              <tbody>
                {sensors.map(({ id, name, heard_at, token_expires_at, report }) => (
                  <tr key={id}>
                    <th scope="row" className="wide">{visible(name)}</th>
                    <td data-label="Last heard"><Timestamp value={heard_at} /></td>
                    <td data-label="Packets in its last report" className="numeric">
                      {whole.format(report.packets)} in {span(report.seconds * 1000)}
                    </td>
                    <td data-label="Lost" className="numeric">{share(report)}</td>
                    <td data-label="Signatures" className="numeric">
                      {whole.format(report.signatures)}
                    </td>
                    <td data-label="Token ends"><Timestamp value={token_expires_at} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      ) : null}
    </section>
  );
}
