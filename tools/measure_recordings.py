"""Run the rules over recordings of malware and of ordinary computers (docs/evaluation.md §9).

Each recording is a packet capture that this project's own sensor has read: LIST names them, and
EVE_DIR holds ``<recording>/eve.json`` for each. A recording whose file is missing is an error, not
a zero. The rules are those of the backend that runs this script, so two versions of a rule are
compared by running it twice, once with the backend of each checkout.

A recording is judged after the fact, every hour once and as a whole. A running system looks every
minute, at hours that are not over yet, and an alert that it raised stays. ``--live`` judges the
recordings the way that it would.

Today's signatures know the malware of ten years ago. ``--signatures-of-the-day`` leaves out those
that were written after the day of the recording.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from bisect import insort
from collections import Counter, defaultdict
from collections.abc import Iterator
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime, timedelta
from itertools import groupby, repeat
from pathlib import Path

from aegisnet.adapters.files.labelled import row_from_normalized
from aegisnet.domain.detectors import (
    MAX_WINDOW_EVENTS,
    Detector,
    EventWindow,
    default_detectors,
    is_internal,
)
from aegisnet.domain.enums import EventType
from aegisnet.domain.eve.normalizer import normalize_line
from aegisnet.domain.models import NormalizedEvent
from aegisnet.domain.ports import EventRow

KINDS = ("check-ins", "infected", "clean", "network")
FIRST_DAY = timedelta(hours=24)
HOUR = 3600
SILENCE = {"TCP": {"new": 60, "established": 600, "closed": 60}}
SILENCE_OTHERWISE = {"new": 30, "established": 300}
"""After how many seconds without a packet Suricata writes a connection down, by its state. These
are the values of the configuration that comes with it."""
Server = tuple[str, int]
Alerts = dict[str, tuple[str, str]]
"""The dedup key of every alert, with the entity that it names and its rule."""


@dataclass(frozen=True)
class Recording:
    """One line of the list. ``infected`` and ``clean`` are recordings of single computers,
    ``network`` is a whole network of ordinary devices. ``check-ins`` holds only what an infected
    device said to the servers that commanded it. ``servers`` are the publisher's labels."""

    name: str
    kind: str
    recorded: date
    machines: frozenset[str]
    servers: frozenset[Server]


def recordings(path: Path, split: str) -> list[Recording]:
    chosen = []
    with path.open(encoding="utf-8", newline="") as stream:  # NOSONAR - named by whoever runs this
        for row in csv.DictReader(stream):
            if row["kind"] not in KINDS:
                raise ValueError(f"{row['recording']}: unknown kind {row['kind']!r}")
            if row["split"] != split:
                continue
            servers = (text.rsplit(":", 1) for text in row["servers"].split())
            chosen.append(
                Recording(
                    row["recording"],
                    row["kind"],
                    date.fromisoformat(row["recorded"]),
                    frozenset(row["machines"].split()),
                    frozenset((address, int(port)) for address, port in servers),
                )
            )
    return chosen


def order(row: EventRow) -> tuple[datetime, int]:
    return row.event_time, row.id.int


def written_down(event: NormalizedEvent) -> datetime:
    """When a sensor on a live network would have written this record. A connection is written down
    once it is over, and a sensor that reads a recording does not wait for that."""
    if event.event_type is not EventType.flow:
        return event.event_time
    flow = event.payload["flow"]
    silence = SILENCE.get(event.proto or "", SILENCE_OTHERWISE).get(flow.get("state"), 0)
    return datetime.fromisoformat(flow["end"]).astimezone(UTC) + timedelta(seconds=silence)


def existed(event: NormalizedEvent, day: date) -> bool:
    """Whether the signature behind an alert had been written by that day. One without a date is
    of the sensor or of this project, and says nothing about malware."""
    alert = event.payload.get("alert") or {}
    [written] = (alert.get("metadata") or {}).get("created_at", ["1970_01_01"])
    return date(*map(int, written.split("_"))) <= day


def events(path: Path, day: date | None = None) -> list[EventRow]:
    """What an import would have stored, of alerts only those whose signature existed on ``day``.
    The recording's own last record stands for the present, because the clocks of some recordings
    start in 1970."""
    with path.open(encoding="utf-8") as stream:
        records = (json.loads(line) for line in stream)
        # the sensor stamps its own statistics with the time at which it read the recording
        clocks = [record["timestamp"] for record in records if record["event_type"] != "stats"]
    if not clocks:
        return []
    present = max(map(datetime.fromisoformat, clocks)).astimezone(UTC)
    rows, seen = [], set()
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            event = normalize_line(line, now=present)
            if day and isinstance(event, NormalizedEvent) and not existed(event, day):
                continue
            if isinstance(event, NormalizedEvent) and event.event_hash not in seen:
                seen.add(event.event_hash)
                rows.append(replace(row_from_normalized(event), ingested_at=written_down(event)))
    rows.sort(key=order)
    return rows


def windows(rows: list[EventRow], seconds: int) -> Iterator[EventWindow]:
    """The rows cut on the grid that a sweep uses."""
    buckets: dict[int, list[EventRow]] = defaultdict(list)
    for row in rows:
        buckets[int(row.event_time.timestamp()) // seconds].append(row)
    for bucket, inside in sorted(buckets.items()):
        start = datetime.fromtimestamp(bucket * seconds, UTC)
        yield EventWindow(start, start + timedelta(seconds=seconds), tuple(inside))


def examined(rows: list[EventRow]) -> tuple[list[EventRow], int]:
    """The rows that a sweep would show to the rules, and how many hours it would leave out: one
    that holds more events than a sweep may load is examined by no rule."""
    hours = Counter(int(row.event_time.timestamp()) // HOUR for row in rows)
    full = {hour for hour, count in hours.items() if count > MAX_WINDOW_EVENTS}
    if not full:
        return rows, 0
    return [row for row in rows if int(row.event_time.timestamp()) // HOUR not in full], len(full)


def busiest(rows: list[EventRow]) -> set[str]:
    """The computer a recording is about when the list does not say: the address that opened the
    most connections to the outside."""
    opened = Counter(
        str(row.src_ip)
        for row in rows
        if row.event_type is EventType.flow and row.dest_ip and not is_internal(str(row.dest_ip))
    )
    return {address for address, _ in opened.most_common(1)}


def check_ins(rows: list[EventRow], entry: Recording, beaconing: Detector) -> Counter[str]:
    """One unit is one device, one server and one UTC hour with a connection between them. The
    rule is shown that hour's connections to that server and nothing else."""
    hours: dict[tuple[str, Server, int], list[EventRow]] = defaultdict(list)
    for row in rows:
        server = (str(row.dest_ip), row.dest_port or 0)
        if row.event_type is EventType.flow and server in entry.servers:
            bucket = int(row.event_time.timestamp()) // HOUR
            hours[str(row.src_ip), server, bucket].append(row)
    counts: Counter[str] = Counter(hours=len(hours), recognised=0)
    for contact in hours.values():
        counts["hours with 10 connections"] += len(contact) >= 10
        counts["connections"] += len(contact)
        for result in [r for window in windows(contact, HOUR) for r in beaconing.run(window)]:
            counts["recognised"] += 1
            counts[f"recognised as {result.evidence['pattern']}"] += 1
    return counts


def after_the_fact(rows: list[EventRow], detectors: dict[str, Detector]) -> Alerts:
    return {
        alert.dedup_key: (alert.entity.value, rule)
        for rule, detector in detectors.items()
        for window in windows(rows, detector.spec.window_seconds)
        for alert in detector.run(window)
    }


def as_it_happens(rows: list[EventRow], detectors: dict[str, Detector]) -> Alerts:
    """Once a minute, every hour that something new belongs to, with what is there of it so far."""
    raised: Alerts = {}
    hours: dict[int, list[EventRow]] = defaultdict(list)
    arrivals = sorted(rows, key=lambda row: row.ingested_at)
    for _, arrived in groupby(arrivals, key=lambda row: int(row.ingested_at.timestamp()) // 60):
        touched = set()
        for row in arrived:
            hour = int(row.event_time.timestamp()) // HOUR
            insort(hours[hour], row, key=order)
            touched.add(hour)
        for hour in touched:
            raised |= after_the_fact(examined(hours[hour])[0], detectors)
    return raised


def measure(entry: Recording, path: Path, live: bool = False, of_the_day: bool = False) -> dict:
    detectors = {detector.spec.rule_id: detector for detector in default_detectors()}
    rows = events(path, entry.recorded if of_the_day else None)
    if rows and entry.kind != "check-ins":
        rows = [row for row in rows if row.event_time < rows[0].event_time + FIRST_DAY]
    span = rows[-1].event_time - rows[0].event_time if rows else timedelta(0)
    result: dict = {"recording": entry.name, "kind": entry.kind, "events": len(rows)}
    result["hours"] = round(span.total_seconds() / HOUR, 1)
    if entry.servers:
        result["check_ins"] = check_ins(rows, entry, detectors["D-004"])
    if entry.kind == "check-ins":
        return result
    shown, result["hours too full to examine"] = examined(rows)
    raised = as_it_happens(rows, detectors) if live else after_the_fact(shown, detectors)
    result["alerts"] = Counter(rule for _, rule in raised.values())
    if entry.kind == "network":
        result["raised"] = sorted(raised)
    else:
        result["machines"] = {
            machine: Counter(rule for entity, rule in raised.values() if entity == machine)
            for machine in sorted(entry.machines or busiest(rows))
        }
    return result


def totals(results: list[dict]) -> dict:
    """The recordings of each kind added up. A machine is named when a rule raised at least one
    alert on it during the first day of its recording."""
    contact: Counter[str] = Counter()
    for result in results:
        contact.update(result.get("check_ins", {}))
    summary: dict = {"check_ins": contact}
    for kind in KINDS[1:]:
        chosen = [result for result in results if result["kind"] == kind]
        machines = [rules for result in chosen for rules in result.get("machines", {}).values()]
        summary[kind] = {
            "recordings": len(chosen),
            "events": sum(result["events"] for result in chosen),
            "hours": round(sum(result["hours"] for result in chosen), 1),
            "alerts": sum((result["alerts"] for result in chosen), Counter()),
            "machines": len(machines),
            "named by": Counter(rule for rules in machines for rule in rules),
            "named by any rule": sum(bool(rules) for rules in machines),
        }
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("list", type=Path)
    parser.add_argument("eve_dir", type=Path)
    parser.add_argument("--split", default="held-out", help="design or held-out")
    parser.add_argument("--live", action="store_true", help="judge them as a running system would")
    parser.add_argument(
        "--signatures-of-the-day",
        action="store_true",
        help="only the signatures that existed when the recording was made",
    )
    parser.add_argument("--jobs", type=int, default=2)
    args = parser.parse_args()
    chosen = recordings(args.list, args.split)
    paths = [args.eve_dir / entry.name / "eve.json" for entry in chosen]
    if missing := [str(path) for path in paths if not path.is_file()]:
        parser.error(f"not read by the sensor yet: {', '.join(missing)}")
    with ProcessPoolExecutor(args.jobs) as pool:
        how = repeat(args.live), repeat(args.signatures_of_the_day)
        results = list(pool.map(measure, chosen, paths, *how))
    rules = {detector.spec.rule_id: detector.spec.version for detector in default_detectors()}
    report = {"rules": rules, "live": args.live, "recordings": results, "totals": totals(results)}
    report["signatures of the day"] = args.signatures_of_the_day
    json.dump(report, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
