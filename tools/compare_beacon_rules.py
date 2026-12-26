"""Measure D-004 version 1 against version 2 on recorded traffic (docs/evaluation.md §9).

``benign`` reads EVE lines and counts the alerts each version raises on traffic its publisher
calls benign. ``iot23`` reads one IoT-23 labelled Zeek connection log and asks which hours of
command-and-control contact each version recognises. Version 1 is frozen here because the
shipped detector no longer contains it.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
from collections import Counter, defaultdict
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from ipaddress import ip_network
from itertools import pairwise
from typing import BinaryIO, TextIO

from measure_benign_hours import corpus_events, utc_hour

from aegisnet.adapters.files.labelled import row_from_normalized
from aegisnet.domain.assets import IPNetwork
from aegisnet.domain.detectors import EventWindow
from aegisnet.domain.detectors.beaconing import BeaconingDetector, interval_stats
from aegisnet.domain.enums import SourceType
from aegisnet.domain.eve.limits import DEFAULT_LIMITS
from aegisnet.domain.eve.normalizer import TimestampWindow
from aegisnet.domain.models import NormalizedEvent
from aegisnet.domain.ports import EventRow
from aegisnet.domain.zeek import ZeekReader

Pair = tuple[bytes, bytes, bytes]
Hour = tuple[Pair, int]
HOUR_SECONDS = 3600
SHIPPED = BeaconingDetector()


def version_1_relationships(window: EventWindow) -> set[tuple[str, str]]:
    """What version 1 called a beacon: ten or more connections to one address and port whose
    gaps average at least five seconds and deviate by at most 15 % of that average. Named the
    way version 2 names them, by source and by destination network and port."""
    found: set[tuple[str, str]] = set()
    for source, destinations in SHIPPED.outbound_by_source(window).items():
        for slot in destinations.values():
            times = [event.event_time.timestamp() for event in slot.events]
            mean, stddev = interval_stats([b - a for a, b in pairwise(times)])
            if len(times) >= 10 and mean >= 5.0 and stddev <= 0.15 * mean:
                found.add((source, f"{slot.network}:{slot.port}"))
    return found


def benign_holdout(lines: TextIO, clients: IPNetwork, start: datetime, end: datetime) -> dict:
    """What each version finds, counted three ways. Version 1 raised one alert per source and
    hour, version 2 raises one per relationship and UTC day; the last two counts put both
    versions on the same footing, once each way."""
    if end <= start:
        raise ValueError("holdout end must follow its start")
    events = [row_from_normalized(e) for e in corpus_events(lines, clients, start, end)]
    events.sort(key=lambda row: (row.event_time, row.id.int))
    hours: dict[datetime, list[EventRow]] = defaultdict(list)
    for event in events:
        hours[event.event_time.replace(minute=0, second=0, microsecond=0)].append(event)
    found: dict[str, set[tuple[str, str, datetime]]] = {"version_1": set(), "version_2": set()}
    for hour, rows in hours.items():
        window = EventWindow(hour, hour + timedelta(hours=1), tuple(rows))
        found["version_1"].update((*pair, hour) for pair in version_1_relationships(window))
        found["version_2"].update(
            (result.entity.value, result.dedup_scope, hour) for result in SHIPPED.run(window)
        )
    by_hour = {name: len({(s, at) for s, _, at in seen}) for name, seen in found.items()}
    by_day = {name: len({(s, to, at.date()) for s, to, at in seen}) for name, seen in found.items()}
    return {
        "canonical_events": len(events),
        "hours": len(hours),
        "alerts": {"version_1": by_hour["version_1"], "version_2": by_day["version_2"]},
        "source_hours": by_hour,
        "relationship_days": by_day,
    }


@contextmanager
def rewindable(stream: BinaryIO) -> Iterator[BinaryIO]:
    if stream.seekable():
        yield stream
    else:
        with tempfile.TemporaryFile() as spool:
            shutil.copyfileobj(stream, spool)
            spool.seek(0)
            yield spool


def fields(stream: BinaryIO) -> list[str]:
    for line in stream:
        if line.startswith(b"#fields\t"):
            # Capture 34-1 names its last column det_label; every other one says detailed-label.
            names = line.decode("ascii").replace("det_label", "detailed-label").split()[1:]
            required = {
                "ts",
                "uid",
                "id.orig_h",
                "id.orig_p",
                "id.resp_h",
                "id.resp_p",
                "proto",
                "conn_state",
                "label",
                "detailed-label",
            }
            if required <= set(names) and len(names) == len(set(names)):
                return names
            break
    raise ValueError("expected an IoT-23 labelled Zeek connection header")


def is_check_in(label: bytes, detailed: bytes) -> bool:
    """Contact with a command-and-control server. A label that says only that a file was
    fetched from one is a download, not a check-in."""
    behaviours = set(detailed.split(b"-"))
    return (
        label == b"Malicious" and b"C&C" in behaviours and behaviours != {b"C&C", b"FileDownload"}
    )


def positive_hour_keys(stream: BinaryIO, names: list[str]) -> tuple[set[Hour], int]:
    keys: set[Hour] = set()
    annotations = 0
    for line in stream:
        if b"C&C" not in line or line.startswith(b"#"):
            continue
        row = dict(zip(names, line.split(), strict=True))
        if is_check_in(row["label"], row["detailed-label"]):
            pair = row["id.orig_h"], row["id.resp_h"], row["id.resp_p"]
            keys.add((pair, int(float(row["ts"])) // HOUR_SECONDS))
            annotations += 1
    return keys, annotations


def matching_connections(
    stream: BinaryIO, names: list[str], keys: set[Hour]
) -> Iterator[tuple[Hour, list[bytes]]]:
    origin, dest, port = (names.index(n) for n in ("id.orig_h", "id.resp_h", "id.resp_p"))
    ts = names.index("ts")
    pairs = {pair for pair, _ in keys}
    for line in stream:
        if line.startswith(b"#") or not line.strip():
            continue
        values = line.split()
        pair = values[origin], values[dest], values[port]
        if pair in pairs:
            key = pair, int(float(values[ts])) // HOUR_SECONDS
            if key in keys:
                yield key, values


def labelled_windows(
    stream: BinaryIO, names: list[str], keys: set[Hour]
) -> dict[Hour, list[EventRow]]:
    """Collect every connection for each labelled endpoint-hour."""
    groups: dict[Hour, list[EventRow]] = defaultdict(list)
    seen: set[bytes] = set()
    reader = ZeekReader(SourceType.zeek_conn, "iot23", DEFAULT_LIMITS)
    for key, values in matching_connections(stream, names, keys):
        data = {
            k: v.decode("ascii")
            for k, v in zip(names, values, strict=True)
            if k not in {"label", "detailed-label"} and v != b"-"
        }
        archived = datetime.fromtimestamp(key[1] * HOUR_SECONDS, UTC)
        event = reader.read(json.dumps(data), archived, TimestampWindow())
        if not isinstance(event, NormalizedEvent):
            raise ValueError("invalid native connection in a labelled endpoint-hour")
        if event.event_hash in seen:
            continue
        seen.add(event.event_hash)
        groups[key].append(
            replace(
                row_from_normalized(event), source_type=SourceType.zeek_conn, source_label="iot23"
            )
        )
    return groups


def labelled_holdout(source: BinaryIO) -> dict:
    with rewindable(source) as stream:
        names = fields(stream)
        offset = stream.tell()
        keys, count = positive_hour_keys(stream, names)
        stream.seek(offset)
        groups = labelled_windows(stream, names, keys)
    hits: dict[str, set[Hour]] = {"version_1": set(), "version_2": set()}
    patterns: Counter[str] = Counter()
    for key in keys:
        start = datetime.fromtimestamp(key[1] * HOUR_SECONDS, UTC)
        rows = sorted(groups[key], key=lambda row: (row.event_time, row.id.int))
        window = EventWindow(start, start + timedelta(hours=1), tuple(rows))
        if version_1_relationships(window):
            hits["version_1"].add(key)
        for result in SHIPPED.run(window):
            hits["version_2"].add(key)
            patterns[str(result.evidence["pattern"])] += 1
    return {
        "check_in_rows": count,
        "endpoint_hours": len(keys),
        "endpoint_hours_with_10_connections": sum(len(rows) >= 10 for rows in groups.values()),
        "connections_in_those_hours": sum(len(rows) for rows in groups.values()),
        "hours_recognised": {name: len(found) for name, found in hits.items()},
        "hours_lost_since_version_1": len(hits["version_1"] - hits["version_2"]),
        "servers": len({pair for pair, _ in keys}),
        "servers_recognised": {
            name: len({pair for pair, _ in found}) for name, found in hits.items()
        },
        "version_2_patterns": dict(sorted(patterns.items())),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    benign = modes.add_parser("benign")
    benign.add_argument("--clients", type=ip_network, required=True)
    benign.add_argument("--from", type=utc_hour, required=True, dest="start")
    benign.add_argument("--until", type=utc_hour, required=True)
    modes.add_parser("iot23")
    args = parser.parse_args()
    result = (
        labelled_holdout(sys.stdin.buffer)
        if args.mode == "iot23"
        else benign_holdout(sys.stdin, args.clients, args.start, args.until)
    )
    json.dump(result, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
