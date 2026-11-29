"""Offline paired comparison of D-004 on EVE or IoT-23 labelled connection logs."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
from collections import defaultdict
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from ipaddress import ip_network
from typing import BinaryIO, TextIO

from measure_benign_hours import corpus_events, utc_hour

from aegisnet.adapters.files.labelled import row_from_normalized
from aegisnet.domain.assets import IPNetwork
from aegisnet.domain.detectors import EventWindow
from aegisnet.domain.detectors.beaconing import BeaconingDetector, BeaconingParams
from aegisnet.domain.enums import SourceType
from aegisnet.domain.eve.limits import DEFAULT_LIMITS
from aegisnet.domain.eve.normalizer import TimestampWindow
from aegisnet.domain.models import NormalizedEvent
from aegisnet.domain.ports import EventRow
from aegisnet.domain.zeek import ZeekReader
from aegisnet.services.evaluation_service import evaluate_benign

Pair = tuple[bytes, bytes, bytes]
Hour = tuple[Pair, int]
HOUR_SECONDS = 3600
VARIANTS = {
    "baseline": BeaconingDetector(BeaconingParams(min_connections=10)),
    "candidate": BeaconingDetector(BeaconingParams(min_connections=20)),
}


def benign_holdout(lines: TextIO, clients: IPNetwork, start: datetime, end: datetime) -> dict:
    if end <= start:
        raise ValueError("holdout end must follow its start")
    events = [row_from_normalized(e) for e in corpus_events(lines, clients, start, end)]
    events.sort(key=lambda row: (row.event_time, row.id.int))
    return {
        "canonical_events": len(events),
        "variants": {
            r.rule_id: {"alerts": r.alerts, "per_10000": r.alerts_per_10k if events else None}
            for r in evaluate_benign(events, VARIANTS)
        },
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
            names = line.decode("ascii").split()[1:]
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


def positive_hour_keys(stream: BinaryIO, names: list[str]) -> tuple[set[Hour], int]:
    keys: set[Hour] = set()
    annotations = 0
    for line in stream:
        if b"HeartBeat" not in line or line.startswith(b"#"):
            continue
        row = dict(zip(names, line.split(), strict=True))
        if row["label"] == b"Malicious" and b"HeartBeat" in row["detailed-label"].split(b"-"):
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
    detected: dict[str, set[Hour]] = {name: set() for name in VARIANTS}
    for key in keys:
        start = datetime.fromtimestamp(key[1] * HOUR_SECONDS, UTC)
        rows = sorted(groups[key], key=lambda row: (row.event_time, row.id.int))
        window = EventWindow(start, start + timedelta(hours=1), rows)
        for name, detector in VARIANTS.items():
            if detector.run(window):
                detected[name].add(key)
    return {
        "heartbeat_rows": count,
        "labelled_endpoint_hours": len(keys),
        "flows_in_labelled_endpoint_hours": sum(len(rows) for rows in groups.values()),
        "baseline_hits": len(detected["baseline"]),
        "candidate_hits": len(detected["candidate"]),
        "lost": len(detected["baseline"] - detected["candidate"]),
        "gained": len(detected["candidate"] - detected["baseline"]),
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
