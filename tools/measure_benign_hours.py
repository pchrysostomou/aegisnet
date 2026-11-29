"""Measure the frozen rules on recorded EVE data with a chronological holdout.

Input files stay local. The report contains aggregate counts and no endpoint identifiers.
Run with the backend environment, for example `uv run --project backend python ...`.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime, timedelta
from ipaddress import ip_network
from pathlib import Path

from aegisnet.adapters.files.labelled import row_from_normalized
from aegisnet.domain.assets import IPNetwork
from aegisnet.domain.detectors import Baseline, default_detectors
from aegisnet.domain.detectors.addresses import is_internal
from aegisnet.domain.detectors.baselines import summarize
from aegisnet.domain.detectors.volume_anomaly import VolumeAnomalyDetector
from aegisnet.domain.enums import EventType, RejectReason
from aegisnet.domain.eve.normalizer import normalize_line
from aegisnet.domain.models import NormalizedEvent, Reject
from aegisnet.domain.ports import EventRow
from aegisnet.services.evaluation_service import evaluate_benign


def utc_hour(value: str) -> datetime:
    moment = datetime.fromisoformat(value)
    if moment.tzinfo is None:
        raise ValueError("the hour needs an explicit UTC offset")
    moment = moment.astimezone(UTC)
    if moment.minute or moment.second or moment.microsecond:
        raise ValueError("the boundary must be a whole hour in UTC")
    return moment


def _events(
    files: Sequence[Path], clients: IPNetwork, start: datetime, end: datetime
) -> Iterator[NormalizedEvent]:
    seen: set[bytes] = set()
    for path in files:
        with path.open(encoding="utf-8") as source:
            for number, line in enumerate(source, 1):
                if not line.strip():
                    continue
                event = normalize_line(line, now=end)
                if isinstance(event, Reject):
                    if event.reason is RejectReason.unsupported_event_type:
                        continue
                    raise ValueError(f"{path.name} line {number}: {event.reason.value}")
                if not start <= event.event_time < end or event.event_hash in seen:
                    continue
                if not any(
                    ip is not None and ip in clients for ip in (event.src_ip, event.dest_ip)
                ):
                    continue
                seen.add(event.event_hash)
                yield event


def measure(
    files: Sequence[Path], clients: IPNetwork, start: datetime, cutoff: datetime, end: datetime
) -> dict[str, object]:
    if not start < cutoff < end or cutoff - start > timedelta(days=7):
        raise ValueError("choose an ordered split with at most seven days of training")
    training: dict[str, Counter[datetime]] = defaultdict(Counter)
    observed: Counter[tuple[str, datetime]] = Counter()
    heldout: list[EventRow] = []
    total = 0
    for event in _events(files, clients, start, end):
        total += 1
        if event.event_time >= cutoff:
            heldout.append(row_from_normalized(event))
        if (
            event.event_type is EventType.flow
            and event.src_ip is not None
            and event.src_ip in clients
            and event.dest_ip is not None
            and not is_internal(str(event.dest_ip))
            and event.bytes_toserver is not None
        ):
            hour = event.event_time.replace(minute=0, second=0, microsecond=0)
            address = str(event.src_ip)
            if hour < cutoff:
                training[address][hour] += event.bytes_toserver
            elif event.bytes_toserver:
                observed[address, hour] += event.bytes_toserver
    heldout.sort(key=lambda row: (row.event_time, row.id.int))
    baselines = {}
    for address, hours in training.items():
        summary = summarize(list(hours.values()))
        baselines[address] = Baseline(
            "outbound_bytes_per_hour",
            7,
            summary.mean,
            summary.stddev,
            summary.p95,
            summary.sample_count,
        )
    volume = VolumeAnomalyDetector()
    eligible = [
        (address, time)
        for address, time in observed
        if address in baselines and baselines[address].sample_count >= volume.params.min_samples
    ]
    runs = evaluate_benign(
        heldout,
        {detector.spec.rule_id: detector for detector in default_detectors()},
        baselines=baselines,
    )
    example = None
    if eligible:
        address, time = min(eligible)
        base = baselines[address]
        example = {
            "hour": time.isoformat(),
            "sampled_hours": base.sample_count,
            "mean_bytes": base.mean,
            "threshold_bytes": volume.threshold(base),
            "observed_bytes": observed[address, time],
        }
    return {
        "train_from": start.isoformat(),
        "holdout_from": cutoff.isoformat(),
        "holdout_until": end.isoformat(),
        "training_events": total - len(heldout),
        "heldout_events": len(heldout),
        "judged_asset_hours": len(eligible),
        "abstained_asset_hours": len(observed) - len(eligible),
        "example": example,
        "rules": {
            r.rule_id: {"alerts": r.alerts, "per_10000": r.alerts_per_10k if heldout else None}
            for r in runs
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument("--clients", required=True, type=ip_network)
    for arg in ("--train-from", "--holdout-from", "--holdout-until"):
        parser.add_argument(arg, required=True, type=utc_hour)
    args = parser.parse_args()
    result = measure(
        args.files, args.clients, args.train_from, args.holdout_from, args.holdout_until
    )
    json.dump(result, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
