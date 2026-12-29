"""The detection sweep (Milestone 2, Chunk 9; ADR-018).

``sweep(start, end)`` loads the interval's events once, bounded, then runs every
registered rule over its own grid of ``window_seconds`` buckets sliced from that load.
An interval that holds more than the bound is swept in halves, down to single hours.
Each rule's outcome is one ``detector_runs`` row; a rule that raises is recorded as
``error`` and never stops the others. Alerts get their severity here, where the asset
inventory is reachable, with the rationale that reproduces it, and are handed to the store
under their ``dedup_key``, so sweeping the same interval twice creates nothing new.

One window of one rule raises ``MOST_ALERTS`` alerts at most (ADR-051). What is left out is on the
run's row, and above the queue.
"""

from __future__ import annotations

import bisect
import math
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from ipaddress import ip_address
from typing import Any, Final
from uuid import UUID

from aegisnet.config import Settings
from aegisnet.domain.assets import IPAddress, IPNetwork
from aegisnet.domain.detectors import (
    MAX_WINDOW,
    MAX_WINDOW_EVENTS,
    RULE_DISABLED,
    Baseline,
    BeaconingParams,
    DetectionError,
    DetectionResult,
    Detector,
    Entity,
    EventWindow,
    default_detectors,
    score,
    window_bucket,
)
from aegisnet.domain.enums import AlertAssetRole, BaselineMetric, DetectorRunStatus, EntityType
from aegisnet.domain.eve.sanitize import clean_text
from aegisnet.domain.pagination import check_limit, decode_time_id
from aegisnet.domain.ports import (
    AlertDetail,
    AlertFilter,
    AlertRecord,
    AlertStore,
    BaselineStore,
    DetectorRunRecord,
    DetectorRunStore,
    EventRow,
    EventWindowStore,
    NewAlert,
    Page,
    ResolvedAsset,
    RuleRecord,
    RuleStore,
)
from aegisnet.logging import get_logger
from aegisnet.services.asset_service import AssetService

logger = get_logger(__name__)

MAX_RUNS_LISTED = 200
HOUR_SECONDS = 3600
MOST_ALERTS: Final = 200
"""Of one rule in one window. A single packet can be enough for an alert, and whoever forges the
sender of thousands would bury the one alert that is true (ADR-051)."""
MOST_GROWING: Final = 1_000
"""Of the others that have an alert already, as many go on growing in one run. Each is written on
its own, which takes some milliseconds, and a flood that lasts has a run every minute."""


class SweepError(ValueError):
    """The requested interval is not one the sweep will run."""


class AlertNotFoundError(LookupError):
    pass


def utc_now() -> datetime:
    return datetime.now(tz=UTC)


def detectors_from_settings(settings: Settings) -> tuple[Detector, ...]:
    """The shipped rules as this deployment runs them. The API, the worker and the CLI all
    build theirs here, so an allow-listed destination is allow-listed in every one."""
    allowed = settings.allowed_beacon_networks
    return default_detectors(BeaconingParams(allowed_destinations=allowed))


@dataclass(frozen=True, slots=True)
class SweepOutcome:
    window_start: datetime
    window_end: datetime
    events_examined: int
    truncated: bool
    runs: tuple[DetectorRunRecord, ...]

    @property
    def alerts_created(self) -> int:
        return sum(run.alerts_created for run in self.runs)


def _aware(moment: datetime, name: str) -> datetime:
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise SweepError(f"{name} must carry a UTC offset")
    return moment


def validate_interval(start: datetime, end: datetime) -> None:
    """An interval the sweep will run: aware, ordered, at most ``MAX_WINDOW`` long."""
    _aware(start, "window start")
    _aware(end, "window end")
    if end <= start:
        raise SweepError("window end must be after its start")
    if end - start > MAX_WINDOW:
        raise SweepError(f"a sweep covers at most {MAX_WINDOW}; split longer intervals")
    try:
        # A rule's grid reaches past both ends, and at the end of the calendar there is no past it.
        grid_buckets(start, end, int(MAX_WINDOW.total_seconds()))
    except (OverflowError, ValueError) as error:
        raise SweepError("the window must lie between the years 1 and 9999 in UTC") from error


def grid_buckets(
    start: datetime, end: datetime, window_seconds: int
) -> list[tuple[datetime, datetime]]:
    """The rule's grid over ``[start, end)``: aligned bucket starts, so the dedup keys a
    sweep produces do not depend on where the operator's interval happened to begin."""
    step = timedelta(seconds=window_seconds)
    first = window_bucket(start, window_seconds)
    out: list[tuple[datetime, datetime]] = []
    cursor = first
    while cursor < end:
        out.append((cursor, cursor + step))
        cursor += step
    return out


def _slice(
    events: Sequence[EventRow], times: Sequence[datetime], start: datetime, end: datetime
) -> tuple[EventRow, ...]:
    lo = bisect.bisect_left(times, start)
    hi = bisect.bisect_left(times, end)
    return tuple(events[lo:hi])


def _address_of(entity: Entity) -> IPAddress | None:
    if entity.type not in (EntityType.src_ip, EntityType.dest_ip):
        return None
    try:
        return ip_address(entity.value)
    except ValueError as error:
        raise DetectionError("an address entity must be an IP address") from error


def _clearest_first(alert: NewAlert) -> tuple[bool, int, int, str]:
    """A machine that somebody has written into the inventory comes before an address that nobody
    knows, however much the unknown one does. The key makes every sweep choose the same."""
    return not alert.assets, -alert.severity, -alert.event_count, alert.dedup_key


class DetectionService:
    def __init__(
        self,
        rules: RuleStore,
        runs: DetectorRunStore,
        alerts: AlertStore,
        events: EventWindowStore,
        assets: AssetService,
        *,
        baselines: BaselineStore | None = None,
        detectors: Sequence[Detector] | None = None,
        home_networks: Sequence[IPNetwork] = (),
        clock: Callable[[], datetime] = utc_now,
        max_events: int = MAX_WINDOW_EVENTS,
    ) -> None:
        self._baselines = baselines
        self._rules = rules
        self._runs = runs
        self._alerts = alerts
        self._events = events
        self._assets = assets
        self._detectors = tuple(detectors) if detectors is not None else default_detectors()
        self._home = tuple(home_networks)
        self._clock = clock
        self._max_events = max_events

    # ---------------------------------------------------------------- rules
    async def sync_rules(self) -> dict[str, RuleRecord]:
        """Bring ``detection_rules`` up to the code: the registry is what an alert is
        reproducible against, so it is written before any rule runs."""
        now = self._clock()
        synced: dict[str, RuleRecord] = {}
        for detector in self._detectors:
            spec = detector.spec
            synced[spec.rule_id] = await self._rules.upsert(
                rule_id=spec.rule_id,
                name=spec.name,
                version=spec.version,
                base_severity=spec.base_severity,
                window_seconds=spec.window_seconds,
                params=spec.params,
                description=spec.description,
                mitre_hint=spec.mitre_hint,
                now=now,
            )
        return synced

    async def list_rules(self) -> tuple[RuleRecord, ...]:
        return await self._rules.list()

    # ---------------------------------------------------------------- sweep
    def validate_interval(self, start: datetime, end: datetime) -> None:
        validate_interval(start, end)

    async def sweep(self, start: datetime, end: datetime) -> SweepOutcome:
        validate_interval(start, end)
        return await self._sweep(start, end, await self.sync_rules())

    def _halves(self, start: datetime, end: datetime) -> tuple[tuple[datetime, datetime], ...]:
        """Two shorter intervals that together find what this one would. They meet on an hour where
        a window of every rule begins, so no rule sees one of its windows cut in two. There are
        none when no such hour lies between the ends."""
        windows = (detector.spec.window_seconds for detector in self._detectors)
        step = math.lcm(HOUR_SECONDS, *windows)
        middle = window_bucket(start + (end - start) / 2, step)
        if middle <= start:
            middle = window_bucket(start, step) + timedelta(seconds=step)
        return ((start, middle), (middle, end)) if start < middle < end else ()

    async def _sweep(
        self, start: datetime, end: datetime, rules: Mapping[str, RuleRecord]
    ) -> SweepOutcome:
        events, truncated = await self._events.load(start, end, max_events=self._max_events)
        if truncated and (halves := self._halves(start, end)):
            del events  # as many as one sweep may hold, and each half loads its own
            parts = [await self._sweep(*half, rules) for half in halves]
            return SweepOutcome(
                start,
                end,
                sum(part.events_examined for part in parts),
                any(part.truncated for part in parts),
                tuple(run for part in parts for run in part.runs),
            )
        times = [event.event_time for event in events]
        baselines = await self._baselines_for(events) if not truncated else {}
        runs: list[DetectorRunRecord] = []
        for detector in self._detectors:
            spec = detector.spec
            rule = rules[spec.rule_id]
            started = time.perf_counter()
            status = DetectorRunStatus.success
            detail: str | None = None
            created = 0
            if not rule.enabled:
                status, detail = DetectorRunStatus.skipped, RULE_DISABLED
            elif truncated:
                status, detail = (
                    DetectorRunStatus.skipped,
                    f"window holds more than {self._max_events} events; narrow the interval",
                )
            else:
                try:
                    created, left_out = await self._run_rule(
                        detector, events, times, start, end, baselines
                    )
                    if left_out:
                        detail = f"{left_out} alerts left out: one window raises {MOST_ALERTS}"
                except Exception as error:  # noqa: BLE001 - isolation is the point (ARCHITECTURE §7)
                    status = DetectorRunStatus.error
                    detail = clean_text(f"{type(error).__name__}: {error}", 256)
                    logger.error(
                        "detector_failed",
                        extra={"rule_id": spec.rule_id, "error_type": type(error).__name__},
                    )
            runs.append(
                await self._runs.record(
                    rule_id=spec.rule_id,
                    window_start=start,
                    window_end=end,
                    events_examined=len(events),
                    alerts_created=created,
                    status=status,
                    error_detail=detail,
                    duration_ms=int((time.perf_counter() - started) * 1000),
                    now=self._clock(),
                )
            )
        logger.info(
            "detection_sweep_done",
            extra={
                "events_examined": len(events),
                "truncated": truncated,
                "alerts_created": sum(run.alerts_created for run in runs),
                "rules": len(runs),
            },
        )
        return SweepOutcome(start, end, len(events), truncated, tuple(runs))

    async def _run_rule(
        self,
        detector: Detector,
        events: Sequence[EventRow],
        times: Sequence[datetime],
        start: datetime,
        end: datetime,
        baselines: Mapping[str, Baseline],
    ) -> tuple[int, int]:
        """How many alerts this created, and how many more there would have been."""
        spec = detector.spec
        created = left_out = 0
        now = self._clock()
        for bucket_start, bucket_end in grid_buckets(start, end, spec.window_seconds):
            window = EventWindow(
                bucket_start,
                bucket_end,
                _slice(events, times, bucket_start, bucket_end),
                baselines=baselines,
                home=self._home,
            )
            if not window.events:
                continue
            found = await self._to_alerts(detector.run(window), spec.base_severity)
            told, others = await self._those_to_tell(found, now)
            created += await self._alerts.create_many(told, now)
            left_out += others
        return created, left_out

    async def _those_to_tell(
        self, found: Sequence[NewAlert], now: datetime
    ) -> tuple[Sequence[NewAlert], int]:
        """All of them, or the clearest when there are too many, and how many are left out then.
        Those about a service that somebody expects do not count, because they never reach anybody.
        One that is stored already is not left out, and goes on growing if there is more of it.
        Those come in an order that changes from run to run, so that each has its turn. One that
        somebody has judged never changes again, and enough of them would block a fixed order."""
        if len(found) <= MOST_ALERTS:
            return found, 0
        expected = await self._alerts.expected(found)
        quiet = [alert for alert in found if alert.dedup_key in expected]
        others = [alert for alert in found if alert.dedup_key not in expected]
        others.sort(key=_clearest_first)
        clearest, rest = others[:MOST_ALERTS], others[MOST_ALERTS:]
        stored = await self._alerts.stored([alert.dedup_key for alert in rest])
        growing = [
            alert
            for alert in rest
            if alert.dedup_key in stored
            and stored[alert.dedup_key] < (alert.last_seen, alert.event_count)
        ]
        growing.sort(key=lambda alert: sha256(f"{now} {alert.dedup_key}".encode()).digest())
        return [*quiet, *clearest, *growing[:MOST_GROWING]], len(rest) - len(stored)

    async def _baselines_for(self, events: Sequence[EventRow]) -> dict[str, Baseline]:
        """Address → its asset's outbound baseline, for the addresses the window contains.
        Precomputed rows only (ADR-019); an address whose asset has none gets no entry. An asset
        has one row for each length of time that was ever asked for, and the newest counts: only
        the nightly one is kept up to date."""
        if self._baselines is None:
            return {}
        rows = await self._baselines.list(metric=BaselineMetric.outbound_bytes_per_hour)
        if not rows:
            return {}
        newest_last = sorted(rows, key=lambda row: (row.computed_at, row.window_days))
        by_asset = {
            row.asset_id: Baseline(
                metric=row.metric.value,
                window_days=row.window_days,
                mean=row.mean,
                stddev=row.stddev,
                p95=row.p95,
                sample_count=row.sample_count,
            )
            for row in newest_last
        }
        senders = {event.src_ip for event in events if event.src_ip is not None}
        owners = await self._assets.resolve_many(senders)
        return {
            str(address): by_asset[owner.asset.id]
            for address, owner in owners.items()
            if owner.asset.id in by_asset
        }

    async def _to_alerts(
        self, results: Sequence[DetectionResult], base_severity: int
    ) -> list[NewAlert]:
        named = [_address_of(result.entity) for result in results]
        owners = await self._assets.resolve_many({each for each in named if each is not None})
        return [
            self._to_alert(result, base_severity, None if address is None else owners.get(address))
            for result, address in zip(results, named, strict=True)
        ]

    def _to_alert(
        self, result: DetectionResult, base_severity: int, resolved: ResolvedAsset | None
    ) -> NewAlert:
        criticality: int | None = None
        linked: list[tuple[UUID, AlertAssetRole]] = []
        if resolved is not None:
            criticality = resolved.asset.criticality
            role = (
                AlertAssetRole.source
                if result.entity.type is EntityType.src_ip
                else AlertAssetRole.destination
            )
            linked.append((resolved.asset.id, role))
        severity = score(base_severity, result.signal_strength, criticality)
        return NewAlert(
            rule_id=result.rule_id,
            rule_version=result.rule_version,
            dedup_key=result.dedup_key,
            severity=severity.value,
            confidence=result.confidence,
            severity_rationale=severity.rationale,
            entity_type=result.entity.type,
            entity_value=result.entity.value,
            first_seen=result.first_seen,
            last_seen=result.last_seen,
            evidence=result.evidence,
            event_count=result.event_count,
            samples=tuple((sample.event_id, sample.role) for sample in result.samples),
            assets=tuple(linked),
        )

    # ---------------------------------------------------------------- reads
    async def list_alerts(self, query: AlertFilter) -> Page[AlertRecord]:
        check_limit(query.limit)
        if query.cursor is not None:
            decode_time_id(query.cursor)
        if (
            query.time_from is not None
            and query.time_to is not None
            and query.time_to <= query.time_from
        ):
            raise SweepError("to must be after from")
        return await self._alerts.list(query)

    async def get_alert(self, alert_id: UUID) -> AlertDetail:
        detail = await self._alerts.get(alert_id, include_observations=True)
        if detail is None:
            raise AlertNotFoundError("unknown alert")
        return detail

    async def list_runs(self, *, limit: int) -> tuple[DetectorRunRecord, ...]:
        if not 1 <= limit <= MAX_RUNS_LISTED:
            raise SweepError(f"limit must be between 1 and {MAX_RUNS_LISTED}")
        return await self._runs.list(limit=limit)


def describe(outcome: SweepOutcome) -> dict[str, Any]:
    """The JSON the CLI and the logs print for a sweep."""
    return {
        "window_start": outcome.window_start,
        "window_end": outcome.window_end,
        "events_examined": outcome.events_examined,
        "truncated": outcome.truncated,
        "alerts_created": outcome.alerts_created,
        "runs": [
            {
                "rule_id": run.rule_id,
                "status": run.status,
                "alerts_created": run.alerts_created,
                "duration_ms": run.duration_ms,
                "error_detail": run.error_detail,
            }
            for run in outcome.runs
        ],
    }
