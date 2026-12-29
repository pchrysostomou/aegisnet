"""SQL implementations of the detection ports (Milestone 2, revision 0003).

All run as the runtime role. The alert insert relies on the UNIQUE ``dedup_key``: a
re-sweep over the same window hands the store keys it already holds, and
``ON CONFLICT DO NOTHING`` keeps the original rows and their links. What may change about them is
``last_seen``, because D-004 tells a relationship once a day and the alert has to say that the
beacon is still going (ADR-039), and what was measured, because a sweep that runs every minute
meets a scan at its first twenty ports and not at its last thousand (ADR-044). An alert about a
service that somebody knows is stored like any other, and nobody is told of it (ADR-048).
"""

from __future__ import annotations

from collections.abc import Collection, Sequence
from datetime import datetime
from decimal import Decimal
from itertools import batched
from typing import Any, Final
from uuid import UUID

from sqlalchemy import ColumnElement, Text, and_, any_, func, literal, select, update
from sqlalchemy.dialects.postgresql import ARRAY, distinct_on
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from aegisnet.adapters.db.known_services import known_id, known_since, read_known
from aegisnet.adapters.db.models import (
    SAMPLE_ROLE,
    Alert,
    AlertAsset,
    AlertEvent,
    AssetBaseline,
    DetectionRule,
    DetectorRun,
    Event,
    Incident,
    IncidentAlert,
    KnownService,
)
from aegisnet.adapters.db.sensor_evidence import read_observations
from aegisnet.domain.detectors.model import MAX_SAMPLES
from aegisnet.domain.enums import (
    AlertAssetRole,
    AlertStatus,
    BaselineMetric,
    DetectorRunStatus,
    EntityType,
    IncidentStatus,
    SampleRole,
)
from aegisnet.domain.known_services import service_of
from aegisnet.domain.pagination import decode_time_id, encode_time_id
from aegisnet.domain.ports import (
    AlertDetail,
    AlertFilter,
    AlertRecord,
    BaselineRecord,
    CaseRef,
    DetectorRunRecord,
    NewAlert,
    Page,
    RuleRecord,
)

ALERTS_AT_ONCE: Final = 100
"""A transaction holds the alerts that it has written until it ends, and whoever wants to close the
case of one of them waits for that. A hundred take less than a second, a thousand took eight."""


def _rule(row: DetectionRule) -> RuleRecord:
    return RuleRecord(
        id=row.id,
        rule_id=row.rule_id,
        name=row.name,
        version=row.version,
        enabled=row.enabled,
        base_severity=row.base_severity,
        window_seconds=row.window_seconds,
        params=dict(row.params),
        description=row.description,
        mitre_hint=row.mitre_hint,
        updated_at=row.updated_at,
    )


def _run(row: DetectorRun, rule_id: str) -> DetectorRunRecord:
    return DetectorRunRecord(
        id=row.id,
        rule_id=rule_id,
        window_start=row.window_start,
        window_end=row.window_end,
        events_examined=row.events_examined,
        alerts_created=row.alerts_created,
        status=DetectorRunStatus(row.status),
        error_detail=row.error_detail,
        duration_ms=row.duration_ms,
        created_at=row.created_at,
    )


def alert_record(row: Alert, rule_id: str) -> AlertRecord:
    return AlertRecord(
        id=row.id,
        rule_id=rule_id,
        rule_version=row.rule_version,
        dedup_key=row.dedup_key,
        severity=row.severity,
        confidence=float(row.confidence),
        severity_rationale=dict(row.severity_rationale),
        entity_type=EntityType(row.entity_type),
        entity_value=row.entity_value,
        first_seen=row.first_seen,
        last_seen=row.last_seen,
        evidence=dict(row.evidence),
        event_count=row.event_count,
        status=AlertStatus(row.status),
        created_at=row.created_at,
    )


class SqlRuleStore:
    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = session_factory

    async def upsert(
        self,
        *,
        rule_id: str,
        name: str,
        version: int,
        base_severity: int,
        window_seconds: int,
        params: dict[str, Any],
        description: str,
        mitre_hint: str | None,
        now: datetime,
    ) -> RuleRecord:
        said: dict[str, Any] = {
            "name": name,
            "version": version,
            "base_severity": base_severity,
            "window_seconds": window_seconds,
            "params": params,
            "description": description,
            "mitre_hint": mitre_hint,
        }
        # The first two sweeps of a new installation can both find no rules and both write them.
        first = (
            pg_insert(DetectionRule)
            .values(rule_id=rule_id, updated_at=now, **said)
            .on_conflict_do_nothing(index_elements=["rule_id"])
        )
        async with self._sessions() as session, session.begin():
            await session.execute(first)
            row = (
                await session.execute(select(DetectionRule).where(DetectionRule.rule_id == rule_id))
            ).scalar_one()
            if any(getattr(row, field) != value for field, value in said.items()):
                for field, value in said.items():
                    setattr(row, field, value)
                row.updated_at = now
            await session.flush()
            return _rule(row)

    async def list(self) -> tuple[RuleRecord, ...]:
        async with self._sessions() as session:
            rows = (
                await session.execute(select(DetectionRule).order_by(DetectionRule.rule_id))
            ).scalars()
            return tuple(_rule(row) for row in rows)

    async def set_enabled(self, rule_id: str, enabled: bool, now: datetime) -> RuleRecord | None:
        async with self._sessions() as session, session.begin():
            row = (
                await session.execute(select(DetectionRule).where(DetectionRule.rule_id == rule_id))
            ).scalar_one_or_none()
            if row is None:
                return None
            row.enabled = enabled
            row.updated_at = now
            await session.flush()
            return _rule(row)


async def _rule_ids(session: AsyncSession) -> dict[str, UUID]:
    rows = (await session.execute(select(DetectionRule.rule_id, DetectionRule.id))).all()
    return {row.rule_id: row.id for row in rows}


class SqlDetectorRunStore:
    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = session_factory

    async def record(
        self,
        *,
        rule_id: str,
        window_start: datetime,
        window_end: datetime,
        events_examined: int,
        alerts_created: int,
        status: DetectorRunStatus,
        error_detail: str | None,
        duration_ms: int,
        now: datetime,
    ) -> DetectorRunRecord:
        async with self._sessions() as session, session.begin():
            rule_uuid = (await _rule_ids(session))[rule_id]
            row = DetectorRun(
                rule_id=rule_uuid,
                window_start=window_start,
                window_end=window_end,
                events_examined=events_examined,
                alerts_created=alerts_created,
                status=status,
                error_detail=error_detail,
                duration_ms=duration_ms,
                created_at=now,
            )
            session.add(row)
            await session.flush()
            return _run(row, rule_id)

    async def list(self, *, limit: int) -> tuple[DetectorRunRecord, ...]:
        statement = (
            select(DetectorRun, DetectionRule.rule_id)
            .join(DetectionRule, DetectionRule.id == DetectorRun.rule_id)
            .order_by(DetectorRun.created_at.desc(), DetectorRun.id.desc())
            .limit(limit)
        )
        async with self._sessions() as session:
            rows = (await session.execute(statement)).all()
        return tuple(_run(row, rule_id) for row, rule_id in rows)


def _measured(alert: NewAlert) -> dict[str, Any]:
    """What one run of a rule measured, and how bad that is. These belong together: a severity
    that its own rationale and evidence do not reproduce could not be explained to anybody."""
    return {
        "rule_version": alert.rule_version,
        "severity": alert.severity,
        "confidence": Decimal(str(round(alert.confidence, 2))),
        "severity_rationale": alert.severity_rationale,
        "evidence": alert.evidence,
        "event_count": alert.event_count,
    }


async def hold_alerts(session: AsyncSession, which: ColumnElement[bool]) -> None:
    """Wait for whoever is writing to these alerts, and keep everybody else from it until this
    transaction ends. Whoever needs several takes them in the order of their keys. Two that each
    hold what the other one is waiting for would never finish, and PostgreSQL would cancel one.

    The lock leaves the key of an alert free, so a row that refers to it can still be written.
    Whoever puts alerts into a case therefore waits here for them, and not in the order in which
    that INSERT names them."""
    await session.execute(
        select(Alert.id)
        .where(which)
        .order_by(Alert.dedup_key.collate("C"))
        .with_for_update(key_share=True)
    )


async def _insert(
    session: AsyncSession, rule_id: UUID, alert: NewAlert, now: datetime
) -> UUID | None:
    """The new row's id, or ``None`` when an alert already stored covers this result."""
    service = service_of(alert.rule_id, alert.entity_value, alert.evidence)
    known = await known_id(session, service)
    judged: list[UUID] = []
    key: str | None = alert.dedup_key
    while key is not None:
        statement = (
            pg_insert(Alert)
            .values(
                rule_id=rule_id,
                dedup_key=key,
                entity_type=alert.entity_type,
                entity_value=alert.entity_value,
                first_seen=alert.first_seen,
                last_seen=alert.last_seen,
                status=AlertStatus.open if known is None else AlertStatus.suppressed,
                known_service_id=known,
                created_at=now,
                **_measured(alert),
            )
            .on_conflict_do_nothing(index_elements=["dedup_key"])
            .returning(Alert.id)
        )
        alert_id = (await session.execute(statement)).scalar_one_or_none()
        if alert_id is not None:
            return alert_id
        key = await _seen_again(session, key, alert, known, judged)
    return None


async def _heard_again(
    session: AsyncSession, key: str, alert: NewAlert, known: UUID | None
) -> tuple[bool, str | None]:
    """Whether the alert under ``key`` was kept quiet for a service that is reported again, and the
    key that raises it anew if the service has been at work since (ADR-048)."""
    quiet = (
        await session.execute(
            select(KnownService.id, KnownService.removed_at)
            .join(Alert, Alert.known_service_id == KnownService.id)
            .where(Alert.dedup_key == key)
        )
    ).one_or_none()
    if quiet is None:
        return False, None
    if known is not None:
        # Known once more, by another case. The alert says which one keeps it quiet now.
        await session.execute(
            update(Alert).where(Alert.dedup_key == key).values(known_service_id=known)
        )
        return False, None
    since = quiet.removed_at is not None and quiet.removed_at < alert.last_seen
    return True, f"{key}:after={quiet.id}" if since else None


async def _grow(session: AsyncSession, alert_id: UUID, alert: NewAlert) -> None:
    """The stored alert takes over what this run measured, if that is more and no milder
    (ADR-044). The conditions are in the statements, so of two sweeps the larger finding stays."""
    stored = update(Alert).where(Alert.id == alert_id)
    await session.execute(
        stored.where(Alert.last_seen < alert.last_seen).values(last_seen=alert.last_seen)
    )
    await session.execute(
        stored.where(
            Alert.event_count < alert.event_count, Alert.severity <= alert.severity
        ).values(**_measured(alert))
    )
    if alert.evidence.get("signature_ids"):
        await _sample_new_signatures(session, alert_id, [event_id for event_id, _ in alert.samples])


def _of_new_signatures(alert_ids: Sequence[UUID], matches: Sequence[UUID]) -> ColumnElement[bool]:
    """Which of these records are of a signature that none of the alerts has a sample of."""
    sampled = (
        select(Event.sig_signature_id)
        .join(AlertEvent, AlertEvent.event_id == Event.id)
        .where(AlertEvent.alert_id.in_(alert_ids), Event.sig_signature_id.is_not(None))
    )
    return and_(Event.id.in_(matches), Event.sig_signature_id.not_in(sampled))


async def _sample_new_signatures(
    session: AsyncSession, alert_id: UUID, matches: Sequence[UUID]
) -> None:
    """The first match of every signature that the alert has no sample of. Evidence has a signature
    by its number alone, and only a record of the sensor says what the number means (ADR-046)."""
    room = (
        select(MAX_SAMPLES - func.count())
        .select_from(AlertEvent)
        .where(AlertEvent.alert_id == alert_id)
        .scalar_subquery()
    )
    unnamed = (
        select(literal(alert_id), Event.id, literal(SampleRole.sample, SAMPLE_ROLE))
        .ext(distinct_on(Event.sig_signature_id))
        .where(_of_new_signatures([alert_id], matches))
        .order_by(Event.sig_signature_id, Event.event_time, Event.id)
        .limit(room)
    )
    await session.execute(
        pg_insert(AlertEvent)
        .from_select(["alert_id", "event_id", "role"], unnamed)
        .on_conflict_do_nothing()
    )


async def _shows_a_new_signature(
    session: AsyncSession, judged: Sequence[UUID], again: NewAlert
) -> bool:
    """Whether a signature matched that none of the judged alerts knows anything of. The evidence
    of one has the numbers of ten at most, and its samples those of every other, for as long as the
    sensor's records are kept."""
    if not again.evidence.get("signature_ids"):
        return False
    evidence = await session.execute(select(Alert.evidence).where(Alert.id.in_(judged)))
    numbered = {number for each in evidence.scalars() for number in each.get("signature_ids", [])}
    new = _of_new_signatures(judged, [event_id for event_id, _ in again.samples])
    found = select(Event.id).where(new, Event.sig_signature_id.not_in(numbered)).limit(1)
    return (await session.execute(found)).scalar_one_or_none() is not None


async def _seen_again(
    session: AsyncSession, key: str, alert: NewAlert, known: UUID | None, judged: list[UUID]
) -> str | None:
    """An alert under ``key`` is stored already. While its case is open, or it has none yet,
    the activity goes on and the stored alert grows with it. Once the case is closed, the answer
    is the key that raises it again, if there is news: activity after somebody had confirmed the
    threat, or a signature that had not matched when the case was judged. Everything else in a
    case that was closed as a false positive or as benign has been judged and stays quiet.

    An alert that was raised again has an alert before it. ``judged`` collects them on the way, so
    that what the first case has judged is no news to the second."""
    # A statement reads the case as it was when the statement began. So whoever has the alert is
    # waited for first: another sweep, or an analyst who is closing its case.
    await hold_alerts(session, Alert.dedup_key == key)
    heard_again, news = await _heard_again(session, key, alert, known)
    if heard_again:
        return news
    stored = (
        await session.execute(
            select(Alert.id, Incident.case_number, Incident.status, Incident.closed_at)
            .outerjoin(IncidentAlert, IncidentAlert.alert_id == Alert.id)
            .outerjoin(Incident, Incident.id == IncidentAlert.incident_id)
            .where(Alert.dedup_key == key)
        )
    ).one()
    if stored.closed_at is None:
        await _grow(session, stored.id, alert)
        return None
    judged.append(stored.id)
    confirmed = stored.status is IncidentStatus.closed_true_positive
    if (confirmed and stored.closed_at < alert.last_seen) or await _shows_a_new_signature(
        session, judged, alert
    ):
        return f"{key}:after={stored.case_number}"
    return None


async def _raise(session: AsyncSession, rule_id: UUID, alert: NewAlert, now: datetime) -> bool:
    """Whether it is a new alert, which gets its samples and assets as well."""
    alert_id = await _insert(session, rule_id, alert, now)
    if alert_id is None:
        return False
    if alert.samples:
        await session.execute(
            pg_insert(AlertEvent)
            .values(
                [
                    {"alert_id": alert_id, "event_id": event_id, "role": role}
                    for event_id, role in alert.samples
                ]
            )
            .on_conflict_do_nothing()
        )
    if alert.assets:
        await session.execute(
            pg_insert(AlertAsset)
            .values(
                [
                    {"alert_id": alert_id, "asset_id": asset_id, "role": role}
                    for asset_id, role in alert.assets
                ]
            )
            .on_conflict_do_nothing()
        )
    return True


class SqlAlertStore:
    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = session_factory

    async def create_many(self, alerts: Sequence[NewAlert], now: datetime) -> int:
        created = 0
        in_order = sorted(alerts, key=lambda alert: alert.dedup_key)  # see hold_alerts
        for some in batched(in_order, ALERTS_AT_ONCE):
            async with self._sessions() as session, session.begin():
                rules = await _rule_ids(session)
                for alert in some:
                    created += await _raise(session, rules[alert.rule_id], alert, now)
        return created

    async def expected(self, alerts: Sequence[NewAlert]) -> frozenset[str]:
        about = {
            alert.dedup_key: service
            for alert in alerts
            if (service := service_of(alert.rule_id, alert.entity_value, alert.evidence))
        }
        async with self._sessions() as session:
            known = await known_since(session, tuple(set(about.values())))
        return frozenset(key for key, service in about.items() if service in known)

    async def stored(self, keys: Collection[str]) -> dict[str, tuple[datetime, int]]:
        statement = select(Alert.dedup_key, Alert.last_seen, Alert.event_count).where(
            Alert.dedup_key == any_(literal(list(keys), ARRAY(Text)))
        )
        async with self._sessions() as session:
            rows = (await session.execute(statement)).all()
        return {row.dedup_key: (row.last_seen, row.event_count) for row in rows}

    async def list(self, query: AlertFilter) -> Page[AlertRecord]:
        statement = select(Alert, DetectionRule.rule_id).join(
            DetectionRule, DetectionRule.id == Alert.rule_id
        )
        if query.severity_min is not None:
            statement = statement.where(Alert.severity >= query.severity_min)
        if query.rule_id is not None:
            statement = statement.where(DetectionRule.rule_id == query.rule_id)
        if query.entity_type is not None:
            statement = statement.where(Alert.entity_type == query.entity_type)
        if query.entity_value is not None:
            statement = statement.where(Alert.entity_value == query.entity_value)
        if query.status is not None:
            statement = statement.where(Alert.status == query.status)
        if query.time_from is not None:
            statement = statement.where(Alert.first_seen >= query.time_from)
        if query.time_to is not None:
            statement = statement.where(Alert.first_seen < query.time_to)
        if query.cursor is not None:
            moment, last_id = decode_time_id(query.cursor)
            statement = statement.where(
                (Alert.first_seen < moment) | ((Alert.first_seen == moment) & (Alert.id < last_id))
            )
        statement = statement.order_by(Alert.first_seen.desc(), Alert.id.desc()).limit(
            query.limit + 1
        )
        async with self._sessions() as session:
            rows = (await session.execute(statement)).all()
        has_more = len(rows) > query.limit
        rows = rows[: query.limit]
        items = tuple(alert_record(row, rule_id) for row, rule_id in rows)
        next_cursor = (
            encode_time_id(items[-1].first_seen, items[-1].id) if has_more and items else None
        )
        return Page(items=items, next_cursor=next_cursor)

    async def get(
        self, alert_id: UUID, *, include_observations: bool = False
    ) -> AlertDetail | None:
        async with self._sessions() as session:
            found = (
                await session.execute(
                    select(Alert, DetectionRule.rule_id)
                    .join(DetectionRule, DetectionRule.id == Alert.rule_id)
                    .where(Alert.id == alert_id)
                )
            ).one_or_none()
            if found is None:
                return None
            row, rule_id = found
            events = (
                await session.execute(
                    select(AlertEvent.event_id, AlertEvent.role)
                    .where(AlertEvent.alert_id == alert_id)
                    .order_by(AlertEvent.event_id)
                )
            ).all()
            assets = (
                await session.execute(
                    select(AlertAsset.asset_id, AlertAsset.role)
                    .where(AlertAsset.alert_id == alert_id)
                    .order_by(AlertAsset.asset_id)
                )
            ).all()
            observations = (
                await read_observations(session, alert_id) if include_observations else ()
            )
            case = (
                await session.execute(
                    select(Incident.id, Incident.case_number)
                    .join(IncidentAlert, IncidentAlert.incident_id == Incident.id)
                    .where(IncidentAlert.alert_id == alert_id)
                )
            ).one_or_none()
            quiet_for = row.known_service_id
            known = None if quiet_for is None else await read_known(session, quiet_for)
        return AlertDetail(
            observations=observations,
            case=None if case is None else CaseRef(case.id, case.case_number),
            known_service=known,
            alert=alert_record(row, rule_id),
            events=tuple((event_id, SampleRole(role)) for event_id, role in events),
            assets=tuple((asset_id, AlertAssetRole(role)) for asset_id, role in assets),
        )


def _baseline(row: AssetBaseline) -> BaselineRecord:
    return BaselineRecord(
        id=row.id,
        asset_id=row.asset_id,
        metric=BaselineMetric(row.metric),
        window_days=row.window_days,
        mean=float(row.mean),
        stddev=float(row.stddev),
        p95=float(row.p95),
        sample_count=row.sample_count,
        computed_at=row.computed_at,
    )


class SqlBaselineStore:
    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = session_factory

    async def upsert(
        self,
        *,
        asset_id: UUID,
        metric: BaselineMetric,
        window_days: int,
        mean: float,
        stddev: float,
        p95: float,
        sample_count: int,
        now: datetime,
    ) -> BaselineRecord:
        values = {
            "asset_id": asset_id,
            "metric": metric,
            "window_days": window_days,
            "mean": mean,
            "stddev": stddev,
            "p95": p95,
            "sample_count": sample_count,
            "computed_at": now,
        }
        statement = (
            pg_insert(AssetBaseline)
            .values(**values)
            .on_conflict_do_update(
                index_elements=["asset_id", "metric", "window_days"],
                set_={
                    k: values[k] for k in ("mean", "stddev", "p95", "sample_count", "computed_at")
                },
            )
            .returning(AssetBaseline)
        )
        async with self._sessions() as session, session.begin():
            row = (await session.execute(statement)).scalar_one()
            return _baseline(row)

    async def list(self, *, metric: BaselineMetric | None = None) -> tuple[BaselineRecord, ...]:
        statement = select(AssetBaseline).order_by(
            AssetBaseline.asset_id, AssetBaseline.metric, AssetBaseline.window_days
        )
        if metric is not None:
            statement = statement.where(AssetBaseline.metric == metric)
        async with self._sessions() as session:
            rows = (await session.execute(statement)).scalars()
            return tuple(_baseline(row) for row in rows)
