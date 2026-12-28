"""The last word of every sensor and of the rules, on PostgreSQL 16 (revision 0010; ADR-050)."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine

from aegisnet.adapters.db.auth_store import SqlServiceTokenStore
from aegisnet.adapters.db.detection_store import SqlAlertStore, SqlDetectorRunStore, SqlRuleStore
from aegisnet.adapters.db.incident_store import SqlIncidentStore
from aegisnet.adapters.db.ingest_store import SqlIngestStore
from aegisnet.adapters.db.sensor_store import SqlSensorStore
from aegisnet.adapters.db.session import make_session_factory
from aegisnet.domain.detectors import RULE_DISABLED
from aegisnet.domain.enums import (
    DetectorRunStatus,
    EntityType,
    IngestMethod,
    IngestStatus,
    ServiceTokenRole,
    SourceType,
    Unfinished,
)
from aegisnet.domain.ports import (
    BatchCounts,
    BatchProvenance,
    NewAlert,
    RulesRecord,
    SensorReport,
    ServiceTokenRecord,
    UnfinishedRun,
)
from aegisnet.services.correlation_service import CorrelationService

pytestmark = [pytest.mark.db, pytest.mark.integration]

T0 = datetime(2026, 9, 6, 12, 0, tzinfo=UTC)
HOUR = timedelta(hours=1)
MINUTE = timedelta(minutes=1)
SAID = SensorReport(seconds=600, packets=2**40, lost=7, signatures=53_754, signatures_failed=1)
DONE, FAILED, SKIPPED = (
    DetectorRunStatus.success,
    DetectorRunStatus.error,
    DetectorRunStatus.skipped,
)


@pytest.fixture(autouse=True)
async def clean_tables(migrator_engine: AsyncEngine) -> AsyncIterator[None]:
    async with migrator_engine.begin() as connection:
        for table in (
            "incident_timeline",
            "incident_alerts",
            "incidents",
            "alerts",
            "ingest_batches",
            "service_tokens",
            "detector_runs",
        ):
            await connection.execute(text(f"DELETE FROM {table}"))  # noqa: S608 - fixed names
    yield


@pytest.fixture
def sessions(app_engine: AsyncEngine):  # type: ignore[no-untyped-def]
    return make_session_factory(app_engine)


async def _token(sessions, name: str) -> ServiceTokenRecord:  # type: ignore[no-untyped-def]
    role = ServiceTokenRole.ingest_service
    store = SqlServiceTokenStore(sessions)
    return await store.create(name, name.encode().ljust(32, b"."), role, None, T0 + 90 * HOUR, T0)


async def test_a_sensor_has_one_row_that_its_last_report_fills(sessions) -> None:  # type: ignore[no-untyped-def]
    store, tokens = SqlSensorStore(sessions), SqlServiceTokenStore(sessions)
    second, first = await _token(sessions, "b"), await _token(sessions, "a")
    await _token(sessions, "only uploads by hand")
    await store.write(second.id, SAID, T0)
    await asyncio.gather(*(store.write(first.id, SAID, T0) for _ in range(5)))
    await store.write(first.id, replace(SAID, packets=5), T0 + MINUTE)

    a, b = await store.sensors(since=T0)

    assert (a.id, a.name, a.expires_at) == (first.id, "a", T0 + 90 * HOUR)
    assert a.report == replace(SAID, packets=5) and a.reported_at == a.heard_at == T0 + MINUTE
    assert b.report == SAID
    # Records that arrive without a report are heard as well.
    await tokens.touch(second.id, T0 + HOUR)
    assert (await store.sensors(since=T0))[1].heard_at == T0 + HOUR
    await tokens.revoke(first.id, T0 + HOUR)
    assert [sensor.name for sensor in await store.sensors(since=T0)] == ["b"]


async def test_a_sensor_whose_records_are_all_refused_is_told_from_one_that_is_heard(  # type: ignore[no-untyped-def]
    sessions,
) -> None:
    """Its clock is two days ahead, and AegisNet takes nothing from the future. Every upload was
    answered with 202, the queue stayed empty, and the page named no problem."""
    store, ingest = SqlSensorStore(sessions), SqlIngestStore(sessions)
    ahead, right, silent = [await _token(sessions, name) for name in ("ahead", "right", "silent")]
    for token in (ahead, right, silent):
        await store.write(token.id, SAID, T0)

    async def sent(token: ServiceTokenRecord | None, at: datetime, *counts: int) -> None:
        provenance = BatchProvenance(
            SourceType.suricata_eve,
            "sensor",
            IngestMethod.api_ndjson,
            actor_token_id=token.id if token else None,
        )
        batch = await ingest.open_batch(provenance, at)
        await ingest.finish_batch(batch, IngestStatus.complete, BatchCounts(*counts), at)

    async def refused(since: datetime = T0) -> dict[str, bool]:
        return {sensor.name: sensor.refused for sensor in await store.sensors(since=since)}

    await sent(None, T0, 9, 0, 0, 9)
    await sent(ahead, T0, 0, 0, 0, 0)
    assert await refused() == {"ahead": False, "right": False, "silent": False}
    for minute in range(3):
        await sent(ahead, T0 + minute * MINUTE, 10, 0, 0, 10)
        await sent(right, T0 + minute * MINUTE, 10, 9, 0, 1)
    assert await refused() == {"ahead": True, "right": False, "silent": False}
    # Lines that AegisNet had already are not refused, and what is long ago does not count.
    await sent(ahead, T0 + 3 * MINUTE, 10, 0, 10, 0)
    assert (await refused())["ahead"] is False
    await sent(ahead, T0 + HOUR, 10, 0, 0, 10)
    assert (await refused(T0 + HOUR))["ahead"] is True


async def test_a_sensor_with_a_new_secret_is_the_same_sensor(sessions) -> None:  # type: ignore[no-untyped-def]
    store, tokens = SqlSensorStore(sessions), SqlServiceTokenStore(sessions)
    token = await _token(sessions, "a")
    await store.write(token.id, SAID, T0)
    renewed = await tokens.renew("a", b"n" * 32, T0 + 180 * HOUR)
    assert renewed is not None and renewed.id == token.id
    assert await tokens.get_by_hash(token.token_hash) is None
    [sensor] = await store.sensors(since=T0)
    assert sensor.expires_at == T0 + 180 * HOUR
    assert await tokens.renew("b", b"m" * 32, T0) is None
    await tokens.revoke(token.id, T0)
    assert await tokens.renew("a", b"m" * 32, T0) is None, "somebody ended this one on purpose"


async def test_the_table_takes_no_count_below_nothing(sessions) -> None:  # type: ignore[no-untyped-def]
    token = await _token(sessions, "a")
    for wrong in ({"seconds": 0}, {"packets": -1}, {"lost": -1}, {"signatures": -1}):
        with pytest.raises(IntegrityError, match="ck_sensor_reports_counts_non_negative"):
            await SqlSensorStore(sessions).write(token.id, replace(SAID, **wrong), T0)


class Rules:
    """Runs of two rules, each over the hours that the test names."""

    def __init__(self, sessions) -> None:  # type: ignore[no-untyped-def]
        self._runs = SqlDetectorRunStore(sessions)
        self.store = SqlSensorStore(sessions)

    async def ran(
        self,
        rule: str,
        status: DetectorRunStatus,
        *,
        at: datetime,
        hours: tuple[int, int] = (0, 1),
        why: str | None = None,
    ) -> None:
        await self._runs.record(
            rule_id=rule,
            window_start=T0 + hours[0] * HOUR,
            window_end=T0 + hours[1] * HOUR,
            events_examined=1,
            alerts_created=0,
            status=status,
            error_detail=why,
            duration_ms=1,
            now=at,
        )

    async def state(self) -> RulesRecord:
        return await self.store.rules(since=T0, raised=(T0, T0 + HOUR))


@pytest.fixture
async def rules(sessions) -> Rules:  # type: ignore[no-untyped-def]
    for rule_id in ("D-001", "D-004"):
        await SqlRuleStore(sessions).upsert(
            rule_id=rule_id,
            name=rule_id,
            version=1,
            base_severity=3,
            window_seconds=3600,
            params={},
            description="",
            mitre_hint=None,
            now=T0,
        )
    return Rules(sessions)


async def test_the_rules_are_as_fresh_as_the_last_one_that_did_its_work(rules: Rules) -> None:
    assert await rules.state() == RulesRecord(None, None)
    await rules.ran("D-001", DONE, at=T0 + HOUR)
    await rules.ran("D-004", SKIPPED, at=T0 + 2 * HOUR, why=RULE_DISABLED)
    assert await rules.state() == RulesRecord(T0 + HOUR, None), "somebody switched that one off"


async def test_hours_that_nobody_examined_are_told_until_somebody_did(rules: Rules) -> None:
    await rules.ran("D-004", SKIPPED, at=T0 + HOUR, why="window holds more than 200000 events")
    await rules.ran("D-001", FAILED, at=T0 + HOUR + MINUTE, why="KeyError: 'x'")
    failed = UnfinishedRun("D-001", T0, T0 + HOUR, Unfinished.failed)
    full = UnfinishedRun("D-004", T0, T0 + HOUR, Unfinished.too_many_records)
    assert (await rules.state()).unfinished == failed

    # A run of another rule, one that ends earlier and one that came before change nothing.
    await rules.ran("D-004", DONE, at=T0 + 2 * HOUR, hours=(0, 2))
    await rules.ran("D-001", DONE, at=T0 + 2 * HOUR, hours=(1, 3))
    await rules.ran("D-001", DONE, at=T0 + HOUR, hours=(0, 2))
    assert (await rules.state()).unfinished == failed

    await rules.ran("D-001", DONE, at=T0 + 3 * HOUR, hours=(0, 3))
    assert await rules.state() == RulesRecord(T0 + 3 * HOUR, None)
    await rules.ran("D-004", SKIPPED, at=T0 + 4 * HOUR, why="window holds more than 200000 events")
    assert (await rules.state()).unfinished == full
    later = await rules.store.rules(since=T0 + 4 * HOUR, raised=(T0, T0))
    assert later.unfinished is None, "that is long ago"


async def test_alerts_that_were_left_out_are_told_until_a_run_leaves_out_none(
    rules: Rules,
) -> None:
    left_out = "52 alerts left out: one window raises 200"
    await rules.ran("D-004", DONE, at=T0 + HOUR, why=left_out)
    told = UnfinishedRun("D-004", T0, T0 + HOUR, Unfinished.too_many_alerts)
    assert await rules.state() == RulesRecord(T0 + HOUR, told)
    await rules.ran("D-004", DONE, at=T0 + HOUR + MINUTE, why=left_out)
    assert (await rules.state()).unfinished == told, "that one was no better"
    await rules.ran("D-004", DONE, at=T0 + 2 * HOUR)
    assert (await rules.state()).unfinished is None


async def test_an_alert_without_a_case_is_missed(sessions, rules: Rules) -> None:  # type: ignore[no-untyped-def]
    """Whatever it is that keeps the cases from being opened, the queue is not empty because all
    is well (ADR-051)."""
    alerts = SqlAlertStore(sessions)

    def alert(host: str, at: datetime) -> NewAlert:
        return NewAlert(
            rule_id="D-001",
            rule_version=1,
            dedup_key=f"D-001:src_ip={host}:{at.isoformat()}",
            severity=3,
            confidence=0.8,
            severity_rationale={"result": 3},
            entity_type=EntityType.src_ip,
            entity_value=host,
            first_seen=at,
            last_seen=at,
            evidence={},
            event_count=3,
            samples=(),
            assets=(),
        )

    async def without_case(begin: datetime, end: datetime) -> int:
        return (await rules.store.rules(since=T0, raised=(begin, end))).without_case

    await alerts.create_many([alert("10.10.0.1", T0), alert("10.10.0.2", T0)], T0)
    await alerts.create_many([alert("10.10.0.3", T0 + HOUR)], T0 + HOUR)
    assert await without_case(T0, T0 + HOUR) == 2, "the third was raised a moment ago"
    assert await without_case(T0, T0 + 2 * HOUR) == 3
    assert await without_case(T0 + MINUTE, T0 + HOUR) == 0
    await CorrelationService(SqlIncidentStore(sessions), alerts).correlate(T0, T0 + HOUR)
    assert await without_case(T0, T0 + 2 * HOUR) == 1
