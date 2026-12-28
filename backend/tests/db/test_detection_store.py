"""The detection tables against PostgreSQL 16: the registry, the runs, alerts with their
links, the UNIQUE dedup key, filters and cursors; then the whole sweep end to end over a
labelled fixture ingested through the real pipeline."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from ipaddress import ip_network
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from aegisnet.adapters.db.address_book import SqlAddressBook
from aegisnet.adapters.db.asset_store import SqlAssetStore
from aegisnet.adapters.db.detection_store import (
    ALERTS_AT_ONCE,
    SqlAlertStore,
    SqlDetectorRunStore,
    SqlRuleStore,
)
from aegisnet.adapters.db.event_read_store import SqlEventReadStore
from aegisnet.adapters.db.ingest_store import SqlIngestStore
from aegisnet.adapters.db.session import make_session_factory
from aegisnet.domain.assets import AssetSpec
from aegisnet.domain.detectors import default_detectors, reproduce
from aegisnet.domain.enums import (
    AlertAssetRole,
    DetectorRunStatus,
    EntityType,
    IngestMethod,
    SampleRole,
    SourceType,
)
from aegisnet.domain.ports import (
    AlertFilter,
    BatchProvenance,
    EventQuery,
    NewAlert,
    SignatureName,
)
from aegisnet.services.asset_service import AssetService
from aegisnet.services.detection_service import DetectionService
from aegisnet.services.ingest_service import IngestService, limits_from_settings
from tests.conftest import REPO_ROOT, make_settings
from tests.db.conftest import somebody_waits

pytestmark = [pytest.mark.db, pytest.mark.integration]

FIXTURE = (
    REPO_ROOT
    / "backend"
    / "tests"
    / "fixtures"
    / "labelled"
    / "D-001-port-scan"
    / "positive"
    / "vertical-40-ports"
    / "events.ndjson"
)
WINDOW_START = datetime(2026, 9, 1, 10, 0, tzinfo=UTC)
WINDOW_END = WINDOW_START + timedelta(minutes=10)
T0 = datetime(2026, 9, 5, 12, 0, tzinfo=UTC)
PROVENANCE = BatchProvenance(
    source_type=SourceType.suricata_eve,
    source_label="fixture",
    ingest_method=IngestMethod.api_ndjson,
)


async def _empty_tables(migrator_engine: AsyncEngine) -> None:
    async with migrator_engine.begin() as connection:
        for table in (
            "alert_events",
            "alert_assets",
            "alerts",
            "detector_runs",
            "detection_rules",
            "asset_baselines",
            "ingest_rejects",
            "events",
            "ingest_batches",
            "asset_networks",
            "assets",
        ):
            await connection.execute(text(f"DELETE FROM {table}"))  # noqa: S608 - fixed names


@pytest.fixture(autouse=True)
async def clean_tables(migrator_engine: AsyncEngine) -> AsyncIterator[None]:
    """Before each test, and after the last one: the suite ends by undoing every migration, and
    Zeek batches left behind stand in the way of that."""
    await _empty_tables(migrator_engine)
    yield
    await _empty_tables(migrator_engine)


@pytest.fixture
def sessions(app_engine: AsyncEngine):  # type: ignore[no-untyped-def]
    return make_session_factory(app_engine)


@pytest.fixture
def service(sessions) -> DetectionService:  # type: ignore[no-untyped-def]
    clock = iter(T0 + timedelta(seconds=i) for i in range(10_000))
    return DetectionService(
        SqlRuleStore(sessions),
        SqlDetectorRunStore(sessions),
        SqlAlertStore(sessions),
        SqlEventReadStore(sessions),
        AssetService(SqlAssetStore(sessions)),
        clock=lambda: next(clock),
    )


async def _ingest_fixture(sessions) -> None:  # type: ignore[no-untyped-def]
    ingest = IngestService(SqlIngestStore(sessions), limits_from_settings(make_settings()))
    with FIXTURE.open("rb") as handle:
        summary = await ingest.ingest(handle, PROVENANCE)
    assert summary.counts.stored == 40


async def test_rules_upsert_to_the_code_version_and_keep_the_operator_flag(sessions) -> None:  # type: ignore[no-untyped-def]
    store = SqlRuleStore(sessions)
    first = await store.upsert(
        rule_id="D-001",
        name="Port scan",
        version=1,
        base_severity=3,
        window_seconds=600,
        params={"a": 1},
        description="d",
        mitre_hint=None,
        now=T0,
    )
    same = await store.upsert(
        rule_id="D-001",
        name="Port scan",
        version=1,
        base_severity=3,
        window_seconds=600,
        params={"a": 1},
        description="d",
        mitre_hint=None,
        now=T0 + timedelta(1),
    )
    assert (
        same.id == first.id and same.updated_at == first.updated_at
    )  # nothing changed, nothing stamped
    disabled = await store.set_enabled("D-001", False, T0 + timedelta(2))
    assert disabled is not None and disabled.enabled is False
    bumped = await store.upsert(
        rule_id="D-001",
        name="Port scan",
        version=2,
        base_severity=3,
        window_seconds=600,
        params={"a": 2},
        description="d",
        mitre_hint="T1046",
        now=T0 + timedelta(3),
    )
    assert bumped.id == first.id and bumped.version == 2 and bumped.params == {"a": 2}
    assert bumped.enabled is False and bumped.updated_at == T0 + timedelta(3)
    assert await store.set_enabled("D-404", True, T0) is None
    assert [r.rule_id for r in await store.list()] == ["D-001"]


async def test_the_first_sweeps_of_a_new_installation_can_begin_together(sessions) -> None:  # type: ignore[no-untyped-def]
    """The scheduled one and the one after the first import, for example. Neither finds a rule,
    and the one that wrote its rules second was cancelled."""
    store, rule = SqlRuleStore(sessions), default_detectors()[0].spec
    written = await asyncio.gather(
        *(
            store.upsert(
                rule_id=rule.rule_id,
                name=rule.name,
                version=rule.version,
                base_severity=rule.base_severity,
                window_seconds=rule.window_seconds,
                params={},
                description=rule.description,
                mitre_hint=rule.mitre_hint,
                now=T0,
            )
            for _ in range(5)
        )
    )
    assert [stored.id for stored in await store.list()] == [written[0].id]
    assert {stored.id for stored in written} == {written[0].id}


async def test_alerts_dedup_at_the_database_and_link_their_samples_and_assets(sessions) -> None:  # type: ignore[no-untyped-def]
    await _ingest_fixture(sessions)
    rules = SqlRuleStore(sessions)
    await rules.upsert(
        rule_id="D-001",
        name="Port scan",
        version=1,
        base_severity=3,
        window_seconds=600,
        params={},
        description="d",
        mitre_hint=None,
        now=T0,
    )
    assets = AssetService(SqlAssetStore(sessions))
    asset = await assets.create(
        AssetSpec.model_validate(
            {
                "hostname": "s.lab.example.test",
                "environment": "lab",
                "criticality": 5,
                "networks": [{"cidr": "10.10.0.99/32"}],
            }
        )
    )
    events, truncated = await SqlEventReadStore(sessions).load(
        WINDOW_START, WINDOW_END, max_events=1000
    )
    assert len(events) == 40 and not truncated
    assert [e.event_time for e in events] == sorted(e.event_time for e in events)
    store = SqlAlertStore(sessions)

    def alert(key: str, first: datetime) -> NewAlert:
        return NewAlert(
            rule_id="D-001",
            rule_version=1,
            dedup_key=key,
            severity=4,
            confidence=0.75,
            severity_rationale={"result": 4},
            entity_type=EntityType.src_ip,
            entity_value="10.10.0.99",
            first_seen=first,
            last_seen=first + timedelta(minutes=2),
            evidence={"flows": 40},
            event_count=40,
            samples=((events[0].id, SampleRole.first), (events[-1].id, SampleRole.last)),
            assets=((asset.id, AlertAssetRole.source),),
        )

    assert (
        await store.create_many(
            [alert("k1", WINDOW_START), alert("k2", WINDOW_START + timedelta(minutes=10))], T0
        )
        == 2
    )
    assert (
        await store.create_many(
            [alert("k1", WINDOW_START), alert("k3", WINDOW_START + timedelta(minutes=20))], T0
        )
        == 1
    )
    # A statement takes 32,767 arguments, and a flood has more keys than that.
    keys = [*(f"not-stored-{number}" for number in range(40_000)), "k1", "k3"]
    assert await store.stored(keys) == {
        "k1": (WINDOW_START + timedelta(minutes=2), 40),
        "k3": (WINDOW_START + timedelta(minutes=22), 40),
    }
    page = await store.list(AlertFilter(limit=2))
    assert [a.dedup_key for a in page.items] == ["k3", "k2"] and page.next_cursor
    rest = await store.list(AlertFilter(limit=2, cursor=page.next_cursor))
    assert [a.dedup_key for a in rest.items] == ["k1"] and rest.next_cursor is None
    assert [
        a.dedup_key
        for a in (
            await store.list(
                AlertFilter(
                    time_from=WINDOW_START + timedelta(minutes=10),
                    time_to=WINDOW_START + timedelta(minutes=20),
                )
            )
        ).items
    ] == ["k2"]
    assert (await store.list(AlertFilter(severity_min=5))).items == ()
    assert (await store.list(AlertFilter(entity_type=EntityType.dest_ip))).items == ()
    detail = await store.get(page.items[0].id)
    assert (
        detail is not None and detail.alert.confidence == 0.75 and detail.alert.rule_id == "D-001"
    )
    assert {role for _, role in detail.events} == {SampleRole.first, SampleRole.last}
    assert detail.assets == ((asset.id, AlertAssetRole.source),)
    assert await store.get(uuid4()) is None
    async with sessions() as session:
        links = (await session.execute(text("SELECT count(*) FROM alert_events"))).scalar_one()
    assert links == 6  # two samples for each of the three alerts, none for the refused duplicate


async def test_a_sweep_with_many_alerts_lets_go_of_the_first_ones(
    sessions, app_engine: AsyncEngine
) -> None:  # type: ignore[no-untyped-def]
    """Somebody who closes the case of one of them would have waited for all the others."""
    rule = default_detectors()[0].spec
    await SqlRuleStore(sessions).upsert(
        rule_id=rule.rule_id,
        name=rule.name,
        version=rule.version,
        base_severity=rule.base_severity,
        window_seconds=rule.window_seconds,
        params={},
        description=rule.description,
        mitre_hint=rule.mitre_hint,
        now=T0,
    )
    store = SqlAlertStore(sessions)
    alerts = [
        NewAlert(
            rule_id=rule.rule_id,
            rule_version=rule.version,
            dedup_key=f"k{number:04}",
            severity=3,
            confidence=0.5,
            severity_rationale={},
            entity_type=EntityType.src_ip,
            entity_value="10.10.0.99",
            first_seen=WINDOW_START,
            last_seen=WINDOW_END,
            evidence={},
            event_count=1,
            samples=(),
            assets=(),
        )
        for number in range(ALERTS_AT_ONCE + 1)
    ]
    assert await store.create_many(alerts, T0) == len(alerts)
    hold = text("SELECT id FROM alerts WHERE dedup_key = :key FOR UPDATE NOWAIT")

    async with sessions() as somebody, somebody.begin():
        await somebody.execute(hold, {"key": alerts[-1].dedup_key})
        again = asyncio.create_task(store.create_many(alerts, T0))
        await somebody_waits(app_engine)
        async with sessions() as analyst:
            await analyst.execute(hold, {"key": alerts[0].dedup_key})
        assert not again.done()
    assert await again == 0


async def test_the_sweep_runs_end_to_end_on_postgres(sessions, service: DetectionService) -> None:  # type: ignore[no-untyped-def]
    await _ingest_fixture(sessions)
    await AssetService(SqlAssetStore(sessions)).create(
        AssetSpec.model_validate(
            {
                "hostname": "s.lab.example.test",
                "environment": "lab",
                "criticality": 5,
                "networks": [{"cidr": "10.10.0.99/32"}],
            }
        )
    )
    outcome = await service.sweep(WINDOW_START, WINDOW_START + timedelta(hours=1))
    assert outcome.events_examined == 40 and outcome.alerts_created == 1
    assert [r.rule_id for r in outcome.runs] == [f"D-00{number}" for number in range(1, 7)]
    run = outcome.runs[0]
    assert run.status is DetectorRunStatus.success and run.alerts_created == 1
    assert all(r.status is DetectorRunStatus.success for r in outcome.runs)
    again = await service.sweep(
        WINDOW_START - timedelta(minutes=7), WINDOW_START + timedelta(minutes=13)
    )
    assert again.alerts_created == 0
    [alert] = (await service.list_alerts(AlertFilter())).items
    assert alert.severity == 4 and reproduce(alert.severity_rationale) == 4
    assert alert.dedup_key == f"D-001:src_ip=10.10.0.99:{WINDOW_START.isoformat()}"
    detail = await service.get_alert(alert.id)
    assert len(detail.events) == 20 and len(detail.assets) == 1
    runs = [r for r in await service.list_runs(limit=20) if r.rule_id == "D-001"]
    assert [r.alerts_created for r in runs] == [0, 1]
    assert [r.version for r in await service.list_rules()] == [2, 2, 2, 2, 1, 1]


async def test_the_record_says_what_no_column_holds(sessions) -> None:  # type: ignore[no-untyped-def]
    """Who answered, whose packet raised an alert, and what its publisher says of a signature are
    read out of the stored record, so what an earlier version imported answers too, and a record
    that has something else there says nothing."""
    start = WINDOW_START.isoformat()
    record = {"timestamp": start, "proto": "TCP", "dest_port": 23, "direction": "to_client"}
    record |= {"src_ip": "10.0.0.1", "dest_ip": "192.0.2.1"}
    flow = record | {"event_type": "flow", "flow": {"start": start}}
    refused = {"tcp_flags_ts": "02", "tcp_flags_tc": "14"}
    alert = record | {"event_type": "alert", "tcp": refused}
    hit = {"signature": "s", "signature_id": 1, "category": "c", "severity": 1}
    said = {"signature_severity": ["Major"], "confidence": ["High", "Low"]}
    alert |= {"alert": hit}
    records = [
        flow | {"src_port": 1, "tcp": refused},
        flow | {"src_port": 2},
        flow | {"src_port": 3, "tcp": {"tcp_flags_ts": "SYN", "tcp_flags_tc": None}},
        flow | {"src_port": 4, "tcp": ["02", "14"]},
        alert | {"src_port": 5},
        {name: value for name, value in alert.items() if name != "direction"} | {"src_port": 6},
        alert | {"src_port": 7, "alert": hit | {"metadata": said}},
        alert | {"src_port": 8, "alert": hit | {"metadata": {"signature_severity": []}}},
        alert | {"src_port": 9, "alert": hit | {"metadata": ["Major", "High"]}},
        flow | {"src_port": 10, "alert": hit | {"metadata": said}},
        alert | {"src_port": 11, "app_proto": "http", "http": {"status": 301}},
        alert | {"src_port": 12, "app_proto": "http", "http": {"url": "/"}},
        alert | {"src_port": 13, "tunnel": {"src_ip": "203.0.113.9", "dest_ip": "10.10.0.1"}},
        alert | {"src_port": 14, "tunnel": {"src_ip": "somebody", "dest_ip": "10.10.0.1"}},
    ]
    ingest = IngestService(
        SqlIngestStore(sessions), limits_from_settings(make_settings()), clock=lambda: T0
    )
    summary = await ingest.ingest([json.dumps(one) for one in records], PROVENANCE)
    assert summary.counts.stored == 14
    store = SqlEventReadStore(sessions)
    loaded, _ = await store.load(WINDOW_START, WINDOW_END, max_events=20)
    assert {
        row.src_port: (row.tcp_flags_toserver, row.tcp_flags_toclient, row.direction)
        for row in loaded
    } == {
        1: (0x02, 0x14, None),
        **dict.fromkeys((5, 7, 8, 9, 11, 12, 13, 14), (None, None, "to_client")),
        **dict.fromkeys((2, 3, 4, 6, 10), (None, None, None)),
    }
    assert {row.src_port: (row.publisher_severity, row.publisher_confidence) for row in loaded} == {
        7: ("Major", "High")
    } | dict.fromkeys({1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 13, 14}, (None, None))
    assert {row.src_port: row.http_status for row in loaded if row.http_status} == {11: 301}
    outer = {row.src_port: [*map(str, row.wrapped_in)] for row in loaded if row.wrapped_in}
    assert outer == {13: ["203.0.113.9", "10.10.0.1"]}
    assert all(row.payload is None for row in loaded), "a sweep never carries the record itself"
    page = await store.query(EventQuery(WINDOW_START, WINDOW_END))
    assert all(row.tcp_flags_toserver is None and row.direction is None for row in page.items)
    assert all(row.publisher_severity is None and row.wrapped_in is None for row in page.items)


async def test_matching_sensor_evidence_never_changes_detector_inputs(
    sessions, service: DetectionService
) -> None:  # type: ignore[no-untyped-def]
    ingest = IngestService(
        SqlIngestStore(sessions), limits_from_settings(make_settings()), clock=lambda: T0
    )
    store = SqlEventReadStore(sessions)
    start = WINDOW_START
    end = start + timedelta(hours=1)
    signature = {"signature_id": 2008124, "signature": "ET MALWARE Likely Bot", "severity": 1}
    eve = {
        "timestamp": start.isoformat(),
        "src_ip": "10.0.0.1",
        "src_port": 4100,
        "dest_ip": "192.0.2.1",
        "dest_port": 53,
        "proto": "UDP",
    }
    dns = {
        "event_type": "dns",
        "dns": {"rrname": "host.example.test", "rrtype": "A", "type": "query"},
    }
    native = {
        "ts": start.timestamp(),
        "uid": "C123",
        "id.orig_h": eve["src_ip"],
        "id.resp_h": eve["dest_ip"],
        "id.orig_p": 4100,
        "id.resp_p": 53,
        "proto": "udp",
    }
    conn = json.dumps({**native, "conn_state": "SF", "orig_ip_bytes": 250})
    zeek = replace(PROVENANCE, source_type=SourceType.zeek_conn)
    batch_id = await ingest.open_batch(zeek)
    queued = await ingest.ingest([conn], batch_id=batch_id)
    assert queued.counts.stored == 1
    assert queued.source_type is SourceType.zeek_conn
    assert (await ingest.ingest([conn], zeek)).counts.duplicate == 1
    question = {**native, "trans_id": 1, "qtype_name": "A", "query": "host.example.test"}
    variants = [
        question,
        {**question, "query": "other.test"},
        {**question, "ts": start.timestamp() + 1},
    ]
    await ingest.ingest(
        [json.dumps(r) for r in variants], replace(zeek, source_type=SourceType.zeek_dns)
    )
    await ingest.ingest(
        [
            json.dumps({**eve, **r})
            for r in (dns, {"event_type": "flow", "flow": {"bytes_toserver": 300}})
        ],
        PROVENANCE,
    )
    events, truncated = await store.load(start, end, max_events=2)
    assert len(events) == 2
    hit = {**eve, "timestamp": end.isoformat(), "event_type": "alert", "alert": signature}
    await ingest.ingest([json.dumps(hit)], PROVENANCE)
    (matched,), _ = await store.load(end, end + timedelta(minutes=1), max_events=2)
    assert not truncated
    assert await store.hourly_outbound_bytes([ip_network("10.0.0.1/32")], start, end) == (
        (start, 300),
    )
    sweep = await service.sweep(start, end)
    assert sweep.events_examined == 2
    assert sweep.alerts_created == 0
    alert = NewAlert(
        rule_id="D-005",
        rule_version=1,
        dedup_key="evidence",
        severity=3,
        confidence=0.8,
        severity_rationale={},
        entity_type=EntityType.src_ip,
        entity_value="10.0.0.1",
        first_seen=start,
        last_seen=start,
        evidence={},
        event_count=2,
        samples=tuple((e.id, SampleRole.first) for e in (*events, matched)),
        assets=(),
    )
    alerts = SqlAlertStore(sessions)
    assert await alerts.create_many([alert], T0) == 1
    alert_id = (await alerts.list(AlertFilter())).items[0].id
    detail = await service.get_alert(alert_id)
    assert sorted(o.source_type.value for o in detail.observations) == [
        "suricata_eve",
        "suricata_eve",
        "suricata_eve",
        "zeek_conn",
        "zeek_dns",
    ]
    # Whoever reads "known malware" wants to know which signature said so.
    assert {
        (o.event_type.value, o.sig_signature_id, o.sig_signature) for o in detail.observations
    } == {
        ("dns", None, None),
        ("flow", None, None),
        ("alert", 2008124, "ET MALWARE Likely Bot"),
    }
    assert detail.case is None
    match = next(o for o in detail.observations if o.source_type is SourceType.zeek_conn)
    assert match.sensor_uid == "C123"
    assert match.bytes_toserver == 250
    assert match.batch_id == batch_id


async def test_a_signature_is_called_what_its_last_match_says(
    sessions, service: DetectionService
) -> None:  # type: ignore[no-untyped-def]
    ingest = IngestService(
        SqlIngestStore(sessions), limits_from_settings(make_settings()), clock=lambda: T0
    )

    def match(minute: int, number: int, said: str) -> str:
        return json.dumps(
            {
                "timestamp": (WINDOW_START + timedelta(minutes=minute)).isoformat(),
                "event_type": "alert",
                "src_ip": "10.0.0.1",
                "dest_ip": "192.0.2.1",
                "proto": "TCP",
                "alert": {"signature_id": number, "signature": said, "severity": 1},
            }
        )

    lines = [
        match(0, 2022952, "ET MALWARE Locky"),
        match(1, 2022952, "ET MALWARE Ransomware Locky CnC Beacon"),
        match(2, 2024218, ""),
        match(3, 2024297, "ET EXPLOIT ETERNALBLUE"),
        match(4, 2008124, "ET MALWARE Likely Bot"),
    ]
    await ingest.ingest(lines, PROVENANCE)
    await service.sweep(WINDOW_START - timedelta(hours=1), WINDOW_START)  # brings the rules
    events, _ = await SqlEventReadStore(sessions).load(
        WINDOW_START, WINDOW_START + timedelta(hours=1), max_events=10
    )
    alerts = SqlAlertStore(sessions)
    spec = {
        "rule_id": "D-006",
        "rule_version": 1,
        "severity": 4,
        "confidence": 0.8,
        "severity_rationale": {},
        "entity_type": EntityType.src_ip,
        "entity_value": "10.0.0.1",
        "last_seen": WINDOW_START + timedelta(minutes=5),
        "evidence": {},
        "event_count": 1,
        "assets": (),
    }
    samples = [tuple((e.id, SampleRole.sample) for e in part) for part in (events[:3], events[3:4])]
    for number, chosen in enumerate(samples):
        await alerts.create_many(
            [
                NewAlert(
                    **spec,  # type: ignore[arg-type]
                    dedup_key=f"signatures-{number}",
                    first_seen=WINDOW_START + timedelta(minutes=number),
                    samples=chosen,
                )
            ],
            T0,
        )
    stored = (await alerts.list(AlertFilter())).items
    [locky] = [a.id for a in stored if a.dedup_key == "signatures-0"]

    book = SqlAddressBook(sessions)
    named = SignatureName(2022952, "ET MALWARE Ransomware Locky CnC Beacon")
    assert await book.signatures([locky]) == (named,)
    # Nobody's alert has a match of the likely bot.
    assert await book.signatures([a.id for a in stored]) == (
        named,
        SignatureName(2024297, "ET EXPLOIT ETERNALBLUE"),
    )
    assert await book.signatures([]) == await book.signatures([uuid4()]) == ()


async def test_the_samples_come_in_the_order_of_time(sessions, service: DetectionService) -> None:  # type: ignore[no-untyped-def]
    flow = {"event_type": "flow", "src_ip": "10.0.0.1", "dest_ip": "192.0.2.1", "proto": "TCP"}
    ingest = IngestService(
        SqlIngestStore(sessions), limits_from_settings(make_settings()), clock=lambda: T0
    )
    minutes = [4, 1, 3, 0, 2]
    await ingest.ingest(
        [
            json.dumps(
                flow
                | {"timestamp": (WINDOW_START + timedelta(minutes=minute)).isoformat()}
                | {"src_port": 4000 + minute, "dest_port": 443}
            )
            for minute in minutes
        ],
        PROVENANCE,
    )
    events, _ = await SqlEventReadStore(sessions).load(WINDOW_START, WINDOW_END, max_events=10)
    alert = NewAlert(
        rule_id="D-005",
        rule_version=1,
        dedup_key="order",
        severity=3,
        confidence=0.8,
        severity_rationale={},
        entity_type=EntityType.src_ip,
        entity_value="10.0.0.1",
        first_seen=WINDOW_START,
        last_seen=WINDOW_END,
        evidence={},
        event_count=5,
        samples=tuple((e.id, SampleRole.sample) for e in events),
        assets=(),
    )
    await service.sync_rules()
    alerts = SqlAlertStore(sessions)
    assert await alerts.create_many([alert], T0) == 1
    detail = await service.get_alert((await alerts.list(AlertFilter())).items[0].id)
    assert [o.src_port for o in detail.observations] == [4000, 4001, 4002, 4003, 4004]
