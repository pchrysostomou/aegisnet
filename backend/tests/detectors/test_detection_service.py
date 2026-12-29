"""The sweep: rules synced, windows sliced on the rule grid, severity from the inventory,
dedup on re-sweep, per-rule failure isolation, bounded intervals."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from itertools import pairwise
from typing import Any
from uuid import UUID, uuid4

import pytest

from aegisnet.domain.assets import AssetSpec, IPNetwork
from aegisnet.domain.detectors import (
    BeaconingDetector,
    DetectionResult,
    EventWindow,
    KnownMalwareDetector,
    PortScanDetector,
    RuleSpec,
    default_detectors,
    reproduce,
)
from aegisnet.domain.enums import (
    AlertAssetRole,
    DetectorRunStatus,
    EntityType,
    EventType,
    SampleRole,
)
from aegisnet.domain.ports import AlertFilter, KnownServiceRecord, Service
from aegisnet.services import detection_service
from aegisnet.services.asset_service import AssetService
from aegisnet.services.detection_service import (
    MOST_ALERTS,
    AlertNotFoundError,
    DetectionService,
    SweepError,
    describe,
    detectors_from_settings,
)
from tests.conftest import make_settings
from tests.detectors.conftest import WINDOW_START, flow_row
from tests.fakes import (
    Clock,
    FakeAlertStore,
    FakeAssetStore,
    FakeDetectorRunStore,
    FakeEventStore,
    FakeRuleStore,
)

pytestmark = pytest.mark.unit

SCANNER = "10.10.0.99"
SWEEP_START = WINDOW_START
SWEEP_END = WINDOW_START + timedelta(minutes=20)
END_OF_TIME = datetime(9999, 12, 31, 23, 59, 59, tzinfo=UTC)


class BrokenDetector:
    """A rule that raises: the sweep must record it and carry on."""

    @property
    def spec(self) -> RuleSpec:
        return RuleSpec("D-999", "Broken", 1, 2, 600, {}, "always raises")

    def run(self, window: EventWindow) -> list[DetectionResult]:
        raise RuntimeError("boom \x00 with control chars")


class Harness:
    def __init__(
        self,
        detectors: list[Any] | None = None,
        max_events: int = 200_000,
        home_networks: tuple[IPNetwork, ...] = (),
    ) -> None:
        detectors = [PortScanDetector()] if detectors is None else detectors
        self.clock = Clock()
        self.rules = FakeRuleStore()
        self.runs = FakeDetectorRunStore()
        self.alerts = FakeAlertStore()
        self.events = FakeEventStore()
        self.asset_store = FakeAssetStore()
        self.assets = AssetService(self.asset_store, clock=self.clock)
        self.service = DetectionService(
            self.rules,
            self.runs,
            self.alerts,
            self.events,
            self.assets,
            detectors=detectors,
            home_networks=home_networks,
            clock=self.clock,
            max_events=max_events,
        )

    def scan(self, ports: int = 40, *, start: datetime = WINDOW_START, first_port: int = 1) -> None:
        for offset in range(ports):
            at = start + timedelta(seconds=offset)
            row = flow_row(at, SCANNER, "10.10.0.20", first_port + offset)
            self.events.rows[row.id] = row

    async def asset(self, cidr: str, criticality: int) -> None:
        await self.assets.create(
            AssetSpec.model_validate(
                {
                    "hostname": f"h{criticality}.lab.example.test",
                    "environment": "lab",
                    "criticality": criticality,
                    "networks": [{"cidr": cidr}],
                }
            )
        )


@pytest.fixture
def h() -> Harness:
    return Harness()


async def test_a_sweep_syncs_the_registry_and_writes_an_alert_with_its_links(h: Harness) -> None:
    h.scan(40)
    await h.asset("10.10.0.99/32", criticality=5)
    outcome = await h.service.sweep(SWEEP_START, SWEEP_END)
    assert outcome.events_examined == 40 and outcome.alerts_created == 1 and not outcome.truncated
    [run] = outcome.runs
    assert run.rule_id == "D-001" and run.status is DetectorRunStatus.success
    assert run.events_examined == 40 and run.alerts_created == 1 and run.error_detail is None
    assert [r.rule_id for r in await h.service.list_rules()] == ["D-001"]
    [alert] = h.alerts.rows.values()
    assert alert.entity_type is EntityType.src_ip and alert.entity_value == SCANNER
    assert alert.rule_version == 2 and alert.event_count == 40
    # base 3, criticality 5, signal 40/20/3 = 0.667 -> 3 + 1 + 0.333 -> 4
    assert alert.severity == 4 and reproduce(alert.severity_rationale) == 4
    assert alert.severity_rationale["asset_criticality_source"] == "asset"
    assert alert.dedup_key == f"D-001:src_ip={SCANNER}:{WINDOW_START.isoformat()}"
    events, assets = h.alerts.links[alert.id]
    assert len(events) == 20 and events[0][1] is SampleRole.first
    [(asset_id, role)] = assets
    assert role is AlertAssetRole.source
    assert (await h.assets.get(asset_id)).criticality == 5
    assert "payload" not in alert.evidence and alert.evidence["distinct_dest_ports"] == 40


async def test_an_unknown_source_gets_the_default_criticality_and_no_asset_link(h: Harness) -> None:
    h.scan(40)
    outcome = await h.service.sweep(SWEEP_START, SWEEP_END)
    assert outcome.alerts_created == 1
    [alert] = h.alerts.rows.values()
    assert alert.severity == 3 and alert.severity_rationale["asset_criticality_source"] == "default"
    assert h.alerts.links[alert.id][1] == ()


async def test_re_sweeping_creates_nothing_even_from_an_unaligned_interval(h: Harness) -> None:
    h.scan(40)
    first = await h.service.sweep(SWEEP_START, SWEEP_END)
    again = await h.service.sweep(
        SWEEP_START + timedelta(minutes=3), SWEEP_END - timedelta(minutes=3)
    )
    assert first.alerts_created == 1 and again.alerts_created == 0
    assert len(h.alerts.rows) == 1
    assert [r.alerts_created for r in await h.service.list_runs(limit=10)] == [0, 1]


async def test_a_disabled_rule_is_skipped_and_recorded(h: Harness) -> None:
    h.scan(40)
    await h.service.sync_rules()
    h.rules.set_enabled("D-001", False)
    outcome = await h.service.sweep(SWEEP_START, SWEEP_END)
    [run] = outcome.runs
    assert run.status is DetectorRunStatus.skipped and run.error_detail == "rule disabled"
    assert outcome.alerts_created == 0 and h.alerts.rows == {}
    assert (await h.service.list_rules())[0].enabled is False  # sync never re-enables


async def test_an_interval_over_the_event_cap_skips_every_rule() -> None:
    h = Harness(max_events=10)
    h.scan(40)
    outcome = await h.service.sweep(SWEEP_START, SWEEP_END)
    assert outcome.truncated and outcome.events_examined == 10
    [run] = outcome.runs
    assert run.status is DetectorRunStatus.skipped and "narrow the interval" in (
        run.error_detail or ""
    )


async def test_a_longer_interval_over_the_cap_is_swept_in_parts_that_find_the_same() -> None:
    day = SWEEP_START - timedelta(hours=10), SWEEP_START + timedelta(hours=14)
    outcomes, alerts = [], []
    for cap in (200_000, 50):
        h = Harness(max_events=cap)
        for hour in (-9, 0, 1, 13):
            h.scan(40, start=SWEEP_START + timedelta(hours=hour, minutes=5))
        outcomes.append(await h.service.sweep(*day))
        alerts.append(sorted(row.dedup_key for row in h.alerts.rows.values()))
    whole, parted = outcomes
    assert alerts[0] == alerts[1] and len(alerts[0]) == 4
    assert parted.events_examined == whole.events_examined == 160
    assert parted.alerts_created == 4 and not parted.truncated

    # One after another, without a gap, and each on the hour.
    spans = [(run.window_start, run.window_end) for run in parted.runs]
    assert spans[0][0] == day[0] and spans[-1][1] == day[1] and len(spans) > 1
    assert all(before[1] == after[0] for before, after in pairwise(spans))
    assert all(end.minute == end.second == 0 for _, end in spans)


async def test_an_interval_that_begins_late_in_an_hour_is_cut_at_the_next_one() -> None:
    """Its middle lies in the hour that it begins in, and that hour is behind it."""
    h = Harness(max_events=50)
    for minutes in (15, 65):
        h.scan(40, start=SWEEP_START + timedelta(minutes=minutes))
    begin, end = SWEEP_START + timedelta(minutes=10), SWEEP_START + timedelta(minutes=80)
    outcome = await h.service.sweep(begin, end)
    assert outcome.alerts_created == 2 and not outcome.truncated
    [first, second] = [(run.window_start, run.window_end) for run in outcome.runs]
    assert first == (begin, SWEEP_START + timedelta(hours=1)) and second == (first[1], end)


def test_an_interval_that_ends_on_the_hour_has_no_window_after_it() -> None:
    one, two = SWEEP_START + timedelta(hours=1), SWEEP_START + timedelta(hours=2)
    assert detection_service.grid_buckets(SWEEP_START, two, 3600) == [
        (SWEEP_START, one),
        (one, two),
    ]


async def test_only_the_hour_that_is_over_the_cap_is_skipped() -> None:
    h = Harness(max_events=50)
    h.scan(60, start=SWEEP_START + timedelta(minutes=5))
    h.scan(40, start=SWEEP_START + timedelta(hours=2))
    outcome = await h.service.sweep(SWEEP_START, SWEEP_START + timedelta(hours=3))
    assert outcome.truncated and outcome.alerts_created == 1
    [skipped] = [run for run in outcome.runs if run.status is DetectorRunStatus.skipped]
    assert skipped.window_start == SWEEP_START
    assert skipped.window_end == SWEEP_START + timedelta(hours=1)


async def test_one_rule_raising_never_stops_the_others() -> None:
    h = Harness(detectors=[BrokenDetector(), PortScanDetector()])
    h.scan(40)
    outcome = await h.service.sweep(SWEEP_START, SWEEP_END)
    broken, scan = outcome.runs
    assert broken.rule_id == "D-999" and broken.status is DetectorRunStatus.error
    assert broken.error_detail is not None and broken.error_detail.startswith("RuntimeError: boom")
    assert "\x00" not in broken.error_detail
    assert scan.status is DetectorRunStatus.success and scan.alerts_created == 1
    assert outcome.alerts_created == 1


async def test_rules_are_upserted_to_the_code_version(h: Harness) -> None:
    first = await h.service.sync_rules()
    assert first["D-001"].version == 2 and first["D-001"].params["distinct_ports"] == 20

    class NewerScan(PortScanDetector):
        version = 3

    newer = DetectionService(h.rules, h.runs, h.alerts, h.events, h.assets, detectors=[NewerScan()])
    second = await newer.sync_rules()
    assert second["D-001"].version == 3 and second["D-001"].id == first["D-001"].id


@pytest.mark.parametrize(
    ("start", "end", "message"),
    [
        (WINDOW_START.replace(tzinfo=None), SWEEP_END, "UTC offset"),
        (SWEEP_END, SWEEP_START, "after its start"),
        (WINDOW_START, WINDOW_START + timedelta(hours=24, seconds=1), "at most"),
        (END_OF_TIME - timedelta(hours=1), END_OF_TIME, "between the years 1 and 9999"),
    ],
)
async def test_intervals_are_validated(
    h: Harness, start: datetime, end: datetime, message: str
) -> None:
    with pytest.raises(SweepError, match=message):
        await h.service.sweep(start, end)
    assert h.runs.rows == []


async def test_reads_validate_their_inputs(h: Harness) -> None:
    with pytest.raises(ValueError, match="limit"):
        await h.service.list_alerts(AlertFilter(limit=0))
    with pytest.raises(ValueError):
        await h.service.list_alerts(AlertFilter(cursor="nope"))
    with pytest.raises(SweepError, match="after from"):
        await h.service.list_alerts(AlertFilter(time_from=SWEEP_END, time_to=SWEEP_START))
    with pytest.raises(AlertNotFoundError):
        await h.service.get_alert(uuid4())
    with pytest.raises(SweepError, match="limit"):
        await h.service.list_runs(limit=0)


async def test_alert_reads_and_the_sweep_description(h: Harness) -> None:
    h.scan(40)
    outcome = await h.service.sweep(SWEEP_START, SWEEP_END)
    page = await h.service.list_alerts(AlertFilter(severity_min=3, rule_id="D-001"))
    [alert] = page.items
    detail = await h.service.get_alert(alert.id)
    assert detail.alert == alert and len(detail.events) == 20
    assert (await h.service.list_alerts(AlertFilter(severity_min=5))).items == ()
    description = describe(outcome)
    assert description["alerts_created"] == 1 and description["runs"][0]["rule_id"] == "D-001"
    assert description["window_start"] == SWEEP_START and description["truncated"] is False
    assert datetime.now(tz=UTC) > SWEEP_START


async def test_an_alert_raised_at_the_first_twenty_ports_grows_with_the_scan(h: Harness) -> None:
    """Traffic that arrives live is swept every minute, so a rule meets a scan at its beginning.
    The alert must not go on saying that this beginning was all of it (ADR-044)."""
    h.scan(20)
    await h.service.sweep(SWEEP_START, SWEEP_END)
    [met] = h.alerts.rows.values()
    assert (met.severity, met.event_count, met.evidence["distinct_dest_ports"]) == (3, 20, 20)

    h.scan(60, start=SWEEP_START + timedelta(minutes=2), first_port=21)
    again = await h.service.sweep(SWEEP_START, SWEEP_END)

    [grown] = h.alerts.rows.values()
    assert again.alerts_created == 0 and grown.id == met.id
    assert (grown.severity, grown.event_count, grown.evidence["distinct_dest_ports"]) == (4, 80, 80)
    assert reproduce(grown.severity_rationale) == 4
    assert (grown.first_seen, grown.created_at) == (met.first_seen, met.created_at)
    assert grown.last_seen > met.last_seen

    # What is deleted later, as retention does, takes nothing back.
    for event_id in list(h.events.rows)[30:]:
        del h.events.rows[event_id]
    await h.service.sweep(SWEEP_START, SWEEP_END)
    assert list(h.alerts.rows.values()) == [grown]


async def test_a_beacon_that_lasts_all_day_is_one_alert_that_stays_current() -> None:
    """One keep-alive a minute for five hours. Version 1 of the rule raised five alerts about
    it; now the first one says when it was last seen. Every hour holds as much as the first, so
    what it measured stays the first hour's."""
    h = Harness([BeaconingDetector()])
    for minute in range(300):
        at = WINDOW_START + timedelta(minutes=minute, seconds=7)
        row = flow_row(at, "10.10.0.42", "198.51.100.7", 443, answered=True)
        h.events.rows[row.id] = row

    created = []
    for hour in range(5):
        start = WINDOW_START + timedelta(hours=hour)
        created.append((await h.service.sweep(start, start + timedelta(hours=1))).alerts_created)

    assert created == [1, 0, 0, 0, 0]
    [alert] = h.alerts.rows.values()
    assert alert.first_seen == WINDOW_START + timedelta(seconds=7)
    assert alert.last_seen == WINDOW_START + timedelta(minutes=299, seconds=7)
    assert alert.evidence["window_end"] == (WINDOW_START + timedelta(hours=1)).isoformat()


async def test_the_operators_known_destinations_reach_the_beaconing_rule() -> None:
    settings = make_settings(beacon_allowed_destinations="198.51.100.0/24")
    shipped = {d.spec.rule_id: d.spec for d in default_detectors()}
    configured = {d.spec.rule_id: d.spec for d in detectors_from_settings(settings)}
    assert configured.keys() == shipped.keys()
    changed = [rule for rule, spec in configured.items() if spec != shipped[rule]]
    assert changed == ["D-004"], "no other rule reads the list"
    assert configured["D-004"].params["allowed_destinations"] == ("198.51.100.0/24",)

    h = Harness(list(detectors_from_settings(settings)))
    for minute in range(30):
        for server in ("198.51.100.7", "203.0.113.7"):
            at = WINDOW_START + timedelta(minutes=minute)
            row = flow_row(at, "10.10.0.42", server, 443, answered=True)
            h.events.rows[row.id] = row
    await h.service.sweep(WINDOW_START, WINDOW_START + timedelta(hours=1))
    [alert] = h.alerts.rows.values()
    assert alert.evidence["destination"] == "203.0.113.7:443"


async def test_the_operators_own_networks_reach_every_rule() -> None:
    settings = make_settings(home_networks="2001:db8:1::/64")
    seen: list[EventWindow] = []

    class Looks(BrokenDetector):
        def run(self, window: EventWindow) -> list[DetectionResult]:
            seen.append(window)
            return []

    h = Harness([Looks()], home_networks=settings.own_networks)
    h.scan(1)
    await h.service.sweep(SWEEP_START, SWEEP_END)
    assert seen and all(window.home == settings.own_networks for window in seen)


HOUR = WINDOW_START, WINDOW_START + timedelta(hours=1)


def forged(number: int) -> str:
    return str(ip_address("10.99.0.0") + number)


def matches(h: Harness, source: str, times: int, *, after: int = 0) -> None:
    """A signature about malware has matched what this machine sent, once a minute."""
    for number in range(after, after + times):
        at = WINDOW_START + timedelta(minutes=number)
        row = replace(
            flow_row(at, source, "203.0.113.77", 443, event_type=EventType.alert),
            sig_category="A Network Trojan was detected",
            sig_signature_id=2_029_999,
        )
        h.events.rows[row.id] = row


async def test_a_flood_of_forged_senders_does_not_bury_the_one_that_is_true() -> None:
    """One packet that a signature knows is enough for an alert, and its sender is whatever the
    packet says. A burst of a few thousand cost everybody else their cases for the day (ADR-051)."""
    h = Harness([KnownMalwareDetector()])
    await h.asset("192.168.1.7/32", criticality=2)
    for number in range(MOST_ALERTS + 50):
        matches(h, forged(number), 1)
    matches(h, "192.168.1.42", 6)
    matches(h, "192.168.1.7", 1)

    outcome = await h.service.sweep(*HOUR)

    raised = {alert.entity_value for alert in h.alerts.rows.values()}
    assert outcome.alerts_created == len(raised) == MOST_ALERTS
    assert "192.168.1.42" in raised, "it does more than the others"
    assert "192.168.1.7" in raised, "it is in the inventory, whatever the others do"
    [run] = outcome.runs
    assert run.status is DetectorRunStatus.success
    assert run.error_detail == "52 alerts left out: one window raises 200"

    # The same hour is looked at again every ten minutes, and the same ones are left out.
    again = await h.service.sweep(*HOUR)
    assert again.alerts_created == 0 and len(h.alerts.rows) == MOST_ALERTS
    assert again.runs[0].error_detail == run.error_detail


async def test_an_alert_that_was_told_goes_on_growing_in_a_flood() -> None:
    """Two hundred others look worse now. The machine has its alert already, so nobody was left
    out, and what it does from then on belongs into it."""
    h = Harness([KnownMalwareDetector()])
    matches(h, "192.168.1.42", 1)
    await h.service.sweep(*HOUR)
    for number in range(MOST_ALERTS):
        matches(h, forged(number), 6)
    matches(h, "192.168.1.42", 2)

    [run] = (await h.service.sweep(*HOUR)).runs

    told = {alert.entity_value: alert.event_count for alert in h.alerts.rows.values()}
    assert run.alerts_created == MOST_ALERTS and run.error_detail is None
    assert len(told) == MOST_ALERTS + 1 and told["192.168.1.42"] == 3
    handed_over = h.alerts.handed_over
    await h.service.sweep(*HOUR)
    assert h.alerts.handed_over == handed_over + MOST_ALERTS, "there is nothing new about it"


async def test_a_flood_that_lasts_is_not_written_down_in_one_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every alert that grows is a few statements. When thousands go on and on, each has its turn,
    and none is said to be left out while it waits."""
    monkeypatch.setattr(detection_service, "MOST_GROWING", 20)
    h = Harness([KnownMalwareDetector()])
    early = [forged(number) for number in range(50)]
    for sender in early:
        matches(h, sender, 2)
    await h.service.sweep(*HOUR)
    for number in range(50, 50 + MOST_ALERTS):
        matches(h, forged(number), 30)

    grown = []
    for minute in range(2, 18):
        for sender in early:
            matches(h, sender, 1, after=minute)
        before = h.alerts.handed_over
        h.clock.advance(timedelta(minutes=10))
        [run] = (await h.service.sweep(*HOUR)).runs
        assert run.error_detail is None and h.alerts.handed_over == before + MOST_ALERTS + 20
        counts = {alert.entity_value: alert.event_count for alert in h.alerts.rows.values()}
        grown.append(sum(counts[sender] > 2 for sender in early))
    assert grown[0] == 20 and grown[-1] == 50


async def test_what_somebody_has_judged_does_not_hold_the_others_up(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An alert whose case is closed never changes again. So of those that changed longest ago it
    is always one, and a thousand of them would take every turn."""
    monkeypatch.setattr(detection_service, "MOST_GROWING", 20)
    h = Harness([KnownMalwareDetector()])
    early = [forged(number) for number in range(50)]
    for sender in early:
        matches(h, sender, 2)
    await h.service.sweep(*HOUR)
    closed, still_open = early[:30], early[30:]
    h.alerts.judged = {a.dedup_key for a in h.alerts.rows.values() if a.entity_value in closed}
    for number in range(50, 50 + MOST_ALERTS):
        matches(h, forged(number), 10)
    for sender in early:
        matches(h, sender, 1, after=2)

    for _ in range(12):
        h.clock.advance(timedelta(minutes=10))
        await h.service.sweep(*HOUR)

    counts = {alert.entity_value: alert.event_count for alert in h.alerts.rows.values()}
    assert {counts[sender] for sender in still_open} == {3}
    assert {counts[sender] for sender in closed} == {2}


async def test_what_a_server_is_made_to_say_does_not_hide_that_it_calls_by_itself() -> None:
    """An alert keeps the hour with the most matches. Strangers can have a server answer them as
    often as they like, so what it says to them is an alert of its own (ADR-046)."""
    h = Harness([KnownMalwareDetector()])
    server = "192.168.1.30"
    matches(h, server, 40)
    for key, row in h.events.rows.items():
        h.events.rows[key] = replace(row, direction="to_client", src_port=443, dest_port=51000)
    await h.service.sweep(*HOUR)
    matches(h, server, 3, after=60)
    await h.service.sweep(HOUR[0], HOUR[1] + timedelta(hours=1))

    told = {
        alert.evidence["opened_by"]: (alert.entity_value, alert.event_count, alert.severity)
        for alert in h.alerts.rows.values()
    }
    assert told == {"outsider": (server, 40, 4), "itself": (server, 3, 5)}


async def test_what_somebody_expects_takes_nobodys_place() -> None:
    """In a large network more devices than that can call their makers all day long, and each of
    them that somebody knows is an alert as well, one that nobody is told of (ADR-048)."""
    h = Harness([BeaconingDetector()])
    for number in range(MOST_ALERTS + 10):
        for minute in range(30):
            at = WINDOW_START + timedelta(minutes=minute)
            row = flow_row(at, forged(number), "203.0.113.7", 443, answered=True)
            h.events.rows[row.id] = row
    for number in range(20):
        service = Service(forged(number), "203.0.113.0/24", 443)
        known = KnownServiceRecord(
            id=uuid4(),
            service=service,
            incident_id=UUID(int=1),
            case_number="AEG-2026-00001",
            closure_reason=None,
            created_by=None,
            created_at=WINDOW_START,
            removed_by=None,
            removed_at=None,
            last_seen=None,
            last_alert_id=None,
        )
        h.alerts.known.rows[known.id] = known

    outcome = await h.service.sweep(*HOUR)

    assert outcome.alerts_created == MOST_ALERTS + 10 and len(h.alerts.quiet) == 20
    assert outcome.runs[0].error_detail is None
