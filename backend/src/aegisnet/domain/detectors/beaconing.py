"""D-004 Periodic beaconing: machine-regular outbound connections from one host to one
destination (PRD FR-4.4; specification in ``docs/detection-rules.md``).

Version 2 (ADR-039) was written against real malware traffic, where version 1 recognised 1 of
34 labelled command-and-control hours. A check-in to a server that does not answer is retried,
so one beat is recorded as two connections, or the gaps come from a handful of timeouts rather
than from one timer. Regularity is therefore tested three ways, and one relationship raises one
alert a day instead of one an hour.

Those records were Zeek's. ADR-043 measures the rule on Suricata's, which are the ones it reads
here, and says why a third version written for them was not adopted.
"""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass, field
from ipaddress import IPv4Address, IPv6Address, ip_network
from itertools import pairwise
from statistics import median
from typing import Final, Literal

from aegisnet.domain.detectors.addresses import Networks, is_internal
from aegisnet.domain.detectors.model import (
    MAX_SAMPLES,
    DetectionError,
    DetectionResult,
    Entity,
    EventSample,
    EventWindow,
    RuleSpec,
    window_bucket,
)
from aegisnet.domain.enums import EntityType, EventType, SampleRole
from aegisnet.domain.ports import EventRow

SIGNAL_SATURATION: Final = 3.0
SAMPLE_DESTINATIONS: Final = 3
REPEAT_SECONDS: Final = 86_400
"""One alert per relationship per UTC day. The store moves the alert's ``last_seen`` while the
beacon goes on, so the day is one row that stays current rather than twenty-four copies."""
CONNECTIONS_PER_BEAT: Final = (1, 2)
"""A beat is one connection, or two: a program may try twice each time, and Zeek files the
retransmission of an unanswered attempt as a second connection. Suricata does not."""
NETWORK_PREFIX: Final = {4: 24, 6: 48}
"""Cloud services answer from neighbouring addresses. A relationship is with the network."""
DEFAULT_ALLOWED_PORTS: Final = (53, 67, 68, 123, 1900, 5353)
DEFAULT_ALLOWED_APP_PROTOS: Final = ("dns", "dhcp", "ntp", "mdns")


@dataclass(frozen=True, slots=True)
class BeaconingParams:
    """A destination is a beacon when one host contacted it at least ``min_connections`` beats
    in a row at least ``min_interval_seconds`` apart, and either the gaps vary by at most
    ``max_jitter`` (standard deviation over mean) or ``min_regular_share`` of them lie within
    ``max_jitter`` of the median gap. A stream too fast or too mixed for that still counts when
    it is *steady*: at least ``steady_min_connections`` in every ``steady_slot_seconds`` slot of
    ``steady_min_slots`` or more, varying by at most ``steady_max_variation`` between slots.
    Internal destinations never count unless ``include_internal`` is set: beaconing is
    outbound, and that is the guard a monitoring heartbeat to an internal collector demands."""

    min_connections: int = 10
    min_interval_seconds: float = 5.0
    max_jitter: float = 0.15
    min_regular_share: float = 0.8
    steady_slot_seconds: int = 300
    steady_min_slots: int = 6
    steady_min_connections: int = 20
    steady_max_variation: float = 0.25
    allowed_ports: tuple[int, ...] = DEFAULT_ALLOWED_PORTS
    allowed_app_protos: tuple[str, ...] = DEFAULT_ALLOWED_APP_PROTOS
    allowed_destinations: tuple[str, ...] = ()
    include_internal: bool = False

    def __post_init__(self) -> None:
        if not 3 <= self.min_connections <= 100_000:
            raise DetectionError("min_connections must be between 3 and 100000")
        if not 0 < self.min_interval_seconds <= 86_400:
            raise DetectionError("min_interval_seconds must be between 0 and 86400")
        if not 0 < self.max_jitter <= 1:
            raise DetectionError("max_jitter must be between 0 and 1")
        if not 0.5 < self.min_regular_share < 1:
            raise DetectionError("min_regular_share must be above 0.5 and below 1")
        if not 60 <= self.steady_slot_seconds <= 1_800:
            raise DetectionError("steady_slot_seconds must be between 60 and 1800")
        if self.steady_min_slots < 3 or self.steady_min_connections < 3:
            raise DetectionError("a steady stream needs at least 3 slots of 3 connections")
        if not 0 < self.steady_max_variation <= 1:
            raise DetectionError("steady_max_variation must be between 0 and 1")
        if len(self.allowed_ports) > 256 or any(not 0 <= p <= 65535 for p in self.allowed_ports):
            raise DetectionError("allowed_ports: at most 256 ports in 0..65535")
        protos = tuple(p.strip().lower() for p in self.allowed_app_protos)
        if len(protos) > 64 or any(not p or len(p) > 32 for p in protos):
            raise DetectionError("allowed_app_protos: at most 64 names of 1 to 32 characters")
        object.__setattr__(self, "allowed_app_protos", protos)
        networks = []
        for text in self.allowed_destinations:
            try:
                networks.append(str(ip_network(text.strip(), strict=False)))
            except ValueError as error:
                raise DetectionError(
                    f"allowed_destinations: {text!r} is not an address or CIDR"
                ) from error
        if len(networks) > 256:
            raise DetectionError("allowed_destinations: at most 256 entries")
        object.__setattr__(self, "allowed_destinations", tuple(networks))


def interval_stats(seconds: list[float]) -> tuple[float, float]:
    """Mean and population standard deviation of inter-arrival intervals."""
    if not seconds:
        return 0.0, 0.0
    mean = sum(seconds) / len(seconds)
    variance = sum((s - mean) ** 2 for s in seconds) / len(seconds)
    return mean, math.sqrt(variance)


Pattern = Literal["regular", "regular_pairs", "steady_rate"]
"""Which test a series passed, as the evidence says it."""


@dataclass(frozen=True, slots=True)
class Rhythm:
    """How a series of connections kept time, and which of the three tests it passed.
    ``confidence`` is 1.0 for a perfect clock and 0.5 at the bound of that test."""

    pattern: Pattern
    beats: int
    interval: float
    jitter: float
    regular_share: float
    confidence: float


def beat_rhythm(times: list[float], params: BeaconingParams) -> Rhythm | None:
    """The first beat length (one connection, then two) at which the series is regular.

    The median is what makes this survive real traffic: one lost check-in, or a server that
    starts refusing halfway through the hour, moves a mean and a deviation a long way and the
    median not at all. Connections are counted in beats, so a pair of attempts is one beat and
    an alternation needs twice the connections before it counts. The bound tightens with the
    beat as well: two independent gaps added together vary by less than either did, and without
    the square root a pair would quietly admit 21 % jitter where a single gap admits 15 %.
    """
    for size in CONNECTIONS_PER_BEAT:
        gaps = [later - earlier for earlier, later in zip(times, times[size:], strict=False)]
        beats = len(times) if size == 1 else len(gaps) // size
        if not gaps or beats < params.min_connections:
            return None
        bound = params.max_jitter / math.sqrt(size)
        middle = median(gaps)
        mean, stddev = interval_stats(gaps)
        near = [gap for gap in gaps if abs(gap - middle) <= bound * middle]
        share = len(near) / len(gaps)
        pattern: Pattern = "regular" if size == 1 else "regular_pairs"
        if mean >= params.min_interval_seconds and stddev <= bound * mean:
            jitter = stddev / mean
            return Rhythm(pattern, beats, mean, jitter, share, 1.0 - 0.5 * jitter / bound)
        if middle >= params.min_interval_seconds and share >= params.min_regular_share:
            mean, stddev = interval_stats(near)
            missed = (1.0 - share) / (1.0 - params.min_regular_share)
            return Rhythm(pattern, beats, mean, stddev / mean, share, 1.0 - 0.5 * missed)
    return None


def steady_rhythm(times: list[float], params: BeaconingParams) -> Rhythm | None:
    """A stream that never pauses and never speeds up, whatever its individual gaps do: a bot
    calling a dead server through a mixture of timeouts looks like this for hours, and a person
    does not."""
    slots = int((times[-1] - times[0]) // params.steady_slot_seconds)
    if slots < params.steady_min_slots:
        return None
    counts = [0] * slots
    for moment in times:
        slot = int((moment - times[0]) // params.steady_slot_seconds)
        if slot < slots:
            counts[slot] += 1
    mean, stddev = interval_stats([float(count) for count in counts])
    if min(counts) < 1 or mean < params.steady_min_connections:
        return None
    if stddev > params.steady_max_variation * mean:
        return None
    gaps = [later - earlier for earlier, later in pairwise(times)]
    middle, (average, spread) = median(gaps), interval_stats(gaps)
    share = sum(abs(gap - middle) <= params.max_jitter * middle for gap in gaps) / len(gaps)
    return Rhythm("steady_rate", len(times), average, spread / average, share, 0.5)


def network_of(address: IPv4Address | IPv6Address) -> str:
    """The network that a relationship with this address is a relationship with."""
    return str(ip_network((address, NETWORK_PREFIX[address.version]), strict=False))


@dataclass
class _Destination:
    network: str
    port: int
    events: list[EventRow] = field(default_factory=list)
    bytes_out: int = 0


@dataclass(frozen=True, slots=True)
class _Beacon:
    destination: str
    relationship: str
    connections: int
    rhythm: Rhythm
    bytes_out: int
    app_proto: str | None


def _samples(events: list[EventRow]) -> tuple[EventSample, ...]:
    chosen = [EventSample(events[0].id, SampleRole.first)]
    if len(events) > 1:
        chosen.append(EventSample(events[-1].id, SampleRole.last))
    taken = {s.event_id for s in chosen}
    middle = [e for e in events if e.id not in taken]
    room = min(MAX_SAMPLES, 20) - len(chosen)
    if room > 0 and middle:
        step = max(1, len(middle) // room)
        chosen.extend(EventSample(e.id, SampleRole.sample) for e in middle[::step][:room])
    return tuple(chosen)


class BeaconingDetector:
    rule_id: Final = "D-004"
    name: Final = "Periodic beaconing"
    version: Final = 2
    base_severity: Final = 4
    window_seconds: Final = 3600
    description: Final = (
        "One host contacts one destination at a machine-regular rhythm: evenly spaced "
        "connections, evenly spaced pairs when the server does not answer, or a steady stream "
        "of attempts. One alert per relationship per day. Internal destinations, well-known "
        "periodic protocols (DNS, DHCP, NTP, mDNS) and operator-listed destinations are "
        "excluded; irregular update checks satisfy none of the three."
    )
    mitre_hint: Final = "T1071 Application Layer Protocol (command and control)"

    def __init__(self, params: BeaconingParams | None = None) -> None:
        self.params = params or BeaconingParams()
        self._allowed_networks = tuple(ip_network(n) for n in self.params.allowed_destinations)

    @property
    def spec(self) -> RuleSpec:
        return RuleSpec(
            rule_id=self.rule_id,
            name=self.name,
            version=self.version,
            base_severity=self.base_severity,
            window_seconds=self.window_seconds,
            params=asdict(self.params),
            description=self.description,
            mitre_hint=self.mitre_hint,
        )

    def _excluded(self, event: EventRow, home: Networks) -> bool:
        params = self.params
        assert event.dest_ip is not None
        if event.dest_port in params.allowed_ports:
            return True
        if event.app_proto and event.app_proto.lower() in params.allowed_app_protos:
            return True
        if not params.include_internal and is_internal(event.dest_ip, home):
            return True
        return any(event.dest_ip in network for network in self._allowed_networks)

    def outbound_by_source(self, window: EventWindow) -> dict[str, dict[str, _Destination]]:
        """Each source's flows, grouped by the ``address:port`` they went to."""
        per_source: dict[str, dict[str, _Destination]] = {}
        for event in window.events:
            if event.event_type is not EventType.flow:
                continue
            if event.src_ip is None or event.dest_ip is None or event.dest_port is None:
                continue
            if self._excluded(event, window.home):
                continue
            key = f"{event.dest_ip}:{event.dest_port}"
            by_destination = per_source.setdefault(str(event.src_ip), {})
            slot = by_destination.get(key)
            if slot is None:
                network = network_of(event.dest_ip)
                slot = by_destination[key] = _Destination(network, event.dest_port)
            slot.events.append(event)
            slot.bytes_out += event.bytes_toserver or 0
        return per_source

    def _beacons(
        self, destinations: dict[str, _Destination]
    ) -> dict[str, list[tuple[_Beacon, list[EventRow]]]]:
        """One source's machine-regular destinations by relationship (network and port), the
        steadiest destination of each first."""
        params = self.params
        found: dict[str, list[tuple[_Beacon, list[EventRow]]]] = {}
        for destination, slot in destinations.items():
            if len(slot.events) < params.min_connections:
                continue
            times = [event.event_time.timestamp() for event in slot.events]
            rhythm = beat_rhythm(times, params) or steady_rhythm(times, params)
            if rhythm is None:
                continue
            beacon = _Beacon(
                destination=destination,
                relationship=f"{slot.network}:{slot.port}",
                connections=len(slot.events),
                rhythm=rhythm,
                bytes_out=slot.bytes_out,
                app_proto=slot.events[0].app_proto,
            )
            found.setdefault(beacon.relationship, []).append((beacon, slot.events))
        for beacons in found.values():
            beacons.sort(
                key=lambda item: (item[0].rhythm.jitter, -item[0].connections, item[0].destination)
            )
        return found

    def run(self, window: EventWindow) -> list[DetectionResult]:
        params = self.params
        per_source = self.outbound_by_source(window)

        bucket = window_bucket(window.start, REPEAT_SECONDS)
        results: list[DetectionResult] = []
        for source in sorted(per_source):
            for relationship, beacons in sorted(self._beacons(per_source[source]).items()):
                best, events = beacons[0]
                rhythm = best.rhythm
                all_events = sorted(
                    (e for _, evs in beacons for e in evs), key=lambda e: (e.event_time, e.id.int)
                )
                signal = min(1.0, rhythm.beats / params.min_connections / SIGNAL_SATURATION)
                results.append(
                    DetectionResult(
                        rule_id=self.rule_id,
                        rule_version=self.version,
                        entity=Entity(EntityType.src_ip, source),
                        window_bucket=bucket,
                        dedup_scope=relationship,
                        first_seen=all_events[0].event_time,
                        last_seen=all_events[-1].event_time,
                        signal_strength=round(signal, 4),
                        confidence=round(rhythm.confidence, 4),
                        event_count=len(all_events),
                        evidence={
                            "destination": best.destination,
                            "connections": best.connections,
                            "pattern": rhythm.pattern,
                            "mean_interval_seconds": round(rhythm.interval, 2),
                            "jitter": round(rhythm.jitter, 4),
                            "regular_share": round(rhythm.regular_share, 4),
                            "bytes_out": best.bytes_out,
                            "app_proto": best.app_proto or "",
                            "beaconing_destinations": [
                                b.destination for b, _ in beacons[:SAMPLE_DESTINATIONS]
                            ],
                            "threshold_connections": params.min_connections,
                            "max_jitter": params.max_jitter,
                            "window_start": window.start,
                            "window_end": window.end,
                        },
                        samples=_samples(events),
                    )
                )
        return results
