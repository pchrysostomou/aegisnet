"""D-004 Periodic beaconing: one host contacting one destination the way a machine does
(PRD FR-4.4; specification in ``docs/detection-rules.md``).

Version 3 (ADR-043) was written against malware recorded packet by packet and read through the
sensor this project uses. Version 2 had been written against another sensor's logs, and two of
its three tests described those logs rather than malware. What malware does have is a timer. It
may start it when the last connection *ends*, or open other connections in between, and it has a
habit: it outlives its server and goes on knocking.
"""

from __future__ import annotations

import math
from bisect import bisect_left
from dataclasses import asdict, dataclass, field
from ipaddress import IPv4Address, IPv6Address, ip_network
from itertools import pairwise
from statistics import median
from typing import Final, Literal

from aegisnet.domain.detectors.addresses import is_internal
from aegisnet.domain.detectors.flows import is_unanswered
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
AMONG_OTHERS_SPAN: Final = 0.8
"""A timer among other connections runs through this much of the time the server was contacted."""
AMONG_OTHERS_TOLERANCE_SECONDS: Final = 1.0
"""Where connections are so many that a beat would have to be nearer than this, any moment is
near one of them, and a timer among them cannot be told from coincidence."""
UNANSWERED_SLOT_SECONDS: Final = 300
"""Failed attempts have to fall in several of these: a page that will not load is asked for many
times in one go, and then left alone."""
NETWORK_PREFIX: Final = {4: 24, 6: 48}
"""Cloud services answer from neighbouring addresses. A relationship is with the network."""
DEFAULT_ALLOWED_PORTS: Final = (53, 67, 68, 123, 1900, 5353)
DEFAULT_ALLOWED_APP_PROTOS: Final = ("dns", "dhcp", "ntp", "mdns")


@dataclass(frozen=True, slots=True)
class BeaconingParams:
    """A destination is a beacon when one host contacted it at least ``min_connections`` times
    on a timer of at least ``min_interval_seconds``: the gaps vary by at most ``max_jitter``
    (standard deviation over mean), or ``min_regular_share`` of them lie within ``max_jitter``
    of the median, or ``among_others_min_share`` of the connections keep a timer that skips at
    most ``among_others_max_missed`` of its beats while the rest fall where they like. It is
    also one when the host will not take silence for an answer: at least
    ``unanswered_min_attempts`` attempts got nowhere, in ``unanswered_min_slots`` different
    five-minute slots or more, and they are at least ``unanswered_min_share`` of its
    connections there. Internal destinations never count unless ``include_internal`` is set:
    beaconing is outbound, and that is the guard a monitoring heartbeat to an internal
    collector demands."""

    min_connections: int = 10
    min_interval_seconds: float = 5.0
    max_jitter: float = 0.15
    min_regular_share: float = 0.8
    among_others_min_share: float = 0.33
    among_others_max_missed: float = 0.1
    unanswered_min_attempts: int = 15
    unanswered_min_slots: int = 3
    unanswered_min_share: float = 0.3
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
        if not 0 < self.among_others_min_share <= 1:
            raise DetectionError("among_others_min_share must be above 0 and at most 1")
        if not 0 <= self.among_others_max_missed < 0.5:
            raise DetectionError("among_others_max_missed must be at least 0 and below 0.5")
        if not 3 <= self.unanswered_min_attempts <= 100_000:
            raise DetectionError("unanswered_min_attempts must be between 3 and 100000")
        if not 1 <= self.unanswered_min_slots <= 12:
            raise DetectionError("unanswered_min_slots must be between 1 and 12")
        if not 0 < self.unanswered_min_share <= 1:
            raise DetectionError("unanswered_min_share must be above 0 and at most 1")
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


Pattern = Literal["regular", "regular_pauses", "regular_among_others", "unanswered"]
"""Which test a series passed, as the evidence says it."""
EarlierPattern = Literal["regular_pairs", "steady_rate"]
"""What version 2 also said. The alerts it raised are kept, and still say it."""


@dataclass(frozen=True, slots=True)
class Rhythm:
    """Which test a series of connections passed, and how well. ``strength`` is how many times
    over it met the minimum. ``confidence`` is 1.0 for a perfect clock, or for a server that
    never once answered, and 0.5 at the bound of the test."""

    pattern: Pattern
    strength: float
    interval: float
    jitter: float
    regular_share: float
    confidence: float


def _near(gaps: list[float], params: BeaconingParams) -> list[float]:
    middle = median(gaps)
    return [gap for gap in gaps if abs(gap - middle) <= params.max_jitter * middle]


def _timer(pattern: Pattern, gaps: list[float], params: BeaconingParams) -> Rhythm | None:
    """Whether these gaps come from a timer. The median is what makes this survive real traffic:
    one lost check-in, or a server that starts refusing halfway through the hour, moves a mean
    and a deviation a long way and the median not at all."""
    strength = (len(gaps) + 1) / params.min_connections
    mean, stddev = interval_stats(gaps)
    near = _near(gaps, params)
    share = len(near) / len(gaps)
    if mean >= params.min_interval_seconds and stddev <= params.max_jitter * mean:
        jitter = stddev / mean
        return Rhythm(pattern, strength, mean, jitter, share, 1 - 0.5 * jitter / params.max_jitter)
    if median(gaps) >= params.min_interval_seconds and share >= params.min_regular_share:
        mean, stddev = interval_stats(near)
        missed = (1 - share) / (1 - params.min_regular_share)
        return Rhythm(pattern, strength, mean, stddev / mean, share, 1 - 0.5 * missed)
    return None


def timer_rhythm(starts: list[float], ends: list[float], params: BeaconingParams) -> Rhythm | None:
    """A timer seen from the start of one connection to the start of the next, or from the end
    of one to the start of the next. A program that sleeps between attempts begins to count when
    the last one is over, and an attempt that took eight seconds moves the next by eight."""
    if len(starts) < params.min_connections:
        return None
    gaps = [later - earlier for earlier, later in pairwise(starts)]
    pauses = [max(0.0, start - end) for end, start in zip(ends, starts[1:], strict=False)]
    return _timer("regular", gaps, params) or _timer("regular_pauses", pauses, params)


def _beats(starts: list[float], beats: list[float], near: float, max_missed: float) -> int | None:
    """Follow the timer that the first two ``beats`` suggest, each beat measured from the one
    before, and add every connection that falls within ``near`` seconds of its time. Returns how
    many beats had none, or ``None`` as soon as they are too many."""
    period = beats[1] - beats[0]
    allowed = max_missed * ((starts[-1] - beats[0]) / period + 1)
    missed, due = 0, beats[1] + period
    while due <= starts[-1] + near:
        after = bisect_left(starts, due)
        nearest = min(starts[after - 1 : after + 1], key=lambda start: abs(start - due))
        if abs(nearest - due) <= near:
            beats.append(nearest)
            due = nearest
        else:
            missed += 1
            if missed > allowed:
                return None
        due += period
    return missed


def among_others_rhythm(starts: list[float], params: BeaconingParams) -> Rhythm | None:
    """A timer with other connections to the same server in between: a check-in that fetches
    something half a minute later, or a second program that talks to the same place. A beat has to
    fall within half of ``max_jitter`` of the mean gap between *all* the connections, so the
    busier the hour the nearer it has to be, and a chain of coincidences does not pass for a
    timer."""
    if len(starts) < params.min_connections:
        return None
    span = starts[-1] - starts[0]
    typical = span / (len(starts) - 1)
    near = params.max_jitter / 2 * typical
    if near < AMONG_OTHERS_TOLERANCE_SECONDS:
        return None
    # a faster timer would have more beats than there are connections
    shortest = max(params.min_interval_seconds, (1 - params.among_others_max_missed) * typical)
    longest = span / (params.min_connections - 1) + near
    for index, first in enumerate(starts):
        if first > starts[0] + (1 - AMONG_OTHERS_SPAN) * span:
            break
        for second in starts[index + 1 :]:
            if second - first > longest:
                break
            if second - first < shortest:
                continue
            beats = [first, second]
            missed = _beats(starts, beats, near, params.among_others_max_missed)
            share = len(beats) / len(starts)
            if (
                missed is None
                or len(beats) < params.min_connections
                or share < params.among_others_min_share
                or beats[-1] - first < AMONG_OTHERS_SPAN * span
            ):
                continue
            mean, stddev = interval_stats(_near([b - a for a, b in pairwise(beats)], params))
            return Rhythm(
                "regular_among_others",
                len(beats) / params.min_connections,
                mean,
                stddev / mean,
                share,
                0.5 + 0.5 * share,
            )
    return None


def unanswered_rhythm(
    starts: list[float], unanswered: list[float], params: BeaconingParams
) -> Rhythm | None:
    """A host that keeps trying a server which is silent or turns it away. There is no beat to
    find here, so the evidence describes the gaps as they are."""
    share = len(unanswered) / len(starts)
    slots = len({moment // UNANSWERED_SLOT_SECONDS for moment in unanswered})
    if (
        len(unanswered) < params.unanswered_min_attempts
        or share < params.unanswered_min_share
        or slots < params.unanswered_min_slots
    ):
        return None
    gaps = [later - earlier for earlier, later in pairwise(starts)]
    mean, stddev = interval_stats(gaps)
    return Rhythm(
        "unanswered",
        len(unanswered) / params.unanswered_min_attempts,
        mean,
        stddev / mean if mean else 0.0,
        len(_near(gaps, params)) / len(gaps),
        max(0.5, share),
    )


def _network(address: IPv4Address | IPv6Address) -> str:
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
    unanswered: int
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
    version: Final = 3
    base_severity: Final = 4
    window_seconds: Final = 3600
    description: Final = (
        "One host contacts one destination the way a machine does: on a timer, measured between "
        "the starts of its connections or from the end of one to the start of the next, with or "
        "without other connections in between, or by trying again and again for much of an hour "
        "although nobody answers. One alert per relationship per day. Internal destinations, "
        "well-known periodic protocols (DNS, DHCP, NTP, mDNS) and operator-listed destinations "
        "are excluded."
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

    def _excluded(self, event: EventRow) -> bool:
        params = self.params
        assert event.dest_ip is not None
        if event.dest_port in params.allowed_ports:
            return True
        if event.app_proto and event.app_proto.lower() in params.allowed_app_protos:
            return True
        if not params.include_internal and is_internal(str(event.dest_ip)):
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
            if self._excluded(event):
                continue
            key = f"{event.dest_ip}:{event.dest_port}"
            by_destination = per_source.setdefault(str(event.src_ip), {})
            slot = by_destination.get(key)
            if slot is None:
                slot = by_destination[key] = _Destination(_network(event.dest_ip), event.dest_port)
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
            starts = [event.event_time.timestamp() for event in slot.events]
            ends = [(event.flow_end or event.event_time).timestamp() for event in slot.events]
            unanswered = [
                start
                for start, event in zip(starts, slot.events, strict=True)
                if is_unanswered(event)
            ]
            rhythm = (
                timer_rhythm(starts, ends, params)
                or among_others_rhythm(starts, params)
                or unanswered_rhythm(starts, unanswered, params)
            )
            if rhythm is None:
                continue
            beacon = _Beacon(
                destination=destination,
                relationship=f"{slot.network}:{slot.port}",
                connections=len(slot.events),
                unanswered=len(unanswered),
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
                signal = min(1.0, rhythm.strength / SIGNAL_SATURATION)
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
                            "unanswered_connections": best.unanswered,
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
