"""D-001 Port scan: one source trying one port on many hosts, or many ports on one host, in a
short window (PRD FR-4.1; full specification in ``docs/detection-rules.md``).

Version 2 (ADR-043) was written after the first version met ordinary computers. A web page
opens connections to dozens of servers, so counting every server a machine reached made each
person who browsed a scanner. Outside the network a scan is told by the doors that stay shut.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Final

from aegisnet.domain.assets import IPAddress
from aegisnet.domain.detectors.addresses import Networks, is_internal
from aegisnet.domain.detectors.flows import is_unanswered, joined_half_way
from aegisnet.domain.detectors.model import (
    MAX_SAMPLES,
    DetectionError,
    DetectionResult,
    Entity,
    EntityType,
    EventSample,
    EventWindow,
    RuleSpec,
    SampleRole,
    window_bucket,
)
from aegisnet.domain.enums import EventType
from aegisnet.domain.ports import EventRow

SAMPLE_PORTS: Final = 20
SAMPLE_HOSTS: Final = 10
SIGNAL_SATURATION: Final = 3.0
"""Signal strength reaches 1.0 at three times the threshold."""
FTP_DATA: Final = "ftp-data"
"""What the sensor calls a connection that was agreed on inside an FTP login. Every file gets a
port of its own, so a camera that stores a picture every few seconds visits dozens."""
FTP: Final = frozenset({"ftp", FTP_DATA})
FIRST_FREE_PORT: Final = 1024
"""Below it are the ports of well-known services, which nobody agrees on for a file."""


@dataclass(frozen=True, slots=True)
class PortScanParams:
    """Thresholds per source address within one window: ``distinct_ports`` on one host, or
    ``distinct_hosts`` on one port. A single address on a single port can never trip the rule
    however many connections it opens: the unit is the distinct ``(host, port)`` target, which
    is what separates a scan from a busy client."""

    distinct_ports: int = 20
    distinct_hosts: int = 15
    min_flows: int = 20

    def __post_init__(self) -> None:
        for name, value in asdict(self).items():
            if not 2 <= value <= 100_000:
                raise DetectionError(f"{name} must be between 2 and 100000")


type _Pair = frozenset[IPAddress | None]


def _sharing_files(events: tuple[EventRow, ...]) -> set[_Pair]:
    """The pairs of machines that the sensor saw in an FTP session with each other."""
    return {frozenset((event.src_ip, event.dest_ip)) for event in events if event.app_proto in FTP}


def _was_agreed_on(event: EventRow, sharing: set[_Pair]) -> bool:
    """Whether this connection carried a file of an FTP session. The sensor says so of most, and
    not of all: when the file sets out within a moment, it may see the first packet before it has
    read which port the two agreed on. A port that stayed shut was never agreed on."""
    if event.app_proto == FTP_DATA:
        return True
    return (
        event.dest_port is not None
        and event.dest_port >= FIRST_FREE_PORT
        and frozenset((event.src_ip, event.dest_ip)) in sharing
        and not is_unanswered(event)
    )


def _is_attempt(event: EventRow, sharing: set[_Pair]) -> bool:
    """A record of somebody trying a port of somebody else's choosing: neither the middle of an
    old conversation nor a port that the two had just agreed on."""
    if event.event_type is not EventType.flow or _was_agreed_on(event, sharing):
        return False
    return not joined_half_way(event)


@dataclass(frozen=True, slots=True)
class _Scan:
    """What one source tried, reduced to the targets that count."""

    events: list[EventRow]
    targets: int
    hosts_by_port: dict[int, set[str]]
    ports_by_host: dict[str, set[int]]

    @property
    def hosts(self) -> int:
        """The most hosts any one port was tried on."""
        return max((len(hosts) for hosts in self.hosts_by_port.values()), default=0)

    @property
    def ports(self) -> int:
        """The most ports any one host was tried on."""
        return max((len(ports) for ports in self.ports_by_host.values()), default=0)


def _scan(targets: dict[tuple[str, int], list[EventRow]], home: Networks) -> _Scan:
    """Inside the network every target counts, because few machines have a reason to visit
    many of their neighbours. Outside it only a target that never answered does: reaching
    servers that answer is what browsing is."""
    counted = {
        target: events
        for target, events in targets.items()
        if all(is_unanswered(event) for event in events) or is_internal(target[0], home)
    }
    hosts_by_port: dict[int, set[str]] = {}
    ports_by_host: dict[str, set[int]] = {}
    for host, port in counted:
        hosts_by_port.setdefault(port, set()).add(host)
        ports_by_host.setdefault(host, set()).add(port)
    events = sorted(
        (event for events in counted.values() for event in events),
        key=lambda event: (event.event_time, event.id.int),
    )
    return _Scan(events, len(counted), hosts_by_port, ports_by_host)


def _widest[K: (int, str), V](spread: dict[K, set[V]]) -> list[K]:
    """The most tried first, so a sample shows what was scanned and not what sorts lowest."""
    return sorted(spread, key=lambda key: (-len(spread[key]), key))


def _samples(events: list[EventRow]) -> tuple[EventSample, ...]:
    chosen: list[EventSample] = [EventSample(events[0].id, SampleRole.first)]
    if len(events) > 1:
        chosen.append(EventSample(events[-1].id, SampleRole.last))
    taken = {s.event_id for s in chosen}
    room = min(MAX_SAMPLES, 20) - len(chosen)
    middle = [e for e in events if e.id not in taken]
    if room > 0 and middle:
        step = max(1, len(middle) // room)
        for event in middle[::step][:room]:
            chosen.append(EventSample(event.id, SampleRole.sample))
    return tuple(chosen)


class PortScanDetector:
    rule_id: Final = "D-001"
    name: Final = "Port scan"
    version: Final = 2
    base_severity: Final = 3
    window_seconds: Final = 600
    description: Final = (
        "One source tries many ports on one host (vertical) or one port on many hosts "
        "(horizontal) inside a ten-minute window. Counts distinct (host, port) targets, never "
        "connections, so a busy client on one port cannot trip it. Outside the internal "
        "ranges only targets that never answered count, so browsing cannot either; "
        "unanswered flows raise confidence."
    )
    mitre_hint: Final = "T1046 Network Service Discovery"

    def __init__(self, params: PortScanParams | None = None) -> None:
        self.params = params or PortScanParams()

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

    def run(self, window: EventWindow) -> list[DetectionResult]:
        per_source: dict[str, dict[tuple[str, int], list[EventRow]]] = {}
        sharing = _sharing_files(window.events)
        for event in window.events:
            if event.src_ip is None or event.dest_ip is None or event.dest_port is None:
                continue
            if not _is_attempt(event, sharing):
                continue
            target = (str(event.dest_ip), event.dest_port)
            per_source.setdefault(str(event.src_ip), {}).setdefault(target, []).append(event)

        params = self.params
        bucket = window_bucket(window.start, self.window_seconds)
        results: list[DetectionResult] = []
        for source in sorted(per_source):
            targets = per_source[source]
            if len(targets) < min(params.distinct_ports, params.distinct_hosts):
                continue
            scan = _scan(targets, window.home)
            flows, ports, hosts = len(scan.events), scan.ports, scan.hosts
            if flows < params.min_flows:
                continue
            if ports < params.distinct_ports and hosts < params.distinct_hosts:
                continue
            ratio = max(ports / params.distinct_ports, hosts / params.distinct_hosts)
            unanswered = sum(is_unanswered(event) for event in scan.events)
            results.append(
                DetectionResult(
                    rule_id=self.rule_id,
                    rule_version=self.version,
                    entity=Entity(EntityType.src_ip, source),
                    window_bucket=bucket,
                    first_seen=scan.events[0].event_time,
                    last_seen=scan.events[-1].event_time,
                    signal_strength=round(min(1.0, ratio / SIGNAL_SATURATION), 4),
                    confidence=round(0.5 + 0.5 * unanswered / flows, 4),
                    event_count=flows,
                    evidence={
                        "distinct_dest_ports": ports,
                        "distinct_dest_hosts": hosts,
                        "distinct_targets": scan.targets,
                        "flows": flows,
                        "unanswered_flows": unanswered,
                        "threshold_ports": params.distinct_ports,
                        "threshold_hosts": params.distinct_hosts,
                        "sample_dest_ports": _widest(scan.hosts_by_port)[:SAMPLE_PORTS],
                        "sample_dest_hosts": _widest(scan.ports_by_host)[:SAMPLE_HOSTS],
                        "window_start": window.start,
                        "window_end": window.end,
                    },
                    samples=_samples(scan.events),
                )
            )
        return results
