"""A regular connection that somebody has looked at and knows (ADR-048).

D-004 finds a device that calls one network at the rhythm of a machine. A plug that asks its maker's
server every minute does that all day long, and an infected computer does the same. The traffic does
not say which of the two it is. The owner knows, and what the owner has said once is kept as a
service: the device, the network and the port, which is what D-004 calls one relationship.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from ipaddress import ip_address
from typing import Any

from aegisnet.domain.detectors.beaconing import BeaconingDetector, network_of
from aegisnet.domain.ports import Service


def service_of(rule_id: str, entity_value: str, evidence: Mapping[str, Any]) -> Service | None:
    """The service that an alert is about. Only the rule that judges a rhythm has one: a known
    service that takes part in a scan, sends too much or matches a signature is told as before."""
    destination = evidence.get("destination")
    if rule_id != BeaconingDetector.rule_id or not isinstance(destination, str):
        return None
    address, _, port = destination.rpartition(":")
    try:
        return Service(entity_value, network_of(ip_address(address)), int(port))
    except ValueError:
        return None


def services_of(alerts: Iterable[tuple[str, str, Mapping[str, Any]]]) -> tuple[Service, ...]:
    """Every service that these alerts are about, once, from ``(rule id, entity, evidence)``."""
    return tuple(sorted({service for alert in alerts if (service := service_of(*alert))}))


def now_known(count: int) -> str:
    """The line that a case gets when its closure made services known."""
    if count == 1:
        return "One regular connection of this case is known now and opens no case again"
    return f"{count} regular connections of this case are known now and open no case again"


def reported_again(count: int) -> str:
    """The line that a case gets when it is opened again and takes back what it had made known."""
    if count == 1:
        return "The regular connection that this case had made known is reported again"
    return f"The {count} regular connections that this case had made known are reported again"
