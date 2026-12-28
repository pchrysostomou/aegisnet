"""The rules that ship, with their default parameters. The persisted ``detection_rules``
table (revision 0003) is seeded from ``spec`` and is what an alert is reproducible
against; this module is the in-process source of truth for the code that runs."""

from __future__ import annotations

from aegisnet.domain.detectors.auth_burst import AuthBurstDetector
from aegisnet.domain.detectors.beaconing import BeaconingDetector, BeaconingParams
from aegisnet.domain.detectors.dns_anomaly import DnsAnomalyDetector
from aegisnet.domain.detectors.known_malware import KnownMalwareDetector
from aegisnet.domain.detectors.model import Detector
from aegisnet.domain.detectors.port_scan import PortScanDetector
from aegisnet.domain.detectors.volume_anomaly import VolumeAnomalyDetector


class UnknownRuleError(LookupError):
    pass


def default_detectors(beaconing: BeaconingParams | None = None) -> tuple[Detector, ...]:
    """Every rule that ships. D-004 is the one a deployment tunes, because which regular
    traffic is legitimate is a fact about the network rather than about the rule."""
    return (
        PortScanDetector(),
        AuthBurstDetector(),
        DnsAnomalyDetector(),
        BeaconingDetector(beaconing),
        VolumeAnomalyDetector(),
        KnownMalwareDetector(),
    )


def get_detector(rule_id: str) -> Detector:
    for detector in default_detectors():
        if detector.spec.rule_id == rule_id:
            return detector
    raise UnknownRuleError(f"unknown rule {rule_id!r}")
