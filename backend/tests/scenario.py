"""What the rules find in the committed scenario. The harness in ``scenario_service`` scores which
alerts there are; the tests about the sample brief need what is written in them."""

from __future__ import annotations

from collections.abc import Sequence
from functools import cache

from aegisnet.domain.detectors import Detector, EventWindow, default_detectors
from aegisnet.domain.detectors.model import DetectionResult
from aegisnet.services.scenario_service import MANIFEST_FILE, SCENARIO_FILE, run_scenario
from tests.conftest import REPO_ROOT

ATTACKER = "10.10.0.42"
BYSTANDER = "10.10.0.77"


class _Kept:
    """A rule that remembers what it found."""

    def __init__(self, rule: Detector) -> None:
        self.spec = rule.spec
        self._rule = rule
        self.found: list[DetectionResult] = []

    def run(self, window: EventWindow) -> Sequence[DetectionResult]:
        found = self._rule.run(window)
        self.found += found
        return found


@cache
def _found() -> tuple[DetectionResult, ...]:
    rules = [_Kept(rule) for rule in default_detectors()]
    run_scenario(REPO_ROOT / SCENARIO_FILE, REPO_ROOT / MANIFEST_FILE, detectors=rules)
    return tuple(alert for rule in rules for alert in rule.found)


def the_attack() -> tuple[DetectionResult, ...]:
    """The four alerts of the demonstration's main case. The same machine scans again at three
    in the afternoon, and that is another case."""
    return tuple(a for a in _found() if a.entity.value == ATTACKER and a.first_seen.hour == 9)


def the_other_scan() -> tuple[DetectionResult, ...]:
    return tuple(a for a in _found() if a.entity.value == BYSTANDER)
