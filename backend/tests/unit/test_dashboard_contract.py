"""The dashboard refuses a word that it does not know, so it has to know the API's words.

`frontend/src/lib/api/schemas.ts` says again what the API may answer. One asset in an environment
that only the API knew took the whole inventory page down, and nothing had compared the two lists.

`frontend/src/lib/evidence.ts` says in words what each rule wrote down (ADR-049). It leaves out what
it does not find, so a renamed number would go missing without a sound.
"""

from __future__ import annotations

import ast
import inspect
import re
from enum import StrEnum
from pathlib import Path
from typing import Any, get_args

import pytest

from aegisnet.domain.detectors import (
    DnsAnomalyParams,
    KnownMalwareDetector,
    PortScanParams,
    VolumeAnomalyDetector,
)
from aegisnet.domain.detectors.beaconing import Pattern
from aegisnet.domain.detectors.dns_anomaly import Signal
from aegisnet.domain.detectors.known_malware import Opener, Threat
from aegisnet.domain.detectors.model import Detector
from aegisnet.domain.detectors.registry import default_detectors
from aegisnet.domain.enums import (
    AlertStatus,
    AssetEnvironment,
    AuditResult,
    BriefSource,
    BriefStatus,
    EntityType,
    IncidentStatus,
    NameSource,
    SensorProblem,
    SourceType,
    TimelineEntryType,
    Unfinished,
    UserRole,
)

DASHBOARD = Path(__file__).resolve().parents[3] / "frontend" / "src" / "lib"
SCHEMAS = DASHBOARD / "api" / "schemas.ts"
EVIDENCE = (DASHBOARD / "evidence.ts").read_text(encoding="utf-8")
READERS = dict(re.findall(r'"(D-\d{3})": (\w+),', EVIDENCE))
WORDS = {
    match["name"]: re.findall(r'"([^"]+)"', match["words"])
    for match in re.finditer(
        r"export const (?P<name>\w+) = (?:z\.enum\()?\[(?P<words>[^\]]+)\]",
        SCHEMAS.read_text(encoding="utf-8"),
    )
}
THE_API_SAYS: dict[str, type[StrEnum]] = {
    "alertStatus": AlertStatus,
    "assetEnvironments": AssetEnvironment,
    "auditResults": AuditResult,
    "briefSource": BriefSource,
    "briefStatus": BriefStatus,
    "entityType": EntityType,
    "incidentStatuses": IncidentStatus,
    "nameSource": NameSource,
    "roles": UserRole,
    "sensorProblem": SensorProblem,
    "sourceType": SourceType,
    "timelineEntryType": TimelineEntryType,
    "unfinished": Unfinished,
}


@pytest.mark.parametrize("name", sorted(THE_API_SAYS))
def test_the_dashboard_knows_every_word_that_the_api_uses(name: str) -> None:
    assert sorted(WORDS[name]) == sorted(member.value for member in THE_API_SAYS[name])


def test_no_other_list_of_words_goes_unchecked() -> None:
    """`closedStatuses` is not among them: its type says that each is one of `incidentStatuses`."""
    assert set(WORDS) - set(THE_API_SAYS) == set()


def _written_by(detector: Detector) -> set[str]:
    """The names under which a rule writes its evidence down, from its own source."""
    module = inspect.getmodule(type(detector))
    assert module is not None
    return {
        key.value
        for call in ast.walk(ast.parse(inspect.getsource(module)))
        if isinstance(call, ast.Call)
        for argument in call.keywords
        if argument.arg == "evidence" and isinstance(argument.value, ast.Dict)
        for key in argument.value.keys
        if isinstance(key, ast.Constant)
    }


def _part(beginning: str, end: str) -> str:
    found = re.search(rf"^{beginning}.*?^{end}", EVIDENCE, re.MULTILINE | re.DOTALL)
    assert found, beginning
    return found[0]


@pytest.mark.parametrize("detector", default_detectors(), ids=lambda rule: rule.spec.rule_id)
def test_the_dashboard_reads_all_that_a_rule_writes_down_and_nothing_else(
    detector: Detector,
) -> None:
    code = _part(rf"function {READERS[detector.spec.rule_id]}\(", "}")
    code += _part(r"export function evidenceOf\(", "}")
    assert set(re.findall(r'\b(?:f|fields)\.\w+\("(\w+)"\)', code)) == _written_by(detector)


@pytest.mark.parametrize(
    ("name", "words"), [("rhythms", Pattern), ("threats", Threat), ("openers", Opener)]
)
def test_the_dashboard_has_a_phrase_for_every_word_of_a_rule(name: str, words: Any) -> None:
    phrases = _part(f"const {name} = new Map", r"\]\);")
    assert sorted(re.findall(r'^  \["(\w+)", ', phrases, re.MULTILINE)) == sorted(get_args(words))


def test_the_dashboard_says_each_reason_that_the_dns_rule_can_have() -> None:
    said = re.findall(r'signals\.includes\("(\w+)"\)', EVIDENCE)
    assert sorted(said) == sorted(get_args(Signal))


def test_the_marks_that_the_dashboard_knows_by_heart_are_those_of_the_rules() -> None:
    """A rule writes most of its marks into the evidence, and these it does not."""
    assert f"from {PortScanParams().min_flows} connections on" in EVIDENCE
    assert DnsAnomalyParams().nxdomain_ratio == 0.5 and EVIDENCE.count('"at least half"') == 2
    assert VolumeAnomalyDetector().spec.window_seconds == 3600 and " in one hour`" in EVIDENCE
    assert KnownMalwareDetector().spec.window_seconds == 3600 and " within one hour`" in EVIDENCE
