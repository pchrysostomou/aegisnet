"""The in-process rule registry."""

from __future__ import annotations

import pytest

from aegisnet.domain.detectors import UnknownRuleError, default_detectors, get_detector
from aegisnet.domain.incidents import FINDINGS

pytestmark = pytest.mark.unit


def test_the_registry_lists_every_shipped_rule_once() -> None:
    specs = [d.spec for d in default_detectors()]
    assert [s.rule_id for s in specs] == ["D-001", "D-002", "D-003", "D-004", "D-005", "D-006"]
    assert len({s.rule_id for s in specs}) == len(specs) and all(s.version >= 1 for s in specs)
    assert get_detector("D-001").spec == specs[0]
    with pytest.raises(UnknownRuleError):
        get_detector("D-999")


def test_the_title_of_a_case_has_words_for_every_shipped_rule() -> None:
    assert FINDINGS.keys() == {detector.spec.rule_id for detector in default_detectors()}
