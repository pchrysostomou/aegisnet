"""The dashboard refuses a word that it does not know, so it has to know the API's words.

`frontend/src/lib/api/schemas.ts` says again what the API may answer. One asset in an environment
that only the API knew took the whole inventory page down, and nothing had compared the two lists.
"""

from __future__ import annotations

import re
from enum import StrEnum
from pathlib import Path

import pytest

from aegisnet.domain.enums import (
    AlertStatus,
    AssetEnvironment,
    AuditResult,
    BriefSource,
    BriefStatus,
    EntityType,
    IncidentStatus,
    SourceType,
    TimelineEntryType,
    UserRole,
)

SCHEMAS = Path(__file__).resolve().parents[3] / "frontend" / "src" / "lib" / "api" / "schemas.ts"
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
    "roles": UserRole,
    "sourceType": SourceType,
    "timelineEntryType": TimelineEntryType,
}


@pytest.mark.parametrize("name", sorted(THE_API_SAYS))
def test_the_dashboard_knows_every_word_that_the_api_uses(name: str) -> None:
    assert sorted(WORDS[name]) == sorted(member.value for member in THE_API_SAYS[name])


def test_no_other_list_of_words_goes_unchecked() -> None:
    """`closedStatuses` is not among them: its type says that each is one of `incidentStatuses`."""
    assert set(WORDS) - set(THE_API_SAYS) == set()
