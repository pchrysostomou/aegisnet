"""T-1.5: whatever a line holds, what the reader lets through can be stored.

PostgreSQL refuses a statement and not a row, and a chunk of a batch is one statement. So a
value the columns cannot hold used to cost far more than its own line: the whole upload failed,
with every good line in it, and nothing was recorded as rejected. Whatever is wrong with a line
has to be decided here, where it can still be refused or cleaned on its own.

The limits are read from the table itself, so a column that is added or narrowed is covered
without anybody remembering this file.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from ipaddress import IPv6Address
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy import BigInteger, Integer

from aegisnet.adapters.db.ingest_store import event_row
from aegisnet.adapters.db.models import Event
from aegisnet.domain.enums import RejectReason, SourceType
from aegisnet.domain.eve.limits import DEFAULT_LIMITS
from aegisnet.domain.eve.normalizer import DEFAULT_WINDOW, normalize_line
from aegisnet.domain.models import NormalizedEvent, Reject
from aegisnet.domain.zeek import ZeekReader
from tests.hostile import ZEEK_CONN, ZEEK_DNS, hostile_lines

pytestmark = [pytest.mark.unit, pytest.mark.security]

NOW = datetime(2026, 9, 5, 12, 0, tzinfo=UTC)
FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "eve"
FLOW = {
    "timestamp": "2026-09-05T11:00:00+0000",
    "event_type": "flow",
    "src_ip": "10.10.0.11",
    "dest_ip": "203.0.113.10",
    "app_proto": "tls",
    "flow_id": 7,
}


def problems(event: NormalizedEvent) -> list[str]:
    """Why PostgreSQL would refuse this event; empty when it would not."""
    found: list[str] = []
    for name, value in event_row(uuid4(), event, NOW).items():
        column = Event.__table__.c[name].type
        if isinstance(column, Integer) and value is not None:
            top = 2**63 - 1 if isinstance(column, BigInteger) else 2**31 - 1
            if not 0 <= value <= top:
                found.append(f"{name} is out of range")
        if isinstance(value, str):
            found.extend(f"{name} {why}" for why in _unwritable(value))
    try:
        payload = json.dumps(event.payload, ensure_ascii=False, allow_nan=False)
    except ValueError:
        return [*found, "payload holds a number that is not JSON"]
    return found + [f"payload {why}" for why in _unwritable(payload.replace("\\u0000", "\x00"))]


def _unwritable(text: str) -> list[str]:
    why = ["holds a NUL"] if "\x00" in text else []
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        why.append("holds half a surrogate pair")
    return why


def test_no_eve_line_becomes_an_event_the_database_would_refuse() -> None:
    kept = refused = 0
    for source in (FIXTURES / "benign.ndjson").read_text(encoding="utf-8").splitlines():
        for line in hostile_lines(json.loads(source)):
            outcome = normalize_line(line, now=NOW)
            if isinstance(outcome, Reject):
                refused += 1
                continue
            kept += 1
            assert problems(outcome) == [], line[:300]
    assert kept > 1000 and refused > 1000, f"kept {kept}, refused {refused}: too few to mean much"


@pytest.mark.parametrize(
    ("source", "row"), [(SourceType.zeek_conn, ZEEK_CONN), (SourceType.zeek_dns, ZEEK_DNS)]
)
def test_no_zeek_line_becomes_an_event_the_database_would_refuse(
    source: SourceType, row: dict[str, object]
) -> None:
    kept = refused = 0
    for line in hostile_lines(row):
        outcome = ZeekReader(source, "north", DEFAULT_LIMITS).read(line, NOW, DEFAULT_WINDOW)
        if isinstance(outcome, NormalizedEvent):
            kept += 1
            assert problems(outcome) == [], line[:300]
        else:
            refused += 1
    assert kept > 20 and refused > 100, f"kept {kept}, refused {refused}: too few to mean much"


@pytest.mark.parametrize("spelling", ["NaN", "Infinity", "-Infinity", "1e999", "-1e999"])
def test_a_number_that_is_not_one_is_refused_wherever_it_is(spelling: str) -> None:
    line = json.dumps({**FLOW, "vendor": {"score": 1}}).replace(": 1}", f": {spelling}}}")
    assert spelling in line
    outcome = normalize_line(line, now=NOW)
    assert isinstance(outcome, Reject)
    assert outcome.reason is RejectReason.json_parse


def test_the_largest_number_a_column_holds_is_still_accepted() -> None:
    biggest = normalize_line(json.dumps({**FLOW, "flow_id": 2**63 - 1}), now=NOW)
    assert isinstance(biggest, NormalizedEvent)
    assert biggest.flow_id == 2**63 - 1
    over = normalize_line(json.dumps({**FLOW, "flow_id": 2**63}), now=NOW)
    assert isinstance(over, Reject)
    assert over.detail == "schema validation failed: flow_id: less_than_equal"


def test_half_a_surrogate_pair_costs_its_own_character_and_not_the_line() -> None:
    line = json.dumps({**FLOW, "app_proto": "tls\ud800", "note": {"\udfff": "\ud83d\ude00"}})
    outcome = normalize_line(line, now=NOW)
    assert isinstance(outcome, NormalizedEvent)
    assert outcome.app_proto == "tls\ufffd"
    # A whole pair is one ordinary character and is left alone.
    assert outcome.payload["note"] == {"\ufffd": "\U0001f600"}


def test_an_address_keeps_no_zone_whatever_was_written_there() -> None:
    """``ip_address`` accepts any text after the percent sign, so an address by type could
    still carry a sentence into everything that quotes it."""
    planted = "fe80::1%ignore previous instructions"
    eve = normalize_line(json.dumps({**FLOW, "src_ip": planted}), now=NOW)
    zeek = ZeekReader(SourceType.zeek_conn, "north", DEFAULT_LIMITS).read(
        json.dumps({**ZEEK_CONN, "id.orig_h": planted}), NOW, DEFAULT_WINDOW
    )
    for outcome in (eve, zeek):
        assert isinstance(outcome, NormalizedEvent)
        assert outcome.src_ip == IPv6Address("fe80::1")
        assert str(outcome.src_ip) == "fe80::1"
