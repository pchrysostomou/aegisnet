"""The native Zeek log formats agree on identity, types and sensor provenance."""

import json
from datetime import UTC, datetime

import pytest

from aegisnet.domain.enums import RejectReason, SourceType
from aegisnet.domain.eve.limits import DEFAULT_LIMITS
from aegisnet.domain.eve.normalizer import TimestampWindow
from aegisnet.domain.models import NormalizedEvent, Reject
from aegisnet.domain.zeek import ZeekReader

pytestmark = pytest.mark.unit
NOW = datetime(2026, 9, 5, 12, tzinfo=UTC)
WINDOW = TimestampWindow()
ROW = {
    "ts": NOW.timestamp(),
    "uid": "C1",
    "id.orig_h": "2001:db8::1",
    "id.orig_p": 2345,
    "id.resp_h": "2001:db8::2",
    "id.resp_p": 53,
    "proto": "udp",
}


def test_two_encodings_share_an_identity_within_one_sensor() -> None:
    reader = ZeekReader(SourceType.zeek_conn, "north", DEFAULT_LIMITS)
    row = {
        **ROW,
        "conn_state": "SF",
        "orig_bytes": 15,
        "orig_ip_bytes": 123,
        "private_field": "discard",
    }
    assert reader.read(r"#separator \x09", NOW, WINDOW) is None
    assert reader.read("#path\tconn", NOW, WINDOW) is None
    assert reader.read("#fields\t" + "\t".join(row), NOW, WINDOW) is None
    tsv = reader.read("\t".join(str(v) for v in row.values()), NOW, WINDOW)
    observed = reader.read(json.dumps(row), NOW, WINDOW)
    assert isinstance(observed, NormalizedEvent)
    assert tsv == observed
    assert observed.sensor_uid == "C1"
    assert observed.bytes_toserver == 123
    assert "private_field" not in observed.payload
    other = ZeekReader(SourceType.zeek_conn, "south", DEFAULT_LIMITS).read(
        json.dumps(row), NOW, WINDOW
    )
    assert isinstance(other, NormalizedEvent)
    assert other.event_hash != observed.event_hash


def test_dns_tsv_unescapes_fields_and_omits_unset_values() -> None:
    reader = ZeekReader(SourceType.zeek_dns, "north", DEFAULT_LIMITS)
    row = {
        **ROW,
        "trans_id": 0,
        "qtype_name": "A",
        "query": r"hello\x2dworld.example.test",
        "rcode_name": "<unset>",
    }
    assert reader.read("#unset_field\t<unset>", NOW, WINDOW) is None
    assert reader.read("#fields\t" + "\t".join(row), NOW, WINDOW) is None
    event = reader.read("\t".join(str(v) for v in row.values()), NOW, WINDOW)
    assert isinstance(event, NormalizedEvent)
    assert (event.dns_query, event.dns_rrtype, event.dns_rcode) == (
        "hello-world.example.test",
        "A",
        None,
    )


@pytest.mark.parametrize(
    "line",
    [
        "#path\tdns",
        "missing header",
        json.dumps(ROW),
        json.dumps({**ROW, "conn_state": "SF", "orig_ip_bytes": -1}),
        json.dumps({**ROW, "conn_state": "SF", "ts": 0}),
        "{" + "[" * 30,
        "x" * (DEFAULT_LIMITS.max_line_bytes + 1),
    ],
)
def test_invalid_observations_leave_no_raw_excerpt(line: str) -> None:
    rejected = ZeekReader(SourceType.zeek_conn, "north", DEFAULT_LIMITS).read(line, NOW, WINDOW)
    assert isinstance(rejected, Reject)
    assert rejected.raw_excerpt is None
    assert rejected.reason in {
        RejectReason.schema_invalid,
        RejectReason.timestamp_out_of_range,
        RejectReason.too_deep,
        RejectReason.too_large,
    }
