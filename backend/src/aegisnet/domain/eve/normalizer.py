"""One EVE line in, a :class:`NormalizedEvent` or a :class:`Reject` out.

Order of operations, each step refusing before the next can be reached:

1. byte-length cap (``too_large``);
2. bracket-depth scan of the raw text (``too_deep``);
3. the JSON parser (``json_parse``), which refuses ``NaN``, ``Infinity`` and a number too large
   to be one; the top level must be an object (``schema_invalid``);
4. structural walk: depth, key and item counts (``too_deep`` / ``too_large``);
5. sanitisation of every string and key (T-1.1);
6. schema validation (``missing_required`` for ``timestamp``/``event_type``, otherwise
   ``schema_invalid``);
7. ``event_type`` triage (``unsupported_event_type`` for Suricata housekeeping records);
8. timestamp sanity window (``timestamp_out_of_range``, T-1.7), applied both to the record's
   own timestamp and to the instant the event is filed under;
9. canonical hash, promotion of the typed columns, and the sanitised payload.

The clock is a parameter, never read here, so every path is deterministic in tests.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Final, NoReturn

from pydantic import ValidationError

from aegisnet.domain.enums import EventType, RejectReason
from aegisnet.domain.eve.hashing import event_hash, hash_material
from aegisnet.domain.eve.limits import (
    DEFAULT_LIMITS,
    ParseLimits,
    bracket_depth,
    encoded_size,
    structure_violation,
)
from aegisnet.domain.eve.sanitize import clean_record, clean_text, excerpt
from aegisnet.domain.eve.schema import DnsInfo, EveRecord, parse_suricata_time
from aegisnet.domain.models import NormalizedEvent, Reject

UNSUPPORTED_EVENT_TYPES: Final = frozenset({"stats", "engine"})
"""Suricata records that describe the sensor, not the network. Everything else that is
not a known type maps to ``EventType.other`` and keeps its payload."""

REQUIRED_FIELDS: Final = frozenset({"timestamp", "event_type"})

MAX_DETAIL_CHARS: Final = 512
MAX_DETAIL_ERRORS: Final = 5

# Column caps for the promoted text fields (docs/data-model.md: "cleaned and capped").
DNS_QUERY_CHARS: Final = 512
DNS_RRTYPE_CHARS: Final = 16
DNS_RCODE_CHARS: Final = 32
HTTP_HOST_CHARS: Final = 512
HTTP_URL_CHARS: Final = 2048
SIGNATURE_CHARS: Final = 512
CATEGORY_CHARS: Final = 256
PROTO_CHARS: Final = 32


@dataclass(frozen=True, slots=True)
class TimestampWindow:
    """How far from ``now`` an ``event_time`` may sit before it is refused (T-1.7).

    Lab and public datasets are often years old, so the past window is generous by
    default; the future window is tight because a future timestamp is almost always a
    clock fault or a forgery.
    """

    max_past: timedelta = timedelta(days=3650)
    max_future: timedelta = timedelta(hours=24)


DEFAULT_WINDOW: Final = TimestampWindow()

_EVENT_TYPES_BY_VALUE: Final = {member.value: member for member in EventType}


def map_event_type(raw: str) -> EventType:
    return _EVENT_TYPES_BY_VALUE.get(raw, EventType.other)


def _cap(value: str | None, max_chars: int) -> str | None:
    return None if value is None else clean_text(value, max_chars)


# What Suricata calls the two halves of a DNS transaction. EVE v2 says query/answer; v3 says
# request/response and puts an `rcode` on *both*, which is the defect the lab found (L-F2,
# docs/evaluation.md §9): reading "has an rcode" as "is an answer" made every v3 record look
# like an answer, so no query name was ever tallied and every lookup was attributed to the
# resolver instead of the host that asked.
DNS_ANSWER_TYPES: Final = frozenset({"answer", "response"})


def _dns_is_answer(dns: DnsInfo) -> bool:
    """True when this record carries a resolver's reply rather than a client's question."""
    if dns.type is not None:
        return dns.type.strip().lower() in DNS_ANSWER_TYPES
    # No `type` at all: fall back to what the record carries, which is how the older shape
    # distinguished them.
    return dns.rcode is not None


def _dns_fields(dns: DnsInfo | None) -> tuple[str | None, str | None, str | None]:
    if dns is None:
        return None, None, None
    query, rrtype = dns.rrname, dns.rrtype
    if query is None and (questions := dns.queries or dns.query):
        query, rrtype = questions[0].rrname, questions[0].rrtype
    return (
        _cap(query, DNS_QUERY_CHARS),
        _cap(rrtype, DNS_RRTYPE_CHARS),
        _cap(dns.rcode, DNS_RCODE_CHARS) if _dns_is_answer(dns) else None,
    )


def _event_time(record: EveRecord) -> tuple[datetime, str]:
    """The instant the event describes, and the field it came from.

    For every event type but one, that is the record's own ``timestamp``. A **flow** record is
    the exception: Suricata's flow manager emits it when the flow ends or times out and stamps
    it *then*, so its timestamp is when the sensor spoke, not when the conversation happened.
    The lab measured the gap — a beacon regular to a millisecond looked like jitter of 0.33 —
    and that is defect L-F1 in docs/evaluation.md §9. `flow.start` is the instant the flow
    began, and it is what the detectors need.

    The emission time is not lost: the whole record is stored as the event's payload.
    """
    if record.event_type == "flow" and record.flow is not None:
        started = parse_suricata_time(record.flow.start)
        if started is not None:
            return started, "flow.start"
    return record.timestamp, "timestamp"


def _validation_reject(error: ValidationError, raw: str) -> Reject:
    """Reason and detail from error kinds and field paths only; input values never leak."""
    missing = sorted(
        str(item["loc"][0])
        for item in error.errors()
        if item["type"] == "missing" and item["loc"] and str(item["loc"][0]) in REQUIRED_FIELDS
    )
    if missing:
        return Reject(
            RejectReason.missing_required,
            f"missing required field(s): {', '.join(missing)}",
            excerpt(raw),
        )
    problems = [
        f"{'.'.join(str(part) for part in item['loc']) or '<root>'}: {item['type']}"
        for item in error.errors()[:MAX_DETAIL_ERRORS]
    ]
    return Reject(
        RejectReason.schema_invalid,
        clean_text("schema validation failed: " + "; ".join(problems), MAX_DETAIL_CHARS),
        excerpt(raw),
    )


def _finite(text: str) -> float:
    """``1e999`` is spelled like a number and Python reads it as infinity."""
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("number out of range")
    return value


def _refuse_constant(name: str) -> NoReturn:
    raise ValueError(f"{name} is not JSON")


# Python's parser accepts `NaN` and `Infinity`, which are not JSON. PostgreSQL's does not, and
# it refuses the statement they arrive in rather than the one record that carried them.
_DECODER: Final = json.JSONDecoder(parse_float=_finite, parse_constant=_refuse_constant)


def parse_object(raw: str, limits: ParseLimits) -> dict[str, Any] | Reject:
    """The line as a JSON object, or the first structural reason it cannot be one. Size and
    nesting are checked on the text, before the parser is given anything to do."""
    if encoded_size(raw) > limits.max_line_bytes:
        return Reject(
            RejectReason.too_large, f"line exceeds {limits.max_line_bytes} bytes", excerpt(raw)
        )
    if bracket_depth(raw, stop_above=limits.max_json_depth) > limits.max_json_depth:
        return Reject(
            RejectReason.too_deep,
            f"nesting exceeds {limits.max_json_depth} levels",
            excerpt(raw),
        )
    try:
        parsed: object = _DECODER.decode(raw)
    except (ValueError, RecursionError):
        return Reject(RejectReason.json_parse, "line is not valid JSON", excerpt(raw))
    if not isinstance(parsed, dict):
        return Reject(
            RejectReason.schema_invalid, "top-level JSON value is not an object", excerpt(raw)
        )
    violation = structure_violation(parsed, limits)
    if violation is not None:
        return Reject(violation, "record breaks the structural limits", excerpt(raw))
    return parsed


def _outside_window(
    record: EveRecord,
    event_time: datetime,
    time_field: str,
    *,
    now: datetime,
    window: TimestampWindow,
    raw: str,
) -> Reject | None:
    """Both instants are checked: the record's own claim, and the one the event is filed
    under. A sensor whose flow start is outside the window is not one to trust silently."""
    lower = now - window.max_past
    upper = now + window.max_future
    for field, moment in (("timestamp", record.timestamp), (time_field, event_time)):
        if not lower <= moment <= upper:
            return Reject(
                RejectReason.timestamp_out_of_range,
                f"{field} {moment.isoformat()} is outside "
                f"[{lower.astimezone(UTC).isoformat()}, {upper.astimezone(UTC).isoformat()}]",
                excerpt(raw),
            )
    return None


def _promote(record: EveRecord, sanitized: dict[str, Any], event_time: datetime) -> NormalizedEvent:
    """The validated record as the row that is stored: promoted columns plus the payload."""
    dns_query, dns_rrtype, dns_rcode = _dns_fields(record.dns)
    flow = record.flow
    http = record.http
    alert = record.alert
    return NormalizedEvent(
        event_hash=event_hash(hash_material(record, sanitized)),
        event_time=event_time,
        event_type=map_event_type(record.event_type),
        flow_id=record.flow_id,
        src_ip=record.src_ip,
        dest_ip=record.dest_ip,
        src_port=record.src_port,
        dest_port=record.dest_port,
        proto=_cap(record.proto, PROTO_CHARS),
        app_proto=_cap(record.app_proto, PROTO_CHARS),
        bytes_toserver=None if flow is None else flow.bytes_toserver,
        bytes_toclient=None if flow is None else flow.bytes_toclient,
        pkts_toserver=None if flow is None else flow.pkts_toserver,
        pkts_toclient=None if flow is None else flow.pkts_toclient,
        dns_query=dns_query,
        dns_rrtype=dns_rrtype,
        dns_rcode=dns_rcode,
        http_host=None if http is None else _cap(http.hostname, HTTP_HOST_CHARS),
        http_url_path=None if http is None else _cap(http.url, HTTP_URL_CHARS),
        sig_signature=None if alert is None else _cap(alert.signature, SIGNATURE_CHARS),
        sig_category=None if alert is None else _cap(alert.category, CATEGORY_CHARS),
        sig_signature_id=None if alert is None else alert.signature_id,
        sig_severity=None if alert is None else alert.severity,
        payload=sanitized,
    )


def normalize_line(
    line: str,
    *,
    now: datetime,
    limits: ParseLimits = DEFAULT_LIMITS,
    window: TimestampWindow = DEFAULT_WINDOW,
) -> NormalizedEvent | Reject:
    if now.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    raw = line.rstrip("\r\n")

    parsed = parse_object(raw, limits)
    if isinstance(parsed, Reject):
        return parsed
    sanitized = clean_record(parsed, max_chars=limits.max_string_chars)
    try:
        record = EveRecord.model_validate(sanitized)
    except ValidationError as error:
        return _validation_reject(error, raw)

    if record.event_type in UNSUPPORTED_EVENT_TYPES:
        return Reject(
            RejectReason.unsupported_event_type,
            f"event_type {record.event_type!r} describes the sensor, not the network",
            excerpt(raw),
        )
    event_time, time_field = _event_time(record)
    outside = _outside_window(record, event_time, time_field, now=now, window=window, raw=raw)
    if outside is not None:
        return outside
    return _promote(record, sanitized, event_time)


def normalize_lines(
    lines: list[str] | tuple[str, ...],
    *,
    now: datetime,
    limits: ParseLimits = DEFAULT_LIMITS,
    window: TimestampWindow = DEFAULT_WINDOW,
) -> list[tuple[int, NormalizedEvent | Reject]]:
    """Convenience for tests and the sync ingest path: ``(line_number, outcome)`` pairs,
    1-based, blank lines skipped."""
    return [
        (number, normalize_line(line, now=now, limits=limits, window=window))
        for number, line in enumerate(lines, start=1)
        if line.strip()
    ]


__all__: list[str] = [
    "DEFAULT_WINDOW",
    "UNSUPPORTED_EVENT_TYPES",
    "TimestampWindow",
    "map_event_type",
    "normalize_line",
    "normalize_lines",
]
