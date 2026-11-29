"""Bounded reader for Zeek JSON and standard tab-separated conn.log and dns.log."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv6Address
from typing import Annotated, Any

from pydantic import BaseModel, Field

from aegisnet.domain.enums import EventType, RejectReason, SourceType
from aegisnet.domain.eve.hashing import event_hash
from aegisnet.domain.eve.limits import ParseLimits, encoded_size
from aegisnet.domain.eve.normalizer import TimestampWindow, parse_object
from aegisnet.domain.eve.sanitize import clean_record
from aegisnet.domain.models import NormalizedEvent, Reject

Port = Annotated[int, Field(ge=0, le=65535)]
Counter = Annotated[int, Field(ge=0, le=2**63 - 1)]


def _tsv_scalar(value: str, empty_field: str) -> str:
    """Zeek hex-escapes bytes that would conflict with its ASCII log framing."""
    if value == empty_field:
        return ""
    encoded = re.sub(
        rb"\\x([0-9A-Fa-f]{2})", lambda m: bytes.fromhex(m[1].decode()), value.encode()
    )
    return encoded.decode("utf-8", errors="replace")


class _Observation(BaseModel):
    ts: float = Field(allow_inf_nan=False)
    uid: str = Field(min_length=1, max_length=128)
    origin: IPv4Address | IPv6Address = Field(alias="id.orig_h")
    responder: IPv4Address | IPv6Address = Field(alias="id.resp_h")
    origin_port: Port = Field(alias="id.orig_p")
    responder_port: Port = Field(alias="id.resp_p")
    proto: str = Field(min_length=1, max_length=32)


class _Connection(_Observation):
    conn_state: str = Field(min_length=1, max_length=16)
    service: str | None = Field(default=None, max_length=64)
    orig_bytes: Counter | None = None
    resp_bytes: Counter | None = None
    orig_ip_bytes: Counter | None = None
    resp_ip_bytes: Counter | None = None
    orig_pkts: Counter | None = None
    resp_pkts: Counter | None = None


class _DNS(_Observation):
    trans_id: Port
    query: str | None = Field(default=None, max_length=512)
    qtype_name: str | None = Field(default=None, max_length=16)
    rcode_name: str | None = Field(default=None, max_length=32)


class ZeekReader:
    """One reader per batch. TSV header state never crosses uploads."""

    def __init__(self, source: SourceType, label: str, limits: ParseLimits) -> None:
        self.source = source
        self.label = label
        self.limits = limits
        self.fields: list[str] = []
        self.valid_header = True
        self.empty_field = "(empty)"
        self.unset_field = "-"

    def _header(self, raw: str) -> Reject | None:
        key, _, value = raw.partition("\t")
        if raw.startswith("#separator "):
            self.fields = []
            self.valid_header = raw == r"#separator \x09"
            self.empty_field, self.unset_field = "(empty)", "-"
        elif key == "#empty_field":
            self.empty_field = value
        elif key == "#unset_field":
            self.unset_field = value
        elif key == "#path" and value != self.source.value.removeprefix("zeek_"):
            self.valid_header = False
        elif key == "#fields":
            fields = value.split("\t")
            if len(fields) > self.limits.max_keys_per_object or len(fields) != len(set(fields)):
                self.valid_header = False
            self.fields = fields if self.valid_header else []
        elif key == "#close":
            self.fields = []
        if not self.valid_header:
            return Reject(RejectReason.schema_invalid, "invalid Zeek TSV header", None)
        return None

    def read(
        self, raw: str, now: datetime, window: TimestampWindow
    ) -> NormalizedEvent | Reject | None:
        raw = raw.rstrip("\r\n")
        if encoded_size(raw) > self.limits.max_line_bytes:
            return Reject(RejectReason.too_large, "Zeek line exceeds the byte limit", None)
        if raw.startswith("#"):
            return self._header(raw)
        if raw.lstrip().startswith("{"):
            parsed = parse_object(raw, self.limits)
            if isinstance(parsed, Reject):
                return Reject(parsed.reason, parsed.detail, None)
        else:
            values = raw.split("\t")
            if not self.valid_header or not self.fields or len(values) != len(self.fields):
                return Reject(
                    RejectReason.schema_invalid, "Zeek TSV fields do not match header", None
                )
            parsed = {
                k: _tsv_scalar(v, self.empty_field)
                for k, v in zip(self.fields, values, strict=True)
                if v != self.unset_field
            }
        try:
            data = clean_record(parsed, max_chars=self.limits.max_string_chars)
            record = (_Connection if self.source is SourceType.zeek_conn else _DNS).model_validate(
                data
            )
            moment = datetime.fromtimestamp(record.ts, UTC)
        except (ValueError, OverflowError, OSError):
            return Reject(RejectReason.schema_invalid, "invalid Zeek observation", None)
        if not now - window.max_past <= moment <= now + window.max_future:
            return Reject(
                RejectReason.timestamp_out_of_range, "Zeek timestamp outside ingest window", None
            )
        return self._event(record, moment)

    def _event(self, row: _Observation, moment: datetime) -> NormalizedEvent:
        conn = row if isinstance(row, _Connection) else None
        dns = row if isinstance(row, _DNS) else None
        payload: dict[str, Any] = row.model_dump(mode="json", by_alias=True, exclude_none=True)
        return NormalizedEvent(
            event_hash=event_hash(
                {"format": self.source.value, "sensor": self.label, "record": payload}
            ),
            event_time=moment,
            event_type=EventType.flow if conn else EventType.dns,
            src_ip=row.origin,
            dest_ip=row.responder,
            src_port=row.origin_port,
            dest_port=row.responder_port,
            proto=row.proto.upper(),
            app_proto=conn.service if conn else "dns",
            bytes_toserver=conn.orig_ip_bytes if conn else None,
            bytes_toclient=conn.resp_ip_bytes if conn else None,
            pkts_toserver=conn.orig_pkts if conn else None,
            pkts_toclient=conn.resp_pkts if conn else None,
            dns_query=dns.query if dns else None,
            dns_rrtype=dns.qtype_name if dns else None,
            dns_rcode=dns.rcode_name if dns else None,
            flow_id=None,
            http_host=None,
            http_url_path=None,
            sig_signature=None,
            sig_category=None,
            sig_signature_id=None,
            sig_severity=None,
            payload=payload,
            sensor_uid=row.uid,
        )
