"""SQLAlchemy implementation of :class:`aegisnet.domain.ports.EventReadStore`.

Keyset pagination on ``(event_time DESC, id DESC)`` backed by ``ix_events_event_time``;
the payload column is selected only when asked for, so a viewer-level query never even
reads it. The asset filter uses the asset's own networks with the inet containment
operator, which the GiST index on ``asset_networks.cidr`` serves.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import replace
from datetime import datetime
from ipaddress import IPv4Network, IPv6Network, ip_address
from typing import Any
from uuid import UUID

from sqlalchemy import Select, case, cast, exists, func, or_, select, tuple_
from sqlalchemy.dialects.postgresql import CIDR, INET
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from aegisnet.adapters.db.models import AssetNetwork, Event, IngestBatch
from aegisnet.domain.assets import IPAddress, IPNetwork
from aegisnet.domain.detectors.addresses import INTERNAL_NETWORKS
from aegisnet.domain.detectors.flows import parse_http_status, parse_tcp_flags
from aegisnet.domain.detectors.matches import parse_outer
from aegisnet.domain.enums import EventType, SourceType
from aegisnet.domain.pagination import decode_time_id, encode_time_id
from aegisnet.domain.ports import EventQuery, EventReadStore, EventRow, EventStats, Page

COLUMNS = (
    Event.id,
    Event.batch_id,
    IngestBatch.source_type,
    IngestBatch.source_label,
    Event.event_time,
    Event.ingested_at,
    Event.event_type,
    Event.flow_id,
    Event.src_ip,
    Event.dest_ip,
    Event.src_port,
    Event.dest_port,
    Event.proto,
    Event.app_proto,
    Event.bytes_toserver,
    Event.bytes_toclient,
    Event.pkts_toserver,
    Event.pkts_toclient,
    Event.dns_query,
    Event.dns_rrtype,
    Event.dns_rcode,
    Event.http_host,
    Event.http_url_path,
    Event.sig_signature,
    Event.sig_category,
    Event.sig_signature_id,
    Event.sig_severity,
)

FROM_THE_RECORD = tuple(
    case((Event.event_type == kind, func.jsonb_extract_path_text(Event.payload, *path))).label(name)
    for name, kind, path in (
        ("tcp_flags_ts", EventType.flow, ("tcp", "tcp_flags_ts")),
        ("tcp_flags_tc", EventType.flow, ("tcp", "tcp_flags_tc")),
        ("direction", EventType.alert, ("direction",)),
        ("said_severity", EventType.alert, ("alert", "metadata", "signature_severity", "0")),
        ("said_confidence", EventType.alert, ("alert", "metadata", "confidence", "0")),
        ("http_status", EventType.alert, ("http", "status")),
        ("outer_sender", EventType.alert, ("tunnel", "src_ip")),
        ("outer_receiver", EventType.alert, ("tunnel", "dest_ip")),
    )
)
"""Whether anybody answered a connection, which side's packet raised an alert, who had wrapped it
in another one, what the publisher of a signature says of it and how a web server answered are not
columns. They are read out of the stored record, so events imported before a rule asked for them
answer too (ADR-043)."""


def _address(value: object) -> IPAddress | None:
    if value is None:
        return None
    text = str(value)
    return ip_address(text.split("/")[0]) if "/" in text else ip_address(text)


def _row(row: Any, payload: dict[str, Any] | None, *, recorded: bool = False) -> EventRow:
    """``recorded`` when the row was selected with ``FROM_THE_RECORD``."""
    return EventRow(
        id=row.id,
        batch_id=row.batch_id,
        source_label=row.source_label,
        source_type=row.source_type,
        event_time=row.event_time,
        ingested_at=row.ingested_at,
        event_type=EventType(row.event_type),
        flow_id=row.flow_id,
        src_ip=_address(row.src_ip),
        dest_ip=_address(row.dest_ip),
        src_port=row.src_port,
        dest_port=row.dest_port,
        proto=row.proto,
        app_proto=row.app_proto,
        bytes_toserver=row.bytes_toserver,
        bytes_toclient=row.bytes_toclient,
        pkts_toserver=row.pkts_toserver,
        pkts_toclient=row.pkts_toclient,
        dns_query=row.dns_query,
        dns_rrtype=row.dns_rrtype,
        dns_rcode=row.dns_rcode,
        http_host=row.http_host,
        http_url_path=row.http_url_path,
        sig_signature=row.sig_signature,
        sig_category=row.sig_category,
        sig_signature_id=row.sig_signature_id,
        sig_severity=row.sig_severity,
        payload=payload,
        tcp_flags_toserver=parse_tcp_flags(row.tcp_flags_ts) if recorded else None,
        tcp_flags_toclient=parse_tcp_flags(row.tcp_flags_tc) if recorded else None,
        direction=row.direction if recorded else None,
        publisher_severity=row.said_severity if recorded else None,
        publisher_confidence=row.said_confidence if recorded else None,
        http_status=parse_http_status(row.http_status) if recorded else None,
        wrapped_in=parse_outer(row.outer_sender, row.outer_receiver) if recorded else None,
    )


def _ip_clause(column: Any, value: IPAddress | IPNetwork) -> Any:
    if isinstance(value, IPv4Network | IPv6Network):
        return column.op("<<=")(cast(str(value), CIDR))
    return column == cast(str(value), INET)


def _apply_filters(statement: Select[Any], query: EventQuery) -> Select[Any]:
    statement = statement.where(
        Event.event_time >= query.time_from, Event.event_time <= query.time_to
    )
    if query.event_types:
        statement = statement.where(Event.event_type.in_(query.event_types))
    if query.src_ip is not None:
        statement = statement.where(_ip_clause(Event.src_ip, query.src_ip))
    if query.dest_ip is not None:
        statement = statement.where(_ip_clause(Event.dest_ip, query.dest_ip))
    if query.dest_ports:
        statement = statement.where(Event.dest_port.in_(query.dest_ports))
    if query.flow_id is not None:
        statement = statement.where(Event.flow_id == query.flow_id)
    if query.batch_id is not None:
        statement = statement.where(Event.batch_id == query.batch_id)
    if query.asset_id is not None:
        member = exists(
            select(AssetNetwork.id).where(
                AssetNetwork.asset_id == query.asset_id,
                or_(
                    Event.src_ip.op("<<=")(AssetNetwork.cidr),
                    Event.dest_ip.op("<<=")(AssetNetwork.cidr),
                ),
            )
        )
        statement = statement.where(member)
    return statement


class SqlEventReadStore(EventReadStore):
    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = session_factory

    async def query(self, query: EventQuery) -> Page[EventRow]:
        columns: Sequence[Any] = (*COLUMNS, Event.payload) if query.include_payload else COLUMNS
        statement = _apply_filters(select(*columns).select_from(Event).join(IngestBatch), query)
        if query.cursor is not None:
            moment, last_id = decode_time_id(query.cursor)
            statement = statement.where(tuple_(Event.event_time, Event.id) < (moment, last_id))
        statement = statement.order_by(Event.event_time.desc(), Event.id.desc()).limit(
            query.limit + 1
        )
        async with self._sessions() as session:
            rows = (await session.execute(statement)).all()
        has_more = len(rows) > query.limit
        rows = rows[: query.limit]
        items = tuple(_row(row, row.payload if query.include_payload else None) for row in rows)
        next_cursor = (
            encode_time_id(rows[-1].event_time, rows[-1].id) if has_more and rows else None
        )
        return Page(items=items, next_cursor=next_cursor)

    async def load(
        self, start: datetime, end: datetime, *, max_events: int
    ) -> tuple[tuple[EventRow, ...], bool]:
        """The window loader for the detection sweep (``EventWindowStore``): oldest first,
        nothing of the payload but the six fields named above, and one row past the cap to
        learn whether the cap was hit."""
        statement = (
            select(*COLUMNS, *FROM_THE_RECORD)
            .select_from(Event)
            .join(IngestBatch)
            .where(IngestBatch.source_type == SourceType.suricata_eve)
            .where(Event.event_time >= start, Event.event_time < end)
            .order_by(Event.event_time.asc(), Event.id.asc())
            .limit(max_events + 1)
        )
        async with self._sessions() as session:
            rows = (await session.execute(statement)).all()
        truncated = len(rows) > max_events
        return tuple(_row(row, None, recorded=True) for row in rows[:max_events]), truncated

    async def hourly_outbound_bytes(
        self,
        networks: Sequence[IPNetwork],
        start: datetime,
        end: datetime,
        *,
        home: Sequence[IPNetwork] = (),
    ) -> tuple[tuple[datetime, int], ...]:
        """The history D-005's baselines are built from (``OutboundHistoryStore``)."""
        if not networks:
            return ()
        hour = func.date_trunc("hour", Event.event_time).label("hour")
        ours = (*INTERNAL_NETWORKS, *home)
        internal = or_(*[Event.dest_ip.op("<<=")(cast(str(n), CIDR)) for n in ours])
        inside = or_(*[Event.src_ip.op("<<=")(cast(str(n), CIDR)) for n in networks])
        statement = (
            select(hour, func.coalesce(func.sum(Event.bytes_toserver), 0))
            .join(IngestBatch)
            .where(IngestBatch.source_type == SourceType.suricata_eve)
            .where(
                Event.event_type == EventType.flow,
                Event.event_time >= start,
                Event.event_time < end,
                Event.bytes_toserver.is_not(None),
                Event.dest_ip.is_not(None),
                inside,
                ~internal,
            )
            .group_by(hour)
            .order_by(hour)
        )
        async with self._sessions() as session:
            rows = (await session.execute(statement)).all()
        return tuple((moment, int(total)) for moment, total in rows)

    async def get(self, event_id: UUID, *, include_payload: bool) -> EventRow | None:
        columns: Sequence[Any] = (*COLUMNS, Event.payload) if include_payload else COLUMNS
        async with self._sessions() as session:
            row = (
                await session.execute(
                    select(*columns)
                    .select_from(Event)
                    .join(IngestBatch)
                    .where(Event.id == event_id)
                )
            ).one_or_none()
        if row is None:
            return None
        return _row(row, row.payload if include_payload else None)

    async def stats(self, query: EventQuery) -> EventStats:
        """One question, and it always names the types. With them PostgreSQL can answer from
        `ix_events_event_type_event_time` alone, except for the newest events, which it has not
        gone over yet: about 50,000 at most (revision 0012). Without the types it fetched every
        event of the window from the table, which for a month of a busy house takes longer than it
        may."""
        hour = func.date_trunc("hour", Event.event_time)
        statement = _apply_filters(
            select(Event.event_type, hour, func.count()).group_by(Event.event_type, hour),
            replace(query, event_types=query.event_types or tuple(EventType)),
        )
        types: Counter[EventType] = Counter()
        hours: Counter[datetime] = Counter()
        async with self._sessions() as session:
            for kind, moment, count in (await session.execute(statement)).all():
                types[EventType(kind)] += count
                hours[moment] += count
        return EventStats(
            total=types.total(),
            by_type=tuple((kind.value, types[kind]) for kind in EventType if kind in types),
            by_hour=tuple(sorted(hours.items())),
        )
