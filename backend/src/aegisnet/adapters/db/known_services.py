"""Services that somebody knows (revision 0009; ADR-048).

A case makes them known in the transaction that closes it, and takes them back in the one that
opens it again, so that the two never disagree. Those halves are functions, which the stores of the
cases and of the alerts call with a session of their own. The list for the dashboard is a store.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import (
    ColumnElement,
    Integer,
    Select,
    TableValuedAlias,
    Text,
    and_,
    cast,
    column,
    func,
    literal,
    select,
    true,
    tuple_,
    update,
)
from sqlalchemy.dialects.postgresql import ARRAY, CIDR, INET
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from aegisnet.adapters.db.models import Alert, Incident, KnownService
from aegisnet.domain.pagination import decode_time_id, encode_time_id
from aegisnet.domain.ports import KnownServiceRecord, Page, Service


def _service(device: object, network: object, port: int) -> Service:
    return Service(str(device), str(network), port)


def _rows(services: Sequence[Service]) -> TableValuedAlias:
    """These services as a table, out of three arrays. A statement takes 32,767 arguments, and a
    case can be about more services than a third of that."""
    return (
        func.unnest(
            cast(literal([each.device for each in services], ARRAY(Text)), ARRAY(INET)),
            cast(literal([each.network for each in services], ARRAY(Text)), ARRAY(CIDR)),
            literal([each.port for each in services], ARRAY(Integer)),
        )
        .table_valued(column("device", INET), column("network", CIDR), column("port", Integer))
        .render_derived(name="wanted")
    )


async def known_id(session: AsyncSession, service: Service | None) -> UUID | None:
    """The row that says that this service is known, if it is."""
    if service is None:
        return None
    this = and_(
        KnownService.device == cast(service.device, INET),
        KnownService.network == cast(service.network, CIDR),
        KnownService.port == service.port,
        KnownService.removed_at.is_(None),
    )
    return (await session.execute(select(KnownService.id).where(this))).scalar_one_or_none()


async def known_since(
    session: AsyncSession, services: Sequence[Service]
) -> dict[Service, datetime]:
    if not services:
        return {}
    wanted = _rows(services)
    rows = await session.execute(
        select(
            KnownService.device, KnownService.network, KnownService.port, KnownService.created_at
        )
        .join(
            wanted,
            and_(
                KnownService.device == wanted.c.device,
                KnownService.network == wanted.c.network,
                KnownService.port == wanted.c.port,
            ),
        )
        .where(KnownService.removed_at.is_(None))
    )
    return {_service(row.device, row.network, row.port): row.created_at for row in rows}


async def remember(
    session: AsyncSession,
    incident_id: UUID,
    services: Sequence[Service],
    *,
    by: UUID | None,
    now: datetime,
) -> tuple[Service, ...]:
    """Make these known because of this case. Returns the ones that were not known before."""
    if not services:
        return ()
    wanted = _rows(services)
    because = {"incident_id": incident_id, "created_by": by, "created_at": now}
    columns = KnownService.__table__.c
    added = await session.execute(
        pg_insert(KnownService)
        .from_select(
            ["device", "network", "port", *because],
            select(
                wanted.c.device,
                wanted.c.network,
                wanted.c.port,
                *(literal(value, columns[name].type) for name, value in because.items()),
            ),
        )
        .on_conflict_do_nothing(
            index_elements=["device", "network", "port"],
            index_where=KnownService.removed_at.is_(None),
        )
        .returning(KnownService.device, KnownService.network, KnownService.port)
    )
    return tuple(sorted(_service(*row) for row in added))


async def take_back(
    session: AsyncSession, which: ColumnElement[bool], *, by: UUID | None, now: datetime
) -> tuple[Service, ...]:
    """Have these reported again. Returns the ones that were known until now."""
    removed = await session.execute(
        update(KnownService)
        .where(which, KnownService.removed_at.is_(None))
        .values(removed_by=by, removed_at=now)
        .returning(KnownService.device, KnownService.network, KnownService.port)
        .execution_options(synchronize_session=False)
    )
    return tuple(sorted(_service(*row) for row in removed))


def _records() -> Select[Any]:
    """Every service with the case that made it known and the latest alert that was kept quiet."""
    latest = (
        select(Alert.id, Alert.last_seen)
        .where(Alert.known_service_id == KnownService.id)
        .order_by(Alert.last_seen.desc(), Alert.id.desc())
        .limit(1)
        .lateral("latest")
    )
    return (
        select(
            KnownService,
            Incident.case_number,
            Incident.closure_reason,
            latest.c.id.label("last_alert_id"),
            latest.c.last_seen,
        )
        .join(Incident, Incident.id == KnownService.incident_id)
        .outerjoin(latest, true())
    )


def _record(row: Any) -> KnownServiceRecord:
    known: KnownService = row.KnownService
    return KnownServiceRecord(
        id=known.id,
        service=_service(known.device, known.network, known.port),
        incident_id=known.incident_id,
        case_number=row.case_number,
        closure_reason=row.closure_reason,
        created_by=known.created_by,
        created_at=known.created_at,
        removed_by=known.removed_by,
        removed_at=known.removed_at,
        last_seen=row.last_seen,
        last_alert_id=row.last_alert_id,
    )


async def read_known(session: AsyncSession, service_id: UUID) -> KnownServiceRecord | None:
    row = (await session.execute(_records().where(KnownService.id == service_id))).one_or_none()
    return None if row is None else _record(row)


class SqlKnownServiceStore:
    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = session_factory

    async def list(self, *, limit: int, cursor: str | None) -> Page[KnownServiceRecord]:
        statement = _records().where(KnownService.removed_at.is_(None))
        if cursor is not None:
            moment, last_id = decode_time_id(cursor)
            statement = statement.where(
                tuple_(KnownService.created_at, KnownService.id) < (moment, last_id)
            )
        statement = statement.order_by(KnownService.created_at.desc(), KnownService.id.desc())
        async with self._sessions() as session:
            rows = (await session.execute(statement.limit(limit + 1))).all()
        items = tuple(_record(row) for row in rows[:limit])
        more = len(rows) > limit
        return Page(items, encode_time_id(items[-1].created_at, items[-1].id) if more else None)

    async def forget(
        self, service_id: UUID, *, by: UUID | None, now: datetime
    ) -> KnownServiceRecord | None:
        async with self._sessions() as session, session.begin():
            if not await take_back(session, KnownService.id == service_id, by=by, now=now):
                return None
            return await read_known(session, service_id)
