"""The regular connections that nobody is told of, and how to be told again (ADR-048)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from uuid import UUID

from aegisnet.domain.pagination import DEFAULT_LIMIT, check_limit, decode_time_id
from aegisnet.domain.ports import KnownServiceRecord, KnownServiceStore, Page
from aegisnet.logging import get_logger

logger = get_logger(__name__)


class KnownServiceNotFoundError(LookupError):
    """There is no such service, or it is reported already."""


class KnownServices:
    def __init__(
        self,
        store: KnownServiceStore,
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(tz=UTC),
    ) -> None:
        self._store = store
        self._clock = clock

    async def list(
        self, *, limit: int = DEFAULT_LIMIT, cursor: str | None = None
    ) -> Page[KnownServiceRecord]:
        if cursor is not None:
            decode_time_id(cursor)
        return await self._store.list(limit=check_limit(limit), cursor=cursor)

    async def report_again(
        self, service_id: UUID, *, actor_user_id: UUID | None = None
    ) -> KnownServiceRecord:
        record = await self._store.forget(service_id, by=actor_user_id, now=self._clock())
        if record is None:
            raise KnownServiceNotFoundError(str(service_id))
        logger.info("known_service_removed", extra={"known_service_id": str(service_id)})
        return record
