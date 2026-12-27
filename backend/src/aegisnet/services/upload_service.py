"""An accepted upload's way from the spool to a finished batch (ADR-045).

A ``202`` tells a sensor that it can forget what it has sent, so the file in the spool is then
the only copy. It is removed once its batch is finished and the sweeps of its hours are queued.
A worker that is stopped, a database that goes away and a queue that forgets its messages all
leave it where it is, and every few minutes :meth:`UploadService.overdue` finds it there.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import datetime
from uuid import UUID

from aegisnet.adapters.db.engine import connection_lost
from aegisnet.adapters.files.spool import Spool, SpoolBusyError, UnknownSpoolError
from aegisnet.domain.enums import IngestStatus
from aegisnet.domain.ports import BatchSummary, ImportedBatch
from aegisnet.logging import get_logger
from aegisnet.services.ingest_service import IngestService, utc_now
from aegisnet.services.schedule import UNCLAIMED_AFTER, UPLOAD_PATIENCE, is_overdue

logger = get_logger(__name__)

OPEN = (IngestStatus.received, IngestStatus.normalizing)


class UploadService:
    def __init__(
        self, spool: Spool, ingest: IngestService, *, clock: Callable[[], datetime] = utc_now
    ) -> None:
        self._spool = spool
        self._ingest = ingest
        self._clock = clock

    async def finish(
        self, batch_id: UUID, name: str, then: Callable[[ImportedBatch], Awaitable[object]]
    ) -> ImportedBatch | None:
        """Import an entry and do what follows from it. ``None`` if that was somebody else's
        work, because the queue may deliver a message twice and ``overdue`` adds its own."""
        try:
            with self._spool.claim(name):
                summary = await self._import(batch_id, name)
                await then(summary)
                self._spool.remove(name)
                return summary
        except SpoolBusyError:
            logger.info("upload_in_other_hands", extra={"batch_id": str(batch_id)})
        except UnknownSpoolError:
            batch = await self._ingest.get_batch(batch_id)
            if batch is not None and batch.status in OPEN:
                logger.error("upload_missing", extra={"batch_id": str(batch_id)})
                await self._ingest.abandon(batch_id)
        return None

    async def _import(self, batch_id: UUID, name: str) -> ImportedBatch:
        try:
            return await self._ingest.ingest(
                self._spool.lines(name), batch_id=batch_id, lines_are_kept=True
            )
        except Exception as error:
            if connection_lost(error):
                logger.warning("upload_kept", extra={"batch_id": str(batch_id)})
            else:  # the same lines would fail the same way again
                self._spool.remove(name)
            raise

    async def overdue(self) -> list[tuple[BatchSummary, str]]:
        """The uploads that the worker should be told of once more. A file that has no batch
        belongs to a request that is still running or that ended before it was accepted."""
        now = self._clock()
        found = []
        for name, since in self._spool.waiting():
            if now - since < UPLOAD_PATIENCE:
                continue
            batch = await self._ingest.get_batch(self._spool.batch_of(name))
            if batch is not None and is_overdue(batch.started_at, since, now):
                found.append((batch, name))
            elif batch is None and now - since > UNCLAIMED_AFTER:
                self._spool.remove(name)
        return found
