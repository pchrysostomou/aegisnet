"""Working a case: reading it, moving it through the workflow, writing on it (ADR-024).

The workflow itself is data and lives in ``domain/incidents.py``. What is here is the part
that needs state and an actor: checking a proposed move against the table, refusing it in a
way the caller and a later auditor can both act on, and making sure the case's own story and
the audit trail say the same thing about who did what.

Two properties are the point:

* **A refused transition is a refusal, not an error.** ``check_transition`` decides, the
  service raises, the API answers ``409``, and the route audits the attempt as denied. An
  analyst who tries something the workflow forbids leaves a record of having tried.
* **A status change is one write.** The status moves, the closure fields move with it and the
  timeline line is written in the same transaction, guarded by the status the caller believed
  the case was in. Two analysts deciding at once is ordinary; both succeeding is not. A closure
  is guarded by what they have seen as well: nobody judges an alert that joined the case while
  they were reading.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final
from uuid import UUID

from aegisnet.domain.enums import IncidentStatus, TimelineEntryType
from aegisnet.domain.incidents import (
    IllegalTransitionError,
    check_transition,
    clean_closure_reason,
    clean_note_body,
    is_closed,
)
from aegisnet.domain.pagination import DEFAULT_LIMIT, check_limit
from aegisnet.domain.ports import (
    IncidentDetail,
    IncidentFilter,
    IncidentRecord,
    IncidentStore,
    NewTimelineEntry,
    NoteRecord,
    Page,
    Service,
    TimelineEntryRecord,
)
from aegisnet.logging import get_logger

logger = get_logger(__name__)

CASE_HAS_GROWN: Final = "case_has_grown"
CASE_HAS_MOVED: Final = "status_changed_concurrently"
READ_AGAIN: Final = frozenset({CASE_HAS_GROWN, CASE_HAS_MOVED})
"""The refusals that are over when the case has been read again."""


class IncidentNotFoundError(LookupError):
    """No such case, or none this caller may be told about."""


class StatusRefusedError(IllegalTransitionError):
    """A status change the server would not make, with the facts a denial record needs.

    A subclass of the domain error on purpose: the API already maps ``IllegalTransitionError``
    to ``409``, so a refusal cannot accidentally become a ``500`` by arriving through a class
    nobody registered.
    """

    def __init__(
        self, *, current: IncidentStatus, target: IncidentStatus, reason: str, message: str
    ) -> None:
        self.current = current
        self.target = target
        self.reason = reason
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class StatusChange:
    """What a completed transition was, so the route can audit it without reading again."""

    incident: IncidentRecord
    previous: IncidentStatus
    closure_reason: str | None
    remembered: tuple[Service, ...] = ()
    """Regular connections that nobody is told of from now on."""
    taken_back: tuple[Service, ...] = ()
    """Regular connections that are reported again from now on."""


def utc_now() -> datetime:
    return datetime.now(tz=UTC)


class IncidentService:
    def __init__(
        self, incidents: IncidentStore, *, clock: Callable[[], datetime] = utc_now
    ) -> None:
        self._incidents = incidents
        self._clock = clock

    async def list(self, query: IncidentFilter) -> Page[IncidentRecord]:
        check_limit(query.limit)
        return await self._incidents.list(query)

    async def get(self, incident_id: UUID) -> IncidentDetail:
        detail = await self._incidents.get(incident_id)
        if detail is None:
            raise IncidentNotFoundError(str(incident_id))
        return detail

    async def timeline(
        self, incident_id: UUID, *, limit: int = DEFAULT_LIMIT, cursor: str | None = None
    ) -> Page[TimelineEntryRecord]:
        await self._detail(incident_id)
        return await self._incidents.list_timeline(
            incident_id, limit=check_limit(limit), cursor=cursor
        )

    async def notes(
        self, incident_id: UUID, *, limit: int = DEFAULT_LIMIT, cursor: str | None = None
    ) -> Page[NoteRecord]:
        await self._detail(incident_id)
        return await self._incidents.list_notes(
            incident_id, limit=check_limit(limit), cursor=cursor
        )

    async def change_status(
        self,
        incident_id: UUID,
        target: IncidentStatus,
        *,
        closure_reason: str | None = None,
        remember_services: bool = False,
        seen: IncidentStatus | None = None,
        revision: int | None = None,
        actor_user_id: UUID | None = None,
    ) -> StatusChange:
        """Move a case, or refuse and say why.

        The refusal is a ``StatusRefusedError`` in all four cases: a move the table does not
        allow, a closure of a case that holds more than the ``revision`` that was looked at,
        services to remember in a case that is about none, and a move whose starting point
        somebody else changed first, be it since the case was looked at (``seen``) or in this
        very moment. They are told apart by ``reason``, because "you cannot do that" and "you are
        looking at a stale case" need different things from the analyst.
        """
        detail = await self._detail(incident_id)
        current = detail.incident
        if seen is not None and seen is not current.status:
            raise StatusRefusedError(
                current=current.status,
                target=target,
                reason=CASE_HAS_MOVED,
                message="this case has been moved since you opened it: look at it again before "
                "you move it",
            )
        try:
            check_transition(current.status, target)
        except IllegalTransitionError as error:
            raise StatusRefusedError(
                current=current.status,
                target=target,
                reason="illegal_transition",
                message=str(error),
            ) from error

        if is_closed(target) and revision is not None and revision != detail.revision:
            raise StatusRefusedError(
                current=current.status,
                target=target,
                reason=CASE_HAS_GROWN,
                message="this case has grown since you opened it: look at it again before you "
                "close it",
            )

        if remember_services and not detail.services:
            raise StatusRefusedError(
                current=current.status,
                target=target,
                reason="nothing_to_remember",
                message="this case is not about a regular connection, so there is none to know",
            )

        reason = clean_closure_reason(closure_reason)
        now = self._clock()
        moved = await self._incidents.set_status(
            incident_id,
            expected=current.status,
            target=target,
            closure_reason=reason,
            entry=NewTimelineEntry(
                occurred_at=now,
                entry_type=TimelineEntryType.status_change,
                summary=f"Status changed from {current.status.value} to {target.value}",
                # The reason lives here as well as on the case, because the case keeps only its
                # current one: reopening clears the column, and the story should still say why
                # somebody closed it at the time.
                detail={
                    "from": current.status.value,
                    "to": target.value,
                    **({"closure_reason": reason} if reason else {}),
                },
                actor_user_id=actor_user_id,
            ),
            now=now,
            remember_services=remember_services,
            revision=revision,
        )
        if moved is None:
            raise StatusRefusedError(
                current=current.status,
                target=target,
                reason=CASE_HAS_MOVED,
                message="the case changed at the same moment: look at it again before you move it",
            )
        logger.info(
            "incident_status_changed",
            extra={
                "case_number": moved.incident.case_number,
                "from": current.status.value,
                "to": target.value,
                "services_remembered": len(moved.remembered),
                "services_taken_back": len(moved.taken_back),
            },
        )
        return StatusChange(
            incident=moved.incident,
            previous=current.status,
            closure_reason=reason,
            remembered=moved.remembered,
            taken_back=moved.taken_back,
        )

    async def add_note(
        self, incident_id: UUID, body: str, *, actor_user_id: UUID | None = None
    ) -> NoteRecord:
        cleaned = clean_note_body(body)
        now = self._clock()
        note = await self._incidents.add_note(
            incident_id,
            body=cleaned,
            author_id=actor_user_id,
            entry=NewTimelineEntry(
                occurred_at=now,
                entry_type=TimelineEntryType.note_added,
                # What the note said stays in the note. One copy of an analyst's prose is
                # enough, and it should be the copy nothing else rewrites.
                summary="Note added",
                detail={"length": len(cleaned)},
                actor_user_id=actor_user_id,
            ),
            now=now,
        )
        if note is None:
            raise IncidentNotFoundError(str(incident_id))
        return note

    async def _detail(self, incident_id: UUID) -> IncidentDetail:
        detail = await self._incidents.get(incident_id, timeline_limit=1)
        if detail is None:
            raise IncidentNotFoundError(str(incident_id))
        return detail


__all__ = [
    "READ_AGAIN",
    "IncidentNotFoundError",
    "IncidentService",
    "StatusChange",
    "StatusRefusedError",
]
