"""What the sensors say about themselves, for whoever reads the queue (ADR-050)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Final
from uuid import UUID

from aegisnet.domain.ports import SensorHealth, SensorReport, SensorStore
from aegisnet.domain.sensors import SILENT_AFTER, have_stopped, problems_of

UNFINISHED_FOR: Final = timedelta(days=1)
"""How long an hour that the rules could not examine is worth telling somebody."""
WITHOUT_CASE_FOR: Final = timedelta(days=7)
"""The same of an alert that nobody opens a case for. That happens right after a sweep, and an
hour later it has not happened."""


class SensorService:
    def __init__(
        self,
        store: SensorStore,
        *,
        cadence: timedelta,
        clock: Callable[[], datetime] = lambda: datetime.now(tz=UTC),
    ) -> None:
        self._store = store
        self._cadence = cadence
        self._clock = clock

    async def report(self, token_id: UUID, report: SensorReport) -> None:
        await self._store.write(token_id, report, self._clock())

    async def health(self) -> SensorHealth:
        now = self._clock()
        an_hour_ago = now - SILENT_AFTER
        sensors = await self._store.sensors(since=an_hour_ago)
        rules = await self._store.rules(
            since=now - UNFINISHED_FOR, raised=(now - WITHOUT_CASE_FOR, an_hour_ago)
        )
        return SensorHealth(
            sensors=tuple((sensor, problems_of(sensor, now)) for sensor in sensors),
            rules=rules,
            # Without a sensor nobody waits for the rules: they are run by hand.
            rules_stopped=bool(sensors) and have_stopped(rules, now, self._cadence),
        )
