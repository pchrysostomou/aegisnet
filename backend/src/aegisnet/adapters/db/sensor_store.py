"""The last word of every sensor, and of the rules (revision 0010; ADR-050)."""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime
from typing import Final
from uuid import UUID

from sqlalchemy import and_, func, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import aliased

from aegisnet.adapters.db.models import (
    Alert,
    DetectionRule,
    DetectorRun,
    IngestBatch,
    SensorReportRow,
    ServiceToken,
)
from aegisnet.domain.detectors.model import RULE_DISABLED
from aegisnet.domain.enums import AlertStatus, DetectorRunStatus, Unfinished
from aegisnet.domain.ports import RulesRecord, SensorRecord, SensorReport, UnfinishedRun

WHY: Final = {
    DetectorRunStatus.error: Unfinished.failed,
    DetectorRunStatus.skipped: Unfinished.too_many_records,
    DetectorRunStatus.success: Unfinished.too_many_alerts,
}
"""What the row of an unfinished run says by its status. One that did its work and still has
something to say left alerts out (ADR-051)."""


class SqlSensorStore:
    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = session_factory

    async def write(self, token_id: UUID, report: SensorReport, now: datetime) -> None:
        values = {**asdict(report), "received_at": now}
        async with self._sessions() as session, session.begin():
            await session.execute(
                pg_insert(SensorReportRow)
                .values(token_id=token_id, **values)
                .on_conflict_do_update(index_elements=["token_id"], set_=values)
            )

    async def sensors(self, *, since: datetime) -> tuple[SensorRecord, ...]:
        sent = (
            select(
                IngestBatch.actor_token_id,
                func.sum(IngestBatch.events_received).label("received"),
                func.sum(IngestBatch.events_rejected).label("rejected"),
            )
            .where(IngestBatch.started_at >= since)
            .group_by(IngestBatch.actor_token_id)
            .subquery()
        )
        refused = and_(sent.c.received > 0, sent.c.received == sent.c.rejected)
        statement = (
            select(SensorReportRow, ServiceToken, func.coalesce(refused, False))
            .join(ServiceToken, ServiceToken.id == SensorReportRow.token_id)
            .outerjoin(sent, sent.c.actor_token_id == ServiceToken.id)
            .where(ServiceToken.revoked_at.is_(None))
            .order_by(ServiceToken.name)
        )
        async with self._sessions() as session:
            rows = (await session.execute(statement)).all()
        return tuple(
            SensorRecord(
                id=token.id,
                name=token.name,
                expires_at=token.expires_at,
                heard_at=max(row.received_at, token.last_used_at or row.received_at),
                reported_at=row.received_at,
                report=SensorReport(
                    seconds=row.seconds,
                    packets=row.packets,
                    lost=row.lost,
                    signatures=row.signatures,
                    signatures_failed=row.signatures_failed,
                ),
                refused=none_taken,
            )
            for row, token, none_taken in rows
        )

    async def rules(self, *, since: datetime, raised: tuple[datetime, datetime]) -> RulesRecord:
        """When a rule last did its work, the newest hours since then that one of them did not
        finish and that no later run has finished after all, and the alerts without a case."""
        later = aliased(DetectorRun)
        made_good = (
            select(later.id)
            .where(
                later.rule_id == DetectorRun.rule_id,
                later.status == DetectorRunStatus.success,
                later.created_at > DetectorRun.created_at,
                later.window_start <= DetectorRun.window_start,
                later.window_end >= DetectorRun.window_end,
            )
            .exists()
        )
        unfinished = (
            select(DetectorRun, DetectionRule.rule_id)
            .join(DetectionRule, DetectionRule.id == DetectorRun.rule_id)
            .where(
                DetectorRun.created_at > since,
                or_(
                    DetectorRun.status == DetectorRunStatus.error,
                    and_(
                        DetectorRun.status == DetectorRunStatus.skipped,
                        DetectorRun.error_detail != RULE_DISABLED,
                    ),
                    and_(
                        DetectorRun.status == DetectorRunStatus.success,
                        DetectorRun.error_detail.is_not(None),
                    ),
                ),
                ~made_good,
            )
            .order_by(DetectorRun.created_at.desc(), DetectionRule.rule_id)
            .limit(1)
        )
        ran = (
            select(DetectorRun.created_at)
            .where(DetectorRun.status == DetectorRunStatus.success)
            .order_by(DetectorRun.created_at.desc())
            .limit(1)
        )
        begin, end = raised
        waiting = (
            select(func.count())
            .select_from(Alert)
            .where(
                Alert.status == AlertStatus.open,
                Alert.created_at >= begin,
                Alert.created_at < end,
            )
        )
        async with self._sessions() as session:
            ran_at = (await session.execute(ran)).scalar_one_or_none()
            found = (await session.execute(unfinished)).one_or_none()
            without_case: int = (await session.execute(waiting)).scalar_one()
        if found is None:
            return RulesRecord(ran_at, None, without_case)
        run, rule_id = found
        return RulesRecord(
            ran_at,
            UnfinishedRun(
                rule_id=rule_id,
                window_start=run.window_start,
                window_end=run.window_end,
                why=WHY[run.status],
            ),
            without_case,
        )
