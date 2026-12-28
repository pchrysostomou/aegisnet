"""The last word of every sensor, and of the rules (revision 0010; ADR-050)."""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime
from uuid import UUID

from sqlalchemy import and_, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import aliased

from aegisnet.adapters.db.models import DetectionRule, DetectorRun, SensorReportRow, ServiceToken
from aegisnet.domain.detectors.model import RULE_DISABLED
from aegisnet.domain.enums import DetectorRunStatus
from aegisnet.domain.ports import RulesRecord, SensorRecord, SensorReport, UnfinishedRun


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

    async def sensors(self) -> tuple[SensorRecord, ...]:
        statement = (
            select(SensorReportRow, ServiceToken)
            .join(ServiceToken, ServiceToken.id == SensorReportRow.token_id)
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
            )
            for row, token in rows
        )

    async def rules(self, *, since: datetime) -> RulesRecord:
        """When a rule last did its work, and the newest hours since then that one of them was
        not able to examine and that no later run has examined after all."""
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
        async with self._sessions() as session:
            ran_at = (await session.execute(ran)).scalar_one_or_none()
            found = (await session.execute(unfinished)).one_or_none()
        if found is None:
            return RulesRecord(ran_at, None)
        run, rule_id = found
        return RulesRecord(
            ran_at,
            UnfinishedRun(
                rule_id=rule_id,
                window_start=run.window_start,
                window_end=run.window_end,
                too_many=run.status == DetectorRunStatus.skipped,
            ),
        )
