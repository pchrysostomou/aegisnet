"""How the sensors are doing (ADR-050): what each says about itself, and who hears it.

A report belongs to the token that sends it, so nobody else can write one, an administrator
included. Whoever may read the queue may read this, because it says how much the queue is worth.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, status

from aegisnet.api.deps import AppServices, rate_limit, require, services
from aegisnet.api.schemas import SensorHealthOut, SensorReportIn
from aegisnet.domain.auth import Permission, Principal

router = APIRouter(prefix="/api/v1/sensors", tags=["sensors"])


@router.get(
    "",
    response_model=SensorHealthOut,
    summary="Every sensor that reports about itself, when it was last heard, and what is wrong",
    dependencies=[Depends(require(Permission.incidents_read)), Depends(rate_limit("read"))],
)
async def sensor_health(svc: Annotated[AppServices, Depends(services)]) -> SensorHealthOut:
    return SensorHealthOut.from_health(await svc.sensors.health())


@router.post(
    "/report",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="A sensor says how much it has heard and lost since its last report",
    dependencies=[Depends(rate_limit("default"))],
)
async def report(
    body: SensorReportIn,
    svc: Annotated[AppServices, Depends(services)],
    principal: Annotated[Principal, Depends(require(Permission.sensors_report))],
) -> None:
    await svc.sensors.report(principal.id, body.to_report())
