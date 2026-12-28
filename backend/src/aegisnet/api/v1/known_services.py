"""The regular connections that somebody knows, and how to hear of one again (ADR-048).

Whoever may read a case may read this list, because it is a list of what they are not told. What
puts a service on it is the closure of a case (`POST /incidents/{id}/status`).
"""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request

from aegisnet.api.deps import (
    AppServices,
    client_ip,
    correlation_id,
    rate_limit,
    require,
    services,
)
from aegisnet.api.schemas import KnownServiceOut, KnownServicePage
from aegisnet.domain.auth import Permission, Principal, PrincipalKind
from aegisnet.domain.pagination import DEFAULT_LIMIT, MAX_LIMIT

router = APIRouter(prefix="/api/v1/known-services", tags=["known services"])


@router.get(
    "",
    response_model=KnownServicePage,
    summary="Regular connections that open no case, newest first, keyset-paginated",
    dependencies=[Depends(require(Permission.incidents_read)), Depends(rate_limit("read"))],
)
async def list_known_services(
    svc: Annotated[AppServices, Depends(services)],
    limit: Annotated[int, Query(ge=1, le=MAX_LIMIT)] = DEFAULT_LIMIT,
    cursor: str | None = None,
) -> KnownServicePage:
    return KnownServicePage.from_page(await svc.known_services.list(limit=limit, cursor=cursor))


@router.delete(
    "/{service_id}",
    response_model=KnownServiceOut,
    summary="Report this connection again; the row stays, stamped",
    dependencies=[Depends(rate_limit("default"))],
)
async def report_again(
    service_id: UUID,
    request: Request,
    svc: Annotated[AppServices, Depends(services)],
    principal: Annotated[Principal, Depends(require(Permission.incidents_write))],
) -> KnownServiceOut:
    actor = principal.id if principal.kind is PrincipalKind.user else None
    record = await svc.known_services.report_again(service_id, actor_user_id=actor)
    await svc.audit.record(
        "known_service.removed",
        target_type="known_service",
        target_id=str(service_id),
        detail={"service": str(record.service), "case_number": record.case_number},
        principal=principal,
        actor_ip=client_ip(request),
        correlation_id=correlation_id(),
    )
    return KnownServiceOut.from_record(record)
