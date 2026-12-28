"""Global error handling.

Every failure leaves the API in the documented envelope shape:

    {"error": {"code": ..., "message": ..., "correlation_id": ..., "details": [...]}}

No traceback, SQL fragment, filesystem path, or internal identifier is ever included
(THREAT_MODEL T-2.7). The correlation ID lets an operator find the full server-side
record without exposing anything to the caller.
"""

from __future__ import annotations

import errno
from typing import Any, Final

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import TimeoutError as RedisTimeoutError
from sqlalchemy.exc import DBAPIError
from sqlalchemy.exc import TimeoutError as NoFreeConnectionError
from starlette.exceptions import HTTPException as StarletteHTTPException

from aegisnet.adapters.db.engine import (
    DISK_FULL,
    STATEMENT_TIMEOUT,
    DatabaseUnreachableError,
    not_migrated,
    sqlstate_of,
)
from aegisnet.adapters.files.registry import (
    ChecksumMismatchError,
    DatasetNotFoundError,
    InvalidRegistryError,
    UnsafeDatasetPathError,
)
from aegisnet.adapters.files.spool import SpoolTooLargeError
from aegisnet.api.deps import CORRELATION_HEADER, RateLimitedError, client_ip, correlation_id
from aegisnet.api.v1.briefs import BriefNotFoundError
from aegisnet.domain.assets import (
    AssetNotFoundError,
    BulkTooLargeError,
    HostnameConflictError,
    NetworkOverlapError,
)
from aegisnet.domain.auth import (
    AccountLockedError,
    ChallengeExpiredError,
    InvalidCredentialsError,
    MfaStateError,
    NotAuthenticatedError,
    PasswordPolicyError,
    PermissionDeniedError,
    ReauthenticationError,
    RefreshReuseError,
)
from aegisnet.domain.enums import AuditResult
from aegisnet.domain.incidents import IllegalTransitionError, NoteBodyError
from aegisnet.domain.pagination import InvalidCursorError
from aegisnet.logging import correlation_id_var, get_logger
from aegisnet.services.brief_service import BriefIncidentNotFoundError, BriefsOffError
from aegisnet.services.detection_service import AlertNotFoundError, SweepError
from aegisnet.services.event_read_service import EventNotFoundError, EventQueryError
from aegisnet.services.incident_service import (
    CASE_HAS_GROWN,
    IncidentNotFoundError,
    StatusRefusedError,
)
from aegisnet.services.ingest_service import BatchNotFoundError, IngestLimitExceededError
from aegisnet.services.known_services import KnownServiceNotFoundError
from aegisnet.services.report_service import ReportIncidentNotFoundError
from aegisnet.version import schema_revision

logger = get_logger(__name__)

GENERIC_SERVER_MESSAGE = "An internal error occurred. Quote the correlation id when reporting it."


class UploadTimeoutError(Exception):
    """A request body did not finish arriving inside the deadline (T-1.4).

    Distinct from `PayloadTooLargeError` on purpose: the byte cap was never reached, and a
    stall and an oversized body are different things to an operator reading the audit trail.
    """


class PayloadTooLargeError(Exception):
    """A body, line count or batch exceeds a documented cap (T-1.4)."""


class ValidationFailedError(Exception):
    """A route-level check a Pydantic model could not express."""

    def __init__(self, field: str, issue: str) -> None:
        self.field = field
        self.issue = issue
        super().__init__(issue)


def _envelope(
    code: str, message: str, details: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    return {
        "error": {
            "code": code,
            "message": message,
            "correlation_id": correlation_id_var.get(),
            "details": details or [],
        }
    }


async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    code = {
        status.HTTP_401_UNAUTHORIZED: "unauthenticated",
        status.HTTP_403_FORBIDDEN: "forbidden",
        status.HTTP_404_NOT_FOUND: "not_found",
        status.HTTP_408_REQUEST_TIMEOUT: "request_timeout",
        status.HTTP_409_CONFLICT: "conflict",
        status.HTTP_413_CONTENT_TOO_LARGE: "payload_too_large",
        status.HTTP_429_TOO_MANY_REQUESTS: "rate_limited",
        status.HTTP_503_SERVICE_UNAVAILABLE: "service_unavailable",
    }.get(exc.status_code, "http_error")
    return JSONResponse(
        status_code=exc.status_code,
        content=_envelope(code, str(exc.detail)),
        headers=getattr(exc, "headers", None),
    )


AUDITED_FIELDS: Final = {"/api/v1/ingest/import": ("dataset_id",)}
"""Route → body fields whose rejection is worth an audit entry: a dataset id that fails its
grammar is the shape a path-traversal attempt takes (T-1.6)."""


async def _audit_rejected_fields(request: Request, fields: list[str]) -> None:
    matched = request.scope.get("route")
    watched = AUDITED_FIELDS.get(getattr(matched, "path", ""), ())
    hits = sorted({f.split(".")[-1] for f in fields if f.split(".")[-1] in watched})
    if not hits:
        return
    services = getattr(request.app.state, "services", None)
    if services is None:
        return
    await services.audit.record(
        "ingest.refused",
        target_type="ingest",
        result=AuditResult.denied,
        detail={"reason": "invalid_field", "fields": hits},  # the values are never recorded
        principal=getattr(request.state, "principal", None),
        actor_ip=client_ip(request),
        correlation_id=correlation_id(),
    )


async def validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    details = [
        {
            "field": ".".join(str(part) for part in error.get("loc", ())),
            "issue": error.get("msg", "invalid"),
        }
        for error in exc.errors()
    ]
    await _audit_rejected_fields(request, [str(d["field"]) for d in details])
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        content=_envelope("validation_failed", "Request failed validation.", details),
    )


async def database_error_handler(request: Request, exc: Exception) -> JSONResponse:
    """A statement the database gave up on is a `503`, not a `500`, and so is one whose
    connection was lost, that found the tables of another version, or no room on the disk.

    Every other driver error keeps the generic 500 path, delegated to explicitly rather than
    re-raised so nothing depends on middleware ordering. The distinction is worth drawing
    because each means something else to the caller: a cancelled statement is a query that asked
    for too much, so a narrower one may work; a lost connection says to send the same one again;
    missing tables and a full disk wait for whoever runs AegisNet; and anything else is a fault
    that no repetition will cure.

    Nothing about the statement reaches the response or the log line. The engine is built with
    `hide_parameters=True`, so the bound values are not in the exception's string form either.
    """
    if getattr(exc, "connection_invalidated", False):
        return await unreachable_handler(request, exc)
    if not_migrated(exc):
        logger.error(
            "database_not_migrated",
            extra={**_where(request), "expected": schema_revision(), "remedy": "make migrate"},
            exc_info=exc,
        )
        return _respond(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_not_migrated",
            "The database does not have this version's tables yet.",
            headers={"Retry-After": "30"},
        )
    if sqlstate_of(exc) == DISK_FULL:
        return _no_room(request, exc, "database_disk_full", "make room on the disk of the database")
    if sqlstate_of(exc) != STATEMENT_TIMEOUT:
        return await unhandled_exception_handler(request, exc)
    logger.warning("statement_timeout", extra=_where(request))
    return _respond(
        status.HTTP_503_SERVICE_UNAVAILABLE,
        "service_unavailable",
        "The database gave up on that query. Ask for a narrower window or page.",
    )


NO_ROOM: Final = frozenset({errno.ENOSPC, errno.EDQUOT})


async def file_error_handler(request: Request, exc: Exception) -> JSONResponse:
    """An upload is a file before it is a row, and that file can find the disk full as well."""
    if getattr(exc, "errno", None) not in NO_ROOM:
        return await unhandled_exception_handler(request, exc)
    remedy = "make room for the uploads: in SPOOL_DIR, and in /tmp for a multipart one"
    return _no_room(request, exc, "upload_disk_full", remedy)


def _no_room(request: Request, exc: Exception, event: str, remedy: str) -> JSONResponse:
    logger.error(event, extra={**_where(request), "remedy": remedy}, exc_info=exc)
    return _respond(
        status.HTTP_503_SERVICE_UNAVAILABLE,
        "service_unavailable",
        "AegisNet cannot store anything at the moment. Try again later.",
        headers={"Retry-After": "60"},
    )


KNOWN_METHODS: Final = {
    method: method for method in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
}


def _where(request: Request) -> dict[str, str]:
    """The request as a log line may name it. Nothing the client sent is in it: the route is the
    matched template from the routing table (or "unmatched"), and the method is looked up in a
    fixed set (T-2.7, log injection)."""
    matched = request.scope.get("route")
    return {
        "route": getattr(matched, "path", None) or "unmatched",
        "method": KNOWN_METHODS.get(request.method, "other"),
    }


async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """The exception goes to the log and the response says nothing about it, except the id that
    finds the one from the other.

    Starlette calls this outside every middleware, so the id comes from the request, and the
    header that the middleware puts on every other response is written here.
    """
    reference = getattr(request.state, "correlation_id", None)
    token = correlation_id_var.set(reference)
    try:
        logger.error(
            "unhandled_exception",
            extra={**_where(request), "exception_type": type(exc).__name__},
            exc_info=exc,
        )
        return _respond(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            "internal_error",
            GENERIC_SERVER_MESSAGE,
            headers=None if reference is None else {CORRELATION_HEADER: reference},
        )
    finally:
        correlation_id_var.reset(token)


async def unreachable_handler(request: Request, exc: Exception) -> JSONResponse:
    """PostgreSQL or Redis is not there (ADR-042). That is a `503`, which says to try again, and
    not a fault of the API that somebody has to report. A limit that cannot be counted is
    decided in `deps.enforce_limit` and does not arrive here."""
    logger.error(
        "dependency_unreachable",
        extra={**_where(request), "exception_type": type(exc).__name__},
        exc_info=exc,
    )
    return _respond(
        status.HTTP_503_SERVICE_UNAVAILABLE,
        "service_unavailable",
        "AegisNet cannot reach a service that this request needs. Try again shortly.",
        headers={"Retry-After": "30"},
    )


def _respond(
    status_code: int,
    code: str,
    message: str,
    *,
    details: list[dict[str, Any]] | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code, content=_envelope(code, message, details), headers=headers
    )


def invalid_credentials_response() -> JSONResponse:
    """The refresh route builds this itself so it can also clear the dead cookie."""
    return _respond(status.HTTP_401_UNAUTHORIZED, "invalid_credentials", "Invalid credentials.")


async def not_authenticated_handler(request: Request, exc: NotAuthenticatedError) -> JSONResponse:
    return _respond(
        status.HTTP_401_UNAUTHORIZED,
        "unauthenticated",
        "Authentication required.",
        headers={"WWW-Authenticate": "Bearer"},
    )


async def invalid_credentials_handler(
    request: Request, exc: InvalidCredentialsError
) -> JSONResponse:
    # Same body for a wrong password, an unknown account, a locked account, an expired or
    # reused refresh token: nothing here tells an attacker which one it was (T-2.1).
    return invalid_credentials_response()


def challenge_expired_handler(request: Request, exc: ChallengeExpiredError) -> JSONResponse:
    """Apart from a wrong code, because the way on is different: back to the password."""
    return _respond(status.HTTP_401_UNAUTHORIZED, "challenge_expired", "Enter the password again.")


def reauthentication_failed_handler(request: Request, exc: ReauthenticationError) -> JSONResponse:
    """Not a 401. The session is good, and a client that treats every 401 as the end of one
    would sign somebody out for a typing mistake."""
    return _respond(
        status.HTTP_422_UNPROCESSABLE_CONTENT,
        "reauthentication_failed",
        "The password or the code was not accepted.",
    )


async def forbidden_handler(request: Request, exc: PermissionDeniedError) -> JSONResponse:
    return _respond(status.HTTP_403_FORBIDDEN, "forbidden", "This action is not permitted.")


async def rate_limited_handler(
    request: Request, exc: RateLimitedError | AccountLockedError
) -> JSONResponse:
    return _respond(
        status.HTTP_429_TOO_MANY_REQUESTS,
        "rate_limited",
        "Too many requests. Retry after the indicated number of seconds.",
        headers={"Retry-After": str(exc.retry_after)},
    )


async def not_found_handler(request: Request, exc: Exception) -> JSONResponse:
    return _respond(status.HTTP_404_NOT_FOUND, "not_found", "No such resource.")


async def conflict_handler(request: Request, exc: Exception) -> JSONResponse:
    code = "conflict"
    if isinstance(exc, NetworkOverlapError):
        code = "network_overlap"
    elif isinstance(exc, StatusRefusedError) and exc.reason == CASE_HAS_GROWN:
        code = CASE_HAS_GROWN
    return _respond(status.HTTP_409_CONFLICT, code, str(exc))


async def dataset_unavailable_handler(request: Request, exc: Exception) -> JSONResponse:
    return _respond(status.HTTP_409_CONFLICT, "dataset_unavailable", str(exc))


async def upload_timeout_handler(request: Request, exc: Exception) -> JSONResponse:
    """RFC 9110 §15.5.9: the server did not receive a complete request message within the time
    it was prepared to wait. Not 413, which would say the body was too big when it was not, and
    not 422, whose envelope names a field at fault when no field is."""
    return _respond(status.HTTP_408_REQUEST_TIMEOUT, "request_timeout", str(exc))


async def payload_too_large_handler(request: Request, exc: Exception) -> JSONResponse:
    return _respond(status.HTTP_413_CONTENT_TOO_LARGE, "payload_too_large", str(exc))


async def domain_validation_handler(request: Request, exc: Exception) -> JSONResponse:
    field = getattr(exc, "field", "query")
    issue = getattr(exc, "issue", str(exc))
    return _respond(
        status.HTTP_422_UNPROCESSABLE_CONTENT,
        "validation_failed",
        "Request failed validation.",
        details=[{"field": field, "issue": issue}],
    )


def register_error_handlers(app: FastAPI) -> None:
    app.add_exception_handler(StarletteHTTPException, http_exception_handler)  # type: ignore[arg-type]
    app.add_exception_handler(RequestValidationError, validation_exception_handler)  # type: ignore[arg-type]
    app.add_exception_handler(NotAuthenticatedError, not_authenticated_handler)  # type: ignore[arg-type]
    app.add_exception_handler(InvalidCredentialsError, invalid_credentials_handler)  # type: ignore[arg-type]
    app.add_exception_handler(RefreshReuseError, invalid_credentials_handler)  # type: ignore[arg-type]
    app.add_exception_handler(ChallengeExpiredError, challenge_expired_handler)  # type: ignore[arg-type]
    app.add_exception_handler(ReauthenticationError, reauthentication_failed_handler)  # type: ignore[arg-type]
    app.add_exception_handler(AccountLockedError, rate_limited_handler)  # type: ignore[arg-type]
    app.add_exception_handler(PermissionDeniedError, forbidden_handler)  # type: ignore[arg-type]
    app.add_exception_handler(RateLimitedError, rate_limited_handler)  # type: ignore[arg-type]
    for missing in (
        AssetNotFoundError,
        BatchNotFoundError,
        EventNotFoundError,
        AlertNotFoundError,
        DatasetNotFoundError,
        IncidentNotFoundError,
        KnownServiceNotFoundError,
        BriefIncidentNotFoundError,
        BriefNotFoundError,
        ReportIncidentNotFoundError,
    ):
        app.add_exception_handler(missing, not_found_handler)
    for conflict in (
        HostnameConflictError,
        NetworkOverlapError,
        IllegalTransitionError,
        MfaStateError,
        BriefsOffError,
    ):
        app.add_exception_handler(conflict, conflict_handler)
    for unavailable in (UnsafeDatasetPathError, ChecksumMismatchError, InvalidRegistryError):
        app.add_exception_handler(unavailable, dataset_unavailable_handler)
    for too_large in (
        PayloadTooLargeError,
        SpoolTooLargeError,
        IngestLimitExceededError,
        BulkTooLargeError,
    ):
        app.add_exception_handler(too_large, payload_too_large_handler)
    app.add_exception_handler(UploadTimeoutError, upload_timeout_handler)
    app.add_exception_handler(DBAPIError, database_error_handler)
    app.add_exception_handler(OSError, file_error_handler)
    for unreachable in (
        DatabaseUnreachableError,
        NoFreeConnectionError,
        RedisConnectionError,
        RedisTimeoutError,
    ):
        app.add_exception_handler(unreachable, unreachable_handler)
    for invalid in (
        ValidationFailedError,
        EventQueryError,
        SweepError,
        InvalidCursorError,
        PasswordPolicyError,
        NoteBodyError,
    ):
        app.add_exception_handler(invalid, domain_validation_handler)
    app.add_exception_handler(Exception, unhandled_exception_handler)
