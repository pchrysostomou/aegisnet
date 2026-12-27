"""T-2.7: errors disclose neither tracebacks, nor SQL, nor paths — only the documented envelope."""

from __future__ import annotations

import io
import json
import logging
from uuid import uuid4

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import TimeoutError as RedisTimeoutError
from sqlalchemy.exc import DBAPIError
from sqlalchemy.exc import TimeoutError as NoFreeConnectionError

from aegisnet.adapters.db.engine import DatabaseUnreachableError
from aegisnet.api.deps import CORRELATION_HEADER
from aegisnet.api.errors import GENERIC_SERVER_MESSAGE
from aegisnet.logging import JsonFormatter, SecretScrubber

pytestmark = pytest.mark.security

ENVELOPE_KEYS = {"code", "message", "correlation_id", "details"}
LEAK_MARKERS = ("Traceback", 'File "', "/etc/passwd", "SELECT", "RuntimeError", "site-packages")


@pytest.fixture
def leaky_app(app: FastAPI) -> FastAPI:
    @app.get("/_test/boom")
    async def _boom() -> None:
        raise RuntimeError("SELECT * FROM users; see /etc/passwd")

    @app.get("/_test/validate")
    async def _validate(limit: int) -> dict[str, int]:
        return {"limit": limit}

    @app.get("/_test/teapot")
    async def _teapot() -> None:
        raise HTTPException(status_code=418, detail="short and stout", headers={"X-Extra": "1"})

    return app


def _error(response_json: dict[str, object]) -> dict[str, object]:
    assert set(response_json) == {"error"}
    error = response_json["error"]
    assert isinstance(error, dict)
    assert set(error) == ENVELOPE_KEYS
    return error


@pytest.mark.usefixtures("leaky_app")
def test_unhandled_exceptions_become_a_generic_500(client: TestClient) -> None:
    response = client.get("/_test/boom")
    assert response.status_code == 500
    error = _error(response.json())
    assert error["code"] == "internal_error"
    assert error["message"] == GENERIC_SERVER_MESSAGE
    assert error["details"] == []
    for marker in LEAK_MARKERS:
        assert marker not in response.text


@pytest.mark.usefixtures("leaky_app")
def test_a_500_can_be_found_in_the_log(client: TestClient) -> None:
    """The message asks the reader to quote the correlation id. It used to be null, in the body and
    in the log line, because the handler runs after the middleware that sets it has finished."""
    log = io.StringIO()
    handler = logging.StreamHandler(log)
    handler.setFormatter(JsonFormatter(SecretScrubber()))
    logger = logging.getLogger("aegisnet.api.errors")
    logger.addHandler(handler)
    supplied = str(uuid4())
    try:
        response = client.get("/_test/boom", headers={CORRELATION_HEADER: supplied})
    finally:
        logger.removeHandler(handler)
    assert _error(response.json())["correlation_id"] == supplied
    assert response.headers[CORRELATION_HEADER] == supplied
    logged = json.loads(log.getvalue())
    assert logged["correlation_id"] == supplied and logged["route"] == "/_test/boom"
    assert logged["raised_at"][-1].endswith(" _boom"), "and it says where to look"
    assert "SELECT" not in log.getvalue()


@pytest.mark.usefixtures("leaky_app")
def test_validation_failures_name_the_field_only(client: TestClient) -> None:
    response = client.get("/_test/validate", params={"limit": "ten"})
    assert response.status_code == 422
    error = _error(response.json())
    assert error["code"] == "validation_failed"
    details = error["details"]
    assert isinstance(details, list)
    assert [d["field"] for d in details] == ["query.limit"]
    assert isinstance(details[0]["issue"], str)
    assert details[0]["issue"]
    assert "Traceback" not in response.text


def test_not_found_uses_the_envelope(client: TestClient) -> None:
    response = client.get("/nope")
    assert response.status_code == 404
    error = _error(response.json())
    assert error["code"] == "not_found"


def test_method_not_allowed_uses_the_envelope(client: TestClient) -> None:
    response = client.post("/healthz")
    assert response.status_code == 405
    assert _error(response.json())["code"] == "http_error"


@pytest.mark.usefixtures("leaky_app")
def test_http_exception_headers_are_preserved(client: TestClient) -> None:
    response = client.get("/_test/teapot")
    assert response.status_code == 418
    assert response.headers["X-Extra"] == "1"
    assert _error(response.json())["message"] == "short and stout"


@pytest.mark.parametrize(
    ("status", "code"),
    [
        (401, "unauthenticated"),
        (403, "forbidden"),
        (408, "request_timeout"),
        (409, "conflict"),
        (413, "payload_too_large"),
        (429, "rate_limited"),
        (503, "service_unavailable"),
    ],
)
def test_known_statuses_map_to_stable_codes(
    app: FastAPI, client: TestClient, status: int, code: str
) -> None:
    @app.get(f"/_test/status/{status}")
    async def _raise() -> None:
        raise HTTPException(status_code=status)

    response = client.get(f"/_test/status/{status}")
    assert response.status_code == status
    assert _error(response.json())["code"] == code


class _Cancelled:
    """What asyncpg puts on `DBAPIError.orig` when `statement_timeout` fires."""

    sqlstate = "57014"


def test_a_cancelled_statement_is_a_service_unavailable_and_not_a_500(
    app: FastAPI, client: TestClient
) -> None:
    """T-2.6: the bound is only useful if what comes back is the documented envelope. A raw
    `DBAPIError` would reach the generic 500 path, which is safe but says the wrong thing — a
    cancelled statement is a query that asked for too much, and a narrower one is worth trying.
    """

    @app.get("/_test/slow-query")
    async def _slow() -> None:
        raise DBAPIError("SELECT …", {"secret": "value"}, _Cancelled())

    response = client.get("/_test/slow-query")

    assert response.status_code == 503
    body = _error(response.json())
    assert body["code"] == "service_unavailable"
    assert body["correlation_id"]
    # Nothing about the statement or its parameters comes back.
    assert "SELECT" not in response.text and "secret" not in response.text


@pytest.mark.parametrize(
    "missing",
    [
        DatabaseUnreachableError("PostgreSQL cannot be reached (gaierror)."),
        DBAPIError("SELECT …", {}, Exception("connection lost"), connection_invalidated=True),
        NoFreeConnectionError("QueuePool limit of size 5 overflow 5 reached"),
        RedisConnectionError("Error 111 connecting to redis:6379."),
        RedisTimeoutError("Timeout reading from redis:6379"),
    ],
    ids=["database", "database-lost", "no-free-connection", "redis", "redis-silent"],
)
def test_a_store_that_is_not_there_is_a_service_unavailable(
    app: FastAPI, client: TestClient, missing: Exception
) -> None:
    """ADR-042: nothing is wrong with the request, or with the API. The caller is told to send
    it again, and not which part of the deployment is missing."""

    @app.get("/_test/outage")
    async def _outage() -> None:
        raise missing

    response = client.get("/_test/outage")

    assert response.status_code == 503
    error = _error(response.json())
    assert error["code"] == "service_unavailable" and error["correlation_id"]
    assert int(response.headers["retry-after"]) >= 1
    for told in ("SELECT", "redis", "Postgres", "QueuePool", "6379"):
        assert told not in response.text


def test_tables_of_another_version_are_named_and_nothing_of_the_statement_is(
    app: FastAPI, client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    """After an update without `make migrate`. Whoever runs the stack has to know it, and the
    name of the table that was asked for is no part of that."""

    class _NoSuchTable:
        sqlstate = "42P01"

    @app.get("/_test/not-migrated")
    async def _ask() -> None:
        raise DBAPIError("SELECT … FROM users", {"secret": "value"}, _NoSuchTable())

    with caplog.at_level("ERROR"):
        response = client.get("/_test/not-migrated")

    assert response.status_code == 503 and int(response.headers["retry-after"]) >= 1
    assert _error(response.json())["code"] == "database_not_migrated"
    assert "users" not in response.text and "secret" not in response.text
    (record,) = [r for r in caplog.records if r.getMessage() == "database_not_migrated"]
    assert record.__dict__["remedy"] == "make migrate"


def test_a_full_disk_is_named_to_whoever_runs_the_stack_and_to_nobody_else(
    app: FastAPI, client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    """The caller only has to know that the same request may be sent again."""

    class _NoRoom:
        sqlstate = "53100"

    @app.get("/_test/disk-full")
    async def _store() -> None:
        raise DBAPIError("INSERT INTO users …", {"secret": "value"}, _NoRoom())

    with caplog.at_level("ERROR"):
        response = client.get("/_test/disk-full")

    assert response.status_code == 503 and int(response.headers["retry-after"]) >= 1
    assert _error(response.json())["code"] == "service_unavailable"
    for told in ("disk", "users", "secret"):
        assert told not in response.text
    (record,) = [r for r in caplog.records if r.getMessage() == "database_disk_full"]
    assert "disk" in record.__dict__["remedy"]


def test_every_other_database_error_is_still_a_generic_500(
    app: FastAPI, client: TestClient
) -> None:
    """The handler must not turn every driver failure into a 503: to send a row that breaks a
    constraint again does not help."""

    class _Refused:
        sqlstate = "23505"  # unique_violation

    @app.get("/_test/refused")
    async def _refuse() -> None:
        raise DBAPIError("INSERT …", {}, _Refused())

    response = client.get("/_test/refused")

    assert response.status_code == 500
    assert _error(response.json())["code"] == "internal_error"
