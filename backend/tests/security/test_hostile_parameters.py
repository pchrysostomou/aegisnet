"""T-2.7: a value no query can carry is the caller's mistake and is answered as one.

PostgreSQL's text has no null character, and ``0001-01-01T00:00:00+23:59`` is a date in its own
zone and none in UTC. The driver refuses both. On six routes, sign-in among them, that surfaced
as a 500: an error line in the log and a page that says the server is at fault, for anybody who
cared to type ``%00``.

The filters are read from the API's own description, so one that is added later is asked the
same questions without anybody remembering to.
"""

from __future__ import annotations

from typing import Any
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

pytestmark = [pytest.mark.integration, pytest.mark.security]

NULLS = ("a\x00b", "\x00", "x\x00@example.test")
UNREACHABLE = ("0001-01-01T00:00:00+23:59", "9999-12-31T23:59:59-23:59")


def _kinds(schema: dict[str, Any]) -> list[dict[str, Any]]:
    return schema.get("anyOf", [schema])


def _hostile(schema: dict[str, Any]) -> tuple[str, ...]:
    kinds = _kinds(schema)
    if any(kind.get("format") == "date-time" for kind in kinds):
        return UNREACHABLE
    if any(kind.get("type") == "string" and "format" not in kind for kind in kinds):
        return NULLS
    return ()


def _filters(app: FastAPI) -> list[tuple[str, str, dict[str, str], tuple[str, ...]]]:
    """Route, filter, whatever else the route insists on, and what to send."""
    found = []
    for path, operations in app.openapi()["paths"].items():
        filters = [
            parameter
            for parameter in operations.get("get", {}).get("parameters", [])
            if parameter["in"] == "query"
        ]
        needed = {
            p["name"]: "2026-09-05T09:00:00Z"
            for p in filters
            if p.get("required") and _hostile(p["schema"]) == UNREACHABLE
        }
        for parameter in filters:
            if values := _hostile(parameter["schema"]):
                found.append((path, parameter["name"], needed, values))
    return found


def test_no_filter_hands_the_database_what_it_cannot_read(
    app: FastAPI, client: TestClient, admin_headers: dict[str, str]
) -> None:
    asked = set()
    for path, name, needed, values in _filters(app):
        url = path.replace("{incident_id}", str(uuid4())).replace("{batch_id}", str(uuid4()))
        assert "{" not in url, f"{path} takes a parameter this test does not know"
        # A page of something that does not exist is a 404 before anybody reads its cursor.
        refusals = {422} if url == path else {404, 422}
        for value in values:
            answer = client.get(url, params={**needed, name: value}, headers=admin_headers)
            assert answer.status_code in refusals, f"{path} {name}={value!r}: {answer.text}"
            assert value not in answer.text
        asked.add((path.rsplit("/", 1)[-1], name))
    # The ones that used to reach the driver, so that an empty description cannot pass.
    assert {
        ("alerts", "entity_value"),
        ("alerts", "from"),
        ("assets", "q"),
        ("audit", "action"),
        ("audit", "to"),
        ("batches", "from"),
        ("events", "from"),
        ("incidents", "correlation_key"),
    } <= asked


@pytest.mark.parametrize("email", NULLS)
def test_sign_in_refuses_an_address_no_account_could_have(client: TestClient, email: str) -> None:
    padded = email.ljust(3, "x")
    answer = client.post("/api/v1/auth/login", json={"email": padded, "password": "x" * 16})
    assert answer.status_code == 422
    assert answer.json()["error"]["details"] == [
        {"field": "body.email", "issue": "Value error, must not contain a null character"}
    ]


def test_a_moment_the_database_can_hold_is_still_accepted(
    client: TestClient, admin_headers: dict[str, str]
) -> None:
    for moment in ("0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z", "2026-09-05T11:00:00+02:00"):
        answer = client.get("/api/v1/alerts", params={"from": moment}, headers=admin_headers)
        assert answer.status_code == 200, answer.text
