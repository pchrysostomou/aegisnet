"""T-2.7: a value no query can carry is the caller's mistake and is answered as one.

PostgreSQL's text has no null character, its numbers end somewhere, and
``0001-01-01T00:00:00+23:59`` is a date in its own zone and none in UTC. The driver refuses all
three, and that surfaced as a 500: an error line in the log and a page that says the server is at
fault, for anybody who cared to type ``%00``.

What to ask is read from the API's own description, so a filter or a field that is added later is
asked the same questions without anybody remembering to.
"""

from __future__ import annotations

import base64
import copy
import json
from collections.abc import Iterator
from typing import Any
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from tests.fakes import FakeWiring

pytestmark = [pytest.mark.integration, pytest.mark.security]

NULLS = ("a\x00b", "\x00", "x\x00@example.test")
UNREACHABLE = ("0001-01-01T00:00:00+23:59", "9999-12-31T23:59:59-23:59")
PAST_ANY_COLUMN = (str(2**63),)


def _cursor(*parts: str) -> str:
    return base64.urlsafe_b64encode(json.dumps(parts).encode()).decode().rstrip("=")


# Well formed, and naming a row that no table could hold. The second kind is for the lists that
# count their rows; to the others it is a cursor of somewhere else, which is refused as well.
CURSORS = (
    *(_cursor(moment, str(uuid4())) for moment in UNREACHABLE),
    *map(_cursor, (str(2**63), "\u00b2")),
)


def _kinds(schema: dict[str, Any]) -> list[dict[str, Any]]:
    return [kind.get("items", kind) for kind in schema.get("anyOf", [schema])]


def _hostile(name: str, schema: dict[str, Any]) -> tuple[str, ...]:
    kinds = _kinds(schema)
    if any(kind.get("format") == "date-time" for kind in kinds):
        return UNREACHABLE
    if any(kind.get("type") == "integer" for kind in kinds):
        return PAST_ANY_COLUMN
    if any(kind.get("type") == "string" and "format" not in kind for kind in kinds):
        return (*NULLS, *CURSORS) if name == "cursor" else NULLS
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
            p["name"]: f"2026-09-05T{'09' if p['name'] == 'from' else '10'}:00:00Z"
            for p in filters
            if p.get("required") and _hostile(p["name"], p["schema"]) == UNREACHABLE
        }
        for parameter in filters:
            if values := _hostile(parameter["name"], parameter["schema"]):
                found.append((path, parameter["name"], needed, values))
    return found


def test_no_filter_hands_the_database_what_it_cannot_read(
    app: FastAPI, client: TestClient, wiring: FakeWiring, admin_headers: dict[str, str]
) -> None:
    asked = set()
    for path, name, needed, values in _filters(app):
        wiring.limiter.counts.clear()  # as many questions as there are routes, in one minute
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
        ("alerts", "cursor"),
        ("alerts", "entity_value"),
        ("alerts", "from"),
        ("assets", "cursor"),
        ("assets", "q"),
        ("audit", "action"),
        ("audit", "cursor"),
        ("audit", "to"),
        ("batches", "cursor"),
        ("batches", "from"),
        ("events", "cursor"),
        ("events", "flow_id"),
        ("events", "from"),
        ("incidents", "correlation_key"),
        ("incidents", "cursor"),
        ("rejects", "cursor"),
    } <= asked


def _example(schema: dict[str, Any], shapes: dict[str, Any]) -> Any:
    """Something the route would take, but for the one value a test puts in its place."""
    if "$ref" in schema:
        return _example(shapes[schema["$ref"].rsplit("/", 1)[1]], shapes)
    if "anyOf" in schema:
        return _example(schema["anyOf"][0], shapes)
    if "enum" in schema:
        return schema["enum"][0]
    match schema.get("type"):
        case "object":
            return {name: _example(inner, shapes) for name, inner in schema["properties"].items()}
        case "array":
            return [_example(schema["items"], shapes)]
        case "integer":
            return schema.get("default", 1)
        case "boolean":
            return False
    formats = {"date-time": "2026-09-05T09:00:00Z", "ipv4network": "192.0.2.0/24"}
    return formats.get(schema.get("format", ""), f"x{uuid4().hex[:8]}")


def _strings(value: Any, trail: tuple[str | int, ...] = ()) -> Iterator[tuple[str | int, ...]]:
    if isinstance(value, dict | list):
        inside = value.items() if isinstance(value, dict) else enumerate(value)
        for step, inner in inside:
            yield from _strings(inner, (*trail, step))
    elif isinstance(value, str):
        yield trail


def _with(body: Any, trail: tuple[str | int, ...], value: str) -> Any:
    changed = node = copy.deepcopy(body)
    for step in trail[:-1]:
        node = node[step]
    node[trail[-1]] = value
    return changed


def test_no_body_hands_the_database_what_it_cannot_hold(
    app: FastAPI, client: TestClient, admin_headers: dict[str, str]
) -> None:
    """Passwords and codes are left out: they are hashed or compared, and never stored."""
    description = app.openapi()
    asked = set()
    for path, operations in description["paths"].items():
        if path.startswith(("/api/v1/auth/", "/api/v1/account/")):
            continue
        for method, operation in operations.items():
            content = operation.get("requestBody", {}).get("content", {})
            if "application/json" not in content:
                continue
            shapes = description["components"]["schemas"]
            body = _example(content["application/json"]["schema"], shapes)
            url = path.replace("{incident_id}", str(uuid4())).replace("{asset_id}", str(uuid4()))
            assert "{" not in url, f"{path} takes a parameter this test does not know"
            # A note and a reason are cleaned and not refused, and this case does not exist.
            refusals = {404, 422} if "{incident_id}" in path else {422}
            for trail in _strings(body):
                for value in ("a\x00b", "a\ud800b", *UNREACHABLE):
                    if value in UNREACHABLE and trail[-1] not in {"from", "to"}:
                        continue
                    answer = client.request(
                        method,
                        url,
                        content=json.dumps(_with(body, trail, value)),
                        headers={**admin_headers, "Content-Type": "application/json"},
                    )
                    where = f"{method} {path} {trail} {value!a}: {answer.text}"
                    assert answer.status_code in refusals, where
                asked.add((method, path.rsplit("/", 1)[-1], trail[-1]))
    assert {
        ("post", "assets", "owner"),
        ("post", "assets", "description"),
        ("post", "bulk", "owner"),
        ("patch", "{asset_id}", "owner"),
        ("patch", "{asset_id}", "description"),
        ("post", "sweeps", "from"),
        ("post", "notes", "body"),
        ("post", "status", "closure_reason"),
    } <= asked, asked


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
