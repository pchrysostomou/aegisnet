"""What is left when Redis is gone (ADR-042).

Redis counts, remembers used sign-in challenges and carries the queue. Who is signed in is in
PostgreSQL. So an analyst who is at work stays at work, everything an outsider could push on is
closed (`test_auth_routes.py`, `test_ingest_routes.py`, `test_brief_limits.py`), and a request
that needs the queue says so and leaves nothing behind that looks as if it were waiting.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID

import httpx
import pytest
from fastapi.testclient import TestClient

from aegisnet.adapters.db.engine import DatabaseUnreachableError
from aegisnet.config import Settings
from aegisnet.domain.enums import IngestStatus, UserRole
from tests.conftest import PASSWORD, REPO_ROOT, TEST_SECRET_KEY, make_settings
from tests.fakes import FakeWiring

pytestmark = pytest.mark.integration

AUTH = "/api/v1/auth"
EVE = "/api/v1/ingest/eve"
WINDOW = {"from": "2026-09-01T00:00:00Z", "to": "2026-09-01T02:00:00Z"}
EVENT = {"timestamp": "2026-09-01T00:30:00.000000+0000", "event_type": "flow", "proto": "TCP"}


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return make_settings(
        cookie_secure=False,
        spool_dir=tmp_path / "spool",
        secret_key=TEST_SECRET_KEY,
        samples_dir=REPO_ROOT / "samples",
    )


async def test_an_analyst_who_is_signed_in_keeps_working(
    client: TestClient, wiring: FakeWiring
) -> None:
    await wiring.add_user("ana@example.test", UserRole.analyst, PASSWORD)
    signed_in = client.post(
        f"{AUTH}/login", json={"email": "ana@example.test", "password": PASSWORD}
    )
    assert signed_in.status_code == 200
    wiring.lose_redis()

    def with_token(answer: httpx.Response) -> dict[str, str]:
        return {"Authorization": f"Bearer {answer.json()['access_token']}"}

    for path in ("incidents", "alerts", "assets", "auth/me"):
        assert client.get(f"/api/v1/{path}", headers=with_token(signed_in)).status_code == 200
    asset = {"hostname": "lab-1", "environment": "lab", "networks": [{"cidr": "10.9.0.0/24"}]}
    written = client.post("/api/v1/assets", json=asset, headers=with_token(signed_in))
    assert written.status_code == 201, written.text

    renewed = client.post(f"{AUTH}/refresh")
    assert renewed.status_code == 200, "and is not sent to a login that is closed"
    assert client.post(f"{AUTH}/logout", headers=with_token(renewed)).status_code == 204
    for answer in (signed_in, renewed):
        assert client.get(f"{AUTH}/me", headers=with_token(answer)).status_code == 401


@pytest.mark.parametrize(
    ("path", "body"),
    [
        ("detections/sweeps", WINDOW),
        ("detections/baselines/recompute", {"window_days": 7}),
        ("ingest/import", {"dataset_id": "synthetic-benign-baseline-01", "source_label": "lab"}),
    ],
)
def test_a_request_for_the_worker_is_a_503(
    client: TestClient,
    wiring: FakeWiring,
    admin_headers: dict[str, str],
    path: str,
    body: dict[str, object],
) -> None:
    wiring.lose_redis()
    answer = client.post(f"/api/v1/{path}", json=body, headers=admin_headers)
    assert answer.status_code == 503, answer.text
    error = answer.json()["error"]
    assert error["code"] == "service_unavailable" and error["correlation_id"]
    assert int(answer.headers["retry-after"]) >= 1
    assert "redis" not in answer.text.lower()
    assert not wiring.enqueued and not wiring.sweeps and not wiring.baseline_requests
    for batch in wiring.ingest_store.batches.values():
        assert batch["status"] is IngestStatus.failed


def _upload(client: TestClient, headers: dict[str, str], mode: str) -> httpx.Response:
    return client.post(
        EVE,
        params={"source_label": "sensor-a", "mode": mode},
        content=json.dumps(EVENT) + "\n",
        headers={**headers, "content-type": "application/x-ndjson"},
    )


def test_an_upload_that_loses_the_queue_on_the_way_is_closed_and_cleaned_up(
    client: TestClient, wiring: FakeWiring, service_headers: dict[str, str]
) -> None:
    wiring.queue_is_down = True  # it was there when the limits were counted
    answer = _upload(client, service_headers, "async")
    assert answer.status_code == 503, answer.text
    [entry] = [e for e in wiring.audit_store.entries if e.action == "ingest.batch_created"]
    assert entry.target_id is not None
    assert wiring.ingest_store.batches[UUID(entry.target_id)]["status"] is IngestStatus.failed
    assert list(wiring.settings.spool_dir.iterdir()) == []


def test_an_upload_that_loses_the_database_on_the_way_leaves_no_file_behind(
    client: TestClient, wiring: FakeWiring, service_headers: dict[str, str]
) -> None:
    async def gone(*_: object) -> UUID:
        raise DatabaseUnreachableError("PostgreSQL cannot be reached (OSError).")

    wiring.ingest_store.open_batch = gone  # type: ignore[method-assign]
    answer = _upload(client, service_headers, "async")
    assert answer.status_code == 503, answer.text
    assert list(wiring.settings.spool_dir.iterdir()) == [] and not wiring.enqueued


def test_an_inline_upload_is_stored_even_if_its_sweep_cannot_be_queued(
    client: TestClient, wiring: FakeWiring, service_headers: dict[str, str]
) -> None:
    hour = datetime(2026, 9, 1, tzinfo=UTC)
    wiring.event_store.default_span = (hour, hour + timedelta(hours=1))  # there is one to queue
    wiring.queue_is_down = True
    answer = _upload(client, service_headers, "sync")
    assert answer.status_code == 200, answer.text
    assert answer.json()["counts"]["stored"] == 1
    entry = wiring.audit_store.entries[-1]
    assert entry.action == "ingest.batch_created" and entry.detail["sweeps_queued"] == 0
