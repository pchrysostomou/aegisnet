"""An upload written by an attacker, followed to the request that would leave (T-4.1).

`tests/security/test_prompt_injection.py` plants each text on its own and builds the packet by
hand. This runs the product: one upload holding every text at once, the rules, the case, and the
brief service, with a transport that keeps what it was given instead of sending it.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from itertools import cycle
from pathlib import Path

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from aegisnet.adapters.db.asset_store import SqlAssetStore
from aegisnet.adapters.db.brief_store import SqlBriefStore
from aegisnet.adapters.db.detection_store import SqlAlertStore, SqlDetectorRunStore, SqlRuleStore
from aegisnet.adapters.db.event_read_store import SqlEventReadStore
from aegisnet.adapters.db.incident_store import SqlIncidentStore
from aegisnet.adapters.db.ingest_store import SqlIngestStore
from aegisnet.adapters.db.session import make_session_factory
from aegisnet.adapters.perplexity import PerplexityClient
from aegisnet.domain.enums import BriefStatus, IngestMethod, SourceType
from aegisnet.domain.ports import BatchProvenance, IncidentFilter
from aegisnet.services.asset_service import AssetService
from aegisnet.services.brief_service import BriefService
from aegisnet.services.correlation_service import CorrelationService
from aegisnet.services.detection_service import DetectionService
from aegisnet.services.ingest_service import IngestService, limits_from_settings
from tests.conftest import make_settings
from tests.detectors.conftest import LABELLED, load_case
from tests.injections import INJECTIONS, foreign, plant

pytestmark = [pytest.mark.db, pytest.mark.integration]

NOW = datetime(2026, 9, 6, 12, 0, tzinfo=UTC)
# D-005 needs a baseline, which is history and not something one upload can hold.
ATTACKS = {
    "D-001": "D-001-port-scan/positive/horizontal-30-hosts-445",
    "D-002": "D-002-auth-burst/positive/http-login-failures-60",
    "D-003": "D-003-dns-anomaly/positive/long-labels-c2",
    "D-004": "D-004-beaconing/positive/beacon-5min-tls",
}
ANSWER = {"summary": "asset-A sent them.", "limitations": "The packet names no process."}


@pytest.fixture(autouse=True)
async def clean_tables(migrator_engine: AsyncEngine) -> AsyncIterator[None]:
    async with migrator_engine.begin() as connection:
        for table in (
            *("brief_citations", "investigation_briefs", "incident_timeline", "incident_alerts"),
            *("incidents", "alert_events", "alert_assets", "alerts", "detector_runs"),
            *("detection_rules", "ingest_rejects", "events", "ingest_batches"),
        ):
            await connection.execute(text(f"DELETE FROM {table}"))  # noqa: S608 - fixed names
    yield


async def test_nothing_an_upload_says_is_in_the_request_that_would_leave(
    app_engine: AsyncEngine, tmp_path: Path
) -> None:
    sessions = make_session_factory(app_engine)
    texts = cycle(INJECTIONS.values())
    lines = [
        plant(line, next(texts))
        for case in ATTACKS.values()
        for line in (LABELLED / case / "events.ndjson").read_text(encoding="utf-8").splitlines()
    ]
    assert len(lines) > len(INJECTIONS)
    upload = await IngestService(
        SqlIngestStore(sessions), limits_from_settings(make_settings()), clock=lambda: NOW
    ).ingest(lines, BatchProvenance(SourceType.suricata_eve, "hostile", IngestMethod.api_ndjson))
    assert upload.counts.stored == len(lines), "a rejected line would prove nothing"

    alerts, incidents = SqlAlertStore(sessions), SqlIncidentStore(sessions)
    detection = DetectionService(
        SqlRuleStore(sessions),
        SqlDetectorRunStore(sessions),
        alerts,
        SqlEventReadStore(sessions),
        AssetService(SqlAssetStore(sessions)),
        clock=lambda: NOW,
    )
    windows = [load_case(LABELLED / case).window for case in ATTACKS.values()]
    start, end = min(w.start for w in windows), max(w.end for w in windows)
    await detection.sweep(start, end)
    await CorrelationService(incidents, alerts, clock=lambda: NOW).correlate(
        start, end + timedelta(minutes=1)
    )

    sent: list[httpx.Request] = []

    def keep(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        said = {"type": "output_text", "text": json.dumps(ANSWER)}
        answer = {"status": "completed", "output": [{"type": "message", "content": [said]}]}
        return httpx.Response(200, json=answer)

    briefs = BriefService(
        incidents,
        SqlBriefStore(sessions),
        PerplexityClient(
            make_settings(brief_enabled=True, perplexity_api_key="k" * 40),
            transport=httpx.MockTransport(keep),
        ),
        samples_dir=tmp_path,
        clock=lambda: NOW,
    )
    cases = (await incidents.list(IncidentFilter(limit=50))).items
    for case in cases:
        assert (await briefs.generate(case.id)).status is BriefStatus.complete

    assert len(sent) == len(cases) > 0
    packets = []
    for request in sent:
        body = json.loads(request.content)
        opening, packet, closing = body["input"].split("\n")
        assert (opening, closing) == ("<evidence-packet>", "</evidence-packet>")
        packets.append(json.loads(packet))
        assert foreign(packets[-1]) == []
        for injection in INJECTIONS.values():
            assert injection not in json.dumps(body, ensure_ascii=False)
    fired = {alert["rule_id"] for packet in packets for alert in packet["alerts"]}
    assert fired == set(ATTACKS), "every rule carried its texts as far as a case"
