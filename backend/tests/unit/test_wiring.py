"""What ``build_services`` puts between a route and the outside world."""

from __future__ import annotations

import threading
from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

import dramatiq
import pytest

from aegisnet.adapters.cache import redis_client
from aegisnet.adapters.db.engine import create_api_engine
from aegisnet.cli import Services
from aegisnet.main import build_services
from aegisnet.services.baseline_service import BaselineService
from aegisnet.services.brief_service import BriefService
from aegisnet.services.detection_service import DetectionService
from aegisnet.workers import actors
from tests.conftest import TEST_SECRET_KEY, make_settings

pytestmark = pytest.mark.unit


async def test_queueing_never_holds_up_the_other_requests(monkeypatch: pytest.MonkeyPatch) -> None:
    """The client blocks. With Redis gone it blocks for seconds, and on the event loop that is
    every request of every analyst."""
    threads: list[int] = []

    def enqueue(_broker: object, message: dramatiq.Message[object]) -> dramatiq.Message[object]:
        threads.append(threading.get_ident())
        return message

    monkeypatch.setattr("aegisnet.adapters.queue.broker.RedisBroker.enqueue", enqueue)
    previous = dramatiq.get_broker()
    settings = make_settings(secret_key=TEST_SECRET_KEY)
    engine, cache = create_api_engine(settings), redis_client.create_client(settings)
    try:
        services = build_services(settings, engine, cache)
        now = datetime(2026, 9, 1, tzinfo=UTC)
        await services.enqueue_upload(uuid4(), "name", "label")
        await services.enqueue_import(uuid4(), "dataset", "label")
        await services.enqueue_sweep(now, now)
        await services.enqueue_baselines(7)
    finally:
        dramatiq.set_broker(previous)
        await engine.dispose()
        await redis_client.close(cache)
    assert len(threads) == 4 and threading.get_ident() not in threads


async def test_the_operators_own_networks_reach_whatever_asks_what_is_inside(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Three processes put the services together, and each reads the setting for itself."""
    told: list[tuple[str, object]] = []

    def listens(service: type) -> None:
        begin = service.__init__

        def init(self: object, *args: object, **settings: object) -> None:
            told.append((service.__name__, settings.get("home_networks")))
            begin(self, *args, **settings)

        monkeypatch.setattr(service, "__init__", init)

    for service in (DetectionService, BaselineService, BriefService):
        listens(service)
    settings = make_settings(secret_key=TEST_SECRET_KEY, home_networks="2001:db8:1::/64")
    ours = settings.own_networks

    previous = dramatiq.get_broker()
    engine, cache = create_api_engine(settings), redis_client.create_client(settings)
    try:
        build_services(settings, engine, cache)
    finally:
        dramatiq.set_broker(previous)
        await engine.dispose()
        await redis_client.close(cache)
    every = {("DetectionService", ours), ("BaselineService", ours), ("BriefService", ours)}
    assert set(told) == every, "the API"

    told.clear()
    command_line = Services(settings)
    await command_line.dispose()
    assert set(told) == every, "the command line"

    async def nothing(*_: object, **__: object) -> object:
        return SimpleNamespace(
            events_examined=0,
            alerts_created=0,
            runs=(),
            assets_considered=0,
            baselines_written=0,
            window_days=7,
        )

    told.clear()
    monkeypatch.setattr(actors, "get_settings", lambda: settings)
    monkeypatch.setattr(actors, "describe", str)
    monkeypatch.setattr(actors, "file_alerts", nothing)
    monkeypatch.setattr(DetectionService, "sweep", nothing)
    monkeypatch.setattr(BaselineService, "recompute", nothing)
    now = datetime(2026, 9, 1, tzinfo=UTC)
    await actors.run_sweep(now, now)
    await actors.run_baselines(7)
    assert set(told) == every - {("BriefService", ours)}, "the worker"
