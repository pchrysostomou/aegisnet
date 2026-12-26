"""What ``build_services`` puts between a route and the outside world."""

from __future__ import annotations

import threading
from datetime import UTC, datetime
from uuid import uuid4

import dramatiq
import pytest

from aegisnet.adapters.cache import redis_client
from aegisnet.adapters.db.engine import create_api_engine
from aegisnet.main import build_services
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
