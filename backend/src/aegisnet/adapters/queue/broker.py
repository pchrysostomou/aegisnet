"""Dramatiq broker factory.

**No actors are declared here.** Actors are entrypoints and live in
``aegisnet.workers.actors``; the process entrypoint the ``dramatiq`` CLI loads is
``aegisnet.workers.main`` (ADR-014). The worker's container healthcheck is process-level
liveness only and asserts nothing about capability (ADR-010). The periodic actors live in
``aegisnet.workers.schedule`` and are sent by the ``periodiq`` scheduler process (ADR-020).

This module is a pure factory with no import-time side effects, so it can be imported and
tested without a running Redis.
"""

from __future__ import annotations

from typing import Final

import dramatiq
import redis
from dramatiq.brokers.redis import RedisBroker
from periodiq import PeriodiqMiddleware

from aegisnet.config import Settings, get_settings

MAINTENANCE_CHANCE: Final = 50_000
"""How many calls to Redis in a million also give back the jobs of a worker that died.

Dramatiq's own 1,000 suits a broker that is called thousands of times a second. Here one worker
asks each queue about once a second, so a job whose worker was killed waited for twelve minutes on
average. With one call in twenty it waits for little more than the minute of silence after which
a worker counts as dead."""


def build_redis_client(settings: Settings) -> redis.Redis:
    """Synchronous Redis client for the broker, authenticated from settings.

    The client is built explicitly rather than via ``RedisBroker(url=..., password=...)``.
    When ``url`` is given, Dramatiq creates its own ``ConnectionPool.from_url(url)`` and
    passes it to ``redis.Redis`` together with the remaining keyword arguments; redis-py
    ignores ``password`` whenever a pool is supplied, so the worker would have connected
    unauthenticated and failed with NOAUTH against the password-protected server.
    """
    return redis.Redis(
        host=settings.redis_host,
        port=settings.redis_port,
        db=0,
        password=settings.redis_password.get_secret_value(),
        socket_connect_timeout=settings.probe_timeout_seconds,
        socket_timeout=settings.probe_timeout_seconds,
    )


def build_broker(settings: Settings) -> RedisBroker:
    # dramatiq 2.x annotates most of its surface but not `RedisBroker.__init__`, so this one
    # call is still untyped. The ignore is narrow and deliberate rather than a project-wide
    # mypy relaxation — and it is now the only one left here: the three on `enqueue` and
    # `add_middleware` became errors of their own once 2.x typed them.
    broker = RedisBroker(  # type: ignore[no-untyped-call]
        client=build_redis_client(settings), maintenance_chance=MAINTENANCE_CHANCE
    )
    # Declares the ``periodic`` actor option and drops scheduled ticks that waited longer
    # than the skip delay (ADR-020). Harmless on the API side, which never sends them.
    broker.add_middleware(PeriodiqMiddleware(skip_delay=settings.schedule_skip_delay_seconds))
    return broker


def install(settings: Settings | None = None) -> RedisBroker:
    """Create the broker and register it as the process-wide default."""
    resolved = settings or get_settings()
    broker = build_broker(resolved)
    dramatiq.set_broker(broker)
    return broker
