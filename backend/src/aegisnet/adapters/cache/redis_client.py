"""Thin async Redis client wiring.

This module is the client wiring only: create a client and answer "can we reach Redis".
The rate limiter and the used sign-in challenges live in ``rate_limiter``, and the brief cache is
content-addressed inside the Perplexity client.
"""

from __future__ import annotations

from redis.asyncio import Redis
from redis.asyncio.retry import Retry
from redis.backoff import NoBackoff
from redis.exceptions import ConnectionError as RedisConnectionError

from aegisnet.config import Settings


def create_client(settings: Settings) -> Redis:
    """A Redis that was started again has closed every connection that is kept here, and the next
    command finds that out. It is given one more try, on a new connection. A Redis that is gone
    refuses that one too, and one that does not answer is not asked twice."""
    # ``from_url`` is annotated as returning Any, so bind it to a typed name.
    client: Redis = Redis.from_url(
        settings.redis_url,
        password=settings.redis_password.get_secret_value(),
        decode_responses=True,
        socket_connect_timeout=settings.probe_timeout_seconds,
        socket_timeout=settings.probe_timeout_seconds,
        health_check_interval=30,
        retry=Retry(NoBackoff(), 1, supported_errors=(RedisConnectionError,)),
    )
    return client


async def ping(client: Redis) -> bool:
    return bool(await client.ping())


async def close(client: Redis) -> None:
    await client.aclose()
