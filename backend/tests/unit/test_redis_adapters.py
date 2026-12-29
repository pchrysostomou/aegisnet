"""The Redis rate limiter and denylist against fakeredis: windows, costs, TTLs. The client against
a server that hangs up."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator

import fakeredis
import pytest
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import TimeoutError as RedisTimeoutError

from aegisnet.adapters.cache import redis_client
from aegisnet.adapters.cache.rate_limiter import PREFIX, RedisRateLimiter, RedisTokenDenylist
from tests.conftest import make_settings

pytestmark = pytest.mark.unit


class Ticker:
    def __init__(self, start: float = 1_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


@pytest.fixture
async def redis() -> AsyncIterator[fakeredis.FakeAsyncRedis]:
    client = fakeredis.FakeAsyncRedis()
    try:
        yield client
    finally:
        await client.aclose()


async def test_hits_count_down_to_the_limit_then_refuse_until_the_window_ends(
    redis: fakeredis.FakeAsyncRedis,
) -> None:
    ticker = Ticker()  # twenty seconds before the end of a minute
    limiter = RedisRateLimiter(redis, clock=ticker)
    key = f"{PREFIX}:rl:login_ip:10.0.0.1:{int(ticker.now // 60)}"
    decisions = [await limiter.hit("login_ip", "10.0.0.1", limit=3, window_seconds=60)]
    assert 60 <= await redis.ttl(key) <= 61, "it goes by itself, also when nobody comes again"
    decisions += [
        await limiter.hit("login_ip", "10.0.0.1", limit=3, window_seconds=60) for _ in range(3)
    ]
    assert [d.allowed for d in decisions] == [True, True, True, False]
    assert [d.remaining for d in decisions] == [2, 1, 0, 0]
    assert [d.retry_after for d in decisions] == [0, 0, 0, 21]
    ticker.now += 60
    assert (await limiter.hit("login_ip", "10.0.0.1", limit=3, window_seconds=60)).allowed


async def test_subjects_names_and_costs_are_independent(redis: fakeredis.FakeAsyncRedis) -> None:
    limiter = RedisRateLimiter(redis, clock=Ticker())
    hit = limiter.hit
    assert (await hit("ingest_bytes", "a", limit=100, window_seconds=3600, cost=90)).allowed
    assert not (await hit("ingest_bytes", "a", limit=100, window_seconds=3600, cost=20)).allowed
    assert (await hit("ingest_bytes", "b", limit=100, window_seconds=3600, cost=20)).allowed
    assert (await hit("ingest", "a", limit=100, window_seconds=3600, cost=20)).allowed


async def test_the_denylist_remembers_a_token_for_its_remaining_life(
    redis: fakeredis.FakeAsyncRedis,
) -> None:
    denylist = RedisTokenDenylist(redis)
    assert not await denylist.contains("jti-1")
    await denylist.add("jti-1", 900)
    assert await denylist.contains("jti-1")
    assert 0 < await redis.ttl(f"{PREFIX}:deny:jti-1") <= 900
    await denylist.add("jti-2", 0)
    assert await redis.ttl(f"{PREFIX}:deny:jti-2") == 1


class HangsUp:
    """Speaks just enough of Redis to count, and closes each connection after one count, as a
    server does that is started again."""

    def __init__(self, *, silent: bool = False) -> None:
        self.connections = self.counts = 0
        self._silent = silent

    async def __call__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        while line := await reader.readline():
            words = []
            for _ in range(int(line[1:])):
                await reader.readline()
                words.append((await reader.readline()).strip())
            if words[0] != b"INCRBY":
                hello = b"%1\r\n$5\r\nproto\r\n:3\r\n"
                writer.write(hello if words[0] == b"HELLO" else b"+OK\r\n")
                continue
            self.counts += 1
            if not self._silent:
                writer.write(b":%d\r\n" % self.counts)
                break
        writer.close()


async def test_a_redis_that_was_started_again_costs_nobody_a_request() -> None:
    server = HangsUp()
    async with await asyncio.start_server(server, "127.0.0.1", 0) as listening:
        port = listening.sockets[0].getsockname()[1]
        client = redis_client.create_client(make_settings(redis_host="127.0.0.1", redis_port=port))
        assert [await client.incrby("key", 1) for _ in range(3)] == [1, 2, 3]
        assert server.connections == 3
        listening.close()
        with pytest.raises(RedisConnectionError):
            await client.incrby("key", 1)
        await redis_client.close(client)


async def test_a_redis_that_does_not_answer_is_not_asked_twice() -> None:
    server = HangsUp(silent=True)
    async with await asyncio.start_server(server, "127.0.0.1", 0) as listening:
        port = listening.sockets[0].getsockname()[1]
        client = redis_client.create_client(
            make_settings(redis_host="127.0.0.1", redis_port=port, probe_timeout_seconds=0.1)
        )
        with pytest.raises(RedisTimeoutError):
            await client.incrby("key", 1)
        await redis_client.close(client)
    assert (server.connections, server.counts) == (1, 1)
