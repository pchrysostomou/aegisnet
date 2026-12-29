"""No database, by its several names (ADR-042).

The driver here is the real one. What answers it is a socket that says what PostgreSQL says when
it cannot take a connection, or nothing at all.
"""

from __future__ import annotations

import asyncio
import gc
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager

import pytest
from sqlalchemy import Enum, select
from sqlalchemy.exc import DBAPIError

from aegisnet.adapters.db.engine import (
    DatabaseUnreachableError,
    create_api_engine,
    create_job_engine,
    ping,
)
from aegisnet.adapters.db.models import Event, IngestBatch
from tests.conftest import make_settings

pytestmark = pytest.mark.unit

SSL_REQUEST_BYTES = 8


@asynccontextmanager
async def server(answer: Callable[[], bytes]) -> AsyncIterator[int]:
    """A PostgreSQL that gets as far as the start-up message."""

    async def talk(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readexactly(SSL_REQUEST_BYTES)
        writer.write(b"N")
        length = int.from_bytes(await reader.readexactly(4))
        await reader.readexactly(length - 4)
        writer.write(answer())
        writer.close()

    listening = await asyncio.start_server(talk, "127.0.0.1", 0)
    async with listening:
        yield listening.sockets[0].getsockname()[1]


def refusal(sqlstate: str) -> bytes:
    fields = f"SFATAL\0VFATAL\0C{sqlstate}\0Mnot now\0\0".encode()
    return b"E" + (len(fields) + 4).to_bytes(4) + fields


async def _ping(port: int) -> None:
    engine = create_api_engine(make_settings(postgres_host="127.0.0.1", postgres_port=port))
    try:
        await ping(engine)
    finally:
        await engine.dispose()


async def test_nobody_listening_is_an_unreachable_database() -> None:
    async with server(lambda: b"") as port:
        pass
    with pytest.raises(DatabaseUnreachableError, match="ConnectionRefusedError"):
        await _ping(port)


@pytest.mark.parametrize(
    ("answer", "name"),
    [
        (refusal("57P03"), "CannotConnectNowError"),  # starting up, or shutting down
        (refusal("53300"), "TooManyConnectionsError"),
        (b"", "Connection"),  # hung up
    ],
    ids=["starting", "full", "hung-up"],
)
async def test_a_server_that_takes_nobody_is_an_unreachable_database(
    answer: bytes, name: str
) -> None:
    async with server(lambda: answer) as port:
        with pytest.raises(DatabaseUnreachableError, match=name):
            await _ping(port)


async def test_a_wrong_password_is_not_an_outage() -> None:
    """To try again will not help, so nothing may say that it will."""
    async with server(lambda: refusal("28P01")) as port:
        with pytest.raises(DBAPIError, match="not now"):
            await _ping(port)


def test_nothing_of_the_engine_of_a_job_stays_in_memory() -> None:
    """The worker makes an engine for each of its jobs, a thousand times a day and more. With
    SQLAlchemy 2.1.0 every one of them left copies of the models' enumerations behind, and a
    worker that had run for a month had grown by a gigabyte."""

    def job() -> None:
        engine = create_job_engine(make_settings())
        select(Event, IngestBatch).compile(dialect=engine.dialect)

    def enumerations() -> int:
        gc.collect()
        return sum(issubclass(type(each), Enum) for each in gc.get_objects())

    job()
    after_the_first = enumerations()
    for _ in range(3):
        job()
    assert enumerations() == after_the_first
