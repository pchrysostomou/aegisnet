"""Thin async SQLAlchemy engine wiring.

One engine per credential *and per workload*. `create_engine_for` exists because the retention
job connects as a different role that can delete and cannot write (ADR-033), and a reader
should be able to see which is which.

There is deliberately no `create_engine(settings)` any more, and no default statement timeout.
Two workloads share one principal here — the API, the actors and the CLI all connect as
`aegisnet_app` — so a single number cannot serve both: anything loose enough for a 200 000-event
sweep load is far too loose to bound a request (T-2.6). `create_api_engine` and
`create_job_engine` say which budget a call site is asking for, and the keyword is required, so
a new call site has to answer the question rather than inherit an answer. A default is exactly
how this gap would re-open.
"""

from __future__ import annotations

from typing import Any, Final

from sqlalchemy import event, text
from sqlalchemy.engine import URL, Dialect
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine
from sqlalchemy.pool import Pool

from aegisnet.config import Settings
from aegisnet.logging import get_logger

logger = get_logger(__name__)


class DatabaseUnreachableError(Exception):
    """There is no connection to be had: PostgreSQL is stopped, starting, or full."""


TAKES_NOBODY: Final = ("08", "53300", "57P03")
"""How the SQLSTATE begins when a server is there and lets nobody in: it hung up, every
connection is taken, or it is starting or stopping. A wrong password is not one of them."""


DISK_FULL: Final = "53100"
"""The SQLSTATE of a write for which there was no room. Reading goes on."""


STATEMENT_TIMEOUT: Final = "57014"
"""The SQLSTATE of a statement that `statement_timeout` has cut off (T-2.6)."""


def sqlstate_of(error: BaseException) -> str | None:
    """What PostgreSQL calls the error, or None if it is not one of PostgreSQL's."""
    state = getattr(getattr(error, "orig", None), "sqlstate", None)
    return None if state is None else str(state)


TAKES_NO_SUCH_VALUE: Final = ("22", "23")
"""How the SQLSTATE begins when what was to be stored is at fault: a number that does not fit, a
character that a text may not have, a row that breaks a constraint."""


KNOWS_NO_SUCH_LABEL: Final = "22P02"
"""The one of them that is not about the file. The labels of the enumerations come from the models,
so tables that do not know one are of another version. PostgreSQL says the same of a text that is
no JSON, and the reader rejects every line that would become one."""


def value_refused(error: BaseException) -> bool:
    """Whether PostgreSQL would refuse the same thing again. Everything else that it says is about
    itself: it is stopping, its disk is full, its password was changed, its tables are of another
    version. All of that passes, and the same work succeeds afterwards."""
    state = sqlstate_of(error) or ""
    return state.startswith(TAKES_NO_SUCH_VALUE) and state != KNOWS_NO_SUCH_LABEL


NOT_MIGRATED: Final = frozenset({"42P01", "42703", "42704"})
"""The SQLSTATE of a table, a column and a type that does not exist. Every statement is written
from the models, so one of these says that the tables are another version's, or not there yet."""


def not_migrated(error: BaseException) -> bool:
    """Whether the database refused a statement because nobody has run `make migrate`."""
    return sqlstate_of(error) in NOT_MIGRATED


def _connect(dialect: Dialect, _record: object, args: Any, options: Any) -> Any:
    """What goes wrong on the way to a connection arrives as several unrelated types, some from
    the socket and some from the driver. Everything above has to know one thing (ADR-042)."""
    try:
        return dialect.connect(*args, **options)
    except OSError as error:
        raise _unreachable(error) from error
    except dialect.loaded_dbapi.Error as error:
        if str(getattr(error, "sqlstate", None)).startswith(TAKES_NOBODY):
            raise _unreachable(error.__cause__ or error) from error
        raise


def _unreachable(reason: BaseException) -> DatabaseUnreachableError:
    return DatabaseUnreachableError(f"PostgreSQL cannot be reached ({type(reason).__name__}).")


def create_api_engine(settings: Settings) -> AsyncEngine:
    """The request path: a statement that outlives a person's patience is a bug, not a query."""
    return create_engine_for(
        settings.database_url, statement_timeout_ms=settings.db_statement_timeout_ms
    )


def create_job_engine(settings: Settings) -> AsyncEngine:
    """The worker, the CLI and the retention prune, which legitimately do more work per
    statement than a request ever should."""
    return create_engine_for(
        settings.database_url, statement_timeout_ms=settings.db_job_statement_timeout_ms
    )


def create_engine_for(
    url: URL, *, statement_timeout_ms: int, poolclass: type[Pool] | None = None
) -> AsyncEngine:
    """One engine, one credential, one statement budget.

    `statement_timeout_ms` is required and `0` means *no* timeout — which only the migrator
    asks for, and asks for explicitly: a migration that builds a GIST index over a populated
    `events` table must never be cancelled half way, and writing the zero down makes that a
    stated guarantee rather than an accident of the server default.

    It travels in the connection startup packet as an asyncpg `server_settings` entry, so it
    costs no round trip and is set once per pooled connection. A bare number is milliseconds to
    PostgreSQL.

    `poolclass` exists for the migrator, which uses `NullPool`; that pool takes no sizing
    arguments, so they are only passed when it is not in play.
    """
    options: dict[str, object] = {
        "pool_pre_ping": True,
        "pool_recycle": 1800,
        "echo": False,  # never echo SQL; it would log untrusted values
        # The companion to `echo=False`: keeps untrusted bound values out of the string form of
        # any DBAPIError, which is what a timeout produces and what a log line would carry.
        "hide_parameters": True,
    }
    if poolclass is None:
        options["pool_size"] = 5
        options["max_overflow"] = 5
    else:
        options["poolclass"] = poolclass
    if statement_timeout_ms:
        options["connect_args"] = {
            "server_settings": {"statement_timeout": str(statement_timeout_ms)}
        }
    engine = create_async_engine(url, **options)
    event.listen(engine.sync_engine, "do_connect", _connect)
    return engine


async def ping(engine: AsyncEngine) -> bool:
    """Return True when a trivial round trip succeeds. Exceptions propagate to the caller."""
    async with engine.connect() as connection:
        result = await connection.execute(text("SELECT 1"))
        # scalar_one() is untyped, so the comparison must be narrowed explicitly.
        return bool(result.scalar_one() == 1)


async def dispose(engine: AsyncEngine) -> None:
    await engine.dispose()
