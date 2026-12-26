"""What PostgreSQL has no way to hold, refused before a query is sent (T-1.5, T-2.7).

The driver finds out late and refuses the whole statement. What a caller could have put right then
looks like a fault of the server, and one bad line of an upload costs every good one sent with it.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Final

MAX_INTEGER: Final = 2**31 - 1
MAX_BIGINT: Final = 2**63 - 1


def storable_text(text: str) -> str:
    """``text``, unless it has a character that PostgreSQL's does not. JSON can spell both of them:
    the null character, and half of a surrogate pair, which is no character at all."""
    if "\x00" in text:
        raise ValueError("must not contain a null character")
    try:
        text.encode()
    except UnicodeEncodeError as error:
        raise ValueError("must not contain half of a surrogate pair") from error
    return text


def in_utc(moment: datetime) -> datetime:
    """``moment`` in UTC. ``0001-01-01T00:00:00+01:00`` is a date where it was written and none in
    UTC, which Python reports as an ``OverflowError``: not what anybody expects of a bad time."""
    try:
        return moment.astimezone(UTC)
    except OverflowError as error:
        raise ValueError("must fall between the years 1 and 9999 in UTC") from error


__all__ = ["MAX_BIGINT", "MAX_INTEGER", "in_utc", "storable_text"]
