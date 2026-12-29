"""Where a brief may send its reader (T-4.2).

A citation is a link somebody clicks because this product showed it, and whoever steers the model
chooses it. That it is https says nothing about who is at the other end. So the places are a list
the operator keeps, and a source that is not on it is not shown: the claim it stood under stays,
marked as one that nothing backs.

The same happens to a page that the model's own search did not return. A model writes an address as
it writes anything else, and one that looks right may lead nowhere.
"""

from __future__ import annotations

import re
from collections.abc import Collection
from typing import Final
from urllib.parse import urlsplit

MAX_SOURCES: Final = 20
"""A list somebody can still read through. The API's own search filter takes ten times that."""

_NAME: Final = re.compile(
    r"(?=.{4,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\Z", re.ASCII
)


_PATH: Final = re.compile(r"[\w/.~!$&'()*+,;=:@%-]*", re.ASCII)


def is_host_name(value: str) -> bool:
    """A bare public name such as ``attack.mitre.org``: no scheme, port, path or address."""
    return bool(_NAME.match(value))


def listed(url: str, sources: Collection[str]) -> str | None:
    """The address as it may be shown, or nothing when its host is not on the list or below it.

    What follows a ``?`` or a ``#`` is left off. No source needs it to be found, and on a site
    that forwards its visitors it is where the visitor would be forwarded to.
    """
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
    except ValueError:
        return None
    # A netloc that is more than the host has a port, or a name and password in front of it.
    if parts.scheme != "https" or parts.netloc.lower() != host:
        return None
    # A browser reads "evil.example\\.cisa.gov" as evil.example, and this parser does not.
    if not (is_host_name(host) and _PATH.fullmatch(parts.path)):
        return None
    if not any(host == source or host.endswith(f".{source}") for source in sources):
        return None
    return f"https://{host}{parts.path}"


def page_of(url: str) -> str | None:
    """Which page an address leads to: what two spellings of one address have in common."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").removeprefix("www.")
    except ValueError:
        return None
    return f"{host}{parts.path.rstrip('/')}" if host else None


__all__ = ["MAX_SOURCES", "is_host_name", "listed", "page_of"]
