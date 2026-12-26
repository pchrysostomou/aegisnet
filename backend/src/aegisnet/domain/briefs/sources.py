"""Where a brief may send its reader (T-4.2).

A citation is a link somebody clicks because this product showed it, and whoever steers the model
chooses it. That it is https says nothing about who is at the other end. So the places are a list
the operator keeps, and a source that is not on it is not shown: the claim it stood under stays,
marked as one that nothing backs.
"""

from __future__ import annotations

import re
from collections.abc import Collection
from typing import Final
from urllib.parse import urlsplit

MAX_SOURCES: Final = 20
"""What the search filter of the API takes."""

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


__all__ = ["MAX_SOURCES", "is_host_name", "listed"]
