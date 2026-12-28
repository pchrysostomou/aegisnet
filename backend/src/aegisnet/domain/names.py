"""Names for the addresses that an alert speaks of (ADR-049).

An alert says that a device calls 52.193.63.241 every minute. Whoever reads it wants to know what
that is, and the device has usually said so itself: it looked a name up, or gave one while it was
connecting. Those records are stored already, so the names are looked up when somebody reads the
alert, and are never part of its evidence.

A name is what was *asked for*. Whoever runs a server chooses which names lead to it, and malware
asks for whatever name its author likes, so a name helps a person to recognise a service and proves
nothing about it.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from ipaddress import ip_address, ip_network
from itertools import islice
from typing import Any, Final

from aegisnet.domain.enums import NameSource
from aegisnet.domain.ports import AddressName, NameSeen
from aegisnet.domain.redaction.packet import ADDRESS_KEYS, ENDPOINT_KEYS

MAX_ADDRESSES: Final = 30
NAMES_EACH: Final = 3
MAX_NAME_CHARS: Final = 253

_MOST_TELLING: Final = tuple(NameSource)


def _address(text: str) -> str | None:
    try:
        return str(ip_address(text))
    except ValueError:
        return None


def _in_evidence(evidence: Mapping[str, Any]) -> Iterator[str | None]:
    for key, value in evidence.items():
        for item in value if isinstance(value, list) else [value]:
            if not isinstance(item, str):
                continue
            if key in ENDPOINT_KEYS:
                yield _address(item.rpartition(":")[0]) or _address(item)
            elif key in ADDRESS_KEYS:
                yield _address(item)


def addresses_in(entity: str, evidence: Iterable[Mapping[str, Any]]) -> tuple[str, ...]:
    """The machine that some alerts are about, and the addresses in their evidence, once each."""
    found = [_address(entity), *(address for each in evidence for address in _in_evidence(each))]
    return tuple(islice(dict.fromkeys(filter(None, found)), MAX_ADDRESSES))


def best(seen: Iterable[NameSeen]) -> tuple[AddressName, ...]:
    """A few names for each address: the one in the inventory, then those given while connecting,
    then those looked up, each time the most frequent first."""
    chosen: dict[str, dict[str, AddressName]] = {}
    for one in sorted(seen, key=lambda s: (_MOST_TELLING.index(s.source), -s.times, s.name)):
        name = one.name.rstrip(".")[:MAX_NAME_CHARS]
        names = chosen.setdefault(one.address, {})
        if name and _address(name) is None and len(names) < NAMES_EACH:
            names.setdefault(name.lower(), AddressName(one.address, name, one.source))
    return tuple(name for names in chosen.values() for name in names.values())


def names_in(network: str, names: Iterable[AddressName]) -> tuple[str, ...]:
    """The names of the addresses in this network, once each."""
    inside = ip_network(network)
    return tuple(dict.fromkeys(n.name for n in names if ip_address(n.address) in inside))
