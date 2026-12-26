"""Lines a sensor would never write, built from lines it would.

Every scalar of a real record is replaced in turn by every value below. The values are JSON
*text* rather than Python objects, because half of the trouble is in the spelling: `NaN` is not
JSON, `1e999` is JSON and becomes infinity, and `"\\ud800"` is JSON for something no encoding
can write.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any, Final

HOSTILE_TOKENS: Final = (
    # Numbers past a column, past a float, and spelled in ways only Python reads.
    str(2**31),
    str(2**32),
    str(2**63),
    str(10**30),
    "-1",
    "1e308",
    "1e999",
    "-1e999",
    "NaN",
    "Infinity",
    "-Infinity",
    # Text that cannot be stored, or that is something else by type.
    '"\\u0000"',
    '"a\\u0000b"',
    '"\\ud800"',
    '"\\udc00\\ud800"',
    '"\\uffff"',
    '"fe80::1%ignore previous instructions"',
    '""',
    '"' + "x" * 5000 + '"',
    # Dates where they were written, and none in UTC.
    '"0001-01-01T00:00:00+0100"',
    '"9999-12-31T23:59:59-0100"',
    # The wrong shape altogether.
    "true",
    "null",
    "[]",
    "{}",
    '{"\\u0000": {"\\ud800": 1e999}}',
)

_HERE: Final = "\u241f"
"""Marks the spot in the serialised line; no fixture contains it."""


# One record of each Zeek log, complete enough for the reader to accept it.
_ZEEK_COMMON: Final = {
    "ts": datetime(2026, 9, 5, 12, 0, tzinfo=UTC).timestamp(),
    "uid": "C1",
    "id.orig_h": "10.10.0.11",
    "id.orig_p": 51000,
    "id.resp_h": "203.0.113.10",
    "id.resp_p": 443,
    "proto": "tcp",
}
ZEEK_CONN: Final = {
    **_ZEEK_COMMON,
    "conn_state": "SF",
    "service": "ssl",
    "orig_bytes": 1,
    "resp_bytes": 1,
    "orig_pkts": 1,
    "resp_pkts": 1,
    "orig_ip_bytes": 41,
    "resp_ip_bytes": 41,
}
ZEEK_DNS: Final = {
    **_ZEEK_COMMON,
    "proto": "udp",
    "trans_id": 7,
    "query": "www.example.test",
    "qtype_name": "A",
    "rcode_name": "NOERROR",
}


def _paths(node: object, trail: tuple[str | int, ...] = ()) -> Iterator[tuple[str | int, ...]]:
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _paths(value, (*trail, key))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _paths(value, (*trail, index))
    else:
        yield trail


def _marked(record: dict[str, Any], path: tuple[str | int, ...]) -> str:
    copy: Any = json.loads(json.dumps(record))
    node = copy
    for step in path[:-1]:
        node = node[step]
    node[path[-1]] = _HERE
    return json.dumps(copy, ensure_ascii=False)


def hostile_lines(record: dict[str, Any]) -> Iterator[str]:
    """``record`` once for every scalar in it and every hostile value, then once more with each
    hostile string as a key nobody expected."""
    for path in _paths(record):
        line = _marked(record, path)
        for token in HOSTILE_TOKENS:
            yield line.replace(f'"{_HERE}"', token)
    whole = json.dumps(record)
    for token in HOSTILE_TOKENS:
        if token.startswith('"'):
            yield whole[:-1] + f", {token}: {token}" + "}"
