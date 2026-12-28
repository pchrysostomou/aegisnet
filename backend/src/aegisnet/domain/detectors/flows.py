"""What a flow record says about the other end of a conversation.

D-001 asks whether a connection got anywhere, because a scan is mostly attempts that did not.
Counting packets cannot answer it, because a refusal is a packet too, and neither can sizes,
because a health check that opens and closes a connection weighs as little as a refusal does. The
sensor knows: it writes the union of the TCP flags it saw in each direction, and a side that never
got past SYN was never let in.
"""

from __future__ import annotations

import re
from typing import Final

from aegisnet.domain.ports import EventRow

SYN: Final = 0x02
ACK: Final = 0x10
"""A sensor that has many signatures closes its books on a connection with a packet of its own, and
Suricata 7 adds the ACK of that packet to what the client sent (ADR-046)."""
CONGESTION: Final = 0x40 | 0x80
"""ECE and CWR. A first packet may carry them to offer congestion notification."""
_FLAGS: Final = re.compile(r"[0-9A-Fa-f]{1,2}")
_STATUS: Final = re.compile(r"[1-9][0-9]{2}")
EMPTY_FRAME: Final = {4: 64, 6: 78}
"""The most that one packet without content weighs, a VLAN tag and padding included."""
FIRST_CLIENT_PORT: Final = 32_768
"""Whoever opens a connection is given a port of its own from here up by Linux, and from 49152 up by
other systems. Services listen below."""


def parse_tcp_flags(value: object) -> int | None:
    """Suricata writes the union as two hexadecimal digits. Anything else is unknown."""
    if isinstance(value, str) and _FLAGS.fullmatch(value):
        return int(value, 16)
    return None


def parse_http_status(value: object) -> int | None:
    """What a web server answered, in three digits. Anything else is unknown."""
    if isinstance(value, str) and _STATUS.fullmatch(value):
        return int(value)
    return None


def is_unanswered(event: EventRow) -> bool:
    """Whether an attempt to talk got nowhere: silence, or nothing but a refusal.

    For TCP the client sent SYN and never a word or a goodbye after it, and no SYN came back. A
    connection the sensor joined half-way has no SYN at all and is not an attempt, and one whose
    replies take a road the sensor does not see shows what the client said later, so it is not
    mistaken for a failure either. Where there are no flags to read (UDP, or a sensor that
    leaves them out), nothing came back at all. A record without counters says nothing.
    """
    sent, received = event.tcp_flags_toserver, event.tcp_flags_toclient
    if sent is None or received is None:
        return event.pkts_toclient == 0
    return sent & ~(CONGESTION | ACK) == SYN and not received & SYN


def joined_half_way(event: EventRow) -> bool:
    """Whether this is a conversation whose beginning the sensor did not see, because it was
    started later or had given a quiet connection up. Whichever side spoke next is then written
    down as the client, so the record does not say who called whom.

    A scan that leaves the opening out on purpose (FIN, NULL, Xmas, ACK) has no SYN either, but
    each of its probes is one packet with nothing in it. So is a service's last word on a
    connection that nobody used any more, and so is its question whether the client is still
    there. Those go to one of the ports that clients get, where hardly anything listens.
    """
    sent, received = event.tcp_flags_toserver, event.tcp_flags_toclient
    if event.src_ip is None or sent is None or received is None or (sent | received) & SYN:
        return False
    if (event.src_port or FIRST_CLIENT_PORT) < FIRST_CLIENT_PORT <= (event.dest_port or 0):
        return True
    return (
        bool(event.pkts_toclient)
        and (event.bytes_toserver or 0) > EMPTY_FRAME[event.src_ip.version]
    )
