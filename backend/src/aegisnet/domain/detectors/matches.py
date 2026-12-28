"""Whose word a signature's match is.

Suricata names the two ends of the packet that matched and says whether the client or the server
had sent it. The rules that read matches (D-002 and D-006) ask who called whom, and somebody
outside can make it write down what nobody inside has done, in two ways. A packet that looks like
an answer is taken for one, even when nobody had asked. And a packet can come wrapped in another
one. Suricata opens those (VXLAN, Geneve, Teredo, GRE, IP in IP) and names the addresses that it
finds inside, which are whatever the sender wrote there.
"""

from __future__ import annotations

from ipaddress import ip_address
from typing import NamedTuple

from aegisnet.domain.assets import IPAddress
from aegisnet.domain.detectors.addresses import Networks, is_internal
from aegisnet.domain.ports import EventRow


class Call(NamedTuple):
    """Who opened a conversation, with whom, and at which port of theirs."""

    caller: IPAddress | None
    called: IPAddress | None
    port: int | None


def parse_outer(sender: object, receiver: object) -> tuple[IPAddress, IPAddress] | None:
    """Who had sent the outer packet, and to whom. Anything but two addresses is unknown."""
    if not isinstance(sender, str) or not isinstance(receiver, str):
        return None
    try:
        return ip_address(sender), ip_address(receiver)
    except ValueError:
        return None


def is_an_answer(event: EventRow) -> bool:
    """Whether the server's packet matched. One that comes before anybody has asked is no answer:
    whoever sent it opened the conversation."""
    return event.direction == "to_client" and event.pkts_toserver != 0


def call_behind(event: EventRow) -> Call:
    """A match is written down from the side of the packet, and that may be the server's."""
    if is_an_answer(event):
        return Call(event.dest_ip, event.src_ip, event.src_port)
    return Call(event.src_ip, event.dest_ip, event.dest_port)


def brought_in(event: EventRow, home: Networks = ()) -> bool:
    """Whether the packet came wrapped in one that somebody outside had sent to a machine inside.
    Which machines it names was then up to them. Some providers wrap all the traffic of a house
    (DS-Lite, 6in4). That goes between two addresses of which neither is known as inside, and
    what it says is believed."""
    if event.wrapped_in is None:
        return False
    sender, receiver = event.wrapped_in
    return not is_internal(sender, home) and is_internal(receiver, home)
