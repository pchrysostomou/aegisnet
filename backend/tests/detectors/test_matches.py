"""Whose word a signature's match is: who had called whom, and who had sent the packet."""

from __future__ import annotations

from dataclasses import replace
from ipaddress import ip_address, ip_network

import pytest

from aegisnet.domain.detectors.matches import brought_in, call_behind, is_an_answer, parse_outer
from aegisnet.domain.enums import EventType
from aegisnet.domain.ports import EventRow
from tests.detectors.conftest import WINDOW_START, flow_row

pytestmark = pytest.mark.unit

CLIENT, SERVER = "10.10.0.81", "198.51.100.23"
QUESTION = flow_row(WINDOW_START, CLIENT, SERVER, 53, event_type=EventType.alert)


def test_an_answer_is_told_from_the_side_of_whoever_asked() -> None:
    client, server = ip_address(CLIENT), ip_address(SERVER)
    answer = replace(
        QUESTION, src_ip=server, src_port=53, dest_ip=client, dest_port=40000, direction="to_client"
    )
    assert call_behind(QUESTION) == call_behind(answer) == (client, server, 53)
    assert is_an_answer(answer) and not is_an_answer(QUESTION)
    assert is_an_answer(replace(answer, pkts_toserver=None)), "a record without counters"
    unasked = replace(answer, pkts_toserver=0)
    assert not is_an_answer(unasked) and call_behind(unasked) == (server, client, 40000)


def test_a_wrapped_packet_belongs_to_whoever_sent_the_outer_one() -> None:
    def from_to(sender: str, receiver: str) -> EventRow:
        return replace(QUESTION, wrapped_in=(ip_address(sender), ip_address(receiver)))

    stranger, ours, router, provider = "203.0.113.9", "10.10.0.1", "2001:db8::2", "2001:db8:a::1"
    assert brought_in(from_to(stranger, ours))
    assert not brought_in(QUESTION) and not brought_in(from_to(ours, stranger))
    assert not brought_in(from_to(stranger, ours), (ip_network("203.0.113.0/24"),))
    # A provider wraps all the traffic of the house, and the sensor stands in front of the router.
    assert not brought_in(from_to(router, provider)) and not brought_in(from_to(provider, router))
    # Once the router's address is known as ours, the provider's has to be as well.
    home = [ip_network(f"{address}/128") for address in (router, provider)]
    assert brought_in(from_to(provider, router), tuple(home[:1]))
    assert not brought_in(from_to(provider, router), tuple(home))


def test_the_ends_of_the_outer_packet_are_addresses_or_unknown() -> None:
    stranger = "2001:0db8:0000:0000:0000:0000:0000:0009"
    assert parse_outer(stranger, "10.10.0.1") == (
        ip_address("2001:db8::9"),
        ip_address("10.10.0.1"),
    )
    for odd in ("", "somebody", None, 7, ["203.0.113.9"]):
        assert parse_outer(odd, "10.10.0.1") is None and parse_outer(stranger, odd) is None
