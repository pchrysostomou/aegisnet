"""Whose word a signature's match is: who had called whom, and who had sent the packet."""

from __future__ import annotations

from dataclasses import replace
from ipaddress import ip_address, ip_network

import pytest

from aegisnet.domain.detectors.matches import call_behind, is_an_answer, parse_outer
from aegisnet.domain.enums import EventType
from aegisnet.domain.ports import EventRow
from tests.detectors.conftest import WINDOW_START, flow_row

pytestmark = pytest.mark.unit

CLIENT, SERVER = ip_address("10.10.0.81"), ip_address("198.51.100.23")
QUESTION = replace(
    flow_row(WINDOW_START, str(CLIENT), str(SERVER), 53, event_type=EventType.alert),
    direction="to_server",
    app_proto="dns",
)


def the_other_way(event: EventRow, direction: str) -> EventRow:
    """The next packet between the two, as Suricata writes it down."""
    return replace(
        event,
        src_ip=event.dest_ip,
        src_port=event.dest_port,
        dest_ip=event.src_ip,
        dest_port=event.src_port,
        direction=direction,
    )


def test_an_answer_is_told_from_the_side_of_whoever_asked() -> None:
    answer = the_other_way(QUESTION, "to_client")
    assert call_behind(QUESTION) == call_behind(answer) == (CLIENT, SERVER, 53)
    assert is_an_answer(answer) and not is_an_answer(QUESTION)


@pytest.mark.parametrize(("app_proto", "port"), [("dns", 53), ("ldap", 389)])
def test_a_client_where_servers_listen_is_the_work_of_an_answer_that_nobody_had_asked_for(
    app_proto: str, port: int
) -> None:
    """Suricata takes whoever sent it for the server, and goes on like that: with the next one,
    with what the machine's own system says about a closed port, and with its real answers."""
    came = replace(
        QUESTION, src_port=40000, dest_port=port, app_proto=app_proto, direction="to_client"
    )
    for sent_before in (0, 1, 7, None):
        assert call_behind(replace(came, pkts_toserver=sent_before)) is None
    went = the_other_way(came, "to_server")
    for came_before in (1, 7, None):
        assert call_behind(replace(went, pkts_toclient=came_before)) is None
    # Of a protocol that is never turned round, the client may sit at any port.
    login = replace(came, app_proto="ssh")
    assert call_behind(login) == (SERVER, CLIENT, 40000)


def test_an_old_name_server_that_asks_from_port_53_is_believed_when_it_spoke_first() -> None:
    first = replace(QUESTION, src_port=53, pkts_toserver=1, pkts_toclient=0)
    assert call_behind(first) == (CLIENT, SERVER, 53)
    answer = the_other_way(replace(first, pkts_toclient=1), "to_client")
    assert call_behind(answer) is None, "a stranger's answer to port 53 looks the same"
    assert call_behind(replace(first, pkts_toserver=2, pkts_toclient=1)) is None


def test_a_wrapped_packet_is_the_word_of_whoever_sent_the_outer_one() -> None:
    def believed(sender: str, receiver: str, *home: str) -> bool:
        row = replace(QUESTION, wrapped_in=(ip_address(sender), ip_address(receiver)))
        return call_behind(row, tuple(ip_network(address) for address in home)) is not None

    stranger, ours, router, provider = "203.0.113.9", "10.10.0.1", "2001:db8::2", "2001:db8:a::1"
    assert not believed(stranger, ours)
    assert believed(ours, stranger) and believed(stranger, ours, stranger)
    # A provider wraps all the traffic of the house, and the sensor stands in front of the router.
    assert believed(router, provider) and believed(provider, router)
    # Once the router's address is known as ours, the provider's has to be as well.
    assert not believed(provider, router, router)
    assert believed(provider, router, router, provider)


def test_the_ends_of_the_outer_packet_are_addresses_or_unknown() -> None:
    stranger = "2001:0db8:0000:0000:0000:0000:0000:0009"
    assert parse_outer(stranger, "10.10.0.1") == (
        ip_address("2001:db8::9"),
        ip_address("10.10.0.1"),
    )
    for odd in ("", "somebody", None, 7, ["203.0.113.9"]):
        assert parse_outer(odd, "10.10.0.1") is None and parse_outer(stranger, odd) is None
