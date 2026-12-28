"""Whether anybody answered, and whether anybody asked: what the sensor's flags say."""

from __future__ import annotations

from dataclasses import replace

import pytest

from aegisnet.domain.detectors.flows import (
    is_unanswered,
    joined_half_way,
    parse_http_status,
    parse_tcp_flags,
)
from tests.detectors.conftest import WINDOW_START, flow_row

pytestmark = pytest.mark.unit

SILENCE = flow_row(WINDOW_START, "10.10.0.7", "198.51.100.7", 23)


@pytest.mark.parametrize(
    ("sent", "received", "packets_back", "unanswered", "why"),
    [
        (0x02, 0x00, 0, True, "nothing came back"),
        (0x02, 0x14, 1, True, "a reset is a packet, and it is a refusal"),
        (0x02, 0x04, 3, True, "refused three times"),
        (0xC2, 0x14, 1, True, "a first packet may offer congestion notification"),
        (0x02, 0x00, 1, True, "an ICMP error is counted as a reply and carries no flags"),
        (0x12, 0x00, 0, True, "the ACK is of the sensor's own last packet (Suricata 7)"),
        (0x12, 0x14, 1, True, "and so it is after a refusal"),
        (0x1A, 0x00, 0, False, "the client had something to say, so somebody had let it in"),
        (0x02, 0x12, 1, False, "the server said yes and the client never went on"),
        (0x06, 0x12, 1, False, "a half-open scan found an open door"),
        (0x13, 0x13, 3, False, "opened and closed without a word, but opened"),
        (0x1B, 0x1B, 6, False, "a conversation"),
        (0x1B, 0x00, 0, False, "the replies take a road the sensor does not see"),
        (0x00, 0x00, 0, False, "a connection the sensor joined half-way"),
    ],
)
def test_the_flags_of_a_tcp_connection_decide(
    sent: int, received: int, packets_back: int, unanswered: bool, why: str
) -> None:
    flow = replace(
        SILENCE, tcp_flags_toserver=sent, tcp_flags_toclient=received, pkts_toclient=packets_back
    )
    assert is_unanswered(flow) is unanswered, why


def test_without_flags_silence_is_all_there_is_to_go_by() -> None:
    bare = replace(SILENCE, tcp_flags_toserver=None, tcp_flags_toclient=None)
    assert is_unanswered(replace(bare, proto="UDP", pkts_toclient=0))
    assert not is_unanswered(replace(bare, proto="UDP", pkts_toclient=1))
    assert not is_unanswered(replace(bare, pkts_toclient=None)), "no counters, no claim"
    assert is_unanswered(replace(SILENCE, tcp_flags_toclient=None)), "half a pair is no pair"


@pytest.mark.parametrize(
    ("flags", "sent", "received", "half_way", "why"),
    [
        ((0x00, 0x00), (6, 384), (6, 354), True, "a pool of connections older than the sensor"),
        ((0x00, 0x00), (1, 74), (1, 54), True, "one line and its acknowledgement"),
        ((0x18, 0x10), (1, 74), (1, 54), True, "a sensor that picks connections up half-way"),
        ((0x00, 0x00), (1, 54), (1, 54), False, "a FIN, NULL, Xmas or ACK probe at a shut door"),
        ((0x00, 0x00), (1, 64), (1, 64), False, "the same with a VLAN tag and padding"),
        ((0x00, 0x00), (2, 128), (0, 0), False, "a probe that was repeated, as nothing came back"),
        ((0x1B, 0x1B), (6, 700), (6, 900), False, "a conversation the sensor saw from the start"),
        ((None, None), (6, 700), (6, 900), False, "UDP has no opening to miss"),
    ],
)
def test_a_conversation_joined_half_way_is_told_from_a_probe(
    flags: tuple[int | None, int | None],
    sent: tuple[int, int],
    received: tuple[int, int],
    half_way: bool,
    why: str,
) -> None:
    flow = replace(
        SILENCE,
        tcp_flags_toserver=flags[0],
        tcp_flags_toclient=flags[1],
        pkts_toserver=sent[0],
        bytes_toserver=sent[1],
        pkts_toclient=received[0],
        bytes_toclient=received[1],
    )
    assert joined_half_way(flow) is half_way, why


@pytest.mark.parametrize(
    ("src_port", "dest_port", "half_way", "why"),
    [
        (1433, 50_012, True, "a database gives up a connection that was quiet for an hour"),
        (22, 32_768, True, "the lowest port that Linux gives a client"),
        (40_000, 445, False, "an ACK scan"),
        (53, 443, False, "one that pretends to be a name server"),
        (53, 32_767, False, "something may listen there"),
        (40_000, 50_012, False, "nothing says which of the two is the service"),
        (None, 50_012, False, "the port was not written down"),
    ],
)
def test_an_empty_packet_from_a_service_to_a_client_is_no_probe(
    src_port: int | None, dest_port: int, half_way: bool, why: str
) -> None:
    flow = replace(
        SILENCE,
        tcp_flags_toserver=0,
        tcp_flags_toclient=0,
        src_port=src_port,
        dest_port=dest_port,
    )
    assert joined_half_way(flow) is half_way, why
    assert not joined_half_way(replace(flow, tcp_flags_toserver=0x02)), "a SYN opens something"


def test_an_empty_packet_weighs_more_over_ipv6() -> None:
    flow = replace(
        flow_row(WINDOW_START, "2001:db8::7", "2001:db8::9", 23),
        tcp_flags_toserver=0,
        tcp_flags_toclient=0,
        pkts_toclient=1,
    )
    assert not joined_half_way(replace(flow, bytes_toserver=74))
    assert joined_half_way(replace(flow, bytes_toserver=94))
    assert not joined_half_way(replace(flow, bytes_toserver=94, src_ip=None))


def test_flags_are_two_hexadecimal_digits_or_nothing() -> None:
    assert [parse_tcp_flags(text) for text in ("02", "1b", "DF", "0")] == [2, 27, 223, 0]
    for odd in (None, "", "1bb", "0x02", " 02", "zz", 2, True, ["02"], {"a": 1}):
        assert parse_tcp_flags(odd) is None, odd


def test_the_status_of_a_web_server_is_three_digits_or_nothing() -> None:
    assert [parse_http_status(text) for text in ("200", "301", "999")] == [200, 301, 999]
    for odd in (None, "", "20", "2000", "099", "OK", "٤٠٤", " 404", 404, True, ["404"]):
        assert parse_http_status(odd) is None, odd
