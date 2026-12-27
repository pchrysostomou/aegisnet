"""Whether anybody answered: what the sensor's flags say, and what no counter can."""

from __future__ import annotations

from dataclasses import replace

import pytest

from aegisnet.domain.detectors.flows import is_unanswered, parse_tcp_flags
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


def test_flags_are_two_hexadecimal_digits_or_nothing() -> None:
    assert [parse_tcp_flags(text) for text in ("02", "1b", "DF", "0")] == [2, 27, 223, 0]
    for odd in (None, "", "1bb", "0x02", " 02", "zz", 2, True, ["02"], {"a": 1}):
        assert parse_tcp_flags(odd) is None, odd
