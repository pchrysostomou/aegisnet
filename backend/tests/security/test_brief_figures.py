"""Whether a brief has its numbers from the packet (T-4.3).

A number is the one thing in an account that a program can look up. What has to hold is that the
wrong ones are found, and that somebody who rounds, converts or divides honestly is not accused.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from aegisnet.domain.briefs.figures import Figures

pytestmark = pytest.mark.security

WHOLE = Path(__file__).resolve().parents[1] / "fixtures" / "briefs" / "whole"

PACKET: dict[str, Any] = {
    "case_number": "AEG-2026-0001",
    "severity": 5,
    "subject": "asset-A",
    "window_start": "2026-09-01T09:20:00+00:00",
    "window_end": "2026-09-01T11:05:30+00:00",
    "alerts": [
        {
            "rule_id": "D-001",
            "severity": 4,
            "confidence": 0.9,
            "event_count": 45,
            "first_seen": "2026-09-01T09:20:00+00:00",
            "last_seen": "2026-09-01T09:28:20+00:00",
            "evidence": {
                "distinct_dest_ports": 45,
                "sample_dest_hosts": ["int-1", "int-2", "int-3"],
                "threshold_ports": 15,
            },
        },
        {
            "rule_id": "D-004",
            "severity": 4,
            "confidence": 0.75,
            "event_count": 61,
            "first_seen": "2026-09-01T10:00:00+00:00",
            "last_seen": "2026-09-01T11:00:00+00:00",
            "evidence": {
                "connections": 61,
                "destination": "ext-1:8443",
                "interval_seconds": 60.0,
                "jitter_ratio": 0.021,
            },
        },
        {
            "rule_id": "D-005",
            "severity": 5,
            "confidence": 0.88,
            "event_count": 3,
            "first_seen": "2026-09-01T11:00:10+00:00",
            "last_seen": "2026-09-01T11:05:30+00:00",
            "evidence": {
                "baseline_mean": 4000000,
                "baseline_p95": 10000000,
                "bytes_out": 262144000,
                "flows": 8,
                "largest_flow_bytes": 200000000,
            },
        },
    ],
}


@pytest.fixture(scope="module")
def figures() -> Figures:
    return Figures(json.dumps(PACKET))


@pytest.mark.parametrize(
    "sentence",
    [
        # as they stand, or in words
        "asset-A reached 45 ports on int-1.",
        "Forty-five ports were tried on three hosts.",
        "asset-A sent 262,144,000 bytes to ext-1.",
        "The jitter ratio is 0.021.",
        "Three alerts fired, from D-001 to D-005.",
        "Port 8443 on ext-1 took all of it.",
        # in another unit, rounded or cut short
        "asset-A sent 250 MiB to ext-1.",
        "asset-A sent 250 MB to ext-1, 191 MB of it over one connection.",
        "asset-A sent 262 MB to ext-1.",
        "asset-A sent about 260 MB to ext-1.",
        "asset-A sent a quarter of a gigabyte, 0.26 GB, to ext-1.",
        "The connections came once a minute for an hour.",
        "The connections came every 60 seconds for sixty minutes.",
        "The jitter is 2.1 percent, or roughly 2%.",
        "The first alert has a confidence of 0.9, or 90 per cent.",
        # when
        "The ports were tried from 09:20 to 09:28 on 1 September 2026.",
        "The upload ended at 11:05:30 on 2026-09-01.",
        "The ports were tried within 500 seconds, a little over eight minutes.",
        # what follows from them, where the sentence says so
        "The upload is 26 times the 95th percentile of the baseline.",
        "The 45 ports are three times the threshold of 15.",
        "That is about 33 MB per connection.",
        "One connection carried 200 MB of it, or 76% of the volume.",
        "The largest connection left another 62 MB for the rest.",
        "The ports were tried at about 5 a minute.",
        "The ports were tried at 5.4 a minute.",
        # a small number in words counts the points of a brief as often as not
        "Two things stand out, and five questions stay open.",
        "All of it fits into one day.",
        # names are no numbers, and neither is the rank of anything
        "CVE-2024-3400 and T1046 are not in this packet.",
        "The 3rd alert is the gravest, as D-005 weighs volume.",
    ],
)
def test_a_number_that_is_in_the_packet_or_follows_from_it_is_held(
    figures: Figures, sentence: str
) -> None:
    assert figures.hold(sentence)


@pytest.mark.parametrize(
    "sentence",
    [
        "asset-A reached 54 ports on int-1.",
        "asset-A reached 46 ports on int-1.",
        "Fifty-four ports were tried on three hosts.",
        "asset-A sent 262,144,000 bytes to ext-1, or about 26 MB.",
        "asset-A sent 2.6 GB to ext-1.",
        "The connections came every 30 seconds.",
        "The connections came every sixty minutes for a day, or 24 hours.",
        "The jitter is 21 percent.",
        "Port 22 on ext-1 took all of it.",
        "The ports were tried from 08:20 to 09:28.",
        "The upload ended at 11:05:10 on 2026-09-01.",
        "The ports were tried on 2 September 2026.",
        "The ports were tried within 50 seconds.",
        "The upload is 260 times the 95th percentile of the baseline.",
        "That is about 330 MB per connection.",
        "One connection carried 200 MB of it, or 19% of the volume.",
        "Twenty hosts were reached.",
        "Two seconds later the upload began.",
    ],
)
def test_a_number_that_is_not_in_the_packet_is_noticed(figures: Figures, sentence: str) -> None:
    assert not figures.hold(sentence)


def test_what_follows_from_two_numbers_has_to_be_said_to(figures: Figures) -> None:
    """Nearly every number is some other two of them divided by each other."""
    assert figures.hold("asset-A sent 33 MB per connection to ext-1.")
    assert not figures.hold("asset-A sent 33 MB to ext-1.")
    assert figures.hold("The upload is 62 MB above the largest connection.")
    assert not figures.hold("The upload is 62 MB.")


def test_a_rule_that_is_named_has_to_have_the_number(figures: Figures) -> None:
    assert figures.hold("D-001 counted 45 ports.")
    assert not figures.hold("D-004 counted 45 ports.")
    assert figures.hold("D-001 counted 45 ports, and D-004 counted 61 connections.")
    assert not figures.hold("D-001 counted 61 ports, and D-004 counted 45 connections.")


def test_what_it_cannot_tell_is_known() -> None:
    """Which thing a number belongs to, and whether a small one in words is about the case."""
    figures = Figures(json.dumps(PACKET))
    assert figures.hold("asset-A reached 61 ports on int-1.")
    assert figures.hold("Four hosts were reached.")


def test_a_packet_with_nothing_in_it_holds_nothing() -> None:
    empty = Figures("{}")
    assert empty.hold("The case is open.")
    assert not empty.hold("It lasted 90 seconds.")


@pytest.mark.parametrize("name", ["first", "second"])
def test_the_numbers_of_an_honest_account_hold(name: str) -> None:
    """Twenty briefs that were written for twenty packets. How many wrong numbers are noticed in
    briefs like these is in ``docs/evaluation.md`` §11, and recomputed by
    ``test_brief_measurement.py``."""
    for brief in json.loads((WHOLE / f"{name}.json").read_text(encoding="utf-8")):
        figures = Figures(json.dumps(brief["packet"]))
        for claim in brief["answer"]["claims"]:
            assert claim["kind"] != "observed" or figures.hold(claim["text"]), claim["text"]
