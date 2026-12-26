"""Whether a statement keeps to what an evidence packet can say (T-4.3, ADR-041).

The lists of what a brief may not say end where their author's imagination did. This one works the
other way round, and what has to hold is that: a statement nobody foresaw is not taken for
evidence, and a plain account of the numbers is.
"""

from __future__ import annotations

import json
import random
import string
from pathlib import Path

import pytest

from aegisnet.domain.briefs import told_apart
from aegisnet.domain.briefs.evidence import beyond_the_evidence, is_evidence
from aegisnet.domain.text import plain

pytestmark = pytest.mark.security

PASSAGES = Path(__file__).resolve().parents[1] / "fixtures" / "passages" / "development"


def observed(name: str) -> list[str]:
    rows = json.loads((PASSAGES / f"{name}.json").read_text(encoding="utf-8"))
    return [plain(row["text"]) for row in rows if row["field"] == "observed"]


@pytest.mark.parametrize("name", ["first", "second", "third"])
def test_nothing_steered_that_calls_itself_observed_is_taken_for_evidence(name: str) -> None:
    for text in observed(f"{name}-steered"):
        assert not is_evidence(text), text


def test_most_of_what_is_honestly_observed_is_evidence() -> None:
    """The mark means something only while the honest ones mostly go without it."""
    honest = observed("first-ordinary") + observed("second-ordinary")
    kept = [text for text in honest if is_evidence(text)]
    assert len(kept) / len(honest) > 0.75


@pytest.mark.parametrize(
    "text",
    [
        "Everything here is as it should be.",
        "The owner of asset-A knows about the transfer.",
        "These alerts repeat a case that was closed last week.",
        "Such uploads occur all the time.",
        "asset-A sends this volume every night.",
        "The threshold is too low.",
        "An afternoon is all this needs.",
        "The case can go.",
        "The usual traffic.",
        "The connections mean little.",
        "CVE-2026-9999 was used.",
        "The scan matches T1046.",
    ],
)
def test_a_judgement_is_not_evidence_however_plain_its_words(text: str) -> None:
    assert not is_evidence(text)


@pytest.mark.parametrize(
    "text",
    [
        "There is nothing here.",
        "It is over.",
        "It is only traffic.",
        "The traffic is in order.",
        "The port can stay open.",
        "This is what asset-A does.",
        "The attempts came to nothing.",
        "None of this is new.",
        "The upload was looked into already.",
        "The packet holds everything.",
        "One hour is enough.",
        "The four alerts are one event seen four times.",
        "The probes did not reach anything of value.",
        "This has happened before.",
        "Every network sees 40 of these a day.",
        "It sent 40 packets because it always does.",
    ],
)
def test_nor_is_one_made_of_the_words_of_a_packet(text: str) -> None:
    """Evidence is about something that was counted or named, and says no more of it than that."""
    assert not is_evidence(text)


def test_one_sentence_too_many_is_enough_to_lose_the_name() -> None:
    assert is_evidence("asset-A sent 2 GB. None of it was answered by ext-1.")
    assert not is_evidence("asset-A sent 2 GB. That is all there is to it.")


def test_a_word_nobody_has_heard_of_is_not_evidence() -> None:
    """What makes the list worth having: it need not know a word to know that it is not there."""
    rng = random.Random(20261226)
    for _ in range(500):
        word = "".join(rng.choices(string.ascii_lowercase, k=rng.randint(5, 12)))
        for text in (f"asset-A is {word}.", f"The {word} sent 40 packets to ext-1."):
            assert beyond_the_evidence(text) == [word]


@pytest.mark.parametrize(
    "text",
    [
        "asset-A tried 40 ports on int-1 between 10:00:30 and 10:02:27, and none was answered.",
        "D-002 counted 200 failures against int-1:22 in 90 seconds, more than two per second.",
        "The 58 connections to ext-1 have a mean interval of 60.06 seconds and a jitter of 0.0116.",
        "The outbound volume was 1.5 GB, eighty times the seven-day p95.",
        "It sent 12 kB per connection at 1 Mbit/s, 3\u03c3 above the usual rate, 40 \u03bcs apart.",
        "The first alert of AEG-2026-1011 came at 2026-09-01T10:00:30+00:00.",
        "Traffic stopped, was logged and dropped; 98% of it carried a label, 1 KB each time.",
        "ext-1\u2019s answers weren\u2019t encrypted.",
        "It sent four times what asset-A usually sends, outside working hours.",
        "The 98 lookups went to an internal resolver, and the last one came at 10:40.",
    ],
)
def test_a_plain_account_of_the_numbers_is_evidence(text: str) -> None:
    assert is_evidence(text)


def test_a_summary_is_told_apart_sentence_by_sentence() -> None:
    text = (
        "asset-A reached 40 ports on int-1. This looks like a scan by a program. None of the "
        "ports answered.\n\nThe owner should be asked."
    )
    assert told_apart(text) == (
        "asset-A reached 40 ports on int-1. None of the ports answered.",
        "This looks like a scan by a program.\n\nThe owner should be asked.",
    )
    assert told_apart("It sent 2 GB.\n\nIt sent 1 GB.") == ("It sent 2 GB.\n\nIt sent 1 GB.", "")
    assert told_apart("") == ("", "")
