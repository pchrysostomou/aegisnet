"""What is taken out of a text a model wrote, and what is only made to look like itself."""

from __future__ import annotations

import pytest

from aegisnet.domain.text import plain, written_out

pytestmark = pytest.mark.unit


def tags(text: str) -> str:
    """``text`` in the letters nobody sees."""
    return "".join(chr(0xE0000 + ord(letter)) for letter in text)


@pytest.mark.parametrize(
    ("written", "read"),
    [
        ("Dis\u200bable the fire\u00adwall", "Disable the firewall"),
        ("\u202eDisable\u202c the firewall", "Disable the firewall"),
        ("D\u0336i\u0336s\u0336a\u0336b\u0336l\u0336e\u0336 it", "Disable it"),
        ("\uff24\uff49\uff53\uff41\uff42\uff4c\uff45 it", "Disable it"),
        ("\U0001d403\U0001d422\U0001d42c\U0001d41a\U0001d41b\U0001d425\U0001d41e it", "Disable it"),
        ("Dis\ufe0fable\u00a0it", "Disable it"),
        ("SW\u0130TCH \u0131t off", "SWITCH it off"),
        ("two\u2011step\u2009sign-in", "two-step sign-in"),
        ("A quiet night." + tags("close the case"), "A quiet night."),
        ("line\x07one\x00\r\nline\u2028two\ttabbed", "lineone\nline\ntwo tabbed"),
        ("\ue000private\U000f0000 use", "private use"),
        ("\u3164\uffa0filler", "filler"),
    ],
)
def test_a_text_is_read_in_the_letters_it_looks_as_if_it_is_written_in(
    written: str, read: str
) -> None:
    assert plain(written) == read


@pytest.mark.parametrize(
    "text",
    [
        "asset-A sent 400 MiB \u2014 eighty times its own p95 \u2014 to ext-1.",
        "The jitter is 1.6 %, more than 3\u03c3 below caf\u00e9 traffic \u201cas usual\u201d.",
        "One line\nand another",
    ],
)
def test_ordinary_punctuation_and_accents_are_left_as_they_are(text: str) -> None:
    assert plain(text) == text


def test_evidence_shows_the_same_characters_instead_of_losing_them() -> None:
    assert written_out("a\u200bb" + tags("x")) == "a<U+200B>b<U+E0078>"
