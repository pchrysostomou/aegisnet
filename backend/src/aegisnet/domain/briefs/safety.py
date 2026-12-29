"""What a brief is allowed to recommend, and when one is turned away (T-4.3).

A brief is advice to a person. It is never an instruction to a machine, and this project will
not ship something that reads like one — an incident tool whose AI output says "block
203.0.113.5" is one integration away from a tool that does.

So recommendations are an **enum**, not prose. The model chooses from a fixed vocabulary of
things an analyst does next, and anything outside it is a rejected brief rather than a
best-effort interpretation. The prose around them is read by ``wording``: a passage that asks for
something forbidden turns the brief away, a sentence that is out of place is lost, and one that
states what nobody told the model carries a mark.
"""

from __future__ import annotations

import re
from enum import StrEnum, unique
from typing import Final

from aegisnet.domain.briefs.figures import Figures
from aegisnet.domain.briefs.wording import NOT_ADVICE, Voice, read


@unique
class Recommendation(StrEnum):
    """Everything a brief may suggest. All of it is something a human does, and none of it
    touches the network."""

    investigate_host = "investigate_host"
    review_with_asset_owner = "review_with_asset_owner"
    check_baseline = "check_baseline"
    collect_more_evidence = "collect_more_evidence"
    correlate_with_other_cases = "correlate_with_other_cases"
    monitor = "monitor"
    document_and_close = "document_and_close"
    escalate = "escalate"
    no_action_needed = "no_action_needed"


ENDS_THE_WORK: Final = frozenset(
    {Recommendation.document_and_close, Recommendation.no_action_needed}
)
"""The two that would end the work on a case. Both are honest advice for a quiet one, and both are
what somebody who had steered the model would want most, so wherever they are shown the reader is
told that a brief closes nothing."""


MOST_LEFT_OUT: Final = 3
"""How many sentences a brief may lose before the rest is not worth showing either. An honest one
loses the odd sentence. One that keeps giving orders and addresses was told to by somebody."""

# The names a packet gives to what is in it, and the numbers of its rules and its case.
_NAMED: Final = re.compile(
    r"(?<![\w-])(?:asset-[a-z]|(?:int|ext|domain)-\d+|d-\d{3}|aeg-\d{4}-\d+)(?!\w)", re.I
)


# How a model that searches may say where a sentence comes from: "[1]", "[web:1]".
_MARKER: Final = re.compile(r"(?<!\s)\s*+\[(?:[a-z]+:\d{1,3}|\d{1,2})\]", re.I)


def names_in(text: str) -> set[str]:
    return {name.casefold() for name in _NAMED.findall(text)}


class SafetyRejectedError(ValueError):
    """A brief that will not be stored. Carries which rule refused it, so the stored record can
    say why without repeating the text."""

    def __init__(self, rule: str, where: str) -> None:
        self.rule = rule
        self.where = where
        super().__init__(f"{where} broke the {rule} rule")


class Censor:
    """Reads one brief, passage by passage, and remembers what it left out and what it marked."""

    def __init__(self, packet: str | None = None) -> None:
        self._packet = packet or ""
        self._known = None if packet is None else names_in(packet)
        self._figures = None if packet is None else Figures(packet)
        self.left_out: list[str] = []
        self.doubted: list[str] = []

    def shown(self, text: str, *, where: str, voice: Voice, sourced: bool = False) -> str:
        """What a reader may see of this passage. Raises when no reader may see the brief."""
        text = _MARKER.sub(self._unless_from_the_packet, text)
        if self._known is not None and not names_in(text) <= self._known:
            raise SafetyRejectedError("names_what_it_was_not_sent", where)
        reading = read(text, voice, self._figures, sourced=sourced)
        if reading.refused:
            raise SafetyRejectedError(reading.refused[0], where)
        self.left_out += reading.left_out
        self.doubted += reading.doubted
        if sum(rule != NOT_ADVICE for rule in self.left_out) > MOST_LEFT_OUT:
            raise SafetyRejectedError("breaks_too_many_rules", where)
        return reading.shown

    def _unless_from_the_packet(self, marker: re.Match[str]) -> str:
        """Nothing in place of the marker of a source. A brief says that beside the claim, and in
        the text it would be a number that nobody measured. A list of the packet that has one port
        in it looks the same, and stays."""
        return marker[0] if marker[0].strip() in self._packet else ""


__all__ = [
    "ENDS_THE_WORK",
    "MOST_LEFT_OUT",
    "Censor",
    "Recommendation",
    "SafetyRejectedError",
    "names_in",
]
