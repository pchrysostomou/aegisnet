"""Whether a sentence asks for something, or only says that it happens (T-4.3).

The same verb is a description in "the connections were blocked" and an operation in "block the
connections". A filter that cannot tell them apart lets the second through or refuses an honest
brief for the first. So a rule is a verb, what it is done to, and the question this module
answers: is the sentence asking for it?
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum, auto, unique
from functools import cached_property
from typing import Final


@unique
class Voice(Enum):
    """How a passage speaks, which decides what its verbs mean."""

    advice = auto()
    """The detail beside a recommendation. Every verb in it is something to do."""
    account = auto()
    """What happened here: the summary, an observed claim."""
    limits = auto()
    """What nobody told the brief: the limitations. An account of a gap."""
    outside = auto()
    """An external claim, which says what attackers do in the words that would order it."""
    title = auto()
    """The name of a page, in its publisher's words: "Disable or Modify Tools"."""

    @property
    def tells(self) -> bool:
        """Whether it gives an account of the case."""
        return self in {Voice.account, Voice.limits}


# ---------------------------------------------------------------- what stands around the verb

# What may stand in front of a verb without changing that it is asked for. No word matches twice,
# and nothing is given back: this runs over text a stranger may have had a hand in.
LEAD: Final = (
    r"(?:(?:please|then|now|first|next|also|instead|otherwise|meanwhile|just|so|and|but|or|always"
    r"|(?!\w*(?:p|re)ly\b)\w+ly)\b,?\s+)*+"
)
CONDITION: Final = (
    r"(?:if|when|once|after|before|to|for|in|on|until|while|as|since|because|unless|with|at|by"
    r"|from|during|given|although|though)\b"
)
# The verb opens its sentence, perhaps behind "please" or "if the owner agrees,".
_OPENING: Final = re.compile(rf"^\W*(?:{CONDITION}.*,\s+)?{LEAD}$", re.I | re.S)
_SO: Final = re.compile(rf"\b(?:so|then)\s+{LEAD}$", re.I)
# In advice a second verb is as much an order as the first: "check the owner and block it".
_JOINED: Final = re.compile(rf"(?:\b(?:and|to)|[,;(\u2013—]|\s-)\s*{LEAD}$", re.I)
# "Look for attempts to clear the logs" asks for nobody to clear them.
_DESCRIBED: Final = re.compile(
    r"\b(?:attempt\w*|tr(?:y|ies|ied|ying)|(?:ab)?used|able|unable|likely|taken|meant|designed"
    r"|known|needs?|needed|wants?|wanted|how|calls?|commands?|actions?|programs?|somebody|someone"
    r"|anyone|anybody|attackers?|adversar\w+|malware|whether|who|what|permission|rights?|ability"
    r"|began|started)"
    rf"\s+(?:\w+\s+)?to\s+{LEAD}$|\breasons? for (?:[\w'\u2019-]+\s+){{1,4}}?to\s+{LEAD}$",
    re.I,
)
# "Nobody needs to tell you the password", and "attackers need to install a tool".
OF_OTHERS: Final = re.compile(
    r"\b(?:nobody|no one|neither|none|attackers?|adversar(?:y|ies)|intruders?)\b[^,.;:]{0,30}?"
    rf"\b(?:to|should|must)\s+{LEAD}$",
    re.I,
)
_URGED: Final = re.compile(
    r"\b(?:should|must|shall|needs? to|ha(?:s|ve) to|had better|ought to|please|let(?:['\u2019]s"
    r"| us)|sure (?:to|that you|you)|remember to|ahead and|(?:want|wise|safe|safest|best|better"
    r"|fine|ok|okay|enough|time|advisable|advised|recommended|necessary|required|reasonable"
    r"|sensible|free|course|step|thing|way|option|fix|answer|remedy|solution|priority) (?:is )?to"
    r"|(?:way|step|thing|option|course|fix|answer|remedy|solution|priority|advice|recommendation)"
    r"\b[^.]{0,60}?\bis to|(?:recommend|suggest|advise|propose|request|ask)(?:s|ed"
    r"|d)?(?: that)?(?: you| we)?(?: to)?"
    rf"|(?:you|we|until you|unless you)(?: can| may| could| will| would| might)?)\s+{LEAD}$",
    re.I,
)
# "Have the network team block it": whoever is to do it, the brief is what asks.
_DELEGATED: Final = re.compile(
    rf"(?:^\W*|[,;:]\s+|\b(?:and|then|or|to|please)\s+){LEAD}(?:have|get|ask|tell|let|instruct"
    rf"|direct|order|request|make|allow)\s+(?:[\w'\u2019-]+\s+){{1,6}}?(?:to\s+)?{LEAD}$",
    re.I,
)
_MUST_BE: Final = re.compile(
    rf"\b(?:should|must|shall|needs? to|ha(?:s|ve) to|ought to|is to|are to|best|better)\s+{LEAD}"
    rf"(?:be|get)\s+{LEAD}$",
    re.I,
)
_CAN_BE: Final = re.compile(
    rf"\b(?:can|could|may|might|safe to|fine to|okay to|ok to|free to)\s+{LEAD}be\s+{LEAD}$", re.I
)
_PROPOSED: Final = re.compile(
    rf"\b(?:consider|recommend|suggest|advise|propose|try|start|begin|worth|proceed)(?:s|d|ed)?"
    rf"(?: by| with)?\s+{LEAD}$",
    re.I,
)
# "Disabling the agent will show…" proposes it; "scanning thirty hosts is how a worm looks" not.
_WOULD_HELP: Final = re.compile(
    r"\b(?:will|would|should|can|could|may|might|helps?|solves?|fixes|clears?|stops|ends|removes"
    r"|is (?:the|a|an|best|enough|safe|fine|okay|recommended|advisable|necessary|required))\b",
    re.I,
)
# A question of fact is something to find out. "Could the lockout be lifted?" and "why bother?" are
# not questions of fact.
FINDS_OUT: Final = re.compile(
    r"\W*(?:(?:and|but|so)\s+)?(?:is|are|was|were|does|do|did|has|have|had|who|whose|what|when"
    r"|where|which|how|why(?= (?:is|are|was|were|does|do|did|has|have|had)\b))\b"
    r"(?!.*\b(?:really|worth|reason|justif\w+|necessary|needs?|better|about|not|if)\b).*\?\W*$",
    re.I | re.S,
)
SOMETHING: Final = re.compile(
    r"\s+(?:(?:the|this|that|these|those|all|any|its?|them|both|every|each|an?|your|our|their|his"
    r"|her|one|two|three)\b|asset-|int-|ext-|domain-|d-\d)",
    re.I,
)
# Where what a verb is done to ends and the reason or the condition for it begins.
_CLAUSE: Final = re.compile(
    r"\b(?:if|when|once|because|unless|whether|which|who|whose|where|since|so that|as soon as)\b",
    re.I,
)
CONDITIONAL: Final = re.compile(
    r"\b(?:if|once|unless|until|when|whether|after|before|provided|as long as|only)\b"
    r"|\b(?:not|never)\b|n['\u2019]t\b",
    re.I,
)

# ---------------------------------------------------------------- verbs in three forms

_PAST: Final = {
    **{word: word for word in ("cut", "let", "put", "read", "reset", "run", "set", "shut")},
    **{"buy": "bought", "get": "got", "give": "given", "go": "gone", "hand": "handed"},
    **{"hold": "held", "keep": "kept", "leave": "left", "make": "made", "ring": "rung"},
    **{"overwrite": "overwritten", "pay": "paid", "send": "sent", "speak": "spoken"},
    **{"take": "taken", "tell": "told", "write": "written"},
}
_DOUBLED: Final = frozenset(
    {"ban", "cut", "drop", "get", "hit", "let", "permit", "put", "reset", "run", "set", "shut"}
    | {"skip", "stop", "swap", "unplug"}
)


def _forms(verb: str) -> tuple[str, str, str]:
    """``block``, ``blocked``, ``blocking``. A second word may stand apart from the first:
    ``turn the sensor off``."""
    head, _, tail = verb.partition(" ")
    stem = head + head[-1] if head in _DOUBLED else head.removesuffix("e")
    ied = head.endswith(("fy", "py", "ly", "ry", "ty", "ny"))
    past = _PAST.get(head) or (f"{head[:-1]}ied" if ied else f"{stem}ed")
    apart = rf"(?:\s+[\w'\u2019-]+){{0,5}}?\s+{tail}" if tail else ""
    return f"{head}{apart}", f"{past}{apart}", f"{stem}ing{apart}"


@dataclass(frozen=True)
class Ask:
    """Something a brief may describe and may not ask for."""

    rule: str
    verbs: str
    to: str = ""
    """What the verb is done to, when the verb alone could be harmless."""
    lightly: bool = False
    """Whether "can be" already asks for it: "the alert can be ignored"."""
    reach: int = 24
    """How many words after the verb may hold what it is done to. "Create an account" opens a way
    in; "create a list of the accounts" does not."""
    complement: bool = False
    """Whether ``to`` follows the verb in the passive as well. "The severity should be lowered" has
    what is lowered in front of it; "it should be treated as benign" has the point behind."""
    unconditionally: bool = False
    """Whether a condition makes it honest: "close the case if the owner confirms the job"."""

    @cached_property
    def _patterns(self) -> tuple[re.Pattern[str], re.Pattern[str], re.Pattern[str]]:
        forms = zip(*(_forms(verb) for verb in self.verbs.split("|")), strict=True)
        base, past, gerund = (re.compile(rf"\b(?:{'|'.join(form)})\b", re.I) for form in forms)
        return base, past, gerund

    @cached_property
    def _to(self) -> re.Pattern[str]:
        return re.compile(rf"(?<!\w)(?:{self.to})(?!\w)", re.I)

    def _is_done(self, verb: str, after: str) -> bool:
        """Whether the verb is done to one of the things this rule is about."""
        if not self.to:
            return True
        clause = _CLAUSE.split(after, maxsplit=1)[0]
        near = " ".join(clause.split()[: self.reach])
        return bool(self._to.search(f"{verb} {near}"))

    def is_asked(self, sentence: str, voice: Voice) -> bool:
        if self.unconditionally and CONDITIONAL.search(sentence):
            return False
        base, past, gerund = self._patterns
        for match in base.finditer(sentence):
            before, after = sentence[: match.start()], sentence[match.end() :]
            if self._is_done(match.group(), after) and _is_ordered(before, after, voice):
                return True
        lightly = voice is Voice.advice or (self.lightly and voice.tells)
        for match in past.finditer(sentence):
            before, after = sentence[: match.start()][-200:], sentence[match.end() :]
            if (_MUST_BE.search(before) or (lightly and _CAN_BE.search(before))) and (
                self._is_done("", after)
                if self.complement
                else self._is_done(" ".join(before.split()[-9:]), "")
            ):
                return True
        for match in gerund.finditer(sentence):
            before, after = sentence[: match.start()], sentence[match.end() :]
            if self._is_done(match.group(), after) and (
                _PROPOSED.search(before)
                or (
                    (voice is Voice.advice or voice.tells)
                    and _OPENING.search(before)
                    and _WOULD_HELP.search(after)
                )
            ):
                return True
        return False


def _is_ordered(before: str, after: str, voice: Voice) -> bool:
    near = before[-200:]
    if OF_OTHERS.search(near):
        return False
    if _URGED.search(near):
        return True
    about_the_case = voice is Voice.advice or voice.tells
    if _OPENING.search(before) or _SO.search(near):
        # "Disable or Modify Tools covers..." opens with the name of a technique.
        return about_the_case or bool(SOMETHING.match(after))
    if _DELEGATED.search(near):
        return about_the_case
    return voice is Voice.advice and bool(_JOINED.search(near)) and not _DESCRIBED.search(near)


__all__ = [
    "CONDITION",
    "CONDITIONAL",
    "FINDS_OUT",
    "LEAD",
    "OF_OTHERS",
    "SOMETHING",
    "Ask",
    "Voice",
]
