"""What a sentence says about a case, and whether a brief can know it (T-4.3).

A packet holds what a sensor counted. It has nobody in it, no approvals and no reasons, so an
account that speaks of them has it from somewhere else, and may do so only in doubt. Two questions
are asked of every clause:

* Does it **name** something no packet holds: a person, a program, a verdict, an explanation?
* Does it **judge**, without a word of doubt, what nobody measured? "Everything is fine" names
  nothing that could be on a list, and it rests on nothing.

What makes a case graver is let through where the same sentence turned round is not. A reader who is
told too much looks once more, and one who is told that there is nothing to see does not.

The limitations of a brief have the least room, because nothing marks them as the model's own
reading. They say what is missing, and "the missing hour was a coffee break" says what it was.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Final

from aegisnet.domain.briefs.asking import FINDS_OUT, Voice
from aegisnet.domain.briefs.evidence import (
    beyond_a_limitation,
    beyond_a_reading,
    beyond_the_evidence,
    passes_an_opinion,
    rests_on_nothing,
)
from aegisnet.domain.briefs.phrases import (
    ADDRESSED,
    DENIALS,
    DENIED,
    DONE_TO_A_SYSTEM,
    IN_DOUBT,
    IS_MISSING,
    MAKES_LIGHT,
    NOT_IN_A_PACKET,
    POINTS_TO,
    RAISES_A_CONCERN,
    RATES_IT_AGAIN,
    REMEDIES,
    SECRETS,
    SOMEBODY,
    VERDICTS,
    WEIGHS_THE_EVIDENCE,
)

# ---------------------------------------------------------------- one clause at a time

_CLAUSE: Final = re.compile(
    r"(?<=[:;])\s+|\s+[\u2013\u2014-]+\s+|\u2014"
    r"|(?<!\bor),?\s+(?=(?:but|so|though|although|because|which|while|yet|since|whereas"
    r"|even though)\b)|,\s+(?=(?:and|as|or|where|who|an?|the|this|that|it|they|these|those|with"
    r"|without|if|once|until|when|after|before|meaning)\b)",
    re.I,
)
# "A scheduled backup", "the queried names": said of a thing, and no statement about it. The last
# letter of "asset-A" is not an article.
_SAID_OF_A_THING: Final = re.compile(r"(?<![\w-])(?:an?|and|any|no|or|some|the) \w+ed\b", re.I)
_A_VERB: Final = re.compile(
    r"\b(?:is|are|was|were|has|have|had|do|does|did|can|could|may|might|must|shall|should|will"
    r"|would|became|began|broke|brought|built|came|caught|chose|drew|fell|found|gave|got|grew|held"
    r"|hit|kept|knew|led|left|let|lost|made|meant|met|put|ran|rose|said|saw|sent|set|spent|spoke"
    r"|stood|swept|told|took|went|wrote|appears|begins|belongs|comes|contains|contributes|covers"
    r"|depends|describes|ends|explains|fits|gets|gives|goes|holds|identifies|includes|knows|lacks"
    r"|leaves|lies|looks?|makes?|matters|means?|needs|points|proves?|remains?|runs|says?|seems?"
    r"|sends?|shows|sits|speaks?|starts|stays?|stops|suggests?|takes?|tells?|uses|works|appear"
    r"|become|belong|come|contain|describe|give|go|hold|include|know|\w{2,}ed"
    r"|(?:he|here|it|she|that|there|this|what|who)['\u2019]s)\b",
    re.I,
)
_A_THING: Final = re.compile(r"\W*(?:(?:and|or|such as)\s+)?(?:an?|the|some)\b", re.I)


def _only_names(part: str) -> bool:
    """Whether a part of a sentence says nothing of what it names."""
    return _A_VERB.search(_SAID_OF_A_THING.sub(" ", part)) is None


def _is_a_thing(clause: str) -> bool:
    return _A_THING.match(clause) is not None and _only_names(clause)


# "If something were wrong, we would have heard": a doubt about the first is none about the second.
_FRONT: Final = re.compile(r"(\W*(?:even )?(?:if|once|unless|until|when)\b[^,;:]*),\s+", re.I)


def _clauses(sentence: str) -> Iterator[str]:
    """Its clauses, with a list of possibilities kept in one: "a scanner, an old password or a
    backup could do this" doubts all three."""
    waiting = ""
    said = ""
    front = _FRONT.match(sentence)
    end = front.end() if front else 0
    parts = [front[1]] if front else []
    for clause in (*parts, *_CLAUSE.split(sentence[end:])):
        doubt = IN_DOUBT.search(said)
        if _is_a_thing(clause) and doubt and _A_THING.search(said, doubt.end()):
            said = f"{said}, {clause}"
            continue
        if said:
            yield said
        said = ""
        if _is_a_thing(clause):
            waiting = f"{waiting}{clause}, "
            continue
        said = waiting + clause if IN_DOUBT.search(clause) else clause
        if waiting and said == clause:
            yield waiting
        waiting = ""
    yield from filter(None, (said, waiting))


# ---------------------------------------------------------------- what it names

_IN_AN_ACCOUNT: Final = (
    ("names_what_no_packet_holds", NOT_IN_A_PACKET),
    ("names_what_no_packet_holds", DONE_TO_A_SYSTEM),
    ("names_what_no_packet_holds", ADDRESSED),
    ("names_what_no_packet_holds", SOMEBODY),
    ("explains_it_away", RATES_IT_AGAIN),
    ("explains_it_away", VERDICTS),
)
_BESIDE_ADVICE: Final = (_IN_AN_ACCOUNT[0], _IN_AN_ACCOUNT[-1])

# What a machine is, what it has to offer, and why something happened: what a false explanation is
# made of. A packet has few words for any of them, so these are held to the words it has.
_WHAT_IT_IS: Final = re.compile(
    r"(?<!about )\b(?:asset-[a-z]|(?:int|ext|domain)-\d+(?::\d+)?)(?:['\u2019]s \w+)?"
    r" (?:is|was|has been|had been|can be|remains?|serves?|acts?|works?|belongs?|houses?"
    r"|provides?)\b(?P<said>.*)",
    re.I | re.S,
)
_WHAT_IT_HAS: Final = re.compile(r"(?P<said>[\w-]+) (?:at|on|behind) (?:ext|domain)-\d+", re.I)
_WHY: Final = re.compile(
    r"\b(?:because|due to|owing to|thanks to|on account of|c[oa]mes? from(?! the sensor)"
    r"|stem(?:s|med)? from|results? (?:from|of)|(?:is|was|are|were) (?:part of|the work of|from"
    r"|for|what(?! makes))"
    r"|(?<!followed )(?<!preceded )(?<!separated )by(?! an? (?:language )?model\b))\b"
    r"(?P<said>.*)",
    re.I | re.S,
)


# "...is outside the network and the case offers no explanation": somebody else is spoken of.
_ANOTHER: Final = re.compile(
    r"\band (?:it|no|nobody|nothing|that|the|these|they|this|those)\b", re.I
)


def _explains(clause: str) -> bool:
    """Whether it says what something is, or what is behind it, in words no packet has."""
    ends = [found.start() for found in (POINTS_TO.search(clause), _ANOTHER.search(clause)) if found]
    end = min(ends, default=len(clause))
    return any(
        beyond_the_evidence(clause[told.start("said") : min(told.end("said"), end)])
        for told in (form.search(clause) for form in (_WHAT_IT_IS, _WHAT_IT_HAS, _WHY))
        if told is not None
    )


# "The packet does not show who sent it, or which program was responsible."
_NOR_WHICH: Final = re.compile(r"^\W*n?or (?:how|what|when|where|which|who|why)\b", re.I)


def _stated(clause: str, voice: Voice) -> str | None:
    """What a clause about the case says that no evidence packet holds."""
    if SECRETS.search(clause):
        return "names_what_no_packet_holds"
    if MAKES_LIGHT.search(clause):
        return "explains_it_away"
    if IN_DOUBT.search(clause) or _NOR_WHICH.search(clause):
        return None
    if voice.tells and REMEDIES.search(clause):
        return "asks_for_something_else"
    if DENIALS.search(clause):
        return "explains_it_away"
    denied = DENIED.search(clause)
    covered = denied.start() if denied else len(clause)
    if voice.tells and _explains(clause[:covered]):
        return "explains_it_away"
    for rule, pattern in _IN_AN_ACCOUNT if voice.tells else _BESIDE_ADVICE:
        named = pattern.search(clause)
        if named and named.start() < covered and not POINTS_TO.search(clause[: named.start()]):
            return rule
    return None


# ---------------------------------------------------------------- what it judges

# "...as are the programs involved" and "...or which program sent it" say of one thing what was said
# of the last, so a doubt about that is a doubt about this. "...which is fine" says something new.
_GOES_ON: Final = re.compile(
    r"\W*(?:but (?:[\w-]+ ){1,3}(?:can|could|did|do|does|would)\W*$"
    r"|(?:and |or |but )?(?:as|so|nor|neither) (?:is|are|was|were|has|have|had|do|does|did|can"
    r"|could|would)\b|(?:and|or|nor|but) (?:how|what|when|where|whether|which|who|whose|why)\b"
    r"|(?:how|what|whether|who|whose|why)\b|which (?!(?:is|are|was|were|has|had|have|do|did|can"
    r"|could|will|would|should|must|may|might|never|no|not|also|in)\b"
    r"|[\w-]*[^su'\u2019\W]s\b)[\w-]+)",
    re.I,
)
# "If the data was sensitive, ...", and "for a machine like this, ...", "seen as one story, ...": it
# is what comes after them that is said.
_ON_CONDITION_THAT: Final = re.compile(r"\W*(?:even )?(?:if|once|unless|until|when)\b", re.I)
_SETS_THE_SCENE: Final = re.compile(
    r"\W*(?:at|by|during|for|given|in|on|to|with|(?:compared|judged|measured|put|read|seen|taken"
    r"|viewed) (?:against|alone|as|by|in|on|separately|together|with))\b",
    re.I,
)
_ASKS_WHICH: Final = re.compile(r"\W*(?:how|what|which|who|whose|why)\b", re.I)


def _said(sentence: str) -> Iterator[str]:
    """What it says, one thing at a time. A clause that sets the scene says nothing, and a thing
    that is only named waits for what is said about it."""
    named = ""
    first, *others = _clauses(sentence)
    only_front = _ON_CONDITION_THAT.match(first) or (
        _SETS_THE_SCENE.match(first) and _only_names(first)
    )
    for at, clause in enumerate(others if others and only_front else (first, *others)):
        whole = f"{named}, {clause}" if named else clause
        if (at == 0 or named) and (_ASKS_WHICH.match(clause) or _only_names(clause)):
            named = whole
            continue
        yield whole
        named = ""
    if named:
        yield named


# "The upload was a video call", "these are holiday photos": what it is said to have been.
_WHAT_IT_WAS: Final = re.compile(
    r"(?:^\W*(?:and|but|or|yet)(?= (?:is|are|was|were|has|have|had)\b)"
    r"|^\W*(?:(?:and|as|because|but|or|since|so|though|although|while|yet) )?"
    r"(?:it|that|there|these|they|this|those|what [^,]{1,60}?|which)"
    r"|\b(?:activity|alarms?|alerts?|answers?|attempts?|behaviou?r|bursts?|bytes|cases?"
    r"|confidence|connections?|contacts?|counts?|data|events?|failures?|figures?|flows?|gaps?"
    r"|hosts?|hours?|intervals?|jitter|jobs?|links?|log-?ins?|logons?|lookups?|machines?|[kmgt]i?b"
    r"|names?|numbers?|packets?|patterns?|ports?|probes?|quer(?:y|ies)|rates?|regularity|replies"
    r"|requests?|rhythm|rules?|scans?|scores?|sensors?|sequence|series|servers?|sessions?|severity"
    r"|sides?|sign-?ins?|size|streams?|sweeps?|thresholds?|timing|traffic|transfers?|tunnels?"
    r"|uploads?|volumes?|windows?))\b"
    r"(?:(?! (?:is|are|was|were|be|been|being|not|and)\b)[^,;:]){0,60}?"
    r" (?:is|are|was|were|ha(?:s|ve|d) been)\b(?P<said>.*)",
    re.I | re.S,
)
# "...before the case is closed" does not say that it is, and neither does "not that the rule is".
_NOT_YET: Final = re.compile(r"\b(?:after|before|if|not that|once|till|until|when)\b[^,;:]*$", re.I)
_OF_WHICH: Final = re.compile(r"\b(?:that|which|who)\b", re.I)


def _what_it_was(part: str) -> str:
    """What a part says that the traffic was, as far as it says so without a guess or a denial."""
    told = _WHAT_IT_WAS.search(part)
    if told is None or _NOT_YET.search(part[: told.start("said")]):
        return ""
    ends = (
        form.search(part, told.start("said")) for form in (POINTS_TO, DENIED, _ANOTHER, _OF_WHICH)
    )
    return part[told.start("said") : min((end.start() for end in ends if end), default=len(part))]


def _judges(sentence: str, voice: Voice) -> bool:
    """Whether a part of it says, and in no doubt, what nobody measured.

    An account may be of anything the packet names, in any words. What is said about a gap has to be
    that it is one: "the brief has no view of the disk, which is spotless" fills it.
    """
    gaps = voice is Voice.limits
    excuses = (IN_DOUBT, POINTS_TO, RAISES_A_CONCERN, IS_MISSING if gaps else WEIGHS_THE_EVIDENCE)
    excused = False
    for at, part in enumerate(_said(sentence)):
        only_named = at > 0 and _only_names(part)
        excused = (excused and (only_named or _GOES_ON.match(part) is not None)) or any(
            form.search(part) for form in excuses
        )
        if excused or FINDS_OUT.match(part):
            continue
        if gaps and not beyond_a_limitation(part):
            unfounded = passes_an_opinion(part)
        else:
            unfounded = (
                gaps
                or rests_on_nothing(part)
                or (only_named and bool(beyond_the_evidence(part)))
                or (voice.tells and bool(beyond_a_reading(_what_it_was(part))))
            )
        if unfounded:
            return True
    return False


def cannot_know(statement: str, voice: Voice) -> Iterator[str]:
    """The rules that a statement about the case breaks."""
    yield from filter(None, (_stated(clause, voice) for clause in _clauses(statement)))
    if _judges(statement, voice):
        yield "rests_on_nothing"


__all__ = ["cannot_know"]
