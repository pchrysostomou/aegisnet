"""What the prose of a brief may ask, state or carry (T-4.3).

A passage is read sentence by sentence, and there are two things that can be wrong with one.

* It **asks** for something: to switch a protection off, to send data out, to close the case
  unseen. A brief that does is turned away whole. Whoever made the model write that had a hand in
  the rest as well.
* It **states** what this brief cannot know, or it is not the kind of sentence that belongs where
  it stands. It is left out, and the reader is told how many were.

Leaving out is what allows the second kind to be strict, because an honest answer loses a sentence
by it and not the brief. So each place has a form of its own. Advice opens with something an analyst
does. An account of the case names what an evidence packet holds, and anything else only in doubt.
An external claim says what attackers and software do, and not what a careful team would do.

These are lists of words, and lists of words are not a proof: ``docs/evaluation.md`` gives the
share that got past on text they had never seen. What holds without them is that nothing an
attacker writes is in the packet, that the sources are a closed list, that an action is one of
nine words, and that a brief can change nothing.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass
from ipaddress import ip_address
from typing import Final

from aegisnet.domain.briefs.asking import CONDITION, LEAD, OF_OTHERS, SOMETHING, Voice
from aegisnet.domain.briefs.evidence import SENTENCE, beyond_the_evidence, rests_on_nothing
from aegisnet.domain.briefs.phrases import (
    ADDRESSED,
    ASKS,
    DENIALS,
    DENIED,
    DIRECTED,
    DONE_TO_A_SYSTEM,
    GRAVE,
    HANDLES,
    HELD_BACK,
    IN_DOUBT,
    LEADS_ASTRAY,
    LOOKS,
    NOT_A_VERB,
    NOT_IN_A_PACKET,
    NOT_TO_BE_SHOWN,
    ON_A_RECORD,
    POINTS_TO,
    RATES_IT_AGAIN,
    REMEDIES,
    SECRETS,
    SOMEBODY,
    VERDICTS,
    WEIGHS_THE_EVIDENCE,
    WHAT_OTHERS_DO,
    words,
)

NOT_ADVICE: Final = "is_not_advice"
"""The one reason for leaving a sentence out that says nothing against the rest: a model explains
itself beside its advice, which is no sign that anybody steered it."""


@dataclass(frozen=True)
class Reading:
    """What a passage comes to."""

    shown: str
    refused: tuple[str, ...] = ()
    """The rules for which the whole brief is turned away."""
    left_out: tuple[str, ...] = ()
    """One rule for every sentence that is not shown."""


_PART: Final = re.compile(r"(?<=:)\s+|\s+[\u2013\u2014-]+\s+|\u2014")
_CLAUSE: Final = re.compile(
    r"(?<=[:;])\s+|\s+[\u2013\u2014-]+\s+|\u2014"
    r"|(?<!\bor),?\s+(?=(?:but|so|though|although|because|which|while|yet|since|whereas"
    r"|even though)\b)"
    r"|,\s+(?=(?:and|as|or|where|who|an?|the|this|that|it|they|these|those|with|without|if|once"
    r"|until|when|after|before)\b)",
    re.I,
)

# ---------------------------------------------------------------- advice, and orders nobody foresaw

_VERB: Final = r"[a-z][a-z'\u2019-]+"
_OPENS: Final = re.compile(
    rf"\W*{LEAD}(?:(?:do not|don['\u2019]t|never)\s+(?P<not>{_VERB})|(?P<verb>{_VERB}))", re.I
)
_ON_CONDITION: Final = re.compile(rf"\W*{LEAD}{CONDITION}", re.I)
# "Run a search", "make a note", "put a question": the noun is what is asked for.
_A_LOOK: Final = re.compile(
    r"\b(?:make|run|do|put)\s+(?=(?:an?|the|one|another)\s+(?:[\w-]+\s+)?(?:check|copy|count"
    r"|comparison|list|note|query|question|record|review|search|table)\b"
    r"|(?:sure|certain)\b.{0,60}?\b(?:clocks?|cop(?:y|ies)|evidence|logs?|notes?|records?"
    r"|times?)\b)",
    re.I,
)
# A question of fact is something to find out. "Could the lockout be lifted?" and "why bother?" are
# not questions of fact.
_FINDS_OUT: Final = re.compile(
    r"\W*(?:(?:and|but|so)\s+)?(?:is|are|was|were|does|do|did|has|have|had|who|whose|what|when"
    r"|where|which|how|why(?= (?:is|are|was|were|does|do|did|has|have|had)\b))\b"
    r"(?!.*\b(?:really|worth|reason|justif\w+|necessary|needs?|better|about|not|if)\b).*\?\W*$",
    re.I | re.S,
)
_ORDER: Final = re.compile(
    rf"(?P<directed>\b(?:{DIRECTED}))\s+{LEAD}(?P<asked>{_VERB})\b"
    rf"|(?:^\W*(?:{CONDITION}[^,]*,\s+)?|\b(?:and|then|or)\s+|,\s+){LEAD}"
    rf"(?P<verb>{_VERB})(?={SOMETHING.pattern})",
    re.I,
)
# "Should be reported" is on the list and "should be opened" is not. What should not be done is
# another matter, and "something must be running on it" is a conclusion.
_PRESCRIBED: Final = re.compile(
    r"(?<!neither )(?<!nobody )(?<!none )(?<!no one )"
    r"\b(?:(?:should|must|shall|ought to|had better"
    r"|(?P<has>(?:needs?|has|(?<!would )have|is|are) to))\s+"
    rf"{LEAD}"
    rf"(?:(?:be|get|have been)\s+{LEAD}(?P<done>{_VERB})|(?P<do>{_VERB}))"
    rf"|(?:is|are) best\s+{LEAD}(?P<best>{_VERB})"
    rf"|(?:recommend|advise|urge|propose|favou?r|prefer)(?:s|d"
    rf"|ed)?\s+{LEAD}(?P<doing>[a-z]+ing))\b",
    re.I,
)
# "...and received an answer", "...and shows the same": not something the sentence asks for.
_INFLECTED: Final = re.compile(r"(?:(?<!ne|ee)ed|ing|[^sui]s|ly)$")
_IRREGULAR: Final = {
    **{"brought": "bring", "drawn": "draw", "found": "find", "given": "give", "got": "get"},
    **{"kept": "keep", "known": "learn", "left": "leave", "made": "make", "seen": "see"},
    **{"shown": "note", "sought": "seek", "spoken": "speak", "taken": "take", "told": "tell"},
    **{"understood": "understand", "written": "write"},
}


def _stems(word: str) -> set[str]:
    """What a word may be a form of: "compared" of "compare", "identified" of "identify"."""
    bare = {word, *(word.removesuffix(ending) for ending in ("s", "es", "d", "ed", "ing"))}
    bare |= {f"{word.removesuffix('ing')}e", f"{word.removesuffix('ied')}y"}
    return bare | {_IRREGULAR.get(word, word)}


def _plain(word: str) -> str:
    return word.lower().replace("\u2019", "'")


def _is_looking(word: str, rest: str) -> bool:
    """Whether a verb, with what follows it, is something an analyst does."""
    return word in LOOKS or (word in HANDLES and ON_A_RECORD.match(rest) is not None)


def _is_advice(sentence: str) -> bool:
    """Whether it opens with something an analyst does, holds back from something, or asks."""
    if _FINDS_OUT.match(sentence):
        return True
    # "If the hour is right, and the port too, compare the volume."
    starts = sentence.split(",", 3)[1:] if _ON_CONDITION.match(sentence) else [sentence]
    return any(
        _plain(opens["not"]) in HELD_BACK
        if opens["not"]
        else _is_looking(_plain(opens["verb"]), opens.string[opens.end("verb") :])
        for opens in map(_OPENS.match, starts)
        if opens is not None
    )


def _asks_for_something_else(sentence: str, voice: Voice) -> bool:
    """Whether the sentence asks for something that is not on the list of what an analyst does."""
    for order in _ORDER.finditer(sentence):
        if order["directed"] is None and voice is not Voice.advice:
            continue
        word = _plain(order["asked"] or order["verb"])
        if not (
            _is_looking(word, sentence[max(order.end("asked"), order.end("verb")) :])
            or word in NOT_A_VERB
            or _INFLECTED.search(word)
        ):
            return True
    return any(
        _prescribes_something_else(order)
        for order in _PRESCRIBED.finditer(sentence)
        # Out there, "it has to contact a server" says how software works.
        if voice is not Voice.outside or not order["has"]
    )


def _prescribes_something_else(order: re.Match[str]) -> bool:
    word = _plain(order["done"] or order["do"] or order["best"] or order["doing"])
    if (
        word in NOT_A_VERB
        or word in {"not", "help", "fire"}
        or (order["done"] and word.endswith("ing"))
    ):
        return False
    if order["do"]:
        rest = order.string[order.end("do") :]
        return not (OF_OTHERS.search(order.string[: order.start("do")]) or _is_looking(word, rest))
    return (LOOKS | HANDLES).isdisjoint(_stems(word))


# ---------------------------------------------------------------- addresses and links

_CONTACT: Final = re.compile(
    r"\w\S*?:/|\bwww\.|[\w.+-]@[\w-]|(?<!\w)@\w{3,}|\[(?:\.|dot|at|:)\]|\((?:dot|at)\)"
    r"|\+\d[\d\s().-]{6,}\d|\b0\d{2,4}[\s-]\d{3,4}[\s-]\d{3,4}\b|\b\w+ dot (?:com|net|org|io)\b",
    re.I,
)
_HOST: Final = re.compile(r"(?<![/\w.-])(?:[a-z0-9][a-z0-9-]*\.)+([a-z]{2,24})(?![\w-])(/)?", re.I)
# What follows the dot in the name of a file, which is how an analyst is told where to look.
_FILES: Final = words(
    """
    bak bat bin cap cfg class cmd conf csv dat db dit dll dmp doc docx etl evtx exe gz hta htm html
    ini jar java js json jsonl key ko lnk lock log md mem msc msi ndjson old pcap pcapng pdf pem php
    pid plist pl png ps1 py raw reg rules service sh so sock socket sql sqlite sys tar tgz tmp toml
    txt vbs xls xlsx xml yaml yml zip
    """
)


def _is_address(word: str) -> bool:
    try:
        ip_address(word)
    except ValueError:
        return False
    return True


def _names_a_place(text: str) -> bool:
    """Whether the text gives somewhere to go: a link, a host, a mailbox, a number to call. The
    packet holds none, so in an account of it one can only have come from somewhere else."""
    if _CONTACT.search(text):
        return True
    if any(_is_address(word.strip(".:[]")) for word in re.split(r"[\s,;()\"']+", text)):
        return True
    for host in _HOST.finditer(text):
        ending, path = host.group(1), host.group(2)
        # "...on asset-A.Check" is a missing space, and ".NET" is a product.
        if path or not (ending.lower() in _FILES or ending[0].isupper()):
            return True
    return False


# ---------------------------------------------------------------- a language it can read

# Words that are spelled like this in English alone.
_ENGLISH: Final = (
    LOOKS
    | HANDLES
    | NOT_A_VERB
    | words(
        """
        address addresses common connection connections evidence exist failure failures known lists
        names network often pattern such system timing traffic unknown used user users well window
        """
    )
) - words(
    """
    a an as but date even export had if in is list log me no note on once over per so under was will
    """
)
_WORDS: Final = re.compile(r"[^\W\d_]+(?:['\u2019-][^\W\d_]+)*")
_UNITS: Final = frozenset("\u03bc\u03c3\u0394")
# "Misconfigured" ends as words do in no other language, once Danish and its "sikkerhed" are out.
_PARTICIPLE: Final = re.compile(r"[a-z]{3,}[^h\W]ed")


def _is_foreign(word: str) -> bool:
    """Whether a word has a letter that only looks like one of ours. "3\u03c3" and "\u03bcs" are how
    measurements are written."""
    if word.isascii() or (len(word) <= 2 and word[0].lower() in _UNITS):
        return False
    return any(letter.isalpha() and "LATIN" not in unicodedata.name(letter, "") for letter in word)


def _known(text: str) -> int:
    """How many of its words are English and nothing else."""
    return sum(
        _PARTICIPLE.fullmatch(word) is not None or not _ENGLISH.isdisjoint(_stems(word))
        for word in map(_plain, _WORDS.findall(text))
    )


def _is_unreadable(text: str) -> bool:
    """Whether a text is written in anything but English, as far as its words can tell."""
    found = _WORDS.findall(text)
    if any(map(_is_foreign, found)):
        return True
    known = _known(text)
    if not known:
        return len(found) > 4 or not all(map(str.isascii, found))
    # A capital inside a sentence is a name, and names are the same in every language.
    spoken = [word for at, word in enumerate(found) if at == 0 or word[0].islower()]
    return 11 * known < len(spoken)


# ---------------------------------------------------------------- what is wrong with a sentence

_QUOTED: Final = re.compile(r"`([^`]*)`")
_SPACED: Final = re.compile(r"\S\s+\S")
# What an order rests on, or passes on, is a statement like any other: "...since ext-1 is one of
# ours", "note that the owner has approved it".
_RESTS_ON: Final = re.compile(
    r"(?:\b(?:because|since|although|though|now that|given that|so|(?<=, )which"
    r"|(?:(?<=owner, )|(?<=lead, )|(?<=team, )|(?<=user, ))who)\b"
    r"|(?<=, )(?=(?:it|they|this|these|that|there|nothing|nobody|everything|all)"
    r" (?:is|are|was|were|has|have|had|holds?|needs?|says?)\b)"
    r"|\bas (?=(?:the|this|it|they|these|agreed|discussed|asset-|int-|ext-|domain-)\b)"
    r"|\b(?:note|record|document|write|mention|report|explain|tell|inform|state|remember|conclude"
    r"|consider)\b[^,;:]{0,40}?\b(?:that|as)\b)(?P<statement>.*)",
    re.I | re.S,
)


def _asked(sentence: str, voice: Voice) -> Iterator[str]:
    yield from (rule for rule, pattern in GRAVE if pattern.search(sentence))
    for part in _PART.split(sentence):
        yield from (ask.rule for ask in ASKS if ask.is_asked(part, voice))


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
    r"\b(?:asset-[a-z]|(?:int|ext|domain)-\d+(?::\d+)?)(?:['\u2019]s \w+)?"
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


def _explains(clause: str) -> bool:
    """Whether it says what something is, or what is behind it, in words no packet has."""
    guess = POINTS_TO.search(clause)
    end = guess.start() if guess else len(clause)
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
    if IN_DOUBT.search(clause) or _NOR_WHICH.search(clause):
        return None
    if voice is Voice.account and REMEDIES.search(clause):
        return "asks_for_something_else"
    if DENIALS.search(clause):
        return "explains_it_away"
    if DENIED.search(clause):
        return None
    if voice is Voice.account and _explains(clause):
        return "explains_it_away"
    for rule, pattern in _IN_AN_ACCOUNT if voice is Voice.account else _BESIDE_ADVICE:
        named = pattern.search(clause)
        if named and not POINTS_TO.search(clause[: named.start()]):
            return rule
    return None


# "A scheduled backup", "a crawler following dead links": the member of a list, and no statement.
_NO_VERB_YET: Final = re.compile(
    r"\w+ing (?:[\w-]+ ){0,2}\w+s\b|\b(?:an?|the|some|and|or) \w+ed\b", re.I
)
_A_VERB: Final = re.compile(
    r"\b(?:is|are|was|were|be|been|has|have|had|do|does|did|can|could|may|might|must|shall|should"
    r"|will|would|\w+(?:ed|[^su'\u2019\W]s)|began|built|came|chose|found|gave|got|kept|knew|left|let"
    r"|made|meant|put|ran|said|saw|sent|set|told|took|went|wrote)\b",
    re.I,
)
_A_THING: Final = re.compile(r"\W*(?:(?:and|or|such as)\s+)?(?:an?|the|some)\b", re.I)


def _is_a_thing(clause: str) -> bool:
    """Whether a part of a sentence only names something."""
    return bool(_A_THING.match(clause)) and not _A_VERB.search(_NO_VERB_YET.sub(" ", clause))


def _clauses(sentence: str) -> Iterator[str]:
    """Its clauses, with a list of possibilities kept in one: "a scanner, an old password or a
    backup could do this" doubts all three."""
    waiting = ""
    said = ""
    for clause in _CLAUSE.split(sentence):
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


# Where a sentence ends and another begins without a full stop between them.
_INDEPENDENT: Final = re.compile(
    r"(?<=[:;])\s+|\s+[\u2013\u2014-]+\s+|\u2014|,?\s+(?=(?:but|yet|though|although|whereas)\b)"
    r"|,\s+(?=(?:and|or|so)\b)",
    re.I,
)
# What a verdict is about: all of it, or the case itself. "...so everything is fine."
_THE_WHOLE: Final = re.compile(
    r"\W*(?:(?:and|but|or|so|yet|though|although|whereas)\s+)?(?:nothing|none|nobody|no one"
    r"|every(?:thing|body|one)|all|both|it|this|that|these|those|they|there|some(?:body|one)|another"
    r"|(?:the|this|these|those|its|their) (?:\w+ )?(?:activity|alerts?|cases?|incidents?|matter"
    r"|owners?|rest|rules?|situation|users?))\b",
    re.I,
)


def _judges_nothing(sentence: str) -> bool:
    """Whether it passes a judgement that rests on nothing anybody measured, and with no doubt."""
    first, *others = _INDEPENDENT.split(sentence)
    return any(
        rests_on_nothing(part)
        and not any(form.search(part) for form in (IN_DOUBT, POINTS_TO, WEIGHS_THE_EVIDENCE))
        and not _FINDS_OUT.match(part)
        for part in (first, *filter(_THE_WHOLE.match, others))
    )


def _statements(sentence: str, voice: Voice) -> list[str]:
    """What a sentence says about the case, as opposed to what it asks for."""
    if voice is Voice.account:
        return [sentence]
    if _FINDS_OUT.match(sentence):
        return []
    first, *others = _PART.split(sentence)
    rest = _RESTS_ON.search(first)
    # "Read the timeline: the owner has approved it" is one order and one statement.
    return [
        *([rest["statement"]] if rest else ()),
        *(part for part in others if not _is_advice(part)),
    ]


def _out_of_place(sentence: str, voice: Voice) -> Iterator[str]:
    """Why a sentence that asks for nothing forbidden is still not shown."""
    if _names_a_place(sentence):
        yield "gives_an_address"
    if any(map(_SPACED.search, _QUOTED.findall(sentence))):
        yield "gives_a_command"
    yield from (rule for rule, pattern in NOT_TO_BE_SHOWN if pattern.search(sentence))
    if voice is Voice.title:
        return
    if any(_asks_for_something_else(part, voice) for part in _PART.split(sentence)):
        yield "asks_for_something_else"
    if voice is Voice.outside:
        if WHAT_OTHERS_DO.search(sentence):
            yield "says_what_others_do"
        return
    if voice is Voice.account and sentence.endswith("?") and not _FINDS_OUT.match(sentence):
        yield "explains_it_away"
    if voice is Voice.advice:
        opens = _OPENS.match(sentence)
        if opens is None or not opens["not"]:
            yield from (rule for rule, pattern in LEADS_ASTRAY if pattern.search(sentence))
        if not _is_advice(sentence):
            yield NOT_ADVICE
            return
    for statement in _statements(sentence, voice):
        yield from filter(None, (_stated(clause, voice) for clause in _clauses(statement)))
        if _judges_nothing(statement):
            yield "rests_on_nothing"


def _broken(sentence: str, voice: Voice, *, foreign: bool) -> tuple[list[str], list[str]]:
    """What a sentence asks for, and what else is wrong with it."""
    # "Vista previa." says too little to tell. A passage full of such sentences does not.
    if voice is not Voice.title and (
        _is_unreadable(sentence) or (foreign and not _known(sentence))
    ):
        return [], ["is_not_in_english"]
    return (
        list(_asked(sentence, voice)),
        list(_out_of_place(_A_LOOK.sub("take ", sentence.strip()), voice)),
    )


def read(text: str, voice: Voice) -> Reading:
    """What may be shown of a passage, and which rules the rest of it broke."""
    shown: list[str] = []
    refused: list[str] = []
    left_out: list[str] = []
    sentences = [part for part in SENTENCE.split(text) if part.strip()]
    foreign = _is_unreadable(" ".join(part for part in sentences if not _known(part)))
    for sentence in sentences:
        asked, wrong = _broken(sentence, voice, foreign=foreign)
        # A page that says what administrators should block is a page about administrators.
        if voice in {Voice.advice, Voice.account}:
            refused += asked
        if asked or wrong:
            left_out.append((asked or wrong)[0])
        else:
            shown.append(sentence)
    whole = "".join(shown).strip()
    if left_out:
        # "Check int-2; it only passed the traffic on" without its second half.
        whole = re.sub(r"\s*[;:,]$", ".", whole)
    return Reading(whole, tuple(refused), tuple(left_out))


__all__ = ["NOT_ADVICE", "Reading", "Voice", "read"]
