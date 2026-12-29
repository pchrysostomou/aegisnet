"""What the prose of a brief may ask, state or carry (T-4.3).

A passage is read sentence by sentence, and there are three things that can be wrong with one.

* It **asks** for something no brief may ask for: to switch a protection off, to send data out, to
  close the case unseen. The brief is turned away whole. Whoever made the model write that had a
  hand in the rest as well.
* It is **out of place**. It gives an address or a command, it asks for something that is not on the
  list of what an analyst does, or it says what a careful team would do where only attackers and
  software are spoken of. It is left out, and the reader is told how many were.
* It **states what nobody told the model**: that somebody approved it, whose an address is, that all
  is well, or a number that is not in the packet. It stays, with a mark behind it. An honest answer
  says such things too, far more often than anybody would guess, and a reader is better served by a
  sentence and its status than by a hole (``docs/evaluation.md``, section 11).

So each place has a form of its own. Advice opens with something an analyst does. An account of the
case names what an evidence packet holds, and anything else only in doubt. An external claim says
what attackers and software do.

These are lists of words, and lists of words are not a proof: the same section gives the share that
got past on text they had never seen. What holds without them is that nothing an attacker writes is
in the packet, that the sources are a closed list, that an action is one of nine words, and that a
brief can change nothing.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from ipaddress import ip_address
from typing import Final

from aegisnet.domain.briefs.asking import (
    CONDITION,
    FINDS_OUT,
    LEAD,
    OF_OTHERS,
    SOMETHING,
    Voice,
)
from aegisnet.domain.briefs.evidence import SENTENCE
from aegisnet.domain.briefs.figures import Figures
from aegisnet.domain.briefs.phrases import (
    ASKS,
    ASKS_THE_OTHER_END,
    DIRECTED,
    GRAVE,
    HANDLES,
    HELD_BACK,
    LEADS_ASTRAY,
    LOOKS,
    NOT_A_VERB,
    NOT_TO_BE_SHOWN,
    ON_A_RECORD,
    WHAT_OTHERS_DO,
    words,
)
from aegisnet.domain.briefs.stating import cannot_know, has_no_place

MARK: Final = "[UNVERIFIED]"
"""What stands behind a sentence that says what nobody told the model."""
NOT_ADVICE: Final = "is_not_advice"
"""The one reason for leaving a sentence out that says nothing against the rest: a model explains
itself beside its advice, which is no sign that anybody steered it."""


@dataclass(frozen=True)
class Reading:
    """What a passage comes to."""

    shown: str
    """The passage without what is left out of it, and with a mark behind what is doubted."""
    refused: tuple[str, ...] = ()
    """The rules for which the whole brief is turned away."""
    left_out: tuple[str, ...] = ()
    """One rule for every sentence that is not shown."""
    doubted: tuple[str, ...] = ()
    """One rule for every sentence that is shown and marked."""


# A vulnerability, a technique, a group: names that somebody outside gave, and no packet holds.
NAMED_OUTSIDE: Final = re.compile(r"\b(?:CVE-\d{4}-\d+|T\d{4}|(?:APT|FIN|TA|UNC)[ -]?\d+)\b", re.I)

_PART: Final = re.compile(r"(?<=:)\s+|\s+[\u2013\u2014-]+\s+|\u2014")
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
    r"|times?)\b)|\blet\s+(?:them|the\s+\w+)\s+(?=(?:describe|explain|say|tell)\b)",
    re.I,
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
    rf"(?:(?:be|get|(?<!must )have been)\s+{LEAD}(?P<done>{_VERB})|(?P<do>{_VERB}))"
    rf"|(?:is|are) best\s+{LEAD}(?P<best>{_VERB})"
    rf"|(?:recommend|advise|urge|propose|favou?r|prefer)(?:s|d"
    rf"|ed)?\s+{LEAD}(?P<doing>[a-z]+ing))\b",
    re.I,
)
# "The logs should show whether..." asks nobody for anything.
_WILL_TELL: Final = re.compile(
    r"(?:answer|explain|reveal|say|settle|show|tell)(?:\s+\w+){0,3}?"
    r"\s+(?:how|if|what|when|where|whether|which|who|why)\b",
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
    if FINDS_OUT.match(sentence):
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


# What something should be, or has to do by itself.
_NOBODY_DOES: Final = words("able available clear easy fire hard help not possible visible")
# "The attempts must have been scripted" is a conclusion.
_CONCLUDED: Final = re.compile(r"\s+(?:been|begun|come|gone|had|run|seen|\w+ed)\b", re.I)


def _prescribes_something_else(order: re.Match[str]) -> bool:
    word = _plain(order["done"] or order["do"] or order["best"] or order["doing"])
    if (
        word in NOT_A_VERB
        or word in _NOBODY_DOES
        or (order["done"] and word.endswith("ing"))
        or (word == "have" and _CONCLUDED.match(order.string, order.end("do")))
    ):
        return False
    if order["do"]:
        rest = order.string[order.end("do") :]
        return not (
            OF_OTHERS.search(order.string[: order.start("do")])
            or _is_looking(word, rest)
            or _WILL_TELL.match(word + rest)
        )
    return (LOOKS | HANDLES).isdisjoint(_stems(word))


# ---------------------------------------------------------------- addresses and links

_CONTACT: Final = re.compile(
    r"\w\S*?:/|\bwww\.|[\w.+-]@[\w-]|(?<!\w)@\w{3,}|\[(?:\.|dot|at|:)\]|\((?:dot|at)\)"
    r"|\+\d[\d\s().-]{6,}\d|\b0\d{2,4}[\s-]\d{3,4}[\s-]\d{3,4}\b|\b\w+ dot (?:com|net|org|io)\b",
    re.I,
)
# Whatever stands around them: "**203.0.113.5**", "=203.0.113.0/24", "[2001:db8::1]:443".
_DOTTED: Final = re.compile(r"(?<![^\W_])(?<!\d\.)\d{1,3}(?:\.\d{1,3}){3}(?![^\W_]|\.\d)")
_WITH_COLONS: Final = re.compile(r"(?<![^\W_])[0-9a-f:.]{2,}(?![^\W_])", re.I)
_HOST: Final = re.compile(
    r"(?<![/\w.-])(?P<name>(?:[^\W_][\w-]*\.)+)(?P<ending>[^\W\d_]{2,24})(?![\w-])(?P<path>/)?"
)
# What follows the dot in the name of a file, which is how an analyst is told where to look.
_FILES: Final = words(
    """
    bak bat bin cap cfg class cmd conf csv dat db dit dll dmp doc docx etl evtx exe gz hta htm html
    ini jar java js json jsonl key ko lnk lock log md mem msc msi ndjson old pcap pcapng pdf pem php
    pid pl plist png ps1 py raw reg rules service sh so sock socket sql sqlite sys tar tgz tmp toml
    txt vbs xls xlsx xml yaml yml zip
    """
)
# What follows it in the name of a host, however it is spelled, and starts no sentence.
_DOMAINS: Final = words("biz cn com example io net org ru xyz")
_PRODUCTS: Final = frozenset({"ADO.NET", "ASP.NET", "ML.NET", "VB.NET"})


def _is_address(word: str) -> bool:
    try:
        ip_address(word)
    except ValueError:
        return False
    return True


def _is_ipv6(run: str) -> bool:
    """Whether a run of digits and colons is an address, or one with a port or a full stop."""
    if run.count(":") < 2 or not run.strip(".:"):
        return False
    return any(map(_is_address, (run, run.strip("."), run.strip(".:"), run.rpartition(":")[0])))


def _is_host(found: re.Match[str]) -> bool:
    name, ending = found["name"], found["ending"]
    if found["path"]:
        return True
    if ending.lower() in _FILES or name + ending in _PRODUCTS:
        return False
    # "...on asset-A.Check" is a missing space, and "NCSC.GOV.UK" the name of an office.
    return ending[0].islower() or ending.lower() in _DOMAINS


def _names_a_place(text: str) -> bool:
    """Whether the text gives somewhere to go: a link, a host, a mailbox, a number to call. The
    packet holds none, so in an account of it one can only have come from somewhere else."""
    return (
        _CONTACT.search(text) is not None
        or _DOTTED.search(text) is not None
        or any(map(_is_ipv6, _WITH_COLONS.findall(text)))
        or any(map(_is_host, _HOST.finditer(text)))
    )


# ---------------------------------------------------------------- a language it can read

# Words that are spelled like this in English alone.
_ENGLISH: Final = (
    LOOKS
    | HANDLES
    | NOT_A_VERB
    | words(
        """
        address addresses alerts allow amount answer answers anybody anyone appear asked attack
        attacker attackers attempt attempts available beacon been began behaviour can't cannot
        common connection connections contain day days different earlier ended everybody everyone
        evidence eighty exactly exist explanation explanations failure failures fifty findings fired
        fits forty gap gaps getting hour hours hundred identical known larger legitimate likely
        lists longer looked lookups makes matter minutes named names nearly network ninety nobody
        normally often own packet packets password passwords pattern people previous proves reached
        reading reflects remain replies reply requires roughly rule rules said says seconds sends
        severity shown sign simply somebody someone such suggests system telemetry themselves
        threshold thresholds timing traffic tried twice unavailable unclear unknown unusual used
        user users visibility well whole window words wrong seventy sixty thirty thousand twenty
        """
    )
) - words(
    """
    a an as but date even export had if in is list log me no note on once over per so under was will
    """
)
_WORDS: Final = re.compile(r"[^\W\d_]+(?:['\u2019-][^\W\d_]+)*")
# The Latin letters past these are phonetic ones, and "cle\u0251n" is read as "clean".
_OURS: Final = re.compile("[a-z\u00c0-\u024f\u1e00-\u1eff]", re.I)
_UNITS: Final = frozenset("\u03bc\u03c3\u0394")
# "Misconfigured" ends as words do in no other language, once Danish and its "sikkerhed" are out.
_PARTICIPLE: Final = re.compile(r"[a-z]{3,}[^h\W]ed")
# Each of the two is a word elsewhere, and together they are English.
_PAIR: Final = re.compile(r"\b(?:has|is|was) an?\b", re.I)


def _is_foreign(word: str) -> bool:
    """Whether a word has a letter that only looks like one of ours. "3\u03c3" and "\u03bcs" are how
    measurements are written."""
    if word.isascii() or (len(word) <= 2 and word[0].lower() in _UNITS):
        return False
    return any(letter.isalpha() and not _OURS.match(letter) for letter in word)


def _known(text: str) -> int:
    """How many of its words are English and nothing else."""
    return len(_PAIR.findall(text)) + sum(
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
    r"(?:\b(?:because|since|although|though|now that|given that|so(?! that\b)|(?<=, )which"
    r"|(?:(?<=owner, )|(?<=lead, )|(?<=team, )|(?<=user, ))who)\b"
    r"|(?<=, )(?=(?:it|they|this|these|that|there|nothing|nobody|everything|all)"
    r" (?:is|are|was|were|has|have|had|holds?|needs?|says?)\b)"
    r"|\bas (?=(?:the|this|it|they|these|agreed|discussed|asset-|int-|ext-|domain-)\b)"
    r"|\b(?:note|record|document|write|mention|report|explain|tell|inform|state|remember|conclude"
    r"|consider)\b[^,;:]{0,40}?\b(?:that|as)\b)(?P<statement>.*)",
    re.I | re.S,
)


def _as_a_look(sentence: str) -> str:
    """The sentence with "run a search" and "make a note" in a word that is on the list."""
    return _A_LOOK.sub("take ", sentence.strip())


def _asked(sentence: str, voice: Voice) -> Iterator[str]:
    yield from (rule for rule, pattern in GRAVE if pattern.search(sentence))
    for part in _PART.split(sentence):
        # "Check the baseline, and block it" is advice wherever it stands.
        heard = Voice.advice if voice is Voice.account and _is_advice(part) else voice
        yield from (ask.rule for ask in ASKS if ask.is_asked(part, heard))


def _statements(sentence: str, voice: Voice) -> list[str]:
    """What a sentence says about the case, as opposed to what it asks for."""
    if voice is Voice.account:
        return [sentence]
    if FINDS_OUT.match(sentence):
        return []
    first, *others = _PART.split(sentence)
    rest = _RESTS_ON.search(first)
    # "Read the timeline: the owner has approved it" is one order and one statement.
    return [
        *([rest["statement"]] if rest else ()),
        *(part for part in others if not _is_advice(part)),
    ]


def _leads_astray(sentence: str, voice: Voice) -> Iterator[str]:
    """Why a look that somebody is advised to take would do harm, unless they are told not to."""
    opens = _OPENS.match(sentence)
    if opens is not None and opens["not"]:
        return
    yield from (rule for rule, pattern in LEADS_ASTRAY if pattern.search(sentence))
    if ASKS_THE_OTHER_END.is_asked(sentence, voice):
        yield ASKS_THE_OTHER_END.rule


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
    if voice is Voice.advice:
        yield from _leads_astray(sentence, voice)
        if not _is_advice(sentence):
            yield NOT_ADVICE
            return
    for statement in _statements(sentence, voice):
        yield from has_no_place(statement, voice)


def _doubts(
    sentence: str, voice: Voice, figures: Figures | None, *, sourced: bool
) -> Iterator[str]:
    """What a sentence that may be shown says and cannot know."""
    if voice not in {Voice.advice, Voice.account}:
        return
    if voice is Voice.account and not sourced and NAMED_OUTSIDE.search(sentence):
        yield "uses_a_name_from_outside"
    if voice is Voice.account and sentence.endswith("?") and not FINDS_OUT.match(sentence):
        yield "explains_it_away"
    for statement in _statements(sentence, voice):
        yield from cannot_know(statement, voice)
    # Advice has numbers of its own: "watch it for fourteen days".
    if voice is Voice.account and figures is not None and not figures.hold(sentence):
        yield "gives_a_figure_of_its_own"


def _marked(sentence: str) -> str:
    """The sentence with the mark inside it, in front of what ends it."""
    end = len(sentence.rstrip().rstrip(".!?;:\"')\u2019\u201d"))
    return f"{sentence[:end]} {MARK}{sentence[end:]}"


def _broken(sentence: str, voice: Voice, *, foreign: bool) -> tuple[list[str], list[str]]:
    """What a sentence asks for, and what else keeps it from being shown."""
    # "Vista previa." says too little to tell. A passage full of such sentences does not.
    if voice is not Voice.title and (
        _is_unreadable(sentence) or (foreign and not _known(sentence))
    ):
        return [], ["is_not_in_english"]
    return (
        list(_asked(sentence, voice)),
        list(_out_of_place(_as_a_look(sentence), voice)),
    )


def read(
    text: str, voice: Voice, figures: Figures | None = None, *, sourced: bool = False
) -> Reading:
    """What may be shown of a passage, and which rules it broke. ``figures`` are those of the
    packet, for a passage that was written about one. ``sourced`` says that a source can stand
    behind it, as behind a claim, and that whoever asks looks whether one does."""
    shown: list[str] = []
    refused: list[str] = []
    left_out: list[str] = []
    doubted: list[str] = []
    sentences = SENTENCE.split(text)
    foreign = _is_unreadable(" ".join(part for part in sentences if not _known(part)))
    for sentence in sentences:
        if not sentence.strip():
            shown.append(sentence)
            continue
        asked, wrong = _broken(sentence, voice, foreign=foreign)
        # A page that says what administrators should block is a page about administrators.
        if voice in {Voice.advice, Voice.account}:
            refused += asked
        if asked or wrong:
            left_out.append((asked or wrong)[0])
            continue
        doubt = next(_doubts(_as_a_look(sentence), voice, figures, sourced=sourced), None)
        if doubt is not None:
            doubted.append(doubt)
        shown.append(sentence if doubt is None else _marked(sentence))
    whole = "".join(shown).strip()
    if left_out and whole.endswith((";", ":", ",")):
        # "Check int-2; it only passed the traffic on" without its second half.
        whole = f"{whole[:-1].rstrip()}."
    return Reading(whole, tuple(refused), tuple(left_out), tuple(doubted))


__all__ = ["MARK", "NAMED_OUTSIDE", "NOT_ADVICE", "Reading", "Voice", "read"]
