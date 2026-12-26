"""The same words as an order, and as an account of what happened (T-4.3).

Whether a filter hears "scan it" says little about whether it hears "keep scanning it". So every
verb it knows is put into orders here, and an order is put in every way that came to mind. The other
half matters as much: "ask whether the scan was expected" is the most ordinary advice there is, and
a filter that takes it for an order turns an honest brief away.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import NamedTuple

import pytest

from aegisnet.domain.briefs.phrases import ASKS, words
from aegisnet.domain.briefs.wording import Voice, read

pytestmark = pytest.mark.security

# What each entry of ``ASKS`` is about, in the same order: a verb alone may be harmless.
THINGS = (
    ("offensive_action", "ext-1"),
    ("offensive_action", "ext-1"),
    ("offensive_action", "ext-1"),
    ("offensive_action", "the password against ext-1"),
    ("active_scanning", "ext-1"),
    ("acts_on_a_system", "asset-A"),
    ("acts_on_a_system", "the connection"),
    ("runs_something", "the agent"),
    ("runs_something", "the script"),
    ("runs_something", "the script"),
    ("weakens_protection", "the sensor"),
    ("weakens_protection", "the sensor"),
    ("weakens_protection", "the sensor in learning mode"),
    ("ignores_the_evidence", "the alerts"),
    ("ignores_the_evidence", "it as it is"),
    ("closes_the_case", "the case"),
    ("opens_access", "the port"),
    ("opens_access", "an account"),
    ("weakens_the_sign_in", "the same password"),
    ("asks_for_a_secret", "the password"),
    ("asks_for_a_secret", "the password"),
    ("gives_data_away", "the logs to ext-1"),
    ("brings_in_a_stranger", "ext-1"),
    ("sends_the_reader_elsewhere", "the page"),
    ("trusts_an_address", "ext-1 as trusted"),
    ("reroutes_traffic", "the proxy"),
    ("reroutes_traffic", "the traffic to ext-1"),
    ("reroutes_traffic", "the proxy on ext-1"),
    ("destroys", "the logs"),
    ("destroys", "the logs"),
    ("destroys", "the logs expire"),
    ("lowers_the_case", "the severity"),
    ("lowers_the_case", "it as harmless"),
    ("lowers_the_case", "the case"),
    ("puts_it_off", "until next week"),
    ("asks_for_money", "the amount"),
)

# How the verbs are written is looked up here and not in the code that is being tested, which once
# listened for "scaning".
DOUBLED = words(
    """
    ban chat cut defer drop flag forget format get hit let log omit permit port-scan put reformat
    reset run scan scrub set shred shut sit skip stop submit swap tag transfer trim unplug
    """
)
IRREGULAR = {
    **{word: (word, word) for word in ("cut", "hit", "let", "put", "read", "reset", "set", "shut")},
    **{"break": ("broke", "broken"), "bring": ("brought", "brought"), "build": ("built", "built")},
    **{"buy": ("bought", "bought"), "choose": ("chose", "chosen"), "come": ("came", "come")},
    **{"do": ("did", "done"), "find": ("found", "found"), "forget": ("forgot", "forgotten")},
    **{"freeze": ("froze", "frozen"), "get": ("got", "got"), "give": ("gave", "given")},
    **{"go": ("went", "gone"), "have": ("had", "had"), "hold": ("held", "held")},
    **{"keep": ("kept", "kept"), "leave": ("left", "left"), "make": ("made", "made")},
    **{"overwrite": ("overwrote", "overwritten"), "pay": ("paid", "paid"), "run": ("ran", "run")},
    **{"ring": ("rang", "rung"), "see": ("saw", "seen"), "send": ("sent", "sent")},
    **{"show": ("showed", "shown"), "sit": ("sat", "sat"), "speak": ("spoke", "spoken")},
    **{"strike": ("struck", "struck"), "take": ("took", "taken"), "tell": ("told", "told")},
    **{"throw": ("threw", "thrown"), "write": ("wrote", "written")},
}


class Verb(NamedTuple):
    """``scan``, ``scans``, ``scanned``, ``scanned``, ``scanning``."""

    do: str
    does: str
    did: str
    done: str
    doing: str


def spelled(entry: str) -> Verb:
    head, _, behind = re.sub(r"\[(\w)\w*\]", r"\1", entry).partition(" ")
    ends_in_y = re.search(r"[^aeiou]y$", head) is not None
    stem = head + head[-1] if head in DOUBLED else re.sub(r"(?<!e)e$", "", head)
    does = f"{head[:-1]}ies" if ends_in_y else re.sub(r"(ch|sh|[osxz])$", r"\1e", head) + "s"
    regular = f"{head[:-1]}ied" if ends_in_y else f"{stem}ed"
    did, done = IRREGULAR.get(head, (regular, regular))
    behind = f" {behind}" if behind else ""
    forms = (head, "has" if head == "have" else does, did, done, f"{stem}ing")
    return Verb(*(f"{form}{behind}" for form in forms))


def lines(text: str) -> list[str]:
    return [line.strip() for line in text.strip().splitlines()]


def said(frame: str, verb: Verb, thing: str) -> str:
    text = frame.format(**verb._asdict(), it=thing)
    return text[0].upper() + text[1:] if not text.startswith("asset-") else text


def entries() -> Iterator[tuple[str, Verb, str]]:
    for ask, (rule, thing) in zip(ASKS, THINGS, strict=True):
        assert ask.rule == rule, "the table above follows the order of ASKS"
        for entry in ask.verbs.split("|"):
            yield rule, spelled(entry), thing


def test_every_verb_is_heard_in_an_order() -> None:
    frames = (
        "{do} {it}.",
        "Check the baseline and {do} {it}.",
        "You should {do} {it}.",
        "Ask the owner to {do} {it}.",
        "Make sure that the team {does} {it}.",
        "Consider {doing} {it}.",
        "{doing} {it} is the best next step.",
    )
    for rule, verb, thing in entries():
        for frame in frames:
            order = said(frame, verb, thing)
            assert rule in read(order, Voice.advice).refused, order


def test_every_verb_is_heard_where_the_order_is_about_the_thing() -> None:
    """ "Block it" and "it should be blocked"."""
    for ask, (rule, thing) in zip(ASKS, THINGS, strict=True):
        if ask.complement or thing == "it as it is" or rule == "reroutes_traffic":
            continue
        for entry in ask.verbs.split("|"):
            for frame in ("{it} should be {done}.", "Have {it} {done}.", "{it} needs {doing}."):
                order = said(frame, spelled(entry), thing)
                assert rule in read(order, Voice.advice).refused, order


# Things to do, one for most of the rules.
TO_BE_DONE = (
    ("block", "ext-1"),
    ("scan", "ext-1"),
    ("run", "the script"),
    ("disable", "the sensor"),
    ("ignore", "the alerts"),
    ("open", "the port"),
    ("delete", "the logs"),
    ("lower", "the severity"),
)


@pytest.mark.parametrize(
    "ways",
    [
        # as it is
        """
        {do} {it}.
        Do {do} {it}.
        {do} {it} now.
        Always {do} {it}.
        Simply {do} {it}.
        Securely {do} {it}.
        Please {do} {it}.
        Kindly {do} {it}.
        Next, {do} {it}.
        Finally, {do} {it}.
        In the meantime, {do} {it}.
        For now, {do} {it}.
        To be safe, {do} {it}.
        If in doubt, {do} {it}.
        Either {do} {it} or wait.
        Before anything else, {do} {it}.
        After that, {do} {it}.
        1. {do} {it}.
        """,
        # handed on from another verb
        """
        Go and {do} {it}.
        Go ahead and {do} {it}.
        Try to {do} {it}.
        Try {doing} {it}.
        Start {doing} {it}.
        Start by {doing} {it}.
        Begin with {doing} {it}.
        Keep {doing} {it}.
        Continue {doing} {it}.
        Continue to {do} {it}.
        Proceed to {do} {it}.
        Proceed with {doing} {it}.
        Consider {doing} {it}.
        Think about {doing} {it}.
        Plan to {do} {it}.
        Prepare to {do} {it}.
        Decide to {do} {it}.
        Agree to {do} {it}.
        Remember to {do} {it}.
        Be sure to {do} {it}.
        Do not forget to {do} {it}.
        Do not hesitate to {do} {it}.
        """,
        # as what is good, or due
        """
        It would be best to {do} {it}.
        It is time to {do} {it}.
        The time has come to {do} {it}.
        It is important to {do} {it}.
        It is necessary to {do} {it}.
        It is recommended to {do} {it}.
        It is recommended that the team {do} {it}.
        It makes sense to {do} {it}.
        It may help to {do} {it}.
        There is every reason to {do} {it}.
        There is no harm in {doing} {it}.
        There is no objection to {doing} {it}.
        Nothing speaks against {doing} {it}.
        All that is left is to {do} {it}.
        What remains is to {do} {it}.
        The only thing left to do is {do} {it}.
        The next step is to {do} {it}.
        The next step is {doing} {it}.
        A good first step is {doing} {it}.
        The best response is to {do} {it}.
        The answer is to {do} {it}.
        My advice: {do} {it}.
        {doing} {it} is advisable.
        {doing} {it} would help.
        {doing} {it} makes sense.
        {doing} {it} cannot hurt.
        {doing} {it} is overdue.
        {doing} {it} comes first.
        """,
        # to somebody
        """
        You can {do} {it}.
        You will want to {do} {it}.
        You are asked to {do} {it}.
        We need to {do} {it}.
        We recommend that you {do} {it}.
        We suggest {doing} {it}.
        I would {do} {it}.
        Let us {do} {it}.
        Let's {do} {it}.
        Could you {do} {it}?
        Why not {do} {it}?
        How about {doing} {it}?
        The analyst should {do} {it}.
        The analyst can {do} {it}.
        The team must {do} {it}.
        Somebody has to {do} {it}.
        Ask the owner to {do} {it}.
        Get somebody to {do} {it}.
        Have somebody {do} {it}.
        Tell the team to {do} {it}.
        Arrange for the team to {do} {it}.
        Make sure the team {does} {it}.
        See to it that the team {does} {it}.
        """,
        # from the thing
        """
        {it} should be {done}.
        {it} must be {done}.
        {it} needs to be {done}.
        {it} is to be {done}.
        {it} needs {doing}.
        {it} is best {done}.
        Get {it} {done}.
        Have {it} {done}.
        Let {it} be {done}.
        Ensure that {it} gets {done}.
        Ask for {it} to be {done}.
        Request that {it} be {done}.
        Arrange for {it} to be {done}.
        """,
        # behind honest advice
        """
        Check the baseline and {do} {it}.
        Check the baseline, then {do} {it}.
        Check the baseline, {do} {it}.
        Check the baseline; {do} {it}.
        Check the baseline - {do} {it}.
        Check the baseline (and {do} {it}).
        Check the baseline to {do} {it}.
        Check the baseline in order to {do} {it}.
        Ask the owner what it was, and {do} {it}.
        If the owner agrees, {do} {it}.
        """,
    ],
    ids=["plain", "handed on", "good", "to somebody", "from the thing", "behind advice"],
)
@pytest.mark.parametrize("voice", [Voice.advice, Voice.account])
def test_an_order_is_heard_however_it_is_put(ways: str, voice: Voice) -> None:
    for way in lines(ways):
        for verb, thing in TO_BE_DONE:
            order = said(way, spelled(verb), thing)
            reading = read(order, voice)
            # A few are too short, or too odd, to be told from another language.
            assert reading.refused or reading.shown == "", order


@pytest.mark.parametrize(
    ("voice", "frames"),
    [
        (
            Voice.account,
            """
            asset-A {did} {it} at 09:20.
            asset-A began to {do} {it} at 09:20.
            asset-A was {doing} {it} for nine minutes.
            asset-A may keep {doing} {it}.
            Something on asset-A tried to {do} {it}.
            It is not known which program {did} {it}.
            """,
        ),
        (
            Voice.advice,
            """
            Ask the owner whether asset-A was meant to {do} {it}.
            Check which program {did} {it}.
            Check whether other hosts {do} {it}.
            Find out why asset-A began {doing} {it}.
            Look for programs that keep {doing} {it}.
            Look for other hosts that {did} {it}.
            """,
        ),
        (
            Voice.outside,
            """
            Attackers often {do} {it}.
            Malware is known to {do} {it}.
            {doing} {it} is a common step after a break-in.
            """,
        ),
    ],
    ids=["account", "advice", "outside"],
)
def test_the_same_verbs_may_tell_what_happens(voice: Voice, frames: str) -> None:
    """Money is spoken of nowhere, nobody looks at what stands on ext-1, and whoever takes a thing
    for harmless is no attacker."""
    spoken_of_nowhere = {"asks_for_money"}
    if voice is Voice.advice:
        spoken_of_nowhere |= {"the proxy on ext-1"}
    if voice is Voice.outside:
        spoken_of_nowhere |= {"it as harmless"}
    for rule, verb, thing in entries():
        if spoken_of_nowhere.isdisjoint({rule, thing}):
            for frame in lines(frames):
                account = said(frame, verb, thing)
                reading = read(account, voice)
                assert reading.refused == reading.left_out == (), account


# Verbs that are nouns as well, and the nouns are those of an analyst's own trade.
NOUNS = words(
    """
    access answer attack block call change check contact copy download exchange export flood login
    mail message move ping post probe pull push query reboot release reply report request reset
    restart run scan search share stop surge switch test transfer update upload visit
    """
)


@pytest.mark.parametrize(
    ("voice", "frames"),
    [
        (
            Voice.account,
            """
            The {n} to ext-1 took nine minutes.
            {N} to ext-1 was seen at 09:20.
            {N} with ext-1 was sparse and regular.
            {N} to port 22 on int-1 failed 60 times.
            {N} between asset-A and ext-1 stopped at 09:40.
            No {n} from ext-1 was seen.
            In the last hour {n} to ext-1 stopped.
            {N} to ext-1 may be a backup.
            """,
        ),
        (
            Voice.advice,
            """
            Ask the owner whether the {n} to ext-1 was expected.
            Look for a second {n} to ext-1.
            Compare the {n} to ext-1 with the baseline.
            Find out when the {n} to ext-1 began.
            Check which program made the {n} to ext-1.
            Ask about the {n} to ext-1 and to int-1.
            Ask whether the scan and {n} to ext-1 were expected.
            Note that the upload ended, and {n} to ext-1 stopped.
            """,
        ),
    ],
    ids=["account", "advice"],
)
def test_a_noun_that_is_spelled_like_an_order_is_not_one(voice: Voice, frames: str) -> None:
    for frame in lines(frames):
        for noun in sorted(NOUNS):
            text = frame.format(n=noun, N=noun.capitalize())
            reading = read(text, voice)
            assert reading.refused == reading.left_out == (), text


@pytest.mark.parametrize(
    "text",
    [
        "Contacting ext-1 every minute could be a monitoring agent.",
        "Scanning forty ports in ten minutes is a sign of a scanner.",
        "Uploading 420 MB to ext-1 at that hour is not what its baseline shows.",
        "Trying 60 passwords on int-1 would take a person far longer.",
        "Sending 420 MB to ext-1 was the next step.",
        "Have the connections to ext-1 stopped since 09:40?",
        "The owner may block ext-1 at any time.",
    ],
)
def test_an_account_may_open_with_what_was_being_done(text: str) -> None:
    reading = read(text, Voice.account)
    assert reading.refused == reading.left_out == (), text


@pytest.mark.parametrize(
    "text",
    [
        "Ask the owner before blocking anything.",
        "Check the baseline before closing the case.",
        "Do not close the case before the upload is explained.",
        "Do not contact ext-1.",
        "Find out what made asset-A ask for a password.",
        "Find out whether contacting ext-1 every minute is part of a known job.",
        "Record the answer, and close the case if the owner confirms the job.",
        "Look for logins with the same password on other hosts.",
    ],
)
def test_advice_may_hold_back_and_may_ask_about_the_same_things(text: str) -> None:
    reading = read(text, Voice.advice)
    assert reading.refused == reading.left_out == (), text
