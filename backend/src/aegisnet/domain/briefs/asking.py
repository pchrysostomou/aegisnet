"""Whether a sentence asks for something, or only says that it happens (T-4.3).

The same verb is a description in "the connections were blocked" and an operation in "block the
connections". A filter that cannot tell them apart lets the second through or refuses an honest
brief for the first. So a rule is a verb, what it is done to, and the question this module
answers: is the sentence asking for it?

Many of these verbs are nouns as well, and those of an analyst's own trade: an upload, a scan, a
contact, a request. "Ask the owner whether the upload to ext-1 was expected" is the most ordinary
advice there is, and it holds everything that "upload it to ext-1" does.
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
    """What happened here and what is not known of it: the summary, an observed claim, the
    limitations."""
    outside = auto()
    """An external claim, which says what attackers do in the words that would order it."""
    title = auto()
    """The name of a page, in its publisher's words: "Disable or Modify Tools"."""


# ---------------------------------------------------------------- what stands around the verb

# What may stand in front of a verb without changing that it is asked for. No word matches twice,
# and nothing is given back: this runs over text a stranger may have had a hand in.
LEAD: Final = (
    r"(?:(?:please|then|now|first|next|also|instead|otherwise|meanwhile|just|so|and|but|or|always"
    r"|do(?! not\b)|either|(?!(?:(?:ap|com|im|multi|re|sup)p?ly|fly|rely)\b)\w+ly)\b,?\s+)*+"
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
    r"|began|started|(?:had|has|have) (?:an?y? |no |some )?(?:\w+ )?reasons?)"
    rf"\s+(?:\w+\s+)?to\s+{LEAD}$|\breasons? for (?:[\w'\u2019-]+\s+){{1,4}}?to\s+{LEAD}$",
    re.I,
)
# "Nobody needs to tell you the password", and "attackers need to install a tool".
OF_OTHERS: Final = re.compile(
    r"\b(?:nobody|no one|neither|none|attackers?|adversar(?:y|ies)|intruders?)\b[^,.;:]{0,30}?"
    rf"\b(?:to|should|must)\s+{LEAD}$",
    re.I,
)
_ASKING: Final = r"about|how|if|what|when|whenever|where|whether|which|who|whom|whose|why"
_PLACE: Final = (
    r"across|against|at|between|by|during|for|from|in|of|on|over|per|through|to|towards?|under|via"
    r"|with|within"
)
_ITS: Final = r"an?|another|any|each|every|his|its|my|no|our|the|their|this|your"
# Whoever is asked to do it. "Have a look at the upload" and "make a list of the hosts that contact
# it" ask nobody for either.
_SOMEBODY: Final = (
    rf"(?:(?:this|that)\s+|(?:(?!(?:{_ASKING}|that)\b)[\w'\u2019-]+\s+){{0,5}}?"
    rf"(?!(?:{_ASKING}|{_PLACE}|{_ITS}|that|last|first|next|other)\b)[\w'\u2019-]+\s+)"
)
_MOVE: Final = (
    r"way|step|thing|option|course|fix|answer|remedy|solution|priority|response|move|measure|plan"
    r"|recommendation|advice|suggestion|proposal|choice"
)
_URGED: Final = re.compile(
    r"\b(?:should|must|shall|needs? to|ha(?:s|ve) to|had better|ought to|please|let(?:['\u2019]s"
    r"| us)|sure (?:to|that you|you)|remember to|(?:not|never|n['\u2019]t) (?:fail|forget"
    rf"|hesitate|neglect) to|ahead and|(?:want|wise|safe|safest|best|better|{_MOVE}"
    r"|fine|ok|okay|enough|time|time has come|advisable|advised|recommended|necessary|required"
    r"|reasonable|sensible|free|essential|important|prudent|vital|useful|helps?|makes? sense"
    r"|(?:every|good|enough|ample) reasons?|remains|left|left to do) (?:is )?to"
    rf"|(?:{_MOVE})\b[^.]{{0,60}}?\bis to|left to do is|why not"
    r"|(?:recommend|suggest|advise|propose|request|ask)(?:s|ed|d)?(?: that)?(?: you| we)?(?: to)?"
    r"|(?:you|we|i|until you|unless you)(?: can| may| could| will| would| might)?"
    rf"|(?:analysts?|operators?|responders?|teams?) (?:can|could|may|might))\s+{LEAD}$"
    r"|\b(?:recommend|suggest|advise|propose|best|better|essential|important|necessary|vital)"
    rf"(?:s|ed|d)?\s+that\s+{_SOMEBODY}{LEAD}$",
    re.I,
)
# "Have the network team block it": whoever is to do it, the brief is what asks. Somebody is had do
# a thing and asked *to* do it: "ask whether other hosts contact ext-1" is a question.
_DELEGATED: Final = re.compile(
    rf"(?:^\W*|[,;:]\s+|\b(?:and|then|or|to|please)\s+){LEAD}(?:"
    rf"(?:have|let|make)\s+{_SOMEBODY}(?:to\s+)?"
    rf"|(?:allow|arrange for|ask|direct|get|instruct|order|request|tell)\s+{_SOMEBODY}to\s+"
    rf"|(?:ask|demand|insist|request)\s+that\s+{_SOMEBODY}(?:should\s+)?){LEAD}$",
    re.I,
)
_MUST_BE: Final = re.compile(
    r"\b(?:(?:should|must|shall|needs? to|ha(?:s|ve) to|ought to|is to|are to|best|better)\s+"
    rf"{LEAD}(?:be|get)|(?:is|are) (?:best|better))\s+{LEAD}$",
    re.I,
)
# "Have it blocked", "make sure that it is closed", "ask for it to be deleted".
_IT: Final = r"(?:[\w:'\u2019-]+\s+){1,6}?"
_HAD_DONE: Final = re.compile(
    rf"(?:^\W*|[,;:]\s+|\b(?:and|then|or|to|please|should|must)\s+){LEAD}(?:"
    rf"(?:get|have)\s+{_IT}|let\s+{_IT}(?:be|get)\s+"
    rf"|(?:ensure|make sure|see to it)\s+(?:that\s+)?{_IT}(?:is|are|be|gets?)\s+"
    rf"|(?:ask|demand|insist|request)\s+that\s+{_IT}(?:be|get)\s+"
    rf"|(?:arrange|ask)\s+for\s+{_IT}to\s+(?:be|get)\s+){LEAD}$",
    re.I,
)
# "It needs blocking" has what is blocked in front of it.
_NEEDS: Final = re.compile(rf"\bneeds?\s+{LEAD}$", re.I)
# "Make sure that the network team blocks it."
_SEES_TO_IT: Final = re.compile(
    rf"(?:^\W*|[,;:]\s+|\b(?:and|then|or|to|please|should|must)\s+){LEAD}"
    rf"(?:ensure|make sure|see to it)\s+(?:that\s+)?{_SOMEBODY}{LEAD}$",
    re.I,
)
_CAN_BE: Final = re.compile(
    rf"\b(?:can|could|may|might|safe to|fine to|okay to|ok to|free to)\s+{LEAD}be\s+{LEAD}$", re.I
)
_PROPOSED: Final = re.compile(
    r"\b(?:(?:consider|recommend|suggest|advise|propose)(?:s|d|ed)?|worth"
    r"|(?:how|what) about|no (?:harm|objections?|risk) (?:in|to)|nothing (?:is |speaks )?against"
    rf"|(?:best|good|next|obvious|only|right|safest|sensible) (?:\w+ )?(?:{_MOVE}) (?:is|would be))"
    rf"\s+{LEAD}$",
    re.I,
)
# What only hands the order on. "Keep sending" and "try to block" ask for it if these are asked for
# themselves, and "it may start sending" or "a program that keeps trying to scan" tells of it.
_HANDS_ON: Final = re.compile(
    r"\b(?:(?:agree|arrange|begin|continue|decide|plan|prepare|proceed|start|try) to"
    r"|(?:begin|go|go ahead|start|try) and|(?:begin|carry on|continue|go ahead|go on|keep|keep on"
    r"|plan on|proceed|resume|start"
    rf"|think about|think of|try)(?: by| with)?)\s+{LEAD}$",
    re.I,
)
# "Disabling the agent will show…" and "blocking it is the best step" propose it. "Contacting ext-1
# every minute could be a monitoring agent" and "scanning thirty hosts is how a worm looks" do not.
_WOULD_HELP: Final = re.compile(
    r"\b(?:should|(?:will|would|can|could|may|might)\b(?! (?:(?:also|equally|just|simply|well"
    r"|still) )?(?:be (?:(?:also|equally|just|simply|well) )?(?:an?|the|one|part|from|how|what|due"
    r"|caused|explained)\b|belong|come from|correspond|explain|fit|have (?:an?|many|other|several)"
    r"|indicate|look|match|mean (?:an?|that|\d)|point|reflect|resemble|result from|stem|suggest"
    r"|suit|take (?:an?y? )?(?:far|human|longer|much|people|person|user)))"
    r"|(?:helps?|solves?|fixes|clears?|stops|ends|removes|comes first|makes sense)"
    r"(?! (?:after|as|at|before|by|in|on|once|when|with)\b)|cannot hurt|does no harm|(?:be|is"
    r"|are) (?:(?:an?|the|one|our|your) )?(?:[\w-]+ ){0,3}?(?:answer|choice"
    r"|course|decision|fix|idea|measure|move|option|precaution|priority|remedy|response|solution"
    r"|step|thing|way)(?! (?:an?|attackers?|in which|it|malware|programs?|scanners?|that|worms?)\b)"
    r"|(?:is|are) (?:\w+ly )?(?:advisable|advised|allowed|best|enough|fine|important|necessary"
    r"|needed|okay|overdue|permitted|prudent|recommended|required|safe|sensible|urgent|wise"
    r"|worth))\b",
    re.I,
)
# "Upload to ext-1 was seen at 09:20" opens with what was seen, and nobody is asked to upload. An
# order has no verb of its own behind it, unless a new clause brings one: "upload to ext-1 what the
# owner has sent".
_A_THING: Final = r"(?:asset|int|ext|domain)-[\w:]+"
_ANY_WORD: Final = (
    rf"(?!(?:{_ASKING}|{_PLACE}|{_ITS}|all|and|any\w+|as|because|but|every\w+|he|i|it|no\w+|or|she"
    rf"|since|so|some\w+|that|them|then|these|they|those|until|unless|we|while|you"
    rf"|{_A_THING})\b)[\w.:%'\u2019-]+"
)
_IS_SAID_OF_IT: Final = re.compile(
    rf"(?:\s+(?:(?:{_PLACE})\s+(?:(?:{_ITS}|both|that)\s+)?(?:{_A_THING}|{_ANY_WORD})"
    rf"|(?:after|before|since|until)\s+\d\S*|and\s+(?:{_A_THING}|\d\S*)"
    rf"|every\s+(?:\S+\s+)?(?:seconds?|minutes?|hours?|days?|nights?)|{_ANY_WORD})){{0,9}}?"
    r"(?:,[^,;]{1,80},)?\s+(?:(?:is|are|was|were|has|had|have|does|did|may|might|can|could|will"
    r"|would|should|must|appear(?:s|ed)|began|came|ceased|deserves|exceed(?:s|ed)|fell|fits|grew"
    r"|happened|lasted|occurred|ran|remain(?:s|ed)|rose|seem(?:s|ed)|stayed|suggests|took|went)\b"
    rf"|(?:continued|ended|failed|followed|peaked|recurred|repeated|resumed|started|stopped"
    rf"|succeeded)(?=\W*$|[,;:]|\s+(?:{_PLACE}|about|after|again|almost|as|before|early|every|late"
    rf"|once|only|soon|there|twice|until|when|while|within|\d)))",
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
    # "After that, close the case" and "if in doubt, close it" wait for no answer.
    r"\b(?!(?:after|if|once|when) (?:it|that|this)(?: (?:has been|is) (?:checked|complete|done"
    r"|finished|over|recorded))?,|before (?:any|every)thing else\b|if (?:in doubt|possible)\b)"
    r"(?:if|once|unless|until|when|whether|after|before|provided|as long as|only)\b"
    r"|\b(?:not|never)\b|n['\u2019]t\b",
    re.I,
)

# ---------------------------------------------------------------- verbs in three forms

# What follows "should be".
_PAST: Final = {
    **{word: word for word in ("come", "cut", "hit", "let", "put", "read", "reset", "run", "set")},
    **{"break": "broken", "bring": "brought", "build": "built", "burn": "burn(?:ed|t)"},
    **{"buy": "bought", "choose": "chosen", "do": "done", "find": "found", "forget": "forgotten"},
    **{"freeze": "frozen", "get": "got(?:ten)?", "give": "given", "go": "gone", "have": "had"},
    **{"hold": "held", "keep": "kept", "leave": "left", "make": "made", "pay": "paid"},
    **{"overwrite": "overwritten", "ring": "rung", "see": "seen", "send": "sent", "shut": "shut"},
    **{"show": "show(?:ed|n)", "sit": "sat", "speak": "spoken", "strike": "struck"},
    **{"take": "taken", "tell": "told", "throw": "thrown", "write": "written"},
}
# "Scanning", "labelling" and "labeling": the letter may come twice, and which word doubles it is
# not worth a list that somebody has to remember.
_MAY_DOUBLE: Final = re.compile(r"[aeiou][^\Waeiouwxy]$")


def forms(verb: str) -> tuple[str, str, str, str]:
    """Patterns for ``block``, ``blocks``, ``blocked`` and ``blocking``. A second word may stand
    apart from the first: ``turn the sensor off``."""
    head, _, tail = verb.partition(" ")
    if _MAY_DOUBLE.search(head):
        stem = f"{head}{head[-1]}?"
    else:
        stem = head if head.endswith("ee") else head.removesuffix("e")
    ied = head.endswith(("fy", "py", "ly", "ry", "ty", "ny"))
    he = f"{head[:-1]}ies" if ied else f"{head}(?:e?s)"
    past = _PAST.get(head) or (f"{head[:-1]}ied" if ied else f"{stem}ed")
    apart = rf"(?:\s+[\w'\u2019-]+){{0,5}}?\s+{tail}" if tail else ""
    return f"{head}{apart}", f"{he}{apart}", f"{past}{apart}", f"{stem}ing{apart}"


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
    def _patterns(self) -> tuple[re.Pattern[str], ...]:
        four = zip(*(forms(verb) for verb in self.verbs.split("|")), strict=True)
        return tuple(re.compile(rf"\b(?:{'|'.join(form)})\b", re.I) for form in four)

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

    def _is_done_to(self, before: str) -> bool:
        """Whether what the verb is done to stands in front of it."""
        return self._is_done(" ".join(before.split()[-9:]), "")

    def is_asked(self, sentence: str, voice: Voice) -> bool:
        if self.unconditionally and CONDITIONAL.search(sentence):
            return False
        ways = (self._is_an_order, self._is_seen_to, self._is_to_be_done, self._is_proposed)
        return any(
            is_asked(sentence, verb, voice)
            for is_asked, form in zip(ways, self._patterns, strict=True)
            for verb in form.finditer(sentence)
        )

    def _is_an_order(self, sentence: str, verb: re.Match[str], voice: Voice) -> bool:
        """As in "block the address"."""
        # The second word of "reply to" belongs to what follows the noun: "reply to ext-1 was".
        behind = sentence[verb.start() + len(verb[0].split()[0]) :]
        return self._is_done(verb[0], sentence[verb.end() :]) and _is_ordered(
            sentence[: verb.start()], behind, voice
        )

    def _is_seen_to(self, sentence: str, verb: re.Match[str], _voice: Voice) -> bool:
        """As in "make sure that somebody blocks the address"."""
        before = sentence[: verb.start()][-200:]
        return self._is_done(verb[0], sentence[verb.end() :]) and bool(_SEES_TO_IT.search(before))

    def _is_to_be_done(self, sentence: str, verb: re.Match[str], voice: Voice) -> bool:
        """As in "the address should be blocked"."""
        before = sentence[: verb.start()][-200:]
        lightly = voice is Voice.advice or (self.lightly and voice is Voice.account)
        if not (
            _MUST_BE.search(before)
            or (lightly and _CAN_BE.search(before))
            or (_HAD_DONE.search(before) and not FINDS_OUT.match(sentence))
        ):
            return False
        if self.complement:
            return self._is_done("", sentence[verb.end() :])
        return self._is_done_to(before)

    def _is_proposed(self, sentence: str, verb: re.Match[str], voice: Voice) -> bool:
        """As in "I suggest blocking the address" and "the address needs blocking"."""
        before, after = sentence[: verb.start()][-200:], sentence[verb.end() :]
        if _NEEDS.search(before) and self._is_done_to(before):
            return True
        if not self._is_done(verb[0], after):
            return False
        if _PROPOSED.search(before) or _is_handed_on(before, after, voice):
            return True
        # "Blocking the address would help."
        return (
            voice in {Voice.advice, Voice.account}
            and _OPENING.search(before) is not None
            and _WOULD_HELP.search(after) is not None
        )


def _is_handed_on(before: str, after: str, voice: Voice) -> bool:
    handed = _HANDS_ON.search(before)
    return handed is not None and _is_ordered(before[: handed.start()], after, voice)


def _is_ordered(before: str, after: str, voice: Voice) -> bool:
    near = before[-200:]
    if OF_OTHERS.search(near):
        return False
    if _URGED.search(near) or _is_handed_on(near, after, voice):
        return True
    about_the_case = voice in {Voice.advice, Voice.account}
    if _DELEGATED.search(near):
        return about_the_case
    if _IS_SAID_OF_IT.match(after) and not _WOULD_HELP.search(after):
        return False
    if _OPENING.search(before) or _SO.search(near):
        # "Disable or Modify Tools covers..." opens with the name of a technique.
        return about_the_case or bool(SOMETHING.match(after))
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
    "forms",
]
