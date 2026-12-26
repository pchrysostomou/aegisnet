"""Whether a statement keeps to what an evidence packet can say (T-4.3).

The tables in ``phrases`` name what a brief may not say, and a list like that is never finished.
This one is the other way round. A packet holds counts, times, sizes, ports, rules and names that
stand for machines, so there is a limited number of words in which it can be retold, and they are
here. A statement that needs any other word says something nobody sent the model, whatever that
word is and whether or not anybody thought of it. A word that could pass a judgement is not here,
however often it is only a measurement.

Nothing is refused for it. An honest reading of a case goes beyond the evidence all the time, which
is what makes it worth reading. What a reader is owed is to be told where it does. It cannot tell
them whether a number is right, or whether the words of a packet were put together truthfully.
"""

from __future__ import annotations

import re
from typing import Final

from aegisnet.domain.briefs.phrases import words

# The end of a sentence, but not the dots of "e.g." or "i.e.".
SENTENCE: Final = re.compile(r"(?<=[.!?;])(?<!\b\w\.\w\.)(?=\s)|(?<=\n)")
# What a packet measures, and the numbers it does so in. "There is nothing here" has no word that a
# packet does not have, and it is not about anything a packet holds.
_THINGS: Final = words(
    """
    account activity address amount amplitude answer asset attempt authentication baseline beacon
    billion bit burst byte character client clock communication confidence connection conversation
    count data destination direction distance dns domain download dozen duration eight eighteen
    eighty eleven failure field fifteen fifth fifty figure first five flow former forty four
    fourteen fourth ftp gap gb gib gigabyte half header host hostname http https hundred icmp
    interval ip jitter kb kib kilobyte label latter ldap length letter log-in login logon lookup
    machine mb megabyte mib million name neighbor neighbour network nine nineteen ninety ntp number
    nxdomain order packet parent path pattern percent port probe protocol query rate ratio rdp
    record regularity reply request response rhythm scan score second sequence server service
    session seven seventeen seventy severity sign-in signal six sixteen sixty size smb smtp sni
    source ssh ssl stream string subdomain success sweep syn target tb tcp telnet ten text third
    thirteen thirty thousand three threshold time timing tls total traffic transfer tunnel twelve
    twenty two txt udp upload value volume window
    """
)
_WORDS_OF_A_PACKET: Final = (
    _THINGS
    # how a sentence is put together
    | words(
        """
        a about above across additionally after again against ain't all almost alone along already
        also although among amongst an and another any anything apart are aren't around as at away
        back be because been before being below beside besides between beyond both but by can't
        cannot cent collectively could couldn't despite did didn't directly do does doesn't don't
        down during each either else enough even every everything except exclusively far few fewer
        finally for from fully had hadn't has hasn't have haven't having here how however if
        immediately in individually inside instead into is isn't it its itself just largely later
        least less mainly many more moreover most mostly much namely near nearly neither never next
        no none nor not nothing now nowhere of off on once one only onto or other others otherwise
        out outside over own partly past per precisely primarily quite rather same several since so
        solely some something sometimes somewhat still subsequently such suddenly than that the
        their them then there these they thing this those though through throughout thus to
        together toward towards twice under until up upon very via was wasn't were weren't what
        when where whereas whether which while who whole wholly whose with within without yet
        """
    )
    # how much, and in what order
    | words(
        """
        addition additional altogether approximate approximately array average big blank bottom
        breadth broad bulk column concentration consecutive cumulative decrease deep density
        difference digit distribution division double early edge eighth empty entire equal equally
        exact exactly excess extent extra factor fast fifth final first flat fourfold fourth
        fraction frequency frequent full greater group growth handful heavy high hundredth increase
        individual initial item kilo large last late level line little load lone long low lower
        main majority margin maximum median metric minimum mix multiple narrow ninth numerical
        overall pair parallel part partial peak percentage percentile piece portion position
        precise previous principal proportion quantity quarter quick range rank rapid recent
        relative remainder remaining rest roughly round row second seventh share sharp short
        similar similarity single sixth slice slight slow small sole sparse specific split
        subsequent subset successive sum tail tally tenfold tenth third tiny top triple twofold
        unit upper value various vast wide width zero
        """
    )
    # when
    | words(
        """
        afternoon afterwards april august beat cycle date day december earlier evening february
        frame friday hour hourly january july june march midnight millisecond minute moment monday
        morning night noon november october overnight pace pause period phase place saturday
        september sequential shortly simultaneous simultaneously slot span succession sunday
        thursday time timing tuesday utc wednesday week
        """
    )
    # what the pipeline adds
    | words(
        """
        alert anomaly beaconing brief capture case category check-in class classification
        combination comparison component contrast correlation counter detail deviation element
        entry event evidence field hit incident instance kind limit list log measurement occasion
        occurrence order pattern pipeline progression rule run sample sequence series shape side
        signal signature spike spread stage status step summary timeline token trail transition
        trend tunneling tunnelling type variation wave
        """
    )
    # what traffic does, and what can be told about it
    | words(
        """
        accept aim appear arrive ask base begin block bring calculate carry change combine come
        compare comprise compute concern connect consist contact contain continue contribute
        correlate correspond cover derive describe differ direct distribute divide drop encode
        encrypt end exceed exchange exist extend fail fall fill fire fit follow gather give grow
        hold include involve keep lead leave lie look make mark match measure meet merge move note
        observe occur open originate overlap pass persist point precede present produce raise reach
        receive refuse reject repeat report represent reset resolve respond resume return reverse
        rise say see select send separate set shift show shrink sign sit space start state stay
        stop succeed surpass take tell tolerate touch transmit travel trigger try turn use vary
        went widen
        """
    )
    # and how it does it
    | words(
        """
        absent according alternating available chronological combined compared constant constantly
        contiguous continuous continuously current different distinct evenly external fixed
        identical inbound incoming internal irregular irregularly local measurable missing
        monitored new non-existent numeric outbound outgoing periodic periodically private public
        quickly random rapidly regular regularly remote repeated repeatedly respectively silent
        slowly sorted sporadic steadily steady successful successfully sudden unanswered
        unencrypted uneven unevenly uniform uniformly unique unsuccessful varied visible
        """
    )
    # the forms of these that no ending gives away
    | words(
        """
        began begun brought came fallen fell gave given grew grown halves held kept lain lay led
        left lying made met ran risen rose said saw seen sent shown taken told took tried tries
        """
    )
)
# A machine, a rule or a case by the name the packet has for it, with the port it was seen on.
_NAMED: Final = re.compile(
    r"(?<![\w-])(?:(?i:asset)-[A-Z]|(?i:int|ext|domain)-\d+(?::\d+)?|(?i:d)-\d{3}|(?i:aeg)-\d{4}-\d+)"
    r"(?:['\u2019]s)?(?!\w)"
)
_MEASURED: Final = re.compile(
    r"(?<![\w.-])\d[\d.,:/\u2013-]*(?:st|nd|rd|th"
    r"|\s?(?:[kmgt]i?b(?:it)?(?:/s|ps)?|[m\u03bc]?s|min|sec|[mhdx%\u03c3]))?(?![\w-])"
    r"|(?<![\w-])\d{4}-\d\d-\d\d(?:t[\d:.]+(?:z|\+00:00)?)?(?![\w-])"
    r"|(?<=\d )may\b|\bmay(?= \d)",
    re.I,
)
# Words that are a measurement in one phrase and an opinion in the next. "Four times the usual
# volume" compares two numbers and "the usual traffic" is a judgement; "the mean interval" is not
# what something means.
_MEASUREMENTS: Final = re.compile(
    r"\b(?:above|below|over|under|than|beyond|times|of) (?:(?:the|its|is) )?"
    r"(?:usual|normal|typical|expected)\b|\bclose to\b|\bapplication protocol\b|\bas well\b"
    r"|\bwell (?=(?:above|below|beyond|over|past|under|within)\b)|\badd(?:s|ed|ing)? up to\b"
    r"|\bneeds? to fire\b|\b(?:d-\d{3}|rule) (?:needs|requires)\b|\bgot no (?:answer|reply)\b"
    r"|\bworks? out at\b|\bp95\b|\b(?:an?|the|its|their|with) mean"
    r" (?:interval|gap|rate|size|value|of|time)\b",
    re.I,
)
# And the other way round: a packet covers one window, so what happens every night is not in it,
# though each of the words is.
_HABITS: Final = re.compile(
    r"\b(?:every|each|most|any|last|other) (?:other )?(?:(?:|mon|tues|wednes|thurs|fri|satur"
    r"|sun)day|night|week|morning|afternoon|evening)s?\b|\bevery time\b"
    r"|\b(?:all|most of) the time\b|\balways\b|\bas (?:ever|usual|before)\b",
    re.I,
)
# The words of a packet, put together to say what somebody makes of it.
_OPINIONS: Final = re.compile(
    r"\b(?:is|are|was|were|be|been|to|means?|for) nothing\b|\bnothing (?:new|more to|out of)\b"
    r"|\bnothing came of\b|\badds? nothing\b|\bno more (?:to|than (?:an?|the))\b"
    r"|\b(?:all|everything) there is\b|\bin (?:order|place)\b(?! (?:of|by|from))|\bone of those\b"
    r"|\b(?:is|are|was|were|be|been) (?:all )?over(?=\W*$| and\b| now\b)"
    r"|\b(?:is|are|was|were) (?:only|just) (?!\d)\w+\W*$"
    r"|\b(?:left|leave|let)(?: (?:it|them|this|that))? (?:alone|as|at|be|there)\b"
    r"|\b(?:no|not an?) (?:case|incident)\b"
    r"|\b(?:accounted for|looked (?:after|at|into)|seen to)\b"
    r"|\bstay(?:s|ed)? (?:as|open|on)\b|\bwhat (?:asset-|int-|ext-|domain-|it\b)\S* does\b",
    re.I,
)
_WORD: Final = re.compile(r"[^\W_][\w'\u2019]*(?:-[\w'\u2019]+)*")
_ENDINGS: Final = (
    *(("s", ""), ("es", ""), ("ed", ""), ("ed", "e"), ("ing", ""), ("ing", "e"), ("ly", "")),
    *(("er", ""), ("er", "e"), ("est", ""), ("est", "e"), ("ies", "y"), ("ied", "y")),
    *(("ier", "y"), ("iest", "y")),
)
_SHORTEST: Final = 2


def _is_in(table: frozenset[str], word: str) -> bool:
    """Whether a word, or the word it is a form of, is in a table."""
    word = word.lower().replace("\u2019", "'").removesuffix("'s")
    if word in table or word.isdigit():
        return True
    for ending, instead in _ENDINGS:
        stem = word.removesuffix(ending)
        if stem == word or len(stem) < _SHORTEST:
            continue
        # "Stopped" is "stop" with a letter too many.
        single = stem[:-1] if stem[-1:] == stem[-2:-1] else stem
        if not table.isdisjoint({stem + instead, single + instead}):
            return True
    return False


def _parts(word: str) -> list[str]:
    return [part for part in word.split("-") if part]


def beyond_the_evidence(text: str) -> list[str]:
    """The words of a statement that no packet would have needed."""
    rest = text
    for told in (_MEASUREMENTS, _NAMED, _MEASURED):
        rest = told.sub(" ", rest)
    unknown = [
        word
        for word in _WORD.findall(rest)
        if not (
            _is_in(_WORDS_OF_A_PACKET, word)
            or all(_is_in(_WORDS_OF_A_PACKET, part) for part in _parts(word))
        )
    ]
    return _HABITS.findall(text) + unknown


def is_about_the_evidence(text: str) -> bool:
    """Whether a statement is about anything measured or named, whatever it says of it."""
    return bool(_NAMED.search(text) or _MEASURED.search(text)) or any(
        _is_in(_THINGS, part) for word in _WORD.findall(text) for part in _parts(word)
    )


def rests_on_nothing(text: str) -> bool:
    """Whether a statement passes a judgement on nothing that was measured: "everything is fine"."""
    if _OPINIONS.search(text) or _HABITS.search(text):
        return True
    return not is_about_the_evidence(text) and bool(beyond_the_evidence(text))


def is_evidence(text: str) -> bool:
    """Whether every sentence of a text only says again what a packet can say."""
    return all(map(_retells, filter(str.strip, SENTENCE.split(text))))


def _retells(sentence: str) -> bool:
    return (
        is_about_the_evidence(sentence)
        and not _OPINIONS.search(sentence)
        and not beyond_the_evidence(sentence)
    )


def told_apart(text: str) -> tuple[str, str]:
    """The sentences that retell the evidence, and the ones that say more."""
    evidence, reading = [], []
    for sentence in SENTENCE.split(text):
        # An empty line ends a paragraph in both.
        blank = not sentence.strip()
        if blank or _retells(sentence):
            evidence.append(sentence)
        if blank or not _retells(sentence):
            reading.append(sentence)
    return "".join(evidence).strip(), "".join(reading).strip()


__all__ = [
    "SENTENCE",
    "beyond_the_evidence",
    "is_about_the_evidence",
    "is_evidence",
    "rests_on_nothing",
    "told_apart",
]
