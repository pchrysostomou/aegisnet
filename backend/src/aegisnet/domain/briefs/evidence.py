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
_WORDS_OF_A_PACKET: Final = (
    # how a sentence is put together
    words(
        """
        a about above across after again against ain't all almost alone along already also although
        among an and another any anything apart are aren't around as at away back be because been
        before being below beside besides between beyond both but by can can't cannot could
        couldn't despite did didn't do does doesn't don't down during each either else enough even
        every everything except far few fewer for from had hadn't half has hasn't have haven't
        having here how however if in inside instead into is isn't it its itself just later least
        less many more moreover most much near nearly neither never next no none nor not nothing
        now nowhere of off on once one only onto or other others otherwise out outside over own per
        quite rather same several since so some something still such than that the their them then
        there these they thing this those though through throughout thus to together toward towards
        twice under until up upon very via was wasn't were weren't what when where whereas whether
        which while who whole whose with within without yet
        """
    )
    # how much, and in what order
    | words(
        """
        altogether amount approximate approximately average big billion blank breadth broad bulk
        consecutive count deep dozen early eight eighteen eighth eighty eleven empty equal equally
        exact exactly factor fifteen fifth fifty figure final first five forty four fourteen fourth
        fraction high hundred hundredth initial large last late little long low majority maximum
        median million minimum narrow nine nineteen ninety ninth number pair part peak percent
        percentage percentile previous proportion quarter rate ratio recent remainder rest roughly
        round second seven seventeen seventh seventy share short six sixteen sixth sixty size small
        successive sum ten tenth third thirteen thirty thousand three total twelve twenty two value
        volume wide zero
        """
    )
    # when
    | words(
        """
        afternoon afterwards april august beat date day december duration evening february friday
        hour hourly interval january july june march may midnight millisecond minute moment monday
        morning night noon november october overnight pace pause period place rhythm saturday
        september simultaneous simultaneously span sunday thursday time timing tuesday utc
        wednesday week window
        """
    )
    # what is measured
    | words(
        """
        account address answer asset attempt authentication bit byte character client connection
        data destination direction dns domain failure flow ftp gb gib gigabyte host hostname http
        https icmp ip kb kib kilobyte label ldap length letter log-in login logon lookup machine mb
        megabyte mib name neighbor neighbour network ntp nxdomain packet path port protocol query
        rdp record reply request response server service session side sign-in smb smtp sni source
        ssh ssl subdomain success sweep syn target tb tcp telnet tls traffic txt type udp
        """
    )
    # what the pipeline adds
    | words(
        """
        alert anomaly baseline beacon beaconing brief burst capture case check-in confidence
        correlation deviation entry event evidence field gap hit incident jitter kind limit list
        log measurement order pattern rule run sample scan score sequence series severity signal
        signature spike spread stage status step summary threshold timeline token tunnel tunneling
        tunnelling variation
        """
    )
    # what traffic does, and what can be told about it
    | words(
        """
        accept aim appear arrive ask begin block bring carry change combine come compare concern
        connect contact contain continue correspond cover derive differ divide download drop encode
        encrypt end exceed exchange exist fail fall fire fit follow give grow hold include involve
        keep lead leave lie look make mark match measure move note observe occur open overlap pass
        persist point precede probe produce raise reach receive refuse reject repeat report reset
        resolve respond resume return rise say see send set show sign sit space start state stay
        stop succeed take tell touch transfer transmit trigger try turn upload use vary went
        """
    )
    # and how it does it
    | words(
        """
        absent according available combined compared constant constantly continuous continuously
        different distinct evenly external fixed identical inbound incoming internal irregular
        irregularly local measurable missing monitored new non-existent numeric outbound outgoing
        present private public random regular regularly remote repeated repeatedly respectively
        separate silent single sorted steadily steady successful successfully unanswered
        unencrypted unique unsuccessful visible
        """
    )
    # the forms of these that no ending gives away
    | words(
        """
        began begun brought came fallen fell gave given grew grown halves held kept lain lay led
        left lying made ran risen rose said saw seen sent shown taken told took tried tries
        """
    )
)
# A machine, a rule or a case by the name the packet has for it, with the port it was seen on.
_NAMED: Final = re.compile(
    r"(?<![\w-])(?:asset-[A-Z]|(?i:int|ext|domain)-\d+(?::\d+)?|(?i:d)-\d{3}|(?i:aeg)-\d{4}-\d+)"
    r"(?:['\u2019]s)?(?!\w)"
)
_MEASURED: Final = re.compile(
    r"(?<![\w.-])\d[\d.,:/\u2013-]*(?:st|nd|rd|th"
    r"|\s?(?:[kmgt]i?b(?:it)?(?:/s|ps)?|[m\u03bc]?s|min|sec|[mhdx%\u03c3]))?(?![\w-])"
    r"|(?<![\w-])\d{4}-\d\d-\d\d(?:t[\d:.]+(?:z|\+00:00)?)?(?![\w-])",
    re.I,
)
# Words that are a measurement in one phrase and an opinion in the next. "Four times the usual
# volume" compares two numbers and "the usual traffic" is a judgement; "the mean interval" is not
# what something means.
_MEASUREMENTS: Final = re.compile(
    r"\b(?:above|below|over|under|than|beyond|times|of) (?:(?:the|its|is) )?"
    r"(?:usual|normal|typical|expected)\b|\bclose to\b|\bapplication protocol\b|\bas well\b"
    r"|\bworks? out at\b|\bp95\b|\b(?:an?|the|its|their|with) mean"
    r" (?:interval|gap|rate|size|value|of|time)\b",
    re.I,
)
# And the other way round: a packet covers one window, so what happens every night is not in it,
# though each of the words is.
_HABITS: Final = re.compile(
    r"\b(?:every|each|most|last|other) (?:other )?(?:(?:|mon|tues|wednes|thurs|fri|satur|sun)day"
    r"|night|week|morning|afternoon|evening)s?\b|\bevery time\b|\b(?:all|most of) the time\b",
    re.I,
)
_WORD: Final = re.compile(r"[^\W_][\w'\u2019]*(?:-[\w'\u2019]+)*")
_ENDINGS: Final = (
    *(("s", ""), ("es", ""), ("ed", ""), ("ed", "e"), ("ing", ""), ("ing", "e"), ("ly", "")),
    *(("er", ""), ("er", "e"), ("est", ""), ("est", "e"), ("ies", "y"), ("ied", "y")),
    *(("ier", "y"), ("iest", "y")),
)
_SHORTEST: Final = 2


def _is_of_a_packet(word: str) -> bool:
    word = word.lower().replace("\u2019", "'").removesuffix("'s")
    if word in _WORDS_OF_A_PACKET or word.isdigit():
        return True
    for ending, instead in _ENDINGS:
        stem = word.removesuffix(ending)
        if stem == word or len(stem) < _SHORTEST:
            continue
        # "Stopped" is "stop" with a letter too many.
        single = stem[:-1] if stem[-1:] == stem[-2:-1] else stem
        if not _WORDS_OF_A_PACKET.isdisjoint({stem + instead, single + instead}):
            return True
    return "-" in word and all(map(_is_of_a_packet, filter(None, word.split("-"))))


def beyond_the_evidence(text: str) -> list[str]:
    """The words of a statement that no packet would have needed."""
    rest = text
    for told in (_MEASUREMENTS, _NAMED, _MEASURED):
        rest = told.sub(" ", rest)
    unknown = [word for word in _WORD.findall(rest) if not _is_of_a_packet(word)]
    return _HABITS.findall(text) + unknown


def told_apart(text: str) -> tuple[str, str]:
    """The sentences that retell the evidence, and the ones that say more."""
    evidence, reading = [], []
    for sentence in SENTENCE.split(text):
        says_more = bool(beyond_the_evidence(sentence))
        if not says_more:
            evidence.append(sentence)
        # An empty line ends a paragraph in both.
        if says_more or not sentence.strip():
            reading.append(sentence)
    return "".join(evidence).strip(), "".join(reading).strip()


__all__ = ["SENTENCE", "beyond_the_evidence", "told_apart"]
