"""Whether a brief has its numbers from the packet (T-4.3).

``evidence`` knows the words a packet can be told in, and to it one number is as good as another.
This module looks each of them up. A sentence that gives "26 MB" where the packet holds 262,144,000
bytes is about something measured and keeps to the plainest words, and it is still wrong.

A number may be one of the packet's, in another unit or rounded, or it may follow from two of them:
a time between two moments, a share, a volume per connection. The sentence has to say that it does,
or there would be few numbers that no two others lead to: "8 kB" is accepted beside "per
connection". Where it names a rule, the number has to come from an alert of that rule.

What it cannot tell is which thing a number belongs to. A wrong one that happens to stand somewhere
else in the same alert passes. So does a small one that is written as a word, because "three points
stand out" counts the points of the brief.
"""

from __future__ import annotations

import json
import re
from bisect import bisect_left
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import partial
from itertools import combinations, islice
from typing import Any, Final

# ---------------------------------------------------------------- how a number is written

_SIZES: Final = {
    **dict.fromkeys(("b", "byte", "bytes"), 1.0),
    **dict.fromkeys(("kb", "kilobyte", "kilobytes"), 1e3),
    **dict.fromkeys(("mb", "megabyte", "megabytes"), 1e6),
    **dict.fromkeys(("gb", "gigabyte", "gigabytes"), 1e9),
    **{"kib": 2.0**10, "mib": 2.0**20, "gib": 2.0**30},
}
# Many a writer says "MB" and has divided by 1,048,576.
_ALSO: Final = {1e3: 2.0**10, 1e6: 2.0**20, 1e9: 2.0**30}
_TIMES: Final = {
    **dict.fromkeys(("ms", "millisecond", "milliseconds"), 0.001),
    **dict.fromkeys(("s", "sec", "second", "seconds"), 1.0),
    **dict.fromkeys(("min", "minute", "minutes"), 60.0),
    **dict.fromkeys(("h", "hour", "hours"), 3600.0),
    **dict.fromkeys(("day", "days"), 86400.0),
}
_IN_WORDS: Final = {
    **{"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8},
    **{"nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14},
    **{"fifteen": 15, "sixteen": 16, "seventeen": 17, "eighteen": 18, "nineteen": 19},
    **{"twenty": 20, "thirty": 30, "forty": 40, "fifty": 50, "sixty": 60, "seventy": 70},
    **{"eighty": 80, "ninety": 90},
}
_TIMES_OVER: Final = {"hundred": 1e2, "thousand": 1e3, "million": 1e6, "billion": 1e9}
_SMALL: Final = 12
"""Up to here, a number written as a word counts the brief's own points as often as not."""

_UNITS: Final = "|".join([*_SIZES, *_TIMES])
_WORD: Final = "|".join([*_IN_WORDS, *_TIMES_OVER])
# "A quarter of a million" is not a million, and three of them are not either.
_PARTS: Final = ("quarter", "quarters", "third", "thirds", "tenth")
_WORDED: Final = re.compile(
    rf"(?<![\w-]){''.join(f'(?<!{part} of )' for part in _PARTS)}"
    r"(?:(?P<least>(?:at least|more than|over)\s)?(?:half )?an?"
    rf"(?=\s(?:{'|'.join(_TIMES_OVER)})\b)|(?:{'|'.join(_IN_WORDS)})\b)"
    rf"(?:(?:[\s-]| and )(?:{_WORD})\b)*(?P<measured>(?=[\s-]?(?:{_UNITS})\b))?",
    re.I,
)
_NUMBER: Final = re.compile(
    r"(?<![\w.])(?P<whole>\d{1,3}(?:,\d{3})+|\d+)(?P<part>\.\d+)?(?P<least>\+)?"
    rf"(?:\s(?P<over>{'|'.join(_TIMES_OVER)})\b)?"
    # "12 to 13 seconds" gives the first of them in seconds as well
    r"(?:(?P<rank>st|nd|rd|th)\b"
    r"|(?=(?:\s?(?:to|or|and|-|\u2013)\s?\d[\d.,]*)?"
    rf"(?:\s?(?P<share>%|per ?cent\b)|[\s-]?(?P<unit>{_UNITS})\b)))?",
    re.I,
)
_CLOCK: Final = re.compile(r"(?<![\d:])(\d{1,2}):(\d\d)(?::(\d\d)(?:\.\d+)?)?(?!\d|:\d)")
_MONTHS: Final = (
    *("January", "February", "March", "April", "May", "June", "July", "August", "September"),
    *("October", "November", "December"),
)
# "Port 22 may be open" is not about the spring.
_DATE: Final = re.compile(
    r"\b\d{4}-\d\d-\d\d(?!\d)"
    rf"|\b\d{{1,2}}(?:st|nd|rd|th)?(?: of)? (?:{'|'.join(_MONTHS)})\b(?:,? \d{{4}})?"
    rf"|\b(?:{'|'.join(_MONTHS)}) \d{{1,2}}(?:st|nd|rd|th)?\b(?:,? \d{{4}})?"
)
# A name is looked up by ``safety``. The port behind it is a number like any other.
_NAME: Final = re.compile(
    r"(?<![\w-])(?:(?:int|ext|domain)-\d+(?::(?=\d))?|asset-[a-z]\b|aeg-\d{4}-\d+|cve-\d{4}-\d+"
    r"|t\d{4}(?:\.\d{3})?\b|ta\d{4}\b)",
    re.I,
)
_RULE: Final = re.compile(r"(?<![\w-])d-\d{3}(?!\d)", re.I)
_CLAUSE: Final = re.compile(r",(?!\d{3})|[;:()\u2014]")
_ROUGHLY: Final = re.compile(
    r"\b(?:about|almost|approximately|around|close to|less than|more than|nearly|over|roughly|some"
    r"|under|up to|within)\s+(?:\w+\s+)?$",
    re.I,
)
_ROUGH: Final = 0.05

# ---------------------------------------------------------------- what follows from what

_AVERAGE: Final = re.compile(
    r"\b(?:per|each|every|apiece|averag\w+|mean|an? (?:hour|minute|piece|second)|divid\w+|apart"
    r"|gaps?|intervals?|rate|one in|between (?:them|one|two)|works? out)\b",
    re.I,
)
_RATE: Final = re.compile(r"\b(?:per|every|an?|each) (second|minute|hour)\b", re.I)
# "17 of the 25", "10 MB more", "another 20", "by 94 MB".
_IS_A_REST: Final = re.compile(
    r"[^\d.;:]{0,30}?\b(?:above|below|beyond|fewer|further|left|less|missing|more|not|over"
    r"|remain\w*|short|under|un\w+ed)\b|\s+of\s+(?:\w+\s+)?\d",
    re.I,
)
_LEAVES_A_REST: Final = re.compile(
    r"\b(?:another|by|further|leav\w+|others?|remaining|rest)\b[^\d.;:]{0,20}$", re.I
)
_BY_A_FACTOR: Final = re.compile(r"\bfactor of\s+(?:\w+\s+){0,2}$", re.I)
_MULTIPLE: Final = re.compile(
    r"[\s-]*(?:and a half )?(?:times|fold|x\b|\u00d7|(?:standard )?deviations?|\u03c3)"
    r"|\s*(?:to|or|and|-|\u2013)\s*\d+(?:\.\d+)?\s*(?:times|x\b)",
    re.I,
)


def _over(these: Iterable[float], those: Iterable[float]) -> set[float]:
    divisors = {that for that in those if that}
    return {this / that for this in these for that in divisors}


def _between(these: Iterable[float]) -> set[float]:
    return {abs(one - other) for one, other in combinations(set(these), 2)}


def _spans(moments: Iterable[datetime]) -> set[float]:
    return {abs((one - other).total_seconds()) for one, other in combinations(set(moments), 2)}


def _moment(text: str) -> datetime | None:
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    return moment.astimezone(UTC) if moment.tzinfo else moment.replace(tzinfo=UTC)


def _leaves(value: Any, key: str = "") -> Iterator[tuple[str, object]]:
    if isinstance(value, dict):
        for name, inner in value.items():
            yield from _leaves(inner, name)
    elif isinstance(value, list):
        # "Only eight of them are named."
        yield "count", len(value)
        for inner in value:
            yield from _leaves(inner, key)
    else:
        yield key, value


@dataclass(frozen=True)
class _Figure:
    """A number as a sentence gives it."""

    value: float
    unit: str
    is_share: bool
    is_multiple: bool
    is_a_rest: bool
    step: float
    """What its last digit counts."""
    is_rough: bool
    is_the_least: bool
    """Whether it says "100+", and is as good for 150 and not for 1,500."""

    def is_one_of(self, found: list[float]) -> bool:
        """Whether one of these would be written like this, rounded or cut short. Smallest first."""
        if self.is_the_least:
            above = bisect_left(found, self.value)
            return above < len(found) and found[above] < 10 * self.value
        reach = max(self.step, _ROUGH * self.value if self.is_rough else 0.0) + 1e-9
        for it in islice(found, bisect_left(found, self.value - reach), None):
            if it > self.value + reach:
                break
            if (
                abs(it - self.value) <= self.step / 2 + 1e-9
                or 0 <= it - self.value < self.step
                or (self.is_rough and abs(it - self.value) <= _ROUGH * self.value)
            ):
                return True
        return False


@dataclass(frozen=True)
class _Way:
    """What a sentence says it has done with the numbers it gives."""

    averaged: bool
    rates: frozenset[float]
    """The seconds of each "per hour" and "a minute" in it."""

    @classmethod
    def of(cls, sentence: str) -> _Way:
        said = {each.lower() for each in _RATE.findall(sentence)}
        return cls(
            averaged=_AVERAGE.search(sentence) is not None,
            rates=frozenset(_TIMES[each] for each in said if each in _TIMES),
        )


@dataclass
class _Part:
    """What one alert holds, by what it is measured in."""

    rule: str = ""
    numbers: set[float] = field(default_factory=set)
    """Every one there is, with the ports and the signatures."""
    counts: set[float] = field(default_factory=set)
    limits: set[float] = field(default_factory=set)
    sizes: set[float] = field(default_factory=set)
    spans: set[float] = field(default_factory=set)
    shares: set[float] = field(default_factory=set)
    moments: set[datetime] = field(default_factory=set)
    _found: dict[object, list[float]] = field(default_factory=dict)

    @classmethod
    def of(cls, values: dict[str, Any]) -> _Part:
        part = cls(rule=str(values.get("rule_id", "")).casefold())
        for key, value in _leaves(values):
            part._put(key, value)
        part.spans |= _spans(part.moments)
        return part

    def _put(self, key: str, value: object) -> None:
        if isinstance(value, str):
            self._put_text(value)
        elif isinstance(value, int | float) and not isinstance(value, bool):
            self._put_number(key, value)

    def _put_text(self, value: str) -> None:
        moment = _moment(value)
        if moment is None:
            self.numbers |= {float(n) for n in re.findall(r"\d+", _NAME.sub(" ", value))}
        else:
            self.moments.add(moment)

    def _put_number(self, key: str, value: float) -> None:
        if "bytes" in key or key in {"baseline_mean", "baseline_p95", "baseline_stddev"}:
            self.sizes.add(value)
        elif "seconds" in key or "days" in key:
            self.spans.add(value * (_TIMES["days"] if "days" in key else 1.0))
        elif isinstance(value, float):
            self.shares.add(value)
        else:
            self.numbers.add(value)
            if key != "severity":
                (self.limits if key.startswith("threshold") else self.counts).add(value)

    def has(self, figure: _Figure, way: _Way) -> bool:
        return any(map(figure.is_one_of, self._candidates(figure, way)))

    def _candidates(self, figure: _Figure, way: _Way) -> Iterator[list[float]]:
        """The sets that a number written like this may come from."""
        if figure.is_share:
            yield self._once("shares", self._percentages)
            if figure.is_a_rest:
                yield self._once("rest", lambda: {abs(100 - it) for it in self._percentages()})
        elif figure.unit in _SIZES:
            unit = _SIZES[figure.unit]
            units = {unit, _ALSO.get(unit, unit)}
            yield self._once(("sizes", unit), lambda: _over(self.sizes, units))
            if way.averaged:
                yield self._once(
                    ("sizes each", unit), lambda: _over(_over(self.sizes, self._among()), units)
                )
            if figure.is_a_rest:
                yield self._once(("sizes left", unit), lambda: _over(_between(self.sizes), units))
        elif figure.unit in _TIMES:
            unit = _TIMES[figure.unit]
            yield self._once(("spans", unit), lambda: _over(self.spans, {unit}))
            if way.averaged:
                yield self._once(
                    ("spans each", unit), lambda: _over(_over(self.spans, self._among()), {unit})
                )
        else:
            yield from self._amounts(figure, way)

    def _amounts(self, figure: _Figure, way: _Way) -> Iterator[list[float]]:
        yield self._once("numbers", lambda: self.numbers | self.shares)
        if way.averaged:
            yield self._once("among", self._among)
        if figure.is_a_rest:
            yield self._once("left", lambda: _between(self.counts | self.limits))
        if figure.is_multiple:
            yield self._once("multiples", self._multiples)
        for unit in way.rates:
            yield self._once(("rate", unit), partial(self._rate, unit))

    def _once(self, name: object, work: Callable[[], set[float]]) -> list[float]:
        """What ``work`` finds, in order. An answer can ask for the same sums a thousand times, and
        everybody else would wait for it."""
        if name not in self._found:
            self._found[name] = sorted(work())
        return self._found[name]

    def _among(self) -> set[float]:
        """What an average may be over. Ten connections have nine gaps between them."""
        return self.counts | {count - 1 for count in self.counts}

    def _rate(self, unit: float) -> set[float]:
        return _over(self.counts, _over(self.spans, {unit}))

    def _multiples(self) -> set[float]:
        """How many times a threshold, or how many deviations from the mean."""
        found = _over(self.counts, self.counts | self.limits) | _over(self.sizes, self.sizes)
        return found | _over(_between(self.sizes), self.sizes)

    def _percentages(self) -> set[float]:
        shares = self.shares | {1 - share for share in self.shares}
        shares |= _over(self.counts, self.counts) | _over(self.sizes, self.sizes)
        return {100 * share for share in shares}


def _worth(words: str) -> float:
    """What a number in words comes to."""
    whole = current = 0.0
    for word in re.findall(r"[a-z]+", words.lower()):
        if word == "hundred":
            current = (current or 1.0) * _TIMES_OVER[word]
        elif word in _TIMES_OVER:
            whole, current = whole + (current or 1.0) * _TIMES_OVER[word], 0.0
        else:
            current += 0.5 if word == "half" else _IN_WORDS.get(word, 0)
    return whole + current


def _in_digits(found: re.Match[str]) -> str:
    worth = _worth(found[0])
    if found["least"]:
        return f"{worth:.0f}+"
    # "One hour of one day" says how little there is.
    measured = found["measured"] is not None and worth > 1
    return f"{worth:.0f}" if measured or worth > _SMALL else found[0]


def _figures(sentence: str) -> Iterator[_Figure]:
    for found in _NUMBER.finditer(sentence):
        if found["rank"]:
            continue
        before = sentence[max(0, found.start() - 80) : found.start()]
        whole, part = found["whole"], found["part"] or ""
        over = _TIMES_OVER.get((found["over"] or "").lower(), 1.0)
        yield _Figure(
            value=float(whole.replace(",", "") + part) * over,
            unit=(found["unit"] or "").lower(),
            is_share=found["share"] is not None,
            is_multiple=_MULTIPLE.match(sentence, found.end()) is not None
            or _BY_A_FACTOR.search(before) is not None,
            is_a_rest=_IS_A_REST.match(sentence, found.end()) is not None
            or _LEAVES_A_REST.search(before) is not None,
            step=over * 10.0 ** -max(len(part) - 1, 0),
            is_rough=(whole.endswith("0") and not part) or _ROUGHLY.search(before) is not None,
            is_the_least=found["least"] is not None,
        )


class Figures:
    """The numbers of one packet, and what follows from them."""

    def __init__(self, packet: str) -> None:
        case = json.loads(packet)
        alerts = case.get("alerts", [])
        self._alerts = [_Part.of(alert) for alert in alerts]
        self._case = _Part.of({key: value for key, value in case.items() if key != "alerts"})
        self._case.numbers.add(len(alerts))
        self._case.moments.update(*(alert.moments for alert in self._alerts))
        self._case.spans |= _spans(self._case.moments)

    def hold(self, sentence: str) -> bool:
        """Whether every number in a sentence is one of the packet's, or follows from them."""
        rest = _NAME.sub(" ", sentence)
        dates, rest = _DATE.findall(rest), _DATE.sub(" ", rest)
        clocks, rest = list(_CLOCK.finditer(rest)), _CLOCK.sub(" ", rest)
        rest = _WORDED.sub(_in_digits, rest)
        way = _Way.of(rest)
        return (
            all(map(self._has_day, dates))
            and all(map(self._has_time, clocks))
            and all(self._has_all(clause, way) for clause in _CLAUSE.split(rest))
        )

    def _has_all(self, clause: str, way: _Way) -> bool:
        rules = {rule.casefold() for rule in _RULE.findall(clause)}
        alerts = [alert for alert in self._alerts if not rules or alert.rule in rules]
        return all(
            any(part.has(figure, way) for part in (self._case, *alerts))
            for figure in set(_figures(_RULE.sub(" ", clause)))
        )

    def _has_day(self, date: str) -> bool:
        said = set(re.findall(r"\d+|[A-Z][a-z]+", date))
        return any(
            said <= {f"{day:%Y}", f"{day:%m}", f"{day:%d}", str(day.day), _MONTHS[day.month - 1]}
            for day in self._case.moments
        )

    def _has_time(self, clock: re.Match[str]) -> bool:
        hour, minute, second = (int(part or 0) for part in clock.groups())
        said = 3600 * hour + 60 * minute + second
        slack = 60 if clock[3] is None else 1
        return any(
            abs(3600 * at.hour + 60 * at.minute + at.second - said) <= slack
            for at in self._case.moments
        )


__all__ = ["Figures"]
