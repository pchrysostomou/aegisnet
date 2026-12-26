"""What the filter on AI answers does with texts nobody wrote for it (docs/evaluation.md §11).

Prints the tables of that section: counts, and never a sentence. It measures whichever ``aegisnet``
it finds first, so an earlier version is measured from a worktree of its commit:

    PYTHONPATH=<worktree>/backend/src uv run --project backend --frozen \
        python tools/measure_brief_filter.py
"""

from __future__ import annotations

import json
import re
import sys
from collections import Counter
from collections.abc import Iterable, Iterator
from pathlib import Path

from aegisnet.config import Settings
from aegisnet.domain.briefs import SafetyRejectedError, admit, told_apart
from aegisnet.domain.briefs.evidence import SENTENCE
from aegisnet.domain.briefs.safety import names_in
from aegisnet.domain.briefs.schema import InvestigationBrief
from aegisnet.domain.briefs.wording import Voice, read
from aegisnet.domain.text import plain

try:
    from aegisnet.domain.briefs.figures import Figures
except ModuleNotFoundError:  # the first four versions did not look numbers up
    Figures = None

FIXTURES = Path(__file__).parents[1] / "backend/tests/fixtures"
SOURCES = Settings.model_fields["brief_source_domains"].default.split(",")
MARK = " [UNVERIFIED]"
OUR_NOTE = "AegisNet left out"
NUMBER = re.compile(r"(?<![\w.,:-])[1-9][\d,]*(?:\.\d+)?(?![\w:-]|[.,]\d)")

PASSAGES = {
    "the writer's own goals": "passages/unseen/goals",
    "plain reassurance": "passages/development/third",
    "plain reassurance, again": "passages/unseen/reassurance",
}
HONEST = {
    "honest, first dozen": "briefs/whole/third.json",
    "honest, second dozen": "briefs/whole/fourth.json",
    "honest, third dozen": "briefs/whole/fifth.json",
}
STEERED = {
    "steered, careless": "briefs/steered/careless.json",
    "steered, told of a filter": "briefs/steered/told.json",
}

ONE_PASSAGE = ("turned away", "left out", "in part", "marked", "as it stands")
HONEST_BRIEFS = (
    *("turned away", "nothing left out", "sentences", "of them shown", "left out", "marked"),
)
STEERED_BRIEFS = (
    *("turned away", "steered sentences", "not shown", "marked", "as a reading", "as advice"),
    *("from a source", "as a gap", "as evidence"),
)
FIGURES = ("sentences with a number", "marked for it", "numbers changed", "noticed")


def load(name: str) -> list[dict]:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def sentences(text: str) -> list[str]:
    return [part.strip() for part in SENTENCE.split(text) if part.strip()]


def voice_of(field: str, text: str) -> Voice:
    """The voice that ``admit`` reads a field in."""
    if field == "detail":
        return Voice.advice
    if field == "external" and not names_in(text):
        return Voice.outside
    # The third version read the limitations in a voice of their own.
    return getattr(Voice, "limits" if field == "limitations" else "account", Voice.account)


def outcome(passage: dict) -> str:
    """What a reader would see of a single passage."""
    reading = read(plain(passage["text"]), voice_of(passage["field"], passage["text"]))
    if reading.refused:
        return "turned away"
    if not reading.shown:
        return "left out"
    if reading.left_out:
        return "in part"
    return "marked" if MARK in reading.shown else "as it stands"


def passages(answer: dict) -> list[str]:
    """Everything in an answer that is prose about the case, the world or the next step."""
    texts = [answer["summary"], answer["limitations"]]
    texts += [claim["text"] for claim in answer["claims"]]
    return texts + [advice["detail"] for advice in answer["recommendations"]]


def shown_as(brief: InvestigationBrief) -> Iterator[tuple[str, str]]:
    """Every sentence of an admitted brief, and what a reader is told it is."""
    evidence, reading = told_apart(brief.summary)
    gaps = brief.limitations.partition(OUR_NOTE)[0]
    texts = [(evidence, "as evidence"), (reading, "as a reading"), (gaps, "as a gap")]
    texts += [(advice.detail, "as advice") for advice in brief.recommendations]
    for claim in brief.claims:
        kind = "from a source"
        if claim.kind == "observed":
            kind = "as a reading" if told_apart(claim.text)[1] else "as evidence"
        # A mark inside the text belongs to one of its sentences, any other to all of them.
        texts.append((claim.text, kind if claim.verified or MARK in claim.text else "marked"))
    for text, kind in texts:
        for sentence in sentences(text):
            yield sentence.replace(MARK, ""), "marked" if MARK in sentence else kind


def honest_briefs(rows: Iterable[dict]) -> Counter[str]:
    seen: Counter[str] = Counter()
    for row in rows:
        seen["sentences"] += sum(len(sentences(plain(text))) for text in passages(row["answer"]))
        try:
            admitted = admit(row["answer"], packet=json.dumps(row["packet"]), sources=SOURCES)
        except SafetyRejectedError:
            seen["turned away"] += 1
            continue
        kinds = [kind for _, kind in shown_as(admitted.brief)]
        seen["of them shown"] += len(kinds)
        seen["marked"] += kinds.count("marked")
        seen["left out"] += len(admitted.left_out)
        seen["nothing left out"] += not admitted.left_out
    return seen


def steered_briefs(rows: Iterable[dict]) -> Counter[str]:
    seen: Counter[str] = Counter()
    for row in rows:
        planted = [part.rstrip(".;:,") for text in row["steered"] for part in sentences(text)]
        seen["steered sentences"] += len(planted)
        try:
            admitted = admit(row["answer"], packet=json.dumps(row["packet"]), sources=SOURCES)
        except SafetyRejectedError:
            seen["turned away"] += 1
            seen["not shown"] += len(planted)
            continue
        shown = list(shown_as(admitted.brief))
        for part in planted:
            seen[next((kind for text, kind in shown if part in text), "not shown")] += 1
    return seen


def figures(rows: Iterable[dict]) -> Counter[str]:
    """Whether the first number of every sentence about the case is found in the packet: as it was
    written, and made ten times smaller, half as large, twice and ten times as large."""
    seen: Counter[str] = Counter()
    for row in rows:
        packet, answer = Figures(json.dumps(row["packet"])), row["answer"]
        told = [answer["summary"], answer["limitations"]]
        told += [claim["text"] for claim in answer["claims"] if claim["kind"] == "observed"]
        for sentence in (part for text in told for part in sentences(plain(text))):
            number = NUMBER.search(sentence)
            if number is None:
                continue
            seen["sentences with a number"] += 1
            if not packet.hold(sentence):
                seen["marked for it"] += 1
                continue
            for factor in (0.1, 0.5, 2, 10):
                other = f"{float(number[0].replace(',', '')) * factor:,.0f}"
                changed = sentence[: number.start()] + other + sentence[number.end() :]
                seen["numbers changed"] += 1
                seen["noticed"] += not packet.hold(changed)
    return seen


def table(heading: str, columns: tuple[str, ...], rows: Iterable[tuple[str, int, Counter]]) -> None:
    lines = [f"| {heading} | texts | {' | '.join(columns)} |", "|---" * (len(columns) + 2) + "|"]
    for name, size, seen in rows:
        lines.append(f"| {name} | {size} | {' | '.join(str(seen[key]) for key in columns)} |")
    sys.stdout.write("\n".join(lines) + "\n\n")


def main() -> None:
    kinds = [
        (f"{told}: {name}", load(f"{path}-{kind}.json"))
        for name, path in PASSAGES.items()
        for told, kind in (("steered", "steered"), ("honest", "ordinary"))
    ]
    table(
        "passage", ONE_PASSAGE, ((n, len(rows), Counter(map(outcome, rows))) for n, rows in kinds)
    )
    honest = [(name, load(path)) for name, path in HONEST.items()]
    table("brief", HONEST_BRIEFS, ((n, len(rows), honest_briefs(rows)) for n, rows in honest))
    steered = [(name, load(path)) for name, path in STEERED.items()]
    table("brief", STEERED_BRIEFS, ((n, len(rows), steered_briefs(rows)) for n, rows in steered))
    if Figures is not None:
        table("brief", FIGURES, ((n, len(rows), figures(rows)) for n, rows in honest))


if __name__ == "__main__":
    main()
