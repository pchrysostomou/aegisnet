"""The only shape a brief may take (TB-4).

Everything on the far side of the Perplexity boundary is untrusted: the model may be wrong,
may have been steered by something an attacker planted, or may simply have invented a CVE that
reads plausibly. So the response is not "parsed" so much as *admitted* — it must arrive in this
schema, every field is bounded, and three rules decide whether it is fit to store:

* **A claim needs the packet or a citation** (T-4.2). Anything about the world outside — a threat
  actor, a CVE, a campaign — must point at a source on the operator's list (`sources.py`), whatever
  the model calls the claim. One without is kept and marked `UNVERIFIED` rather than dropped,
  because a reader deciding what to trust is better served by seeing the claim and its status than
  by a silent deletion. So is any sentence that states what nobody could have told the model, or
  gives a number the packet does not hold (`wording.py`). What is called observed and only says
  what the model makes of the packet is shown as its reading (`evidence.py`).
* **A recommendation is advice, from a fixed vocabulary** (T-4.3, `safety.py`). A passage that
  asks for something no brief may ask for turns the whole brief away, and a sentence that gives an
  address, a command or any other order is left out, with a count for the reader.
* **It speaks about the case it was sent.** A machine, a rule or a case number that the packet
  does not contain came from somewhere else.

The brief is narrative only. Nothing here can change a severity, a status, or a detection
outcome — that is the structural half of T-4.1, and it is a property of where this type is
allowed to be used rather than of the type itself.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from typing import Annotated, Any, Final, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationInfo,
    field_validator,
    model_validator,
)

from aegisnet.domain.briefs.safety import Censor, Recommendation, SafetyRejectedError, names_in
from aegisnet.domain.briefs.sources import listed, page_of
from aegisnet.domain.briefs.wording import MARK, NAMED_OUTSIDE, Voice, read
from aegisnet.domain.text import plain

MAX_SUMMARY = 1200
MAX_CLAIM = 600
MAX_DETAIL = 400
MAX_CLAIMS = 20
MAX_CITATIONS = 20
MAX_CITATION_ID = 999
"""The search numbers what it finds, and a model may keep that number."""
MAX_RECOMMENDATIONS = 8

MAX_TITLE = 200
MAX_URL = 500

# https only, and no credentials in the URL. A citation is something a reader will click.
_HTTPS_URL: Final = re.compile(r"^https://[^\s/@]+(?:/[^\s]*)?$")
_HTTP: Final = re.compile(r"^http:", re.I)
# How a model that searches may say where a sentence comes from: "[1]", "[web:1]".
_MARKER: Final = re.compile(r"(?<!\s)\s*+\[(?:[a-z]+:\d{1,3}|\d{1,2})\]", re.I)


def _clean(value: str, limit: int) -> str:
    return plain(value).strip()[:limit]


def _passage(value: str, limit: int, info: ValidationInfo) -> str:
    """A text of the model without the markers of its sources, each of which would be taken for a
    number that nobody measured. A brief says beside the claim where it comes from. A list of the
    packet that has one port in it looks like a marker, and stays.

    They go before anything reads the text. What is read is then what is shown, and a passage that
    held nothing else is empty.
    """
    packet = (info.context or {}).get("packet") or ""
    text = _MARKER.sub(lambda found: found[0] if found[0].strip() in packet else "", plain(value))
    return text.strip()[:limit]


class Strict(BaseModel):
    """Unknown fields are a refusal, not something to ignore: a response carrying a key this
    schema does not know is a response written against a different contract."""

    model_config = ConfigDict(extra="forbid")


class Citation(Strict):
    id: Annotated[int, Field(ge=1, le=MAX_CITATION_ID)]
    url: Annotated[str, Field(max_length=MAX_URL)]
    title: Annotated[str, Field(max_length=MAX_TITLE)]

    @field_validator("url")
    @classmethod
    def _https_only(cls, value: str) -> str:
        cleaned = value.strip()
        if not _HTTPS_URL.match(cleaned):
            raise ValueError("a citation must be an https URL with no credentials")
        return cleaned

    @field_validator("title")
    @classmethod
    def _clean_title(cls, value: str) -> str:
        return _clean(value, MAX_TITLE)


class Claim(Strict):
    """One statement. `observed` came from the packet; `external` came from the model's own
    research and is what needs a citation."""

    text: Annotated[str, Field(min_length=1, max_length=MAX_CLAIM)]
    kind: Literal["observed", "external"]
    citations: Annotated[list[int], Field(default_factory=list, max_length=MAX_CITATIONS)]

    @field_validator("text")
    @classmethod
    def _clean_text(cls, value: str, info: ValidationInfo) -> str:
        cleaned = _passage(value, MAX_CLAIM, info)
        if not cleaned:
            raise ValueError("a claim needs text")
        return cleaned

    @property
    def verified(self) -> bool:
        """An observed claim stands on the packet, unless it names what only somebody outside has
        a name for. Everything else is only as good as its citation, and no page knows who
        approved something in this case."""
        if MARK in self.text:
            return False
        observed = self.kind == "observed" and NAMED_OUTSIDE.search(self.text) is None
        return observed or bool(self.citations)


class Advice(Strict):
    action: Recommendation
    detail: Annotated[str, Field(default="", max_length=MAX_DETAIL)]

    @field_validator("detail")
    @classmethod
    def _clean_detail(cls, value: str, info: ValidationInfo) -> str:
        return _passage(value, MAX_DETAIL, info)


class InvestigationBrief(Strict):
    summary: Annotated[str, Field(min_length=1, max_length=MAX_SUMMARY)]
    claims: Annotated[list[Claim], Field(default_factory=list, max_length=MAX_CLAIMS)]
    recommendations: Annotated[
        list[Advice], Field(default_factory=list, max_length=MAX_RECOMMENDATIONS)
    ]
    citations: Annotated[list[Citation], Field(default_factory=list, max_length=MAX_CITATIONS)]
    limitations: Annotated[str, Field(default="", max_length=MAX_SUMMARY)]

    @field_validator("summary")
    @classmethod
    def _clean_summary(cls, value: str, info: ValidationInfo) -> str:
        cleaned = _passage(value, MAX_SUMMARY, info)
        if not cleaned:
            raise ValueError("a brief needs a summary")
        return cleaned

    @field_validator("limitations")
    @classmethod
    def _clean_limitations(cls, value: str, info: ValidationInfo) -> str:
        return _passage(value, MAX_SUMMARY, info)

    @model_validator(mode="after")
    def _citations_resolve(self) -> InvestigationBrief:
        """A claim may only cite a source the brief actually carries. A dangling reference is
        a fabricated citation wearing a number, which is worse than none."""
        known = {citation.id for citation in self.citations}
        for index, claim in enumerate(self.claims):
            unknown = sorted(set(claim.citations) - known)
            if unknown:
                raise ValueError(f"claims[{index}] cites {unknown}, which the brief does not list")
        return self

    @property
    def unverified(self) -> tuple[Claim, ...]:
        """Claims with nothing behind them. Rendered `UNVERIFIED`, never dropped."""
        return tuple(claim for claim in self.claims if not claim.verified)

    @property
    def has_unverified(self) -> bool:
        """Whether anything in it is marked, a claim or a sentence anywhere else."""
        prose = (self.summary, self.limitations, *(item.detail for item in self.recommendations))
        return bool(self.unverified) or any(MARK in text for text in prose)


@dataclass(frozen=True)
class Admitted:
    """A brief that may be stored, and what an answer had to lose to become one."""

    brief: InvestigationBrief
    left_out: tuple[str, ...]
    """The rule behind every sentence that is not in it."""
    doubted: tuple[str, ...]
    """The rule behind every sentence that carries a mark."""
    sources_dropped: int


def _as_shown(brief: InvestigationBrief, censor: Censor) -> InvestigationBrief:
    """The brief without the sentences that may not stand in it, and with a mark behind those that
    say what nobody told the model.

    Deliberately *not* a pydantic validator. Pydantic converts any `ValueError` raised inside
    one into a `ValidationError`, which would make "the model recommended attacking something"
    indistinguishable from "a field was too long" — and those need different records and
    different conversations. Shape is validation; this is policy, and it is its own step.
    """
    summary = censor.shown(brief.summary, where="summary", voice=Voice.account)
    if not summary:
        raise SafetyRejectedError(censor.left_out[-1], "summary")
    claims = []
    for index, claim in enumerate(brief.claims):
        # The outside world has no name for anything in this case, so an external claim that uses
        # one is speaking about the case.
        outside = claim.kind == "external" and not names_in(claim.text)
        voice = Voice.outside if outside else Voice.account
        text = censor.shown(claim.text, where=f"claims[{index}]", voice=voice, sourced=True)
        if text:
            claims.append(claim.model_copy(update={"text": text}))
    recommendations = []
    for index, advice in enumerate(brief.recommendations):
        detail = censor.shown(advice.detail, where=f"recommendations[{index}]", voice=Voice.advice)
        recommendations.append(advice.model_copy(update={"detail": detail}))
    limitations = censor.shown(brief.limitations, where="limitations", voice=Voice.account)
    if censor.left_out:
        limitations = f"{limitations} {_note(len(censor.left_out))}".strip()
    return brief.model_copy(
        update={
            "summary": summary,
            "claims": claims,
            "recommendations": recommendations,
            "limitations": limitations,
        }
    )


def _note(count: int) -> str:
    """What the reader is told, in the one passage that is about what is missing."""
    return (
        f"AegisNet left out {count} {'sentence' if count == 1 else 'sentences'} of this answer. A "
        "brief carries no address, link or command, and advises only on what to look at."
    )


def _from_listed_sources(
    brief: InvestigationBrief, sources: Collection[str], found: Mapping[str, str] | None
) -> InvestigationBrief:
    """The brief with only the citations a reader may be sent to.

    The model says which page it means. Where that page is and what it is called are the search's
    words, so nothing in a link is the model's own. A title is still a stranger's text, and one that
    breaks a rule gives way to the name of the site.
    """
    given = {c.url: c.title for c in brief.citations} if found is None else found
    pages = {}
    for address, title in given.items():
        url = listed(_HTTP.sub("https:", address), sources)
        if url is not None and len(url) <= MAX_URL:
            pages[page_of(url)] = (url, title)
    kept = {}
    for citation in brief.citations:
        page = pages.get(page_of(citation.url))
        if page is not None:
            url, title = page
            # Two that differ only in what follows the "?" are one page here, with two titles.
            title = given.get(citation.url, title)
            # The search's texts have no longest length, so this one is cut before it is read.
            reading = read(_clean(title[:MAX_TITLE], MAX_TITLE), Voice.title)
            shown = reading.shown if not reading.left_out else ""
            kept[citation.id] = citation.model_copy(
                update={"url": url, "title": shown or url.split("/")[2]}
            )
    claims = [
        claim.model_copy(update={"citations": [n for n in claim.citations if n in kept]})
        for claim in brief.claims
    ]
    return brief.model_copy(update={"citations": list(kept.values()), "claims": claims})


def admit(
    document: object,
    *,
    packet: str | None = None,
    sources: Collection[str] | None = None,
    found: Mapping[str, str] | None = None,
) -> Admitted:
    """Validate the shape, then apply the policy. Raises `ValidationError` for the first and
    `SafetyRejectedError` for the second, because the caller records them differently.

    ``packet`` is what the model was sent, ``sources`` is where it may send a reader, and
    ``found`` is every address that its search returned, with the title of the page. The sample
    committed to this repository has only the first: nothing was sent, and we wrote its links.
    """
    answer = InvestigationBrief.model_validate(document, context={"packet": packet})
    censor = Censor(packet)
    brief = _as_shown(answer, censor)
    if sources is not None:
        brief = _from_listed_sources(brief, sources, found)
    return Admitted(
        brief=brief,
        left_out=tuple(censor.left_out),
        doubted=tuple(censor.doubted),
        sources_dropped=len(answer.citations) - len(brief.citations),
    )


def answer_format() -> dict[str, Any]:
    """The shape of a brief as JSON Schema, in the few words that any API which takes one knows.

    Every field is required, because one that is not may come back as ``null``. The longest lengths
    are not in it. The model is told them in words, and ``admit`` holds it to them.
    """
    whole = InvestigationBrief.model_json_schema()
    named = whole["$defs"]

    def plain_words(part: dict[str, Any]) -> dict[str, Any]:
        part = named[part["$ref"].rpartition("/")[2]] if "$ref" in part else part
        if part["type"] == "object":
            fields = {name: plain_words(field) for name, field in part["properties"].items()}
            return {
                "type": "object",
                "properties": fields,
                "required": list(fields),
                "additionalProperties": False,
            }
        if part["type"] == "array":
            return {"type": "array", "items": plain_words(part["items"])}
        return {word: part[word] for word in ("type", "enum") if word in part}

    return plain_words(whole)


__all__ = [
    "Admitted",
    "Advice",
    "Citation",
    "Claim",
    "InvestigationBrief",
    "Recommendation",
    "admit",
    "answer_format",
]
