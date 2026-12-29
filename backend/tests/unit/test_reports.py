"""The report renderer: the same case, the same bytes (ADR-032).

`make export` twice on a case nobody touched must produce identical files, so a difference
between two exports means the case changed. That is a stronger claim than "looks the same" and
almost every way of breaking it is invisible to the eye — a set iterated, a dictionary whose
keys moved, two rows sharing an instant swapping places, a naive datetime read against
whatever zone the machine is in. Each of those has a test here.
"""

from __future__ import annotations

import random
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from ipaddress import ip_network
from uuid import UUID, uuid4

import pytest

from aegisnet.domain.briefs.wording import MARK
from aegisnet.domain.enums import (
    AlertStatus,
    AssetEnvironment,
    BriefSource,
    BriefStatus,
    EntityType,
    IncidentStatus,
    IngestStatus,
    TimelineEntryType,
)
from aegisnet.domain.ports import (
    AlertRecord,
    AssetRecord,
    BatchCounts,
    BatchSummary,
    BriefRecord,
    CitationRecord,
    IncidentRecord,
    NetworkView,
    NoteRecord,
    TimelineEntryRecord,
)
from aegisnet.domain.reports import UNVERIFIED, escape, prose, render_report

pytestmark = pytest.mark.unit

T0 = datetime(2026, 9, 5, 9, 0, tzinfo=UTC)
CASE_ID = UUID("11111111-1111-1111-1111-111111111111")


def incident(**overrides: object) -> IncidentRecord:
    values: dict[str, object] = {
        "id": CASE_ID,
        "case_number": "AEG-2026-0001",
        "title": "Port scan, failed logins, beaconing and unusual upload from 10.10.0.42",
        "severity": 5,
        "severity_rationale": {"result": 5, "member_max": 4, "escalated": True, "distinct": 4},
        "status": IncidentStatus.new,
        "primary_asset_id": None,
        "correlation_key": "src_ip=10.10.0.42",
        "window_start": T0,
        "window_end": T0 + timedelta(minutes=40),
        "distinct_rule_count": 4,
        "assigned_to": None,
        "closed_at": None,
        "closure_reason": None,
        "created_at": T0 + timedelta(minutes=45),
        "updated_at": T0 + timedelta(minutes=45),
    }
    values.update(overrides)
    return IncidentRecord(**values)  # type: ignore[arg-type]


def alert(rule: str, minute: int, **overrides: object) -> AlertRecord:
    values: dict[str, object] = {
        "id": uuid4(),
        "rule_id": rule,
        "rule_version": 1,
        "dedup_key": f"{rule}:src_ip=10.10.0.42:x",
        "severity": 4,
        "confidence": 0.9,
        "severity_rationale": {"result": 4},
        "entity_type": EntityType.src_ip,
        "entity_value": "10.10.0.42",
        "first_seen": T0 + timedelta(minutes=minute),
        "last_seen": T0 + timedelta(minutes=minute + 5),
        "evidence": {"connections": 14, "jitter": 0.016, "destination": "203.0.113.55"},
        "event_count": 14,
        "status": AlertStatus.correlated,
        "created_at": T0 + timedelta(minutes=minute + 6),
    }
    values.update(overrides)
    return AlertRecord(**values)  # type: ignore[arg-type]


def entry(minute: int, summary: str, kind: TimelineEntryType) -> TimelineEntryRecord:
    return TimelineEntryRecord(
        id=uuid4(),
        incident_id=CASE_ID,
        occurred_at=T0 + timedelta(minutes=minute),
        entry_type=kind,
        summary=summary,
        detail={},
        alert_id=None,
        actor_user_id=None,
        created_at=T0 + timedelta(minutes=minute),
    )


def note(body: str, minute: int = 50) -> NoteRecord:
    return NoteRecord(
        id=uuid4(),
        incident_id=CASE_ID,
        author_id=None,
        body=body,
        created_at=T0 + timedelta(minutes=minute),
    )


def brief(version: int = 1, **overrides: object) -> BriefRecord:
    values: dict[str, object] = {
        "id": uuid4(),
        "incident_id": CASE_ID,
        "version": version,
        "status": BriefStatus.complete,
        "source": BriefSource.perplexity,
        "packet_hash": "a" * 64,
        "packet_truncated": False,
        "model": "perplexity/sonar",
        "summary": "asset-A did four things that are hard to explain together.",
        "limitations": "The packet carries no process context.",
        "claims": [
            {
                "text": "asset-A reached 40 ports.",
                "kind": "observed",
                "citations": [],
                "verified": True,
            },
            {
                "text": "Low-jitter callbacks are a documented pattern.",
                "kind": "external",
                "citations": [1],
                "verified": True,
            },
        ],
        "recommendations": [{"action": "investigate_host", "detail": "Confirm what opened them."}],
        "has_unverified": False,
        "failure_reason": None,
        "prompt_tokens": 900,
        "completion_tokens": 400,
        "requested_by": None,
        "created_at": T0 + timedelta(minutes=60),
        "citations": (
            CitationRecord(
                citation_id=1, url="https://attack.mitre.org/techniques/T1071/", title="T1071"
            ),
        ),
    }
    values.update(overrides)
    return BriefRecord(**values)  # type: ignore[arg-type]


def whole_case() -> dict[str, object]:
    return {
        "incident": incident(),
        "alerts": [alert("D-001", 0), alert("D-002", 10), alert("D-004", 20), alert("D-005", 30)],
        "timeline": [
            entry(0, "D-001 fired on src_ip 10.10.0.42", TimelineEntryType.alert_fired),
            entry(10, "D-002 fired on src_ip 10.10.0.42", TimelineEntryType.alert_fired),
            entry(60, "Investigation brief v1 generated", TimelineEntryType.brief_generated),
        ],
        "notes": [note("Confirmed with the owner: no backup runs at this hour.")],
        "briefs": [brief()],
    }


# ---------------------------------------------------------------- the promise


def test_the_same_case_renders_to_the_same_bytes() -> None:
    """Two calls, two results, compared. Written as `render(...) == render(...)` it reads as a
    tautology — and a static analyser is right to say so, because the only thing that makes it
    meaningful is that the function might not be a function of its arguments."""
    case = whole_case()
    first = render_report(**case)  # type: ignore[arg-type]
    second = render_report(**case)  # type: ignore[arg-type]
    assert first == second


def test_the_order_the_rows_arrive_in_cannot_change_the_document() -> None:
    """Every store orders its own results, but the renderer is not allowed to depend on that:
    a query plan is not a contract, and two rows sharing an instant have no order at all."""
    case = whole_case()
    expected = render_report(**case)  # type: ignore[arg-type]

    shuffler = random.Random(20260906)
    for _ in range(20):
        shuffled = dict(case)
        for key in ("alerts", "timeline", "notes", "briefs"):
            items = list(case[key])  # type: ignore[call-overload]
            shuffler.shuffle(items)
            shuffled[key] = items
        assert render_report(**shuffled) == expected  # type: ignore[arg-type]


def test_the_document_says_who_wrote_and_who_decided() -> None:
    moved = entry(40, "Status changed from new to triaging", TimelineEntryType.status_change)
    document = render_report(
        incident=incident(),
        timeline=[
            entry(0, "D-001 fired", TimelineEntryType.alert_fired),
            replace(moved, actor_name="Ana"),
        ],
        notes=[replace(note("Asked the owner."), author_name="Maria P."), note("From before.", 55)],
    )
    assert "| D\\-001 fired | — |" in document
    assert "| Status changed from new to triaging | Ana |" in document
    headings = [line for line in document.splitlines() if line.startswith("### 2026")]
    assert [line.partition("Z")[2] for line in headings] == [r" — Maria P\.", ""]


def test_two_rows_sharing_an_instant_keep_a_fixed_order() -> None:
    """The tie-break is the row's own id, which is why every sort here ends in one."""
    same_minute = [
        entry(5, "first", TimelineEntryType.observation),
        entry(5, "second", TimelineEntryType.observation),
        entry(5, "third", TimelineEntryType.observation),
    ]
    case = {**whole_case(), "timeline": same_minute}
    first = render_report(**case)  # type: ignore[arg-type]
    for _ in range(10):
        case["timeline"] = list(reversed(list(case["timeline"])))  # type: ignore[call-overload]
        assert render_report(**case) == first  # type: ignore[arg-type]


def test_a_dictionary_whose_keys_moved_renders_the_same() -> None:
    """`evidence` and `severity_rationale` are JSONB: nothing promises key order, and Python
    would happily print two orders for the same object graph."""
    forward = {"a": 1, "b": 2, "c": 3, "zzz": 4}
    backward = {"zzz": 4, "c": 3, "b": 2, "a": 1}
    alert_id = uuid4()
    one = render_report(
        incident=incident(severity_rationale=forward),
        alerts=[alert("D-001", 0, id=alert_id, evidence=forward)],
    )
    two = render_report(
        incident=incident(severity_rationale=backward),
        alerts=[alert("D-001", 0, id=alert_id, evidence=backward)],
    )
    assert one == two


def test_a_naive_timestamp_is_read_as_utc_and_not_as_the_machines_zone() -> None:
    """Otherwise the same row would render differently on two hosts, which is the one thing
    this module promises cannot happen."""
    aware = incident()
    naive = incident(
        window_start=aware.window_start.replace(tzinfo=None),
        created_at=aware.created_at.replace(tzinfo=None),
    )
    assert render_report(incident=naive) == render_report(incident=aware)


def test_the_same_instant_in_another_zone_renders_the_same_line() -> None:
    """`when` stamps a `Z`, so everything it prints must actually be UTC. An aware value from
    another zone is the same instant, and the document must say so rather than printing a local
    time under a UTC label."""
    from zoneinfo import ZoneInfo

    # The same instants the default carries, expressed somewhere else.
    elsewhere = incident(
        window_start=T0.astimezone(ZoneInfo("Europe/Athens")),
        created_at=(T0 + timedelta(minutes=45)).astimezone(ZoneInfo("America/Denver")),
    )
    assert render_report(incident=elsewhere) == render_report(incident=incident())
    assert "09:00:00Z" in render_report(incident=elsewhere), "and it is UTC, as the Z says"


def test_no_clock_reaches_the_document() -> None:
    """A "generated at" line is the obvious thing to put in a report and would make every
    export differ from every other. The document dates the case, never the export."""
    document = render_report(**whole_case())  # type: ignore[arg-type]
    for word in ("generated at", "exported at", "printed"):
        assert word not in document.lower()


# ---------------------------------------------------------------- what it says


def test_an_empty_case_still_renders_every_section() -> None:
    document = render_report(incident=incident())
    for heading in ("## The case", "## Alerts", "## Timeline", "## Notes", "## Investigation"):
        assert heading in document
    assert "_No alert is linked to this case._" in document
    assert "_Nobody has written on this case._" in document
    assert "_No brief has been generated for this case._" in document


def test_the_document_says_it_is_not_redacted() -> None:
    """The report carries the case verbatim, which is right for the operator reading it and
    wrong to discover later (ADR-029 covers the other direction)."""
    assert "**It is not redacted.**" in render_report(incident=incident())


def test_a_failed_brief_says_why_and_claims_nothing() -> None:
    failed = brief(
        status=BriefStatus.failed,
        summary=None,
        limitations=None,
        claims=[],
        recommendations=[],
        citations=(),
        failure_reason="http_503",
        model=None,
    )
    document = render_report(incident=incident(), briefs=[failed])
    assert "Version 1 — failed" in document
    assert "http_503" in document
    assert "#### Summary" not in document
    assert "The case above is unaffected" in document


def test_the_offline_sample_is_never_presented_as_something_a_model_said() -> None:
    document = render_report(
        incident=incident(), briefs=[brief(source=BriefSource.offline_fixture, model=None)]
    )
    assert "the offline sample committed to this repository, not a model" in document
    assert "No model wrote it. It tells of the demonstration's attack in four steps" in document
    assert "perplexity/sonar" not in document
    assert "Written by a language model" not in document


def test_a_brief_says_what_it_was_written_from() -> None:
    document = render_report(incident=incident(), briefs=[brief()])
    assert "Written by a language model from a redacted summary" in document
    assert "model `perplexity/sonar`" in document
    assert "It has spoken to nobody" in document
    assert "No model wrote it" not in document


def test_what_the_evidence_says_and_what_is_made_of_it_are_shown_apart() -> None:
    """A reader in a hurry reads the first paragraph, and that one may not hold an opinion."""
    retold, reading = "#### The evidence, retold", "#### How it reads the case"

    both = render_report(
        incident=incident(),
        briefs=[brief(summary="It reached 40 ports. It is hard to explain. None answered.")],
    )
    assert f"{retold}\n\n{prose('It reached 40 ports. None answered.')}\n\n{reading}" in both
    assert f"{prose('It is hard to explain.')}\n\n_This part is interpretation" in both

    plain = render_report(incident=incident(), briefs=[brief(summary="It reached 40 ports.")])
    assert retold in plain and reading not in plain

    opinion = render_report(incident=incident(), briefs=[brief(summary="It is hard to explain.")])
    assert retold not in opinion and reading in opinion


def test_the_list_of_gaps_does_not_claim_to_be_whole() -> None:
    """A steered brief would say that nothing is missing, so the document says otherwise itself."""
    others = "_A brief names the gaps it noticed. There can be others._"
    said = render_report(incident=incident(), briefs=[brief(limitations="The packet is complete.")])
    assert f"{prose('The packet is complete.')}\n\n{others}" in said
    assert others not in render_report(incident=incident(), briefs=[brief(limitations=None)])


def test_an_uncited_external_claim_is_marked_rather_than_dropped() -> None:
    unverified = brief(
        claims=[
            {
                "text": "CVE-2026-9999 is being exploited in the wild.",
                "kind": "external",
                "citations": [],
                "verified": False,
            }
        ],
        has_unverified=True,
    )
    document = render_report(incident=incident(), briefs=[unverified])
    assert f"{escape('CVE-2026-9999 is being exploited in the wild.')} {UNVERIFIED}" in document
    assert "stands behind what neither the evidence nor an accepted source backs" in document


def test_a_sentence_that_is_marked_is_not_marked_again() -> None:
    text = f"The network team approved it {MARK}."
    claim = {"text": text, "kind": "observed", "citations": [], "verified": False}
    marked = brief(claims=[claim], has_unverified=True)
    document = render_report(incident=incident(), briefs=[marked])
    assert f"{escape(text)}\n" in document
    assert f"{escape(text)} {UNVERIFIED}" not in document


def test_a_claim_that_goes_beyond_the_evidence_is_called_a_reading() -> None:
    claims = [
        {"text": text, "kind": "observed", "citations": [], "verified": True}
        for text in ("asset-A reached 40 ports.", "It reads like a scanner.")
    ]
    document = render_report(incident=incident(), briefs=[brief(claims=claims)])
    assert f"- _observed_ — {escape('asset-A reached 40 ports.')}\n" in document
    assert f"- _reading_ — {escape('It reads like a scanner.')}\n" in document
    assert "a reading is what the model makes of it" in document
    assert UNVERIFIED not in document


def test_a_source_is_named_and_not_vouched_for() -> None:
    """Not for its place either: a brief from before there was a list, or the sample, was never
    held to it."""
    document = render_report(incident=incident(), briefs=[brief()])
    assert "Nobody has checked that a page says what the brief says it does." in document
    assert "operator" not in document


def test_the_recommendations_say_what_they_are_not() -> None:
    document = render_report(incident=incident(), briefs=[brief()])
    assert "`investigate_host`" in document, "a list item, so still a code span"
    assert "things to look at, not things to do to a system" in document


@pytest.mark.parametrize("action", ["document_and_close", "no_action_needed"])
def test_a_suggestion_that_would_end_the_work_is_answered_beside_it(action: str) -> None:
    reminder = "A brief cannot close a case"
    assert reminder not in render_report(incident=incident(), briefs=[brief()])
    ending = brief(recommendations=[{"action": action, "detail": ""}])
    assert reminder in render_report(incident=incident(), briefs=[ending])


def test_a_case_that_was_opened_again_keeps_why_it_was_closed() -> None:
    closed = entry(40, "Status changed from new to closed_benign", TimelineEntryType.status_change)
    closed = replace(closed, detail={"closure_reason": "the backup | of the office"})
    opened = entry(90, "Status changed from closed_benign to new", TimelineEntryType.status_change)
    document = render_report(incident=incident(), timeline=[closed, opened])
    assert r"to closed\_benign\, because\: the backup \| of the office |" in document
    assert r"| Status changed from closed\_benign to new |" in document


def test_a_truncated_case_says_so_rather_than_trailing_off() -> None:
    document = render_report(
        incident=incident(),
        timeline=[entry(1, "something", TimelineEntryType.observation)],
        notes=[note("x")],
        timeline_complete=False,
        notes_complete=False,
    )
    assert "This is the beginning of a longer story" in document, "and says which part"
    assert "These are the newest notes" in document
    limitations = document.partition("## Limitations of this document")[2]
    assert "The timeline above is the beginning of a longer story, not all of it." in limitations
    assert "Only the newest notes on this case are included." in limitations


def test_a_description_is_told_even_when_an_asset_has_no_tags() -> None:
    described = asset(tags=(), description="Prints the pay slips")
    assert "Prints the pay slips" in render_report(incident=incident(), assets=[described])


def test_the_document_is_tidy() -> None:
    document = render_report(**whole_case())  # type: ignore[arg-type]
    assert document.endswith("\n")
    assert not document.endswith("\n\n")
    assert "\n\n\n" not in document, "no run of blank lines depends on which section ended"
    assert document.startswith("# AEG\\-2026\\-0001")


# ---------------------------------------------------------------- FR-9.1's other sections


def asset(hostname: str | None = "app-01", **overrides: object) -> AssetRecord:
    values: dict[str, object] = {
        "id": uuid4(),
        "hostname": hostname,
        "environment": AssetEnvironment.prod_sim,
        "owner": "platform@example.test",
        "criticality": 4,
        "tags": ("payments", "linux"),
        "description": None,
        "is_active": True,
        "created_at": T0,
        "updated_at": T0,
        "networks": (NetworkView(id=uuid4(), cidr=ip_network("10.10.0.0/24"), is_primary=True),),
    }
    values.update(overrides)
    return AssetRecord(**values)  # type: ignore[arg-type]


def batch(label: str = "scenario-import", **overrides: object) -> BatchSummary:
    values: dict[str, object] = {
        "batch_id": uuid4(),
        "status": IngestStatus.complete,
        "source_label": label,
        "dataset_id": "demo-scenario-multi-stage-01",
        "counts": BatchCounts(received=303, stored=303, duplicate=0, rejected=0),
        "started_at": T0,
        "finished_at": T0 + timedelta(seconds=4),
    }
    values.update(overrides)
    return BatchSummary(**values)  # type: ignore[arg-type]


def test_the_assets_section_names_who_to_ring() -> None:
    """FR-9.1: an address is not an answer. `10.10.0.42` tells a reader nothing about who
    owns the machine, and that is the part that turns a case into a decision."""
    document = render_report(incident=incident(), assets=[asset()])
    assert "## Assets" in document
    assert escape("app-01") in document
    assert escape("platform@example.test") in document, "the owner, escaped like everything else"
    assert escape("10.10.0.0/24") in document
    assert escape("payments") in document


def test_a_case_that_matched_no_asset_says_so_rather_than_showing_an_empty_table() -> None:
    document = render_report(incident=incident())
    assert "No asset in the inventory matches this case" in document
    assert "no owner named here" in document, "and the limitations repeat it"


def test_a_deactivated_asset_is_shown_as_one() -> None:
    document = render_report(incident=incident(), assets=[asset(is_active=False, tags=())])
    assert "**Deactivated** in the inventory" in document


def test_the_appendix_says_which_import_the_evidence_rests_on() -> None:
    """FR-9.1: a report that cannot name its provenance is a report nobody can check."""
    document = render_report(incident=incident(), batches=[batch()])
    assert "## Appendix: where this evidence came from" in document
    assert escape("scenario-import") in document
    assert escape("demo-scenario-multi-stage-01") in document
    assert "| 303 | 303 | 0 |" in document


def test_an_appendix_traced_from_a_sample_says_that_too() -> None:
    document = render_report(incident=incident(), batches=[batch()], provenance_complete=False)
    assert "Traced from a sample of each alert" in document


def test_the_document_states_what_it_is_not() -> None:
    document = render_report(**whole_case())  # type: ignore[arg-type]
    assert "## Limitations of this document" in document
    assert "not proof of what happened" in document
    assert "a rule can be wrong. How often these are has not been measured on a live" in document
    assert "changed nothing about the case and is not a finding" in document


def test_every_section_fr_9_1_names_is_present() -> None:
    """The requirement lists seven: summary, assets, timeline, alerts and evidence, the AI
    brief with its verification status, limitations, and the provenance appendix."""
    document = render_report(**whole_case(), assets=[asset()], batches=[batch()])  # type: ignore[arg-type]
    for heading in (
        "## The case",
        "## Assets",
        "## Alerts in this case",
        "## Timeline",
        "## Notes",
        "## Investigation briefs",
        "## Limitations of this document",
        "## Appendix: where this evidence came from",
    ):
        assert heading in document, heading


def test_the_new_sections_are_deterministic_too() -> None:
    assets = [asset("b-host"), asset("a-host"), asset(None)]
    batches = [batch("second", started_at=T0 + timedelta(hours=1)), batch("first")]
    expected = render_report(incident=incident(), assets=assets, batches=batches)
    for _ in range(10):
        assets.reverse()
        batches.reverse()
        assert render_report(incident=incident(), assets=assets, batches=batches) == expected
    assert expected.index("first") < expected.index("second"), "oldest import first"
