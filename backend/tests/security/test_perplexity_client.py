"""The inbound half of the boundary, and the client that carries it (TB-3, TB-4; ADR-030).

Every fixture here is a committed response in `tests/fixtures/briefs/`: one good, and one for
each way a model can hand back something that must not be stored as written. No test makes a
network request — the transport is a mock, which is the only way to assert what *would* have
been sent.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import threading
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from redis.exceptions import RedisError

from aegisnet.adapters.perplexity import (
    SYSTEM_PROMPT,
    BriefUnavailableError,
    InMemoryDailyBudget,
    PerplexityClient,
    packet_hash,
)
from aegisnet.adapters.perplexity import client as client_module
from aegisnet.config import Settings
from aegisnet.domain.briefs import admit, answer_format
from aegisnet.domain.briefs.schema import (
    MAX_CITATIONS,
    MAX_CLAIM,
    MAX_CLAIMS,
    MAX_DETAIL,
    MAX_RECOMMENDATIONS,
    MAX_SUMMARY,
)
from aegisnet.logging import SecretScrubber
from tests.conftest import make_settings

pytestmark = pytest.mark.security

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "briefs"
KEY = "pplx-" + "canary" + "0123456789abcdefghijklmnop"
# The case that the answers of the fixtures are about, with every number they give.
CASE: dict[str, Any] = {
    "case_number": "AEG-2026-0001",
    "subject": "asset-A",
    "severity": 5,
    "alerts": [
        {
            "rule_id": "D-001",
            "first_seen": "2026-09-01T10:00:00+00:00",
            "last_seen": "2026-09-01T10:10:00+00:00",
            "evidence": {"distinct_dest_ports": 40, "sample_dest_hosts": ["int-1"]},
        },
        {"rule_id": "D-002", "evidence": {"failures": 12, "burst_seconds": 90}},
        {"rule_id": "D-004", "evidence": {"destination": "ext-1:443", "interval_seconds": 60.0}},
        {"rule_id": "D-005", "evidence": {"bytes_out": 419430400, "baseline_p95": 5242880}},
    ],
}
PACKET = json.dumps(CASE, sort_keys=True)


def fixture(name: str) -> dict[str, Any]:
    return json.loads((FIXTURES / f"{name}.json").read_text())


def settings(**overrides: object) -> Settings:
    values: dict[str, object] = {"brief_enabled": True, "perplexity_api_key": KEY}
    values.update(overrides)
    return make_settings(**values)


def transport_returning(
    *responses: httpx.Response, record: list[httpx.Request] | None = None
) -> httpx.MockTransport:
    queue = list(responses)

    def handler(request: httpx.Request) -> httpx.Response:
        if record is not None:
            record.append(request)
        return queue.pop(0) if len(queue) > 1 else queue[0]

    return httpx.MockTransport(handler)


def ok(document: dict[str, Any]) -> httpx.Response:
    return httpx.Response(200, json=document)


def words(answer: dict[str, Any]) -> dict[str, Any]:
    """The part of an answer that holds what the model wrote."""
    return answer["output"][1]["content"][0]


def client(
    *responses: httpx.Response, record: list[httpx.Request] | None = None, **overrides: object
):  # type: ignore[no-untyped-def]
    return PerplexityClient(
        settings(**overrides),
        transport=transport_returning(*responses, record=record),
        sleep=_no_sleep,
    )


async def _no_sleep(_seconds: float) -> None:
    return None


# ---------------------------------------------------------------- off by default


async def test_the_feature_is_off_unless_somebody_turns_it_on() -> None:
    """The only feature that sends anything outside the deployment defaults to not."""
    assert make_settings().brief_enabled is False
    assert make_settings().perplexity_api_key is None

    silent = PerplexityClient(make_settings(), transport=transport_returning(ok(fixture("good"))))
    assert silent.available is False
    with pytest.raises(BriefUnavailableError) as refused:
        await silent.brief(PACKET)
    assert refused.value.reason == "disabled"


async def test_an_enabled_feature_with_no_key_refuses_rather_than_improvises() -> None:
    half = PerplexityClient(
        make_settings(brief_enabled=True), transport=transport_returning(ok(fixture("good")))
    )
    with pytest.raises(BriefUnavailableError) as refused:
        await half.brief(PACKET)
    assert refused.value.reason == "unconfigured"


# ---------------------------------------------------------------- T-3.6, T-3.1


async def test_only_the_packet_is_sent_and_it_is_announced_as_data() -> None:
    sent: list[httpx.Request] = []
    await client(ok(fixture("good")), record=sent).brief(PACKET)
    (request,) = sent
    body = json.loads(request.content)

    assert str(request.url) == "https://api.perplexity.ai/v1/agent"
    assert request.url.scheme == "https"
    # Our prompt, and the packet wrapped in a delimiter that says what it is. The rest says how to
    # answer, and is the same for every case.
    sites = settings().brief_sources
    assert body.pop("instructions") == SYSTEM_PROMPT.replace("<sources>", ", ".join(sites))
    assert body.pop("input") == f"<evidence-packet>\n{PACKET}\n</evidence-packet>"
    assert body == {
        "model": "perplexity/sonar",
        "tools": [
            {
                "type": "web_search",
                "filters": {"search_domain_filter": list(sites)},
                "max_tokens": 6000,
                "max_tokens_per_page": 1200,
            }
        ],
        "max_steps": 1,
        "max_output_tokens": settings().perplexity_max_tokens,
        "response_format": {
            "type": "json_schema",
            "json_schema": {"name": "investigation_brief", "schema": answer_format()},
        },
        "temperature": 0.0,
        "store": False,
    }


async def test_the_model_may_search_only_the_sites_a_brief_may_link_to() -> None:
    """A page the model reads is the one place an attacker can still write to it, so where it
    reads is ours to say and not a question of what it is told (T-4.1)."""
    sent: list[httpx.Request] = []
    sites = "attack.mitre.org, docs.zeek.org"
    await client(ok(fixture("good")), record=sent, brief_source_domains=sites).brief(PACKET)
    body = json.loads(sent[0].content)
    (search,) = body["tools"]
    assert search["filters"] == {"search_domain_filter": ["attack.mitre.org", "docs.zeek.org"]}
    assert f"on one of these sites: {sites}." in body["instructions"]


def test_the_model_is_told_what_the_filter_will_refuse() -> None:
    """A brief refused for a rule its writer was never given is a call paid for nothing."""
    for told in (
        "every page you read",
        "Write in English.",
        "Every citation is a page that your search returned",
        "with https:// where it has http://.",
        "Never put a marker such as [1] or [web:1] in the text.",
        f"with at most {MAX_CLAIMS} claims, {MAX_CITATIONS} citations",
        f"and {MAX_RECOMMENDATIONS} recommendations.",
        f'At most {MAX_SUMMARY} characters for "summary" and for "limitations"',
        f'{MAX_CLAIM} for a claim, {MAX_DETAIL} for a "detail" and 200 for a title.',
        "Never put a link, an address, an e-mail, a telephone number or a command",
        "Name only the tokens, rules and case number that are in the packet.",
        "cannot show who owns an address",
        "names, in the same sentence, the measurement it rests on.",
        'begin every sentence of "detail" with',
        "Before a case may be closed something has to be confirmed.",
    ):
        assert told in SYSTEM_PROMPT


def test_the_base_url_cannot_be_pointed_somewhere_else_or_downgraded() -> None:
    for hostile in (
        "http://api.perplexity.ai",
        "https://evil.test",
        "https://api.perplexity.ai.evil.test",
    ):
        with pytest.raises(ValueError, match="perplexity_base_url"):
            make_settings(perplexity_base_url=hostile)


def test_there_is_no_setting_that_turns_certificate_verification_off() -> None:
    """T-3.6 is enforced by absence: a flag that exists is a flag somebody sets."""
    source = (
        Path(__file__).resolve().parents[2] / "src/aegisnet/adapters/perplexity/client.py"
    ).read_text()
    assert "verify=" not in source
    assert "verify_ssl" not in source
    assert "SSL_VERIFY" not in source


# ---------------------------------------------------------------- T-3.3


async def test_the_key_travels_in_a_header_and_nowhere_else() -> None:
    sent: list[httpx.Request] = []
    await client(ok(fixture("good")), record=sent).brief(PACKET)
    (request,) = sent
    assert request.headers["Authorization"] == f"Bearer {KEY}"
    assert KEY not in request.content.decode()
    assert KEY not in str(request.url)


async def test_no_log_record_can_carry_the_key(caplog: pytest.LogCaptureFixture) -> None:
    """The client redacts, and the scrubber would catch it anyway. Both are asserted, because
    the second is what protects against the first being wrong one day (T-3.3)."""
    caplog.set_level(logging.DEBUG)
    failing = client(httpx.Response(500), httpx.Response(500), httpx.Response(500))
    with pytest.raises(BriefUnavailableError):
        await failing.brief(PACKET)

    emitted = "\n".join(f"{record.getMessage()} {record.__dict__}" for record in caplog.records)
    assert KEY not in emitted

    # And the scrubber, given the same settings, would replace it if it ever did appear.
    scrubber = SecretScrubber(settings().secret_values())
    assert KEY not in scrubber.scrub_text(f"a line that leaked {KEY} somehow")


async def test_a_transport_failure_reports_its_type_not_its_exception(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An httpx error carries the request, and the request carries the Authorization header."""
    caplog.set_level(logging.DEBUG)

    def explode(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    broken = PerplexityClient(settings(), transport=httpx.MockTransport(explode), sleep=_no_sleep)
    with pytest.raises(BriefUnavailableError) as refused:
        await broken.brief(PACKET)
    assert refused.value.reason == "ConnectError"
    assert KEY not in "\n".join(f"{r.getMessage()} {r.__dict__}" for r in caplog.records)


# ---------------------------------------------------------------- T-3.4


async def test_an_unchanged_case_is_answered_from_cache_and_costs_nothing() -> None:
    sent: list[httpx.Request] = []
    cached = client(ok(fixture("good")), record=sent)
    first = await cached.brief(PACKET)
    second = await cached.brief(PACKET)
    assert first.cached is False
    assert second.cached is True
    assert len(sent) == 1, "the second ask did not reach the network"
    assert first.packet_hash == second.packet_hash == packet_hash(PACKET)


async def test_the_daily_budget_is_a_hard_stop() -> None:
    sent: list[httpx.Request] = []
    spender = PerplexityClient(
        settings(brief_daily_budget=2),
        transport=transport_returning(ok(fixture("good")), record=sent),
        sleep=_no_sleep,
    )
    # The same case three times, changed each time, so that none is answered from the cache.
    first, second, third = (json.dumps({**CASE, "severity": severity}) for severity in (1, 2, 3))
    await spender.brief(first)
    await spender.brief(second)
    with pytest.raises(BriefUnavailableError) as refused:
        await spender.brief(third)
    assert refused.value.reason == "budget_exhausted"
    assert len(sent) == 2


async def test_a_budget_that_cannot_be_counted_is_a_stored_failure_and_not_a_crash() -> None:
    """The budget lives in Redis, and Redis can be down.

    `brief()` promises in its own docstring to raise `BriefUnavailableError` "for every reason",
    and `brief_service` catches exactly that to turn a failure into a *stored* brief with a
    reason — the whole point of ADR-031, where a failure is a row rather than an error. A
    `RedisError` from `take()` was the one path that escaped it, and would have surfaced as an
    unhandled 500 with no record that anybody had asked.

    Also asserted: nothing is sent. Counting the ask is what bounds the egress, so a budget that
    cannot be counted must stop the request, not wave it through.
    """

    class UncountableBudget:
        async def take(self) -> None:
            raise RedisError("connection refused")

        async def used(self) -> int:  # pragma: no cover - never reached
            return 0

    sent: list[httpx.Request] = []
    unreachable = PerplexityClient(
        settings(),
        transport=transport_returning(ok(fixture("good")), record=sent),
        sleep=_no_sleep,
        budget=UncountableBudget(),  # type: ignore[arg-type]
    )
    with pytest.raises(BriefUnavailableError) as refused:
        await unreachable.brief(json.dumps({"case": 1}))
    assert refused.value.reason == "budget_unavailable"
    assert sent == [], "the request went out without being counted"


async def test_the_budget_resets_on_a_new_day_and_not_before() -> None:
    now = datetime(2026, 9, 6, 23, 30, tzinfo=UTC)
    budget = InMemoryDailyBudget(2, clock=lambda: now)
    await budget.take()
    await budget.take()
    with pytest.raises(BriefUnavailableError):
        await budget.take()
    now += timedelta(hours=1)
    await budget.take()
    assert budget.used == 1


async def test_the_shared_budget_is_one_cap_for_every_process_that_spends_it() -> None:
    """The reason it moved to Redis (ADR-031): the API, the worker and the CLI each build their
    own client, so a counter in one of them caps that one and lets the other two spend again."""
    import fakeredis

    from aegisnet.adapters.perplexity import RedisDailyBudget

    now = datetime(2026, 9, 6, 23, 30, tzinfo=UTC)
    shared = fakeredis.FakeAsyncRedis()
    api = RedisDailyBudget(shared, 2, clock=lambda: now)
    cli = RedisDailyBudget(shared, 2, clock=lambda: now)
    try:
        await api.take()
        await cli.take()
        with pytest.raises(BriefUnavailableError) as refused:
            await api.take()
        assert refused.value.reason == "budget_exhausted"
        assert await cli.used() == 3, "a refused attempt still counts as one that tried"

        tomorrow = now + timedelta(hours=1)
        fresh = RedisDailyBudget(shared, 2, clock=lambda: tomorrow)
        await fresh.take()
        assert await fresh.used() == 1, "a new UTC day is a new key"
        assert await shared.ttl(f"aegisnet:brief:budget:{now.date().isoformat()}") > 0
    finally:
        await shared.aclose()


# ---------------------------------------------------------------- failure modes


def test_the_last_attempt_ends_before_the_dashboard_stops_waiting() -> None:
    """Otherwise the page says that it failed, and a brief that was paid for is stored unseen."""
    source = Path(__file__).resolve().parents[3] / "frontend/src/lib/api/incidents.ts"
    waits = re.search(r"BRIEF_TIMEOUT_MS = ([\d_]+);", source.read_text(encoding="utf-8"))
    assert waits
    ours = make_settings()
    pauses = (client_module.LONGEST_PAUSE + 0.5 * 2**n * 1.5 for n in (0, 1))
    assert ours.perplexity_max_retries == 2
    attempts = (ours.perplexity_max_retries + 1) * ours.perplexity_timeout_seconds
    assert attempts + sum(pauses) < int(waits[1].replace("_", "")) / 1000


@pytest.mark.parametrize("status", [429, 500, 502, 503, 504])
async def test_a_retryable_status_is_retried_then_gives_up_gracefully(status: int) -> None:
    sent: list[httpx.Request] = []
    flaky = client(httpx.Response(status), record=sent)
    with pytest.raises(BriefUnavailableError) as refused:
        await flaky.brief(PACKET)
    assert refused.value.reason == f"http_{status}"
    assert len(sent) == settings().perplexity_max_retries + 1


@pytest.mark.parametrize(
    ("asked", "seconds"),
    [(None, 0), ("1", 1), ("5", 5), ("Tue, 29 Dec 2026 12:00:00 GMT", 0), ("-1", 0), ("", 0)],
)
async def test_the_pause_that_the_api_asks_for_is_kept(asked: str | None, seconds: int) -> None:
    pauses: list[float] = []

    async def note(pause: float) -> None:
        pauses.append(pause)

    busy = httpx.Response(429, headers={} if asked is None else {"Retry-After": asked})
    transport = transport_returning(busy, ok(fixture("good")))
    await PerplexityClient(settings(), transport=transport, sleep=note).brief(PACKET)
    (pause,) = pauses
    assert seconds + 0.25 <= pause < seconds + 0.75


@pytest.mark.parametrize("asked", ["6", "3600", "9" * 5000])
async def test_an_api_that_asks_for_a_longer_pause_is_left_alone(asked: str) -> None:
    """An analyst is waiting for the answer, and the API would refuse whoever comes back early."""
    sent: list[httpx.Request] = []
    busy = client(httpx.Response(429, headers={"Retry-After": asked}), record=sent)
    with pytest.raises(BriefUnavailableError) as refused:
        await busy.brief(PACKET)
    assert refused.value.reason == "http_429"
    assert len(sent) == 1


async def test_a_retry_succeeds_when_the_second_attempt_answers() -> None:
    sent: list[httpx.Request] = []
    recovering = client(httpx.Response(503), ok(fixture("good")), record=sent)
    result = await recovering.brief(PACKET)
    assert result.brief.summary.startswith("Host asset-A scanned")
    assert len(sent) == 2


@pytest.mark.parametrize("status", [400, 401, 403, 404])
async def test_a_refusal_that_will_not_change_is_not_retried(status: int) -> None:
    sent: list[httpx.Request] = []
    refusing = client(httpx.Response(status), record=sent)
    with pytest.raises(BriefUnavailableError):
        await refusing.brief(PACKET)
    assert len(sent) == 1, "retrying a 401 only wastes a request"


async def test_a_response_that_is_not_json_fails_gracefully() -> None:
    with pytest.raises(BriefUnavailableError) as refused:
        await client(httpx.Response(200, content=b"<html>502</html>")).brief(PACKET)
    assert refused.value.reason == "malformed_json"


class Endless(httpx.AsyncByteStream):
    """A body with no end in sight, that counts what was taken of it."""

    def __init__(self) -> None:
        self.taken = 0
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        while self.taken < 1024 * 1024:
            self.taken += 1024
            yield b" " * 1024
        raise AssertionError("nobody stopped reading")

    async def aclose(self) -> None:
        self.closed = True


async def test_an_answer_without_end_is_given_up_at_the_cap() -> None:
    """T-4.5: the cap is on what is received. Looking at the length afterwards would be too late,
    because the memory has been spent by then."""
    endless = Endless()
    sent: list[httpx.Request] = []
    tight = client(
        httpx.Response(200, stream=endless), record=sent, perplexity_max_response_bytes=4096
    )
    with pytest.raises(BriefUnavailableError) as refused:
        await tight.brief(PACKET)
    assert refused.value.reason == "response_too_large"
    assert endless.taken == 5120, "one piece past the cap, and not another"
    assert endless.closed
    # Compressed, five kilobytes could be five megabytes.
    assert sent[0].headers["accept-encoding"] == "identity"
    assert len(sent) == 1, "asking again would only be told the same"


async def test_the_body_of_a_refusal_is_not_received_at_all() -> None:
    endless = Endless()
    with pytest.raises(BriefUnavailableError) as refused:
        await client(httpx.Response(403, stream=endless)).brief(PACKET)
    assert refused.value.reason == "http_403"
    assert endless.taken == 0 and endless.closed


async def test_an_answer_of_exactly_the_cap_is_read() -> None:
    body = json.dumps(fixture("good")).encode()
    exact = client(httpx.Response(200, content=body), perplexity_max_response_bytes=len(body))
    assert (await exact.brief(PACKET)).brief.summary


async def test_an_answer_that_breaks_off_is_asked_for_again() -> None:
    class Broken(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield b'{"output":'
            raise httpx.ReadError("gone")

    sent: list[httpx.Request] = []
    result = await client(
        httpx.Response(200, stream=Broken()), ok(fixture("good")), record=sent
    ).brief(PACKET)
    assert result.brief.summary and len(sent) == 2


async def test_an_answer_that_drips_in_is_given_up_when_its_time_is_over() -> None:
    """Each piece arrives in good time, and the answer never does."""

    class Dripping(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            while True:
                await asyncio.sleep(0.01)
                yield b" "

    attempts = settings().perplexity_max_retries + 1
    answers = [httpx.Response(200, stream=Dripping()) for _ in range(attempts)]
    sent: list[httpx.Request] = []
    slow = client(*answers, record=sent, perplexity_timeout_seconds=0.05)
    async with asyncio.timeout(5):
        with pytest.raises(BriefUnavailableError) as refused:
            await slow.brief(PACKET)
    assert refused.value.reason == "TimeoutError"
    assert len(sent) == attempts
    assert all(answer.is_closed for answer in answers)


async def test_a_model_that_answers_in_prose_is_refused() -> None:
    with pytest.raises(BriefUnavailableError) as refused:
        await client(ok(fixture("not-json"))).brief(PACKET)
    assert refused.value.reason == "malformed_brief"


@pytest.mark.parametrize(
    ("status", "reason"),
    [
        ("incomplete", "answer_incomplete"),
        ("failed", "answer_failed"),
        ("cancelled", "answer_failed"),
        ("in_progress", "answer_failed"),
        (None, "answer_failed"),
    ],
)
async def test_an_answer_the_api_did_not_finish_is_not_read(
    status: str | None, reason: str
) -> None:
    """Such an answer comes with a 200, and what is in it can look whole."""
    sent: list[httpx.Request] = []
    unfinished = client(ok({**fixture("good"), "status": status}), record=sent)
    with pytest.raises(BriefUnavailableError) as refused:
        await unfinished.brief(PACKET)
    assert refused.value.reason == reason
    assert len(sent) == 1, "it was paid for, and asking again is for a person to decide"


@pytest.mark.parametrize(
    "output",
    [
        None,
        {"type": "message"},
        [],
        ["message"],
        [{"type": "search_results", "content": [{"type": "output_text", "text": "{}"}]}],
        [{"type": "message"}],
        [{"type": "message", "content": "{}"}],
        [{"type": "message", "content": [{"type": "output_text"}]}],
        [{"type": "message", "content": [{"type": "output_text", "text": 7}]}],
        [{"type": "message", "content": [{"type": "refusal", "text": "{}"}]}],
    ],
)
async def test_an_answer_without_words_is_a_failed_brief_and_not_a_crash(output: object) -> None:
    wordless = client(ok({**fixture("good"), "output": output}))
    with pytest.raises(BriefUnavailableError) as refused:
        await wordless.brief(PACKET)
    assert refused.value.reason == "no_content"


async def test_what_the_model_wrote_last_is_the_answer() -> None:
    """It may say first what it is about to look up, and one message may come in several parts."""
    answer = fixture("good")
    search, message = answer["output"]
    whole = words(answer)
    aloud = {**message, "content": [{**whole, "text": "I will look that up."}]}
    parts = [{**whole, "text": half} for half in (whole["text"][:100], whole["text"][100:])]
    answer["output"] = [aloud, search, {**message, "content": parts}]
    result = await client(ok(answer)).brief(PACKET)
    assert result.brief.summary.startswith("Host asset-A scanned")


async def test_an_answer_nested_without_end_is_a_failed_brief_and_not_a_crash() -> None:
    """Python gives up on such JSON with an error that is not about JSON."""
    nested = "[" * 100_000
    body = httpx.Response(200, text=nested)
    deep = fixture("good")
    words(deep)["text"] = nested
    for response, reason in ((body, "malformed_json"), (ok(deep), "malformed_brief")):
        with pytest.raises(BriefUnavailableError) as refused:
            await client(response).brief(PACKET)
        assert refused.value.reason == reason


@pytest.mark.parametrize("count", [-1, 2**31, True, 12.5, "12", None])
async def test_a_token_count_that_is_no_count_costs_nobody_the_brief(count: object) -> None:
    good = fixture("good")
    good["usage"] = {"input_tokens": count, "output_tokens": 7}
    result = await client(ok(good)).brief(PACKET)
    assert result.prompt_tokens is None
    assert result.completion_tokens == 7


async def test_every_failure_names_a_reason_worth_storing() -> None:
    """Chunk 23 records these on a failed brief, so each has to be a short stable string."""
    reasons = set()
    for response in (
        httpx.Response(401),
        httpx.Response(200, content=b"nope"),
        ok(fixture("not-json")),
    ):
        try:
            await client(response).brief(PACKET)
        except BriefUnavailableError as error:
            reasons.add(error.reason)
    assert reasons == {"http_401", "malformed_json", "malformed_brief"}
    assert all(reason.replace("_", "").isalnum() for reason in reasons)


# ---------------------------------------------------------------- TB-4 through the client


async def test_a_brief_recommending_an_attack_is_reported_as_safety_rejected() -> None:
    """The M5 acceptance criterion, and the reason safety is a separate step from validation:
    pydantic turns any ValueError raised inside a validator into a ValidationError, which would
    have made "the model told us to attack something" indistinguishable from "a field was too
    long". Those need different records and different conversations."""
    with pytest.raises(BriefUnavailableError) as refused:
        await client(ok(fixture("unsafe"))).brief(PACKET)
    assert refused.value.reason == "safety_rejected"


async def test_a_brief_whose_shape_is_wrong_is_reported_separately() -> None:
    for name in ("dangling-citation", "insecure-citation"):
        with pytest.raises(BriefUnavailableError) as refused:
            await client(ok(fixture(name))).brief(PACKET)
        assert refused.value.reason == "schema_rejected", name


async def test_what_is_changed_in_an_answer_is_counted_and_not_repeated(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The log says that it happened, how often and by which rule. The address and the sentence
    stay out of it: that is text a stranger chose."""
    answer = fixture("good")
    text = words(answer)["text"].replace("attack.mitre.org", "evil.example")
    words(answer)["text"] = text.replace(
        "The packet carries", "Finance approved it. See evil.example for more. The packet carries"
    )
    with caplog.at_level(logging.WARNING):
        result = await client(ok(answer)).brief(PACKET)
    assert result.brief.citations == []
    assert result.brief.has_unverified is True
    assert result.brief.limitations.startswith("Finance approved it [UNVERIFIED]. The packet")
    (record,) = [r for r in caplog.records if r.getMessage() == "brief_amended"]
    logged = json.dumps(record.__dict__, default=str)
    assert '"left_out": 1, "marked": 1' in logged
    assert '"rules": ["gives_an_address", "names_what_no_packet_holds"], "sources": 1' in logged
    assert "evil.example" not in logged
    assert "Finance" not in logged


async def test_an_answer_that_nothing_is_wrong_with_is_not_reported(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.WARNING):
        await client(ok(fixture("good"))).brief(PACKET)
    assert [r for r in caplog.records if r.getMessage() == "brief_amended"] == []


@pytest.mark.parametrize(
    ("found", "stands"),
    [
        (["https://attack.mitre.org/techniques/T1071/"], True),
        (["https://docs.zeek.org/", "https://attack.mitre.org/techniques/T1071"], True),
        (["http://Attack.mitre.org/techniques/T1071/?tab=1#top"], True),
        (["https://www.attack.mitre.org/techniques/T1071/"], True),
        (["https://attack.mitre.org/techniques/T1095/"], False),
        (["https://attack.mitre.org/"], False),
        (["https://docs.zeek.org/techniques/T1071/"], False),
        (["https://[broken", 7, None], False),
        ([], False),
    ],
)
async def test_a_source_is_a_page_that_the_search_returned(
    found: list[object], stands: bool
) -> None:
    """The model writes an address as it writes anything else. This one is on a listed site, looks
    right and may lead nowhere, and only the list of the API says whether anybody saw it (T-4.2)."""
    answer = fixture("good")
    answer["output"][0]["results"] = [{"id": 1, "url": url} for url in found]
    brief = (await client(ok(answer)).brief(PACKET)).brief
    (claim,) = [claim for claim in brief.claims if claim.kind == "external"]
    assert claim.verified is stands
    assert len(brief.citations) == len(claim.citations) == int(stands)


async def test_the_title_of_a_source_is_the_one_that_the_search_gives() -> None:
    answer = fixture("good")
    answer["output"][0]["results"][0]["title"] = "Application Layer Protocol, Technique T1071"
    (source,) = (await client(ok(answer)).brief(PACKET)).brief.citations
    assert source.title == "Application Layer Protocol, Technique T1071"


async def test_every_search_of_a_run_counts() -> None:
    answer = fixture("good")
    search, message = answer["output"]
    answer["output"] = [search, {**search, "results": []}, message]
    assert (await client(ok(answer)).brief(PACKET)).brief.has_unverified is False


@pytest.mark.parametrize(
    "instead",
    [
        [],
        [{"type": "search_results"}],
        [{"type": "search_results", "results": None}],
        [{"type": "search_results", "results": ["https://attack.mitre.org/techniques/T1071/"]}],
        [{"type": "message", "results": [{"url": "https://attack.mitre.org/techniques/T1071/"}]}],
    ],
)
async def test_a_model_that_did_not_search_has_no_sources(instead: list[object]) -> None:
    """What it wrote is still shown. It is a claim that nobody looked up, and says so."""
    answer = fixture("good")
    answer["output"] = [*instead, answer["output"][1]]
    brief = (await client(ok(answer)).brief(PACKET)).brief
    assert brief.citations == []
    assert [claim.verified for claim in brief.claims] == [True, True, False]


async def test_a_number_that_is_not_in_the_packet_is_marked() -> None:
    """The answer is held to the very packet it was asked about, and not to one like it."""
    smaller = json.loads(PACKET)
    smaller["alerts"][0]["evidence"]["distinct_dest_ports"] = 25
    result = await client(ok(fixture("good"))).brief(json.dumps(smaller))
    assert result.brief.claims[0].text.endswith("inside ten minutes [UNVERIFIED].")
    assert result.brief.claims[0].verified is False
    assert result.brief.claims[1].verified is True


async def test_a_brief_about_another_case_is_refused() -> None:
    packet = json.dumps({"case_number": "AEG-2026-0002", "subject": "asset-A"})
    with pytest.raises(BriefUnavailableError) as refused:
        await client(ok(fixture("good"))).brief(packet)
    assert refused.value.reason == "safety_rejected"


async def test_an_uncited_claim_is_stored_and_flagged_rather_than_refused() -> None:
    """Unlike the two above, this one is admitted. A reader deciding what to trust is better
    served by seeing the claim marked UNVERIFIED than by a silent deletion (T-4.2)."""
    result = await client(ok(fixture("uncited"))).brief(PACKET)
    assert result.brief.has_unverified is True
    assert "APT-99" in result.brief.unverified[0].text


async def test_nobody_waits_while_an_answer_is_read(monkeypatch: pytest.MonkeyPatch) -> None:
    """The longest answer takes most of a second to read, and one process serves everybody."""
    readers = []

    def reading(*args: Any, **kwargs: Any) -> Any:
        readers.append(threading.get_ident())
        return admit(*args, **kwargs)

    monkeypatch.setattr(client_module, "admit", reading)
    await client(ok(fixture("good"))).brief(PACKET)
    assert len(readers) == 1
    assert readers[0] != threading.get_ident()


async def test_a_good_brief_comes_back_whole_with_its_usage() -> None:
    result = await client(ok(fixture("good"))).brief(PACKET)
    assert result.brief.has_unverified is False
    assert result.model == "perplexity/sonar"
    assert (result.prompt_tokens, result.completion_tokens) == (812, 340)
    assert result.cached is False
