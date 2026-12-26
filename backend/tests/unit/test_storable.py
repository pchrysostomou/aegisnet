"""What PostgreSQL cannot hold is refused by us, in words a caller can act on (T-1.5, T-2.7)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from aegisnet.domain.storable import in_utc, storable_text

pytestmark = pytest.mark.unit


def test_text_comes_back_as_it_was() -> None:
    for text in ("", "plain", "caf\u00e9 \U0001f600\n\t", "\x01 is odd and storable"):
        assert storable_text(text) == text


@pytest.mark.parametrize(
    ("text", "why"),
    [
        ("a\x00b", "a null character"),
        ("a\ud800b", "half of a surrogate pair"),
        ("\udfff", "half of a surrogate pair"),
    ],
)
def test_text_that_no_column_holds_is_refused(text: str, why: str) -> None:
    with pytest.raises(ValueError, match=f"^must not contain {why}$"):
        storable_text(text)


def test_a_moment_is_given_in_utc() -> None:
    moment = in_utc(datetime.fromisoformat("2026-09-01T12:00:00+02:00"))
    assert moment == datetime(2026, 9, 1, 10, tzinfo=UTC)
    assert moment.tzinfo is UTC


@pytest.mark.parametrize("text", ["0001-01-01T00:00:00+00:01", "9999-12-31T23:59:59-00:01"])
def test_a_moment_that_is_none_in_utc_is_an_ordinary_bad_value(text: str) -> None:
    with pytest.raises(ValueError, match="between the years 1 and 9999"):
        in_utc(datetime.fromisoformat(text))
