"""One-time codes: the published test vectors, the window, and what the phone is given."""

from __future__ import annotations

from base64 import b32encode
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qsl, unquote, urlsplit
from uuid import UUID, uuid4

import pytest

from aegisnet.domain import totp

pytestmark = pytest.mark.unit

RFC_SECRET = b"12345678901234567890"
KEY, SALT, USER = b"k" * 32, b"s" * 32, UUID(int=7)
NOON = datetime(2026, 9, 1, 12, tzinfo=UTC)


def test_the_codes_are_the_ones_the_rfcs_publish() -> None:
    """RFC 4226 appendix D, then RFC 6238 appendix B, whose table has eight digits."""
    counted = "755224 287082 359152 969429 338314 254676 287922 162583 399871 520489"
    assert [totp.code_at(RFC_SECRET, step) for step in range(10)] == counted.split()
    published = {
        59: "94287082",
        1111111109: "07081804",
        1111111111: "14050471",
        1234567890: "89005924",
        2000000000: "69279037",
        20000000000: "65353130",
    }
    for second, code in published.items():
        step = totp.step_at(datetime.fromtimestamp(second, UTC))
        assert totp.code_at(RFC_SECRET, step, digits=8) == code


def test_a_code_is_good_for_its_own_step_and_the_ones_beside_it() -> None:
    step = totp.step_at(NOON)
    window = {
        offset: totp.accepted_step(RFC_SECRET, totp.code_at(RFC_SECRET, step + offset), NOON)
        for offset in range(-3, 4)
    }
    assert window == {-3: None, -2: None, -1: step - 1, 0: step, 1: step + 1, 2: None, 3: None}


@pytest.mark.parametrize(
    "typed", ["", "28708", "2870822", " 287082", "287 082", "٢٨٧٠٨٢", "28708a", "28708²"]
)
def test_only_six_plain_digits_are_a_code(typed: str) -> None:
    first_minute = datetime.fromtimestamp(30, UTC)
    assert totp.accepted_step(RFC_SECRET, "287082", first_minute) == 1
    assert totp.accepted_step(RFC_SECRET, typed, first_minute) is None


def test_the_secret_depends_on_the_key_the_person_and_the_salt() -> None:
    secret = totp.derive_secret(KEY, USER, SALT)
    assert len(secret) == totp.SECRET_BYTES and secret == totp.derive_secret(KEY, USER, SALT)
    others = {
        totp.derive_secret(b"K" * 32, USER, SALT),
        totp.derive_secret(KEY, uuid4(), SALT),
        totp.derive_secret(KEY, USER, totp.new_salt()),
    }
    assert len(others) == 3 and secret not in others
    first, second = totp.new_salt(), totp.new_salt()
    assert first != second


def test_the_qr_text_names_the_account_and_nothing_in_an_address_can_add_to_it() -> None:
    address = "o'hara+lab?secret=A&issuer=Evil@example.test"
    parts = urlsplit(totp.provisioning_uri(RFC_SECRET, address))
    assert (parts.scheme, parts.netloc) == ("otpauth", "totp")
    assert unquote(parts.path) == f"/AegisNet:{address}"
    assert parse_qsl(parts.query) == [
        ("secret", b32encode(RFC_SECRET).decode()),
        ("issuer", "AegisNet"),
    ]


def test_the_clock_decides_the_step() -> None:
    assert totp.step_at(NOON + timedelta(seconds=29)) == totp.step_at(NOON)
    assert totp.step_at(NOON + timedelta(seconds=30)) == totp.step_at(NOON) + 1
