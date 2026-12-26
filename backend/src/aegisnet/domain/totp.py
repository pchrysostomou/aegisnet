"""Time-based one-time codes, as an authenticator app computes them (RFC 6238; ADR-040).

Pure: the caller supplies the key, the salt and the moment.

The secret a phone holds is **derived**, never stored. It is an HMAC of the user and a random
salt under a key that comes from ``SECRET_KEY``, so the database keeps a salt that signs nobody
in, and a copy of the database alone does not yield one working code.
"""

from __future__ import annotations

import base64
import hmac
import re
import secrets
from datetime import datetime
from typing import Final
from urllib.parse import quote, urlencode
from uuid import UUID

ISSUER: Final = "AegisNet"
"""The name an authenticator app shows next to the code."""

DIGITS: Final = 6
STEP_SECONDS: Final = 30
SECRET_BYTES: Final = 20
"""RFC 4226 §4 asks for at least 128 bits and recommends 160."""
SALT_BYTES: Final = 32

DRIFT_STEPS: Final = 1
"""A code is accepted one step early or late: a phone's clock is seldom exact, and a person takes
a few seconds to type. RFC 6238 §5.2 allows one step for the delay."""

_CODE: Final = re.compile(rf"[0-9]{{{DIGITS}}}")


def new_salt() -> bytes:
    return secrets.token_bytes(SALT_BYTES)


def derive_secret(key: bytes, user_id: UUID, salt: bytes) -> bytes:
    return hmac.digest(key, user_id.bytes + salt, "sha256")[:SECRET_BYTES]


def as_text(secret: bytes) -> str:
    """The form a person types when a camera is no use. Twenty bytes need no padding."""
    return base64.b32encode(secret).decode("ascii")


def provisioning_uri(secret: bytes, account: str) -> str:
    """What the QR code says. Digits, period and algorithm are left out because these are the
    defaults every app assumes, and some ignore anything else."""
    label = quote(f"{ISSUER}:{account}", safe=":")
    return f"otpauth://totp/{label}?{urlencode({'secret': as_text(secret), 'issuer': ISSUER})}"


def step_at(moment: datetime) -> int:
    return int(moment.timestamp()) // STEP_SECONDS


def code_at(secret: bytes, step: int, digits: int = DIGITS) -> str:
    """RFC 4226 §5.3. SHA-1 is what the apps implement; HMAC does not rest on its collision
    resistance, which is the property SHA-1 lost."""
    digest = hmac.digest(secret, step.to_bytes(8, "big"), "sha1")
    offset = digest[-1] & 0x0F
    number = int.from_bytes(digest[offset : offset + 4], "big") & 0x7FFF_FFFF
    return f"{number % 10**digits:0{digits}d}"


def looks_like_code(text: str) -> bool:
    return _CODE.fullmatch(text) is not None


def accepted_step(secret: bytes, code: str, moment: datetime) -> int | None:
    """The time step ``code`` belongs to, or ``None``. The caller spends the step, so that a
    code somebody watched being typed is worth nothing afterwards."""
    if not looks_like_code(code):
        return None
    now, found = step_at(moment), None
    for step in range(now - DRIFT_STEPS, now + DRIFT_STEPS + 1):
        if hmac.compare_digest(code_at(secret, step), code):
            found = step
    return found
