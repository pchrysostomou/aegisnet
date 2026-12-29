"""Authentication and authorisation rules (FR-10, T-2.1, T-2.2, T-2.4).

Pure: the permission matrix, what a principal is, the password policy, and how opaque
tokens and one-time codes are generated and hashed. No JWT library, no clock, no I/O;
those live in the auth service and the adapters.

Deny by default. A route declares one permission; a principal holds the permissions of
its role and nothing else; there is no implicit-allow path anywhere.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from enum import StrEnum, unique
from typing import Final
from uuid import UUID

from aegisnet.domain.enums import ServiceTokenRole, UserRole


@unique
class Permission(StrEnum):
    meta_read = "meta.read"
    auth_self = "auth.self"
    assets_read = "assets.read"
    assets_write = "assets.write"
    assets_admin = "assets.admin"
    events_read = "events.read"
    events_payload = "events.payload"
    ingest_read = "ingest.read"
    ingest_write = "ingest.write"
    ingest_import = "ingest.import"
    audit_read = "audit.read"
    alerts_read = "alerts.read"
    detections_read = "detections.read"
    detections_run = "detections.run"
    incidents_read = "incidents.read"
    incidents_write = "incidents.write"
    briefs_read = "briefs.read"
    briefs_generate = "briefs.generate"
    sensors_report = "sensors.report"


_VIEWER: Final = frozenset(
    {
        Permission.meta_read,
        Permission.auth_self,
        Permission.assets_read,
        Permission.events_read,
        Permission.alerts_read,
        Permission.incidents_read,
        Permission.briefs_read,
    }
)
_ANALYST: Final = _VIEWER | frozenset(
    {
        Permission.assets_write,
        Permission.events_payload,
        Permission.ingest_read,
        Permission.detections_read,
        Permission.incidents_write,
        Permission.briefs_generate,
    }
)
_ADMIN: Final = _ANALYST | frozenset(
    {
        Permission.assets_admin,
        Permission.ingest_write,
        Permission.ingest_import,
        Permission.audit_read,
        Permission.detections_run,
    }
)
_INGEST_SERVICE: Final = frozenset(
    {Permission.ingest_write, Permission.sensors_report, Permission.meta_read}
)

ROLE_PERMISSIONS: Final[dict[str, frozenset[Permission]]] = {
    UserRole.viewer.value: _VIEWER,
    UserRole.analyst.value: _ANALYST,
    UserRole.admin.value: _ADMIN,
    ServiceTokenRole.ingest_service.value: _INGEST_SERVICE,
}
"""The RBAC matrix (SECURITY.md). Keyed by role label so users and service tokens share it."""


@unique
class PrincipalKind(StrEnum):
    user = "user"
    service_token = "service_token"  # noqa: S105 - a kind label, not a credential


@unique
class SecondFactor(StrEnum):
    """What followed the password. Written to the audit trail, so a burnt recovery code shows."""

    totp = "totp"
    recovery_code = "recovery_code"


@dataclass(frozen=True, slots=True)
class Principal:
    """Who is calling. ``permissions`` is derived from ``role`` and never widened."""

    kind: PrincipalKind
    id: UUID
    role: str
    permissions: frozenset[Permission]
    email: str | None = None
    session_id: UUID | None = None
    """The stored session a user's access token belongs to; what signing out ends."""

    @property
    def subject(self) -> str:
        return f"{self.kind.value}:{self.id}"

    def can(self, permission: Permission) -> bool:
        return permission in self.permissions


def principal_for_user(
    user_id: UUID, role: UserRole, email: str, session_id: UUID | None = None
) -> Principal:
    return Principal(
        kind=PrincipalKind.user,
        id=user_id,
        role=role.value,
        permissions=ROLE_PERMISSIONS[role.value],
        email=email,
        session_id=session_id,
    )


def principal_for_service_token(token_id: UUID, role: ServiceTokenRole) -> Principal:
    return Principal(
        kind=PrincipalKind.service_token,
        id=token_id,
        role=role.value,
        permissions=ROLE_PERMISSIONS[role.value],
    )


# ---------------------------------------------------------------- passwords and tokens

PASSWORD_MIN_LENGTH: Final = 12
PASSWORD_MAX_LENGTH: Final = 128
NAME_MAX_LENGTH: Final = 64
ADDRESS_MAX_LENGTH: Final = 254
TOKEN_BYTES: Final = 32


class PasswordPolicyError(ValueError):
    field = "new_password"


def check_password_policy(password: str) -> None:
    """Length only, deliberately: composition rules push people to predictable patterns."""
    if len(password) < PASSWORD_MIN_LENGTH:
        raise PasswordPolicyError(f"password must be at least {PASSWORD_MIN_LENGTH} characters")
    if len(password) > PASSWORD_MAX_LENGTH:
        raise PasswordPolicyError(f"password must be at most {PASSWORD_MAX_LENGTH} characters")
    if password.strip() != password:
        raise PasswordPolicyError("password must not start or end with whitespace")


# What a browser takes for an address (WHATWG HTML, "valid e-mail address"), in lower case.
_MAILBOX: Final = re.compile(r"[a-z0-9.!#$%&'*+/=?^_`{|}~-]+")
_LABEL: Final = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def checked_address(email: str) -> str:
    """The address that an account signs in with, as it is stored. The sign-in form is a browser's,
    and a browser sends nothing that it does not take for one: `me@home_lab` would never get in."""
    address = email.strip().lower()
    mailbox, _, domain = address.partition("@")
    fits = len(address) <= ADDRESS_MAX_LENGTH and _MAILBOX.fullmatch(mailbox) is not None
    if not fits or not all(_LABEL.fullmatch(label) for label in domain.split(".")):
        raise ValueError(f"{email!r} is not an e-mail address that a browser would accept")
    return address


def checked_name(name: str) -> str:
    """What an account may be called. It is read beside everything that somebody does to a case, so
    it is one short line, and one that shows as something."""
    name = " ".join(name.split())
    if not 1 <= len(name) <= NAME_MAX_LENGTH or not name.isprintable():
        raise ValueError(f"a name is 1 to {NAME_MAX_LENGTH} characters that can be read")
    return name


def generate_token() -> tuple[str, bytes]:
    """A high-entropy opaque token and the sha256 digest that is all we ever store."""
    plaintext = secrets.token_urlsafe(TOKEN_BYTES)
    return plaintext, hash_token(plaintext)


def hash_token(plaintext: str) -> bytes:
    return hashlib.sha256(plaintext.encode("utf-8")).digest()


CODE_BYTES: Final = 10
CODE_GROUP: Final = 4


def generate_code() -> tuple[str, bytes]:
    """A one-time code a person can copy by hand, and its digest. Eighty random bits, written
    as ``K7QD-2MXA-PLN4-ZV6T``: far past guessing, so a fast hash of it is enough."""
    text = base64.b32encode(secrets.token_bytes(CODE_BYTES)).decode("ascii")
    groups = [text[i : i + CODE_GROUP] for i in range(0, len(text), CODE_GROUP)]
    return "-".join(groups), hash_code(text)


def hash_code(typed: str) -> bytes:
    """However it was typed: spaces, hyphens and case are how a person copies, not the code."""
    return hash_token("".join(typed.split()).replace("-", "").upper())


def derive_key(secret: str, purpose: str) -> bytes:
    """One key per use of ``SECRET_KEY``, so nothing signed for one can be read as another."""
    return hmac.digest(secret.encode("utf-8"), f"aegisnet/{purpose}/v1".encode(), "sha256")


def fingerprint(text: str | None) -> bytes | None:
    """sha256 of a user agent or address, so the value itself is never stored (T-2.4)."""
    if text is None or not text.strip():
        return None
    return hashlib.sha256(text.strip().encode("utf-8")).digest()


# ---------------------------------------------------------------- errors


class AuthError(Exception):
    """Base class. Messages are generic on purpose: they never say *why* (no enumeration)."""


class InvalidCredentialsError(AuthError):
    pass


class NotAuthenticatedError(AuthError):
    pass


class ChallengeExpiredError(AuthError):
    """The password step has to be done again: the challenge is spent, too old, not ours, or
    from before the account changed how it signs in."""


class ReauthenticationError(AuthError):
    """A signed-in person did not prove themselves again before a change to the account. Not
    ``NotAuthenticatedError``: their session is fine, and a client must not end it."""


class AccountLockedError(AuthError):
    """Told only to somebody who is already signed in. Everybody else gets the generic answer."""

    def __init__(self, retry_after: int) -> None:
        self.retry_after = max(1, retry_after)
        super().__init__("too many wrong passwords or codes")


class MfaStateError(AuthError):
    """Two-step sign-in is not in the state the request needs: already on, off, or not set up."""


class ResetRefusedError(InvalidCredentialsError):
    """A reset code that is unknown, used, replaced or too old. One answer for all four."""


class PermissionDeniedError(AuthError):
    def __init__(self, permission: Permission) -> None:
        self.permission = permission
        super().__init__("forbidden")


class RefreshReuseError(AuthError):
    """A rotated refresh token was presented again: the chain is revoked (T-2.4)."""
