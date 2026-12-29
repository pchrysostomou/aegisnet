"""Changing how somebody signs in: the second step, the password, and an operator's resets.

One rule covers all of it (ADR-040): **a change to how you sign in signs you out everywhere**,
the browser that made the change included. Whoever had a session before the change, invited or
not, has to pass the new way in. The store raises ``session_epoch`` in the same transaction as
the change, so there is no moment at which one has happened and the other has not.

A signed-in person proves themselves again first, through :meth:`AuthService.reauthenticate`.
Somebody who cannot sign in needs an operator, who can issue a code to choose a new password or
turn the second step off. The operator never learns or chooses the password, and nothing here
sends mail: the code is handed over by whatever means the two already trust.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final
from uuid import UUID

from aegisnet.domain import totp
from aegisnet.domain.auth import (
    MfaStateError,
    NotAuthenticatedError,
    PasswordPolicyError,
    ReauthenticationError,
    ResetRefusedError,
    check_password_policy,
    checked_name,
    generate_code,
    hash_code,
)
from aegisnet.domain.enums import UserRole
from aegisnet.domain.ports import UserRecord, UserStore
from aegisnet.services.auth_service import AuthService, utc_now

RECOVERY_CODES: Final = 10
RESET_TTL: Final = timedelta(hours=1)
MAX_RESET_TTL: Final = timedelta(days=1)


@dataclass(frozen=True, slots=True)
class MfaStatus:
    enabled_at: datetime | None
    recovery_codes_left: int


@dataclass(frozen=True, slots=True)
class MfaSetup:
    """What the phone needs, in both forms. Shown once: a second request makes a new secret."""

    secret: str
    uri: str


@dataclass(frozen=True, slots=True)
class IssuedReset:
    """``code`` is plaintext and exists only here; the store keeps its digest."""

    user: UserRecord
    code: str
    expires_at: datetime


class AccountService:
    def __init__(
        self, users: UserStore, auth: AuthService, *, clock: Callable[[], datetime] = utc_now
    ) -> None:
        self._users = users
        self._auth = auth
        self._clock = clock

    # ---------------------------------------------------------------- two-step sign-in
    async def mfa_status(self, user_id: UUID) -> MfaStatus:
        user = await self._user(user_id)
        left = await self._users.recovery_codes_left(user.id) if user.mfa_enabled else 0
        return MfaStatus(user.mfa_enabled_at, left)

    async def begin_mfa(self, user_id: UUID, password: str) -> MfaSetup:
        user = await self._auth.reauthenticate(user_id, password)
        salt = totp.new_salt()
        if not await self._users.begin_mfa(user.id, salt, self._clock()):
            raise MfaStateError("two-step sign-in is already on; turn it off to set it up again")
        secret = self._auth.totp_secret(user.id, salt)
        return MfaSetup(totp.as_text(secret), totp.provisioning_uri(secret, user.email))

    async def enable_mfa(self, user_id: UUID, code: str) -> tuple[str, ...]:
        """Turn it on once the phone has shown that it holds the secret. Returns the recovery
        codes, which are not stored in a form anybody can read back."""
        user, now = await self._user(user_id), self._clock()
        if user.mfa_enabled or user.mfa_salt is None:
            raise MfaStateError("there is no set-up waiting for a code")
        secret = self._auth.totp_secret(user.id, user.mfa_salt)
        step = totp.accepted_step(secret, "".join(code.split()), now)
        if step is None:
            raise ReauthenticationError("the code was not accepted")
        codes = [generate_code() for _ in range(RECOVERY_CODES)]
        digests = [digest for _, digest in codes]
        if not await self._users.enable_mfa(user.id, user.mfa_salt, step, digests, now):
            raise MfaStateError("the set-up was started again somewhere else")
        return tuple(text for text, _ in codes)

    async def disable_mfa(self, user_id: UUID, password: str, code: str) -> None:
        if not (await self._user(user_id)).mfa_enabled:
            raise MfaStateError("two-step sign-in is not on")
        user = await self._auth.reauthenticate(user_id, password, code)
        await self._users.disable_mfa(user.id, self._clock())

    async def reset_mfa(self, email: str) -> UserRecord | None:
        return await self._users.reset_mfa(email.strip().lower(), self._clock())

    # ---------------------------------------------------------------- the account itself
    async def change_user(
        self,
        email: str,
        *,
        role: UserRole | None = None,
        active: bool | None = None,
        name: str | None = None,
    ) -> UserRecord | None:
        """Give somebody another role or name, or close or reopen their account. All of it counts
        from the next request: an access token names a role, none is accepted for a closed account,
        and a name is looked up wherever it is shown."""
        name = None if name is None else checked_name(name)
        return await self._users.change(
            email.strip().lower(), self._clock(), role=role, active=active, name=name
        )

    # ---------------------------------------------------------------- passwords
    async def change_password(self, user_id: UUID, current: str, new: str) -> None:
        check_password_policy(new)
        if new == current:
            raise PasswordPolicyError("choose a password other than the current one")
        user = await self._auth.reauthenticate(user_id, current)
        await self._users.set_password(user.id, self._auth.hash_password(new), self._clock())

    async def issue_reset(self, email: str, ttl: timedelta = RESET_TTL) -> IssuedReset | None:
        """A code to choose a new password with. ``None`` when no active user has the address."""
        if not timedelta(0) < ttl <= MAX_RESET_TTL:
            raise ValueError("a reset code lasts at most a day")
        now = self._clock()
        code, digest = generate_code()
        user = await self._users.issue_reset(email.strip().lower(), digest, now, now + ttl)
        return None if user is None else IssuedReset(user, code, now + ttl)

    async def redeem_reset(self, code: str, password: str) -> UUID:
        """Choose a new password with a code. The second step, if it is on, stays on."""
        check_password_policy(password)
        digest, now = hash_code(code), self._clock()
        # Looked up first so that a made-up code does not buy an Argon2 hash, and then spent
        # and applied in one transaction so that it can only ever serve once.
        user_id = await self._users.open_reset(digest, now)
        if user_id is None or not await self._users.redeem_reset(
            digest, self._auth.hash_password(password), now
        ):
            raise ResetRefusedError("reset code refused")
        return user_id

    async def _user(self, user_id: UUID) -> UserRecord:
        user = await self._users.get(user_id)
        if user is None or not user.is_active:
            raise NotAuthenticatedError("no such user")
        return user
