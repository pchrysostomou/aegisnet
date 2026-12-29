"""Authentication use-cases (FR-10.1, T-2.1, T-2.4).

- Passwords: Argon2id via ``argon2-cffi`` with the library's current defaults; verification
  always runs a hash comparison, even for an unknown e-mail, so timing does not reveal
  whether an account exists.
- Login failures are generic. Wrong password, unknown user, inactive account and a locked
  account all raise :class:`InvalidCredentialsError`; the *audit* entry records which, the
  response never does. After ``login_max_failures`` failures the account locks for
  ``login_lockout_minutes``; each further failure doubles the lock up to
  ``login_lockout_max_minutes``, and an escalation nobody has touched for
  ``login_failure_reset_hours`` is forgotten (ADR-036). The lock is rechecked on every
  attempt.
- With two-step sign-in on, a right password earns an :class:`MfaChallenge` and not a session.
  Wrong codes count towards the same lock as wrong passwords, and the count is only cleared
  once *both* steps have succeeded: clearing it after the first would hand whoever knows the
  password a fresh set of guesses at the code every time they typed it (ADR-040).
- Access tokens are short-lived HS256 JWTs signed with ``SECRET_KEY``, carrying ``sub``,
  ``role``, ``iss``, ``iat``, ``exp`` and a ``jti``: the id of the refresh token issued with it.
  Every request looks that session up, so an access token dies with it, at a logout or at a
  replay, whether or not Redis is there to ask (ADR-042).
- Every session carries the user's ``session_epoch``. Changing how somebody signs in raises it,
  and that ends all their sessions at once, wherever they are.
- Refresh tokens are opaque, stored only as sha256, rotated on every use. Presenting a
  rotated token again is treated as theft: the whole chain is revoked
  (:class:`RefreshReuseError`).
- Service tokens (``X-Ingest-Token``) are opaque, stored as sha256, expiring, revocable;
  the plaintext is returned exactly once at creation.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Final, NoReturn

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, VerifyMismatchError

from aegisnet.config import Settings
from aegisnet.domain import totp
from aegisnet.domain.auth import (
    AccountLockedError,
    ChallengeExpiredError,
    InvalidCredentialsError,
    NotAuthenticatedError,
    Principal,
    ReauthenticationError,
    RefreshReuseError,
    SecondFactor,
    check_password_policy,
    checked_address,
    checked_name,
    derive_key,
    fingerprint,
    generate_token,
    hash_code,
    hash_token,
    principal_for_service_token,
    principal_for_user,
)
from aegisnet.domain.enums import ServiceTokenRole, UserRole
from aegisnet.domain.ports import (
    RefreshTokenRecord,
    RefreshTokenStore,
    ServiceTokenRecord,
    ServiceTokenStore,
    TokenDenylist,
    UserRecord,
    UserStore,
)
from aegisnet.logging import get_logger

logger = get_logger(__name__)

# Hashing an unknown user's attempt against this keeps the timing of "no such user"
# indistinguishable from "wrong password".
_DUMMY_PASSWORD = "aegisnet-timing-equaliser-not-a-real-password"  # noqa: S105 - not a credential


MIN_SECRET_BYTES = 32
CLOCK_SKEW_SECONDS: Final = 30
"""HS256 needs a key at least as long as its output; PyJWT refuses shorter ones."""

_INVALID_ACCESS_MESSAGE = "invalid access token"
"""One message for a bearer that is forged, malformed or no longer matches its user."""


CHALLENGE_TTL: Final = timedelta(minutes=5)
"""How long the password step stays good for: enough to find the phone, or the recovery codes."""


def utc_now() -> datetime:
    return datetime.now(tz=UTC)


MAX_LOCKOUT_STEP: Final = 16
"""A bound on the shift, not on the policy. `2 ** step` on a counter an attacker increments is a
big-integer computation long before it is a long lock, and any ceiling under 65 536 times the base
is reached far below this."""


@dataclass(frozen=True, slots=True)
class AuthPolicy:
    issuer: str
    access_ttl: timedelta
    refresh_ttl: timedelta
    max_failures: int
    lockout: timedelta
    lockout_ceiling: timedelta
    failure_reset: timedelta

    @classmethod
    def from_settings(cls, settings: Settings) -> AuthPolicy:
        return cls(
            issuer=settings.jwt_issuer,
            access_ttl=timedelta(seconds=settings.access_ttl_seconds),
            refresh_ttl=timedelta(days=settings.refresh_ttl_days),
            max_failures=settings.login_max_failures,
            lockout=timedelta(minutes=settings.login_lockout_minutes),
            lockout_ceiling=timedelta(minutes=settings.login_lockout_max_minutes),
            failure_reset=timedelta(hours=settings.login_failure_reset_hours),
        )


@dataclass(frozen=True, slots=True)
class LoginOutcome:
    """What a successful login or refresh yields. ``refresh_token`` is plaintext, shown once."""

    user: UserRecord
    access_token: str
    access_expires_in: int
    refresh_token: str
    refresh_expires_at: datetime
    session_id: uuid.UUID
    second_factor: SecondFactor | None = None


@dataclass(frozen=True, slots=True)
class MfaChallenge:
    """The password was right and is not enough. ``token`` says so for a few minutes; it opens
    nothing on its own and is signed with a key that no access token is checked against."""

    user: UserRecord
    token: str
    expires_in: int


@dataclass(frozen=True, slots=True)
class PasswordStep:
    """What a challenge says once its signature has been checked."""

    user_id: uuid.UUID
    epoch: int
    token_id: str


@dataclass(frozen=True, slots=True)
class LoginFailure:
    """Which generic failure happened. For the audit trail only; never for the response."""

    reason: str
    user_id: uuid.UUID | None = None
    locked: bool = False


class LoginRejectedError(InvalidCredentialsError):
    """The generic 401, carrying the audit-only reason for the caller that logs it."""

    def __init__(self, failure: LoginFailure) -> None:
        self.failure = failure
        super().__init__("invalid credentials")


def _check_lifetime(ttl: timedelta) -> None:
    if ttl <= timedelta(0) or ttl > timedelta(days=365):
        raise ValueError("service token lifetime must be between 1 second and 365 days")


class AuthService:
    def __init__(
        self,
        users: UserStore,
        refresh_tokens: RefreshTokenStore,
        service_tokens: ServiceTokenStore,
        denylist: TokenDenylist,
        *,
        secret: str,
        policy: AuthPolicy,
        clock: Callable[[], datetime] = utc_now,
        hasher: PasswordHasher | None = None,
    ) -> None:
        if len(secret.encode("utf-8")) < MIN_SECRET_BYTES:
            raise ValueError(f"SECRET_KEY must be at least {MIN_SECRET_BYTES} bytes")
        self._users = users
        self._refresh = refresh_tokens
        self._service = service_tokens
        self._denylist = denylist
        self._secret = secret
        self._challenge_key = derive_key(secret, "mfa-challenge")
        self._totp_key = derive_key(secret, "totp")
        self._policy = policy
        self._clock = clock
        self._hasher = hasher or PasswordHasher()
        # Checked for an address nobody has, so that this takes as long as a wrong password does.
        # Made here, because making it takes as long again.
        self._nobody = self._hasher.hash(_DUMMY_PASSWORD)

    # ---------------------------------------------------------------- users
    async def unlock_user(self, email: str) -> UserRecord | None:
        return await self._users.unlock(email.strip().lower(), self._clock())

    async def register_user(
        self, email: str, display_name: str, password: str, role: UserRole
    ) -> UserRecord:
        return await self._users.create(
            checked_address(email),
            checked_name(display_name),
            self.hash_password(password),
            role,
            self._clock(),
        )

    def hash_password(self, password: str) -> str:
        check_password_policy(password)
        return self._hasher.hash(password)

    async def login(
        self, email: str, password: str, *, ip: str | None, user_agent: str | None
    ) -> LoginOutcome | MfaChallenge:
        now = self._clock()
        user = await self._users.get_by_email(email.strip().lower())
        # One hash for every answer, so that the time it takes does not say which one it is.
        right = self._verify(self._nobody if user is None else user.password_hash, password)
        if user is None:
            raise LoginRejectedError(LoginFailure("unknown_user"))
        if not user.is_active:
            raise LoginRejectedError(LoginFailure("inactive", user.id))
        wrong = None if right else "wrong_password"
        await self._admit(user, now, wrong, signs_in=not user.mfa_enabled)
        if user.mfa_enabled:
            return self._challenge(user, now)
        return await self._issue(user, now, ip, user_agent)

    async def _admit(
        self, user: UserRecord, now: datetime, wrong: str | None, *, signs_in: bool
    ) -> None:
        """Let a step of the sign-in pass, or refuse it. ``wrong`` says what was wrong with the
        answer, for the audit trail; ``signs_in`` that this is the last step."""
        before, after = await self._settle(user, now, right=wrong is None, signs_in=signs_in)
        if before.is_locked(now):
            raise LoginRejectedError(LoginFailure("locked", user.id, locked=True))
        if wrong is not None:
            raise LoginRejectedError(LoginFailure(wrong, user.id, locked=after.is_locked(now)))

    async def _settle(
        self, user: UserRecord, now: datetime, *, right: bool, signs_in: bool
    ) -> tuple[UserRecord, UserRecord]:
        """Every password and every code ends here, the right ones too, and the lock is looked at
        now and not when the account was read. Of guesses that arrive together, those after the
        one that locks the account are refused, and nobody learns that one of them was right."""
        return await self._users.settle(
            user.id, now, lambda current: self._judge(current, now, right=right, signs_in=signs_in)
        )

    def _judge(self, user: UserRecord, now: datetime, *, right: bool, signs_in: bool) -> UserRecord:
        """What one attempt makes of an account. A locked one stays as it is, whatever was typed."""
        if user.is_locked(now) or (right and not signs_in):
            return user
        if right:
            return replace(user, failed_login_count=0, locked_until=None, last_login_at=now)
        prior = self._prior_failures(user, now)
        failures = prior + 1
        # A forgiven lock goes: it anchored the count, and leaving it would forgive the count again
        # on the next failure, so that the account could never escalate.
        locked_until = user.locked_until if prior else None
        if failures >= self._policy.max_failures:
            locked_until = now + self._lockout_for(failures)
        return replace(user, failed_login_count=failures, locked_until=locked_until)

    # ---------------------------------------------------------------- the second step
    def totp_secret(self, user_id: uuid.UUID, salt: bytes) -> bytes:
        return totp.derive_secret(self._totp_key, user_id, salt)

    def _challenge(self, user: UserRecord, now: datetime) -> MfaChallenge:
        claims = {
            "iss": self._policy.issuer,
            "sub": str(user.id),
            "epoch": user.session_epoch,
            "exp": int((now + CHALLENGE_TTL).timestamp()),
            "jti": uuid.uuid4().hex,
        }
        token = jwt.encode(claims, self._challenge_key, algorithm="HS256")
        return MfaChallenge(user, token, int(CHALLENGE_TTL.total_seconds()))

    def read_challenge(self, token: str) -> PasswordStep:
        """Who got the password right, and when that stops counting. Checks the signature and
        the clock only, so a route can ask before it spends anything on the account's behalf."""
        try:
            claims = jwt.decode(
                token,
                self._challenge_key,
                algorithms=["HS256"],
                issuer=self._policy.issuer,
                options={"require": ["exp", "sub", "epoch", "jti"], "verify_exp": False},
            )
            step = PasswordStep(
                uuid.UUID(str(claims["sub"])), int(claims["epoch"]), str(claims["jti"])
            )
            expires = int(claims["exp"])
        except (jwt.PyJWTError, TypeError, ValueError) as error:
            raise ChallengeExpiredError("not a challenge of ours") from error
        if expires <= int(self._clock().timestamp()):
            raise ChallengeExpiredError("the password step is too long ago")
        return step

    async def complete_login(
        self, password_step: PasswordStep, code: str, *, ip: str | None, user_agent: str | None
    ) -> LoginOutcome:
        now = self._clock()
        user = await self._users.get(password_step.user_id)
        if (
            user is None
            or not user.is_active
            or not user.mfa_enabled
            or user.session_epoch != password_step.epoch
            or await self._denylist.contains(password_step.token_id)
        ):
            raise ChallengeExpiredError("the password step no longer counts")
        if user.is_locked(now):
            # Before the code is looked at, because looking at a right one uses it up.
            raise LoginRejectedError(LoginFailure("locked", user.id, locked=True))
        factor = await self.spend_code(user, code)
        await self._admit(user, now, None if factor else "wrong_code", signs_in=True)
        await self._denylist.add(password_step.token_id, int(CHALLENGE_TTL.total_seconds()))
        return await self._issue(user, now, ip, user_agent, factor)

    async def spend_code(self, user: UserRecord, code: str) -> SecondFactor | None:
        """Accept a code from the phone or a recovery code, whichever this is, and use it up.
        The store accepts and spends in one statement, so no code works twice, not even in two
        requests that arrive together."""
        now, typed = self._clock(), "".join(code.split())
        if user.mfa_salt is not None and totp.looks_like_code(typed):
            step = totp.accepted_step(self.totp_secret(user.id, user.mfa_salt), typed, now)
            if step is not None and await self._users.spend_step(user.id, step):
                return SecondFactor.totp
            return None
        if await self._users.spend_recovery_code(user.id, hash_code(typed), now):
            return SecondFactor.recovery_code
        return None

    async def reauthenticate(
        self, user_id: uuid.UUID, password: str, code: str | None = None
    ) -> UserRecord:
        """Somebody signed in proves themselves again before changing how they sign in. A wrong
        answer counts towards the same lock as at login, so a stolen session is no way round
        it. Unlike at login they are told when the account is locked: they are already inside.
        """
        now = self._clock()
        user = await self._users.get(user_id)
        if user is None or not user.is_active:
            raise NotAuthenticatedError(_INVALID_ACCESS_MESSAGE)
        self._say_locked(user, now)
        proven = self._verify(user.password_hash, password) and (
            code is None or await self.spend_code(user, code) is not None
        )
        before, _ = await self._settle(user, now, right=proven, signs_in=False)
        self._say_locked(before, now)
        if not proven:
            raise ReauthenticationError("the password or the code was not accepted")
        return user

    @staticmethod
    def _say_locked(user: UserRecord, now: datetime) -> None:
        if user.locked_until is not None and user.is_locked(now):
            raise AccountLockedError(int((user.locked_until - now).total_seconds()))

    def _lockout_for(self, failures: int) -> timedelta:
        """How long the account is locked after `failures` consecutive wrong passwords.

        The first lock is the configured one and each further failure doubles it, to a ceiling:
        15, 30, 60, 60 … minutes with the shipped settings. A flat lock is a fixed price an
        attacker pays per batch of guesses; a doubling one makes the price of the next batch
        grow without ever becoming a permanent denial of service against the account's owner
        (T-2.1).
        """
        step = min(failures - self._policy.max_failures, MAX_LOCKOUT_STEP)
        doubled: timedelta = self._policy.lockout * 2**step
        return min(doubled, self._policy.lockout_ceiling)

    def _prior_failures(self, user: UserRecord, now: datetime) -> int:
        """The count the next failure builds on, forgetting an escalation nobody has touched.

        Without this the curve is permanent: an account that is locked once and then never
        logs in successfully carries its count forever, so a genuine owner returning a month
        later meets the ceiling on their first typo. `locked_until` is the anchor because it
        *is* the time of the most recent escalation — every failure past the threshold writes a
        new one. Deliberately not `updated_at`, which a role change or a password change also
        touches: a security decision must not be silently reset by an unrelated write.

        There is no decay below the first lock. Four failures a year apart still lock on the
        fifth, which is what `SECURITY.md` publishes and what the M1 test asserts; this exists
        to stop the *escalation* being permanent, not to forgive the lock.
        """
        if user.locked_until is None:
            return user.failed_login_count
        forgiven = now - user.locked_until >= self._policy.failure_reset
        return 0 if forgiven else user.failed_login_count

    def _verify(self, password_hash: str, password: str) -> bool:
        try:
            return bool(self._hasher.verify(password_hash, password))
        except (VerifyMismatchError, VerificationError):
            return False

    # ---------------------------------------------------------------- tokens
    async def _issue(
        self,
        user: UserRecord,
        now: datetime,
        ip: str | None,
        user_agent: str | None,
        second_factor: SecondFactor | None = None,
    ) -> LoginOutcome:
        plaintext, digest = generate_token()
        expires_at = now + self._policy.refresh_ttl
        session = await self._refresh.create(
            user.id,
            digest,
            now,
            expires_at,
            fingerprint(user_agent),
            fingerprint(ip),
            user.session_epoch,
        )
        access, ttl = self._mint_access(user, session.id, now)
        return LoginOutcome(user, access, ttl, plaintext, expires_at, session.id, second_factor)

    def _mint_access(
        self, user: UserRecord, session_id: uuid.UUID, now: datetime
    ) -> tuple[str, int]:
        expires = now + self._policy.access_ttl
        claims = {
            "iss": self._policy.issuer,
            "sub": str(user.id),
            "role": user.role.value,
            "email": user.email,
            "epoch": user.session_epoch,
            "iat": int(now.timestamp()),
            "exp": int(expires.timestamp()),
            "jti": session_id.hex,
        }
        return jwt.encode(claims, self._secret, algorithm="HS256"), int(
            self._policy.access_ttl.total_seconds()
        )

    async def refresh(
        self, refresh_token: str, *, ip: str | None, user_agent: str | None
    ) -> LoginOutcome:
        now = self._clock()
        record = await self._refresh.get_by_hash(hash_token(refresh_token))
        if record is None:
            raise InvalidCredentialsError("invalid refresh token")
        user = await self._users.get(record.user_id)
        if user is None or not user.is_active:
            raise InvalidCredentialsError("invalid refresh token")
        if record.session_epoch != user.session_epoch:
            # Ended on purpose, when its owner changed how they sign in. Not theft: every other
            # browser they use will present one of these, and none of them deserves an alarm.
            raise InvalidCredentialsError("session ended")
        if record.revoked_at is not None or record.rotated_to is not None:
            await self._end_replayed(record, now)
        if record.expires_at <= now:
            raise InvalidCredentialsError("refresh token expired")
        outcome = await self._issue(user, now, ip, user_agent)
        if not await self._refresh.rotate(record.id, outcome.session_id, now):
            # Two uses of one token at the same moment, and the other one got it.
            await self._refresh.revoke_chain(outcome.session_id, now)
            await self._end_replayed(record, now)
        return outcome

    async def _end_replayed(self, record: RefreshTokenRecord, now: datetime) -> NoReturn:
        """A refresh token was used a second time. One of its two users is a thief and nobody can
        say which, so the session ends for both."""
        revoked = await self._refresh.revoke_chain(record.id, now)
        logger.warning(
            "refresh_token_reuse", extra={"user_id": str(record.user_id), "revoked": revoked}
        )
        raise RefreshReuseError("refresh token reuse detected")

    async def logout(self, refresh_token: str | None, principal: Principal | None) -> int:
        """End the session: the one the refresh token belongs to, and the one the access token
        names, which is the same one unless a client sends only half of what it was given."""
        now = self._clock()
        revoked = 0
        if refresh_token:
            record = await self._refresh.get_by_hash(hash_token(refresh_token))
            if record is not None:
                revoked += await self._refresh.revoke_chain(record.id, now)
        if principal is not None and principal.session_id is not None:
            revoked += await self._refresh.revoke_chain(principal.session_id, now)
        return revoked

    async def authenticate_access(self, token: str) -> Principal:
        """Verify an access token: signature, issuer, required claims, lifetime, user, session.

        ``exp`` and ``iat`` are checked against the injected clock (not the wall clock
        PyJWT would use) so the lifetime rules are testable and a skewed host cannot
        extend a token; ``CLOCK_SKEW`` is the only tolerance.
        """
        now = self._clock()
        try:
            claims = jwt.decode(
                token,
                self._secret,
                algorithms=["HS256"],
                issuer=self._policy.issuer,
                options={
                    "require": ["exp", "iat", "sub", "jti", "role", "epoch"],
                    "verify_exp": False,
                    "verify_iat": False,
                },
            )
        except jwt.PyJWTError as error:
            raise NotAuthenticatedError(_INVALID_ACCESS_MESSAGE) from error
        try:
            user_id = uuid.UUID(str(claims["sub"]))
            role = UserRole(str(claims["role"]))
            session_id = uuid.UUID(str(claims["jti"]))
            epoch = int(claims["epoch"])
            issued = int(claims["iat"])
            expires = int(claims["exp"])
        except (TypeError, ValueError) as error:
            raise NotAuthenticatedError(_INVALID_ACCESS_MESSAGE) from error
        moment = int(now.timestamp())
        if expires <= moment - CLOCK_SKEW_SECONDS:
            raise NotAuthenticatedError("access token expired")
        if issued > moment + CLOCK_SKEW_SECONDS:
            raise NotAuthenticatedError("access token not yet valid")
        if expires - issued > int(self._policy.access_ttl.total_seconds()) + CLOCK_SKEW_SECONDS:
            raise NotAuthenticatedError("access token lifetime exceeds policy")
        user = await self._users.get(user_id)
        if user is None or not user.is_active or user.role is not role:
            raise NotAuthenticatedError(_INVALID_ACCESS_MESSAGE)
        if user.session_epoch != epoch or not await self._refresh.is_open(session_id):
            raise NotAuthenticatedError("session ended")
        return principal_for_user(user.id, user.role, user.email, session_id)

    async def authenticate_service_token(self, token: str) -> Principal:
        now = self._clock()
        record = await self._service.get_by_hash(hash_token(token))
        if record is None or record.revoked_at is not None or record.expires_at <= now:
            raise NotAuthenticatedError("invalid service token")
        await self._service.touch(record.id, now)
        return principal_for_service_token(record.id, record.role)

    async def create_service_token(
        self, name: str, *, created_by: uuid.UUID | None, ttl: timedelta
    ) -> tuple[str, ServiceTokenRecord]:
        if not 1 <= len(name.strip()) <= 64:
            raise ValueError("service token name must be 1 to 64 characters")
        _check_lifetime(ttl)
        now = self._clock()
        plaintext, digest = generate_token()
        record = await self._service.create(
            name.strip(), digest, ServiceTokenRole.ingest_service, created_by, now + ttl, now
        )
        return plaintext, record

    async def renew_service_token(
        self, name: str, *, ttl: timedelta
    ) -> tuple[str, ServiceTokenRecord] | None:
        """A new secret for the same sensor. The old one is worth nothing from this moment."""
        _check_lifetime(ttl)
        plaintext, digest = generate_token()
        record = await self._service.renew(name.strip(), digest, self._clock() + ttl)
        return None if record is None else (plaintext, record)

    async def revoke_service_token(self, token_id: uuid.UUID) -> ServiceTokenRecord | None:
        return await self._service.revoke(token_id, self._clock())

    async def list_service_tokens(self) -> tuple[ServiceTokenRecord, ...]:
        return await self._service.list()

    async def list_users(self) -> tuple[UserRecord, ...]:
        return await self._users.list()

    async def current_user(self, principal: Principal) -> UserRecord:
        user = await self._users.get(principal.id)
        if user is None or not user.is_active:
            raise NotAuthenticatedError(_INVALID_ACCESS_MESSAGE)
        return user
