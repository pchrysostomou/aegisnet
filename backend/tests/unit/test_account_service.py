"""Two-step sign-in, passwords and resets over in-memory stores (ADR-040)."""

from __future__ import annotations

import asyncio
import dataclasses
from datetime import timedelta
from uuid import UUID

import jwt
import pytest

from aegisnet.domain import totp
from aegisnet.domain.auth import (
    AccountLockedError,
    ChallengeExpiredError,
    InvalidCredentialsError,
    MfaStateError,
    NotAuthenticatedError,
    PasswordPolicyError,
    ReauthenticationError,
    RefreshReuseError,
    ResetRefusedError,
    SecondFactor,
)
from aegisnet.domain.enums import UserRole
from aegisnet.domain.ports import UserRecord
from aegisnet.services.account_service import MAX_RESET_TTL, RECOVERY_CODES, AccountService
from aegisnet.services.auth_service import (
    CHALLENGE_TTL,
    AuthPolicy,
    AuthService,
    LoginFailure,
    LoginOutcome,
    LoginRejectedError,
    MfaChallenge,
)
from tests.fakes import (
    TEST_HASHER,
    Clock,
    FakeDenylist,
    FakeRefreshTokenStore,
    FakeServiceTokenStore,
    FakeUserStore,
)

pytestmark = pytest.mark.unit

SECRET = "unit-test-signing-key-" + "0" * 16
PASSWORD = "correct horse battery"
NEW_PASSWORD = "a different long password"
EMAIL = "ana@example.test"
POLICY = AuthPolicy(
    issuer="aegisnet-test",
    access_ttl=timedelta(minutes=15),
    refresh_ttl=timedelta(days=14),
    max_failures=3,
    lockout=timedelta(minutes=15),
    lockout_ceiling=timedelta(minutes=60),
    failure_reset=timedelta(hours=24),
)


class Harness:
    def __init__(self) -> None:
        self.clock = Clock()
        self.users = FakeUserStore()
        self.refresh = FakeRefreshTokenStore()
        self.auth = AuthService(
            self.users,
            self.refresh,
            FakeServiceTokenStore(),
            FakeDenylist(),
            secret=SECRET,
            policy=POLICY,
            clock=self.clock,
            hasher=TEST_HASHER,
        )
        self.account = AccountService(self.users, self.auth, clock=self.clock)

    def user(self, user_id: UUID) -> UserRecord:
        return self.users.rows[user_id]

    def code(self, user_id: UUID, steps: int = 0) -> str:
        """What the phone shows now, or ``steps`` steps from now."""
        salt = self.user(user_id).mfa_salt
        assert salt is not None
        secret = self.auth.totp_secret(user_id, salt)
        return totp.code_at(secret, totp.step_at(self.clock.now) + steps)

    async def register(self) -> UUID:
        return (await self.auth.register_user(EMAIL, "Ana", PASSWORD, UserRole.analyst)).id

    async def with_mfa(self) -> tuple[UUID, tuple[str, ...]]:
        """A user with two-step sign-in on, a minute after it was turned on."""
        user_id = await self.register()
        await self.account.begin_mfa(user_id, PASSWORD)
        codes = await self.account.enable_mfa(user_id, self.code(user_id))
        self.clock.advance(timedelta(minutes=1))
        return user_id, codes

    async def password_step(self, password: str = PASSWORD) -> LoginOutcome | MfaChallenge:
        return await self.auth.login(EMAIL, password, ip="10.0.0.1", user_agent="pytest")

    async def challenge(self) -> str:
        outcome = await self.password_step()
        assert isinstance(outcome, MfaChallenge)
        return outcome.token

    async def finish(self, challenge: str, code: str) -> LoginOutcome:
        step = self.auth.read_challenge(challenge)
        return await self.auth.complete_login(step, code, ip="10.0.0.1", user_agent="pytest")

    async def sign_in(self) -> LoginOutcome:
        outcome = await self.password_step()
        if isinstance(outcome, MfaChallenge):
            return await self.finish(outcome.token, self.code(outcome.user.id))
        return outcome

    async def refused(self, challenge: str, code: str) -> LoginFailure:
        with pytest.raises(LoginRejectedError) as excinfo:
            await self.finish(challenge, code)
        return excinfo.value.failure

    async def is_over(self, session: LoginOutcome) -> bool:
        """Both halves of a session are refused, and neither refusal is reported as a theft."""
        with pytest.raises(NotAuthenticatedError):
            await self.auth.authenticate_access(session.access_token)
        with pytest.raises(InvalidCredentialsError, match="session ended"):
            await self.auth.refresh(session.refresh_token, ip=None, user_agent=None)
        return True


@pytest.fixture
def h() -> Harness:
    return Harness()


# ---------------------------------------------------------------- signing in with two steps


async def test_a_right_password_alone_opens_nothing(h: Harness) -> None:
    user_id, _ = await h.with_mfa()
    outcome = await h.password_step()
    assert isinstance(outcome, MfaChallenge)
    assert outcome.expires_in == CHALLENGE_TTL.total_seconds()
    assert h.refresh.rows == {} and h.user(user_id).last_login_at is None
    with pytest.raises(NotAuthenticatedError):
        await h.auth.authenticate_access(outcome.token)


async def test_the_code_on_the_phone_finishes_it_once(h: Harness) -> None:
    user_id, _ = await h.with_mfa()
    challenge, code = await h.challenge(), h.code(user_id)
    outcome = await h.finish(challenge, f" {code[:3]} {code[3:]} ")
    assert outcome.second_factor is SecondFactor.totp
    assert (await h.auth.authenticate_access(outcome.access_token)).id == user_id
    assert h.user(user_id).last_login_at == h.clock.now

    # Somebody who watched it being typed, and who has the password too.
    assert await h.refused(await h.challenge(), code) == LoginFailure("wrong_code", user_id)
    # The phone's next code is accepted early, and then the one before it no longer is.
    await h.finish(await h.challenge(), h.code(user_id, 1))
    assert (await h.refused(await h.challenge(), h.code(user_id))).reason == "wrong_code"


async def test_a_recovery_code_stands_in_for_the_phone_once(h: Harness) -> None:
    user_id, codes = await h.with_mfa()
    assert len(set(codes)) == RECOVERY_CODES
    typed = codes[0].lower().replace("-", " ")
    outcome = await h.finish(await h.challenge(), typed)
    assert outcome.second_factor is SecondFactor.recovery_code
    assert (await h.account.mfa_status(user_id)).recovery_codes_left == RECOVERY_CODES - 1
    assert (await h.refused(await h.challenge(), codes[0])).reason == "wrong_code"
    await h.finish(await h.challenge(), codes[1])


async def test_the_password_does_not_buy_new_guesses_at_the_code(h: Harness) -> None:
    """The count covers both steps. If the first one cleared it, whoever has the password could
    try two codes, type the password again, and go on like that until one was right."""
    user_id, _ = await h.with_mfa()
    wrong = h.code(user_id, 40)
    assert await h.refused(await h.challenge(), wrong) == LoginFailure("wrong_code", user_id)
    assert await h.refused(await h.challenge(), wrong) == LoginFailure("wrong_code", user_id)
    challenge = await h.challenge()
    assert (await h.refused(challenge, wrong)).locked is True
    assert await h.refused(challenge, h.code(user_id)) == LoginFailure("locked", user_id, True)
    with pytest.raises(LoginRejectedError):
        await h.password_step()

    h.clock.advance(timedelta(minutes=16))
    await h.sign_in()
    assert h.user(user_id).failed_login_count == 0, "both steps right is what clears it"


async def test_a_locked_account_uses_up_no_code(h: Harness) -> None:
    """There are ten recovery codes, and whoever locks an account must not cost its owner any."""
    user_id, codes = await h.with_mfa()
    challenge = await h.challenge()
    for _ in range(POLICY.max_failures):
        await h.refused(challenge, h.code(user_id, 40))
    assert (await h.refused(challenge, codes[0])).reason == "locked"
    with pytest.raises(AccountLockedError):
        await h.account.disable_mfa(user_id, PASSWORD, codes[0])
    assert (await h.account.mfa_status(user_id)).recovery_codes_left == RECOVERY_CODES


async def test_nobody_learns_the_password_or_the_code_by_sending_many_at_once(h: Harness) -> None:
    """The right one is the last to be judged, and by then the account is locked. That a password
    is right must not show before the second step either: it is half of what an attacker needs."""
    user_id, _ = await h.with_mfa()
    challenge = await h.challenge()
    right = {h.code(user_id, steps) for steps in (-1, 0, 1)}
    wrong = [code for code in (f"{number:06}" for number in range(22)) if code not in right][:19]
    codes = await asyncio.gather(*(h.refused(challenge, c) for c in (*wrong, h.code(user_id))))
    assert [one.reason for one in codes] == ["wrong_code"] * POLICY.max_failures + ["locked"] * 17
    assert h.refresh.rows == {} and h.user(user_id).last_login_at is None

    h = Harness()
    await h.with_mfa()
    guesses = [f"guess number {number:02}" for number in range(19)]
    passwords = await asyncio.gather(
        *(h.password_step(typed) for typed in (*guesses, PASSWORD)), return_exceptions=True
    )
    assert all(isinstance(answer, LoginRejectedError) for answer in passwords)


async def test_a_challenge_is_short_lived_and_serves_once(h: Harness) -> None:
    user_id, _ = await h.with_mfa()
    used = await h.challenge()
    await h.finish(used, h.code(user_id))
    h.clock.advance(timedelta(minutes=1))
    with pytest.raises(ChallengeExpiredError):
        await h.finish(used, h.code(user_id))

    old = await h.challenge()
    h.clock.advance(CHALLENGE_TTL)
    with pytest.raises(ChallengeExpiredError):
        await h.finish(old, h.code(user_id))


async def test_a_challenge_and_an_access_token_are_not_interchangeable(h: Harness) -> None:
    user_id, _ = await h.with_mfa()
    challenge = await h.challenge()
    claims = jwt.decode(challenge, options={"verify_signature": False})
    signed_with_the_wrong_key = jwt.encode(claims, SECRET, algorithm="HS256")
    unsigned = jwt.encode(claims, key=None, algorithm="none")
    session = await h.finish(challenge, h.code(user_id))
    for forged in (signed_with_the_wrong_key, unsigned, session.access_token, "", "a.b.c"):
        with pytest.raises(ChallengeExpiredError):
            h.auth.read_challenge(forged)


async def test_a_password_reset_between_the_steps_voids_the_first(h: Harness) -> None:
    user_id, _ = await h.with_mfa()
    challenge = await h.challenge()
    await h.users.set_password(user_id, TEST_HASHER.hash(NEW_PASSWORD), h.clock.now)
    with pytest.raises(ChallengeExpiredError):
        await h.finish(challenge, h.code(user_id))


# ---------------------------------------------------------------- turning it on and off


async def test_turning_it_on_needs_the_password_and_a_working_phone(h: Harness) -> None:
    user_id = await h.register()
    with pytest.raises(ReauthenticationError):
        await h.account.begin_mfa(user_id, "not the password")
    assert h.user(user_id).mfa_salt is None and h.user(user_id).failed_login_count == 1
    with pytest.raises(MfaStateError):
        await h.account.enable_mfa(user_id, "000000")

    first = await h.account.begin_mfa(user_id, PASSWORD)
    stale = h.code(user_id)
    second = await h.account.begin_mfa(user_id, PASSWORD)
    assert first.secret != second.secret and second.secret in second.uri
    with pytest.raises(ReauthenticationError):
        await h.account.enable_mfa(user_id, stale)
    assert isinstance(await h.password_step(), LoginOutcome), "not on until a code has worked"

    await h.account.enable_mfa(user_id, h.code(user_id))
    status = await h.account.mfa_status(user_id)
    assert status.enabled_at == h.clock.now and status.recovery_codes_left == RECOVERY_CODES
    for again in (h.account.begin_mfa(user_id, PASSWORD), h.account.enable_mfa(user_id, "000000")):
        with pytest.raises(MfaStateError):
            await again


async def test_a_stolen_session_gets_no_more_guesses_by_sending_them_together(h: Harness) -> None:
    user_id = await h.register()
    guesses = [f"guess number {number:02}" for number in range(19)]
    answers = await asyncio.gather(
        *(h.auth.reauthenticate(user_id, typed) for typed in (*guesses, PASSWORD)),
        return_exceptions=True,
    )
    told = [type(answer) for answer in answers]
    assert told == [ReauthenticationError] * POLICY.max_failures + [AccountLockedError] * 17


async def test_the_code_that_turned_it_on_does_not_also_sign_in(h: Harness) -> None:
    user_id = await h.register()
    await h.account.begin_mfa(user_id, PASSWORD)
    code = h.code(user_id)
    await h.account.enable_mfa(user_id, code)
    assert (await h.refused(await h.challenge(), code)).reason == "wrong_code"


async def test_turning_it_off_needs_the_password_and_a_code(h: Harness) -> None:
    user_id, codes = await h.with_mfa()
    with pytest.raises(ReauthenticationError):
        await h.account.disable_mfa(user_id, "not the password", h.code(user_id))
    with pytest.raises(ReauthenticationError):
        await h.account.disable_mfa(user_id, PASSWORD, h.code(user_id, 40))
    assert h.user(user_id).failed_login_count == 2 and h.user(user_id).mfa_enabled

    await h.account.disable_mfa(user_id, PASSWORD, codes[0])
    assert isinstance(await h.password_step(), LoginOutcome)
    assert (await h.account.mfa_status(user_id)).recovery_codes_left == 0
    with pytest.raises(MfaStateError):
        await h.account.disable_mfa(user_id, PASSWORD, codes[1])

    # Set up again, the old recovery codes stay dead.
    await h.account.begin_mfa(user_id, PASSWORD)
    await h.account.enable_mfa(user_id, h.code(user_id))
    assert (await h.refused(await h.challenge(), codes[1])).reason == "wrong_code"


async def test_an_operator_can_turn_it_off_for_a_lost_phone(h: Harness) -> None:
    await h.register()
    assert await h.account.reset_mfa(EMAIL) is None, "it was not on"
    assert await h.account.reset_mfa("nobody@example.test") is None
    h = Harness()
    await h.with_mfa()
    session = await h.sign_in()
    assert await h.account.reset_mfa(f" {EMAIL.upper()} ") is not None
    assert await h.is_over(session)
    assert isinstance(await h.password_step(), LoginOutcome)


# ---------------------------------------------------------------- the account itself


async def test_a_closed_account_is_out_at_once_and_reopening_it_brings_no_session_back(
    h: Harness,
) -> None:
    user_id = await h.register()
    session = await h.sign_in()
    code = await h.account.issue_reset(EMAIL)
    assert code is not None

    closed = await h.account.change_user(f" {EMAIL.upper()} ", active=False)
    assert closed is not None and not closed.is_active and closed.role is UserRole.analyst
    with pytest.raises(NotAuthenticatedError):
        await h.auth.authenticate_access(session.access_token)
    with pytest.raises(InvalidCredentialsError):
        await h.auth.refresh(session.refresh_token, ip=None, user_agent=None)
    with pytest.raises(LoginRejectedError):
        await h.password_step()
    assert await h.account.issue_reset(EMAIL) is None

    await h.account.change_user(EMAIL, active=True)
    assert await h.is_over(session)
    with pytest.raises(ResetRefusedError):
        await h.account.redeem_reset(code.code, NEW_PASSWORD)
    assert (await h.sign_in()).user.id == user_id


async def test_another_role_counts_from_the_next_request_and_keeps_the_session(
    h: Harness,
) -> None:
    await h.register()
    session = await h.sign_in()
    assert await h.account.change_user("nobody@example.test", role=UserRole.viewer) is None
    await h.account.change_user(EMAIL, role=UserRole.viewer)
    with pytest.raises(NotAuthenticatedError):
        await h.auth.authenticate_access(session.access_token)
    renewed = await h.auth.refresh(session.refresh_token, ip=None, user_agent=None)
    principal = await h.auth.authenticate_access(renewed.access_token)
    assert principal.role == renewed.user.role == UserRole.viewer


async def test_a_name_is_changed_without_signing_anybody_out(h: Harness) -> None:
    user_id = await h.register()
    session = await h.sign_in()
    called = await h.account.change_user(EMAIL, name="  Μαρία   Παπά ")
    assert called is not None and called.display_name == "Μαρία Παπά"
    assert (await h.auth.authenticate_access(session.access_token)).id == user_id


# ---------------------------------------------------------------- passwords


async def test_changing_the_password_needs_the_current_one(h: Harness) -> None:
    user_id = await h.register()
    with pytest.raises(ReauthenticationError):
        await h.account.change_password(user_id, "not the password", NEW_PASSWORD)
    for unusable in ("short", PASSWORD, " padded password 1"):
        with pytest.raises(PasswordPolicyError):
            await h.account.change_password(user_id, PASSWORD, unusable)
    assert h.user(user_id).failed_login_count == 1, "a password we refuse is not a wrong guess"

    await h.account.change_password(user_id, PASSWORD, NEW_PASSWORD)
    with pytest.raises(LoginRejectedError):
        await h.password_step(PASSWORD)
    assert isinstance(await h.password_step(NEW_PASSWORD), LoginOutcome)


async def test_a_stolen_session_cannot_guess_the_password_without_end(h: Harness) -> None:
    user_id = await h.register()
    for _ in range(POLICY.max_failures):
        with pytest.raises(ReauthenticationError):
            await h.account.change_password(user_id, "not the password", NEW_PASSWORD)
    with pytest.raises(AccountLockedError) as excinfo:
        await h.account.change_password(user_id, PASSWORD, NEW_PASSWORD)
    assert excinfo.value.retry_after == POLICY.lockout.total_seconds()


async def test_a_reset_code_chooses_a_new_password_once(h: Harness) -> None:
    user_id = await h.register()
    for _ in range(POLICY.max_failures):
        with pytest.raises(LoginRejectedError):
            await h.password_step("not the password")
    issued = await h.account.issue_reset(f" {EMAIL.upper()} ")
    assert issued is not None and issued.user.id == user_id
    assert issued.expires_at == h.clock.now + timedelta(hours=1)
    assert await h.account.redeem_reset(issued.code.lower(), NEW_PASSWORD) == user_id
    assert isinstance(await h.password_step(NEW_PASSWORD), LoginOutcome), "the lock went with it"
    with pytest.raises(ResetRefusedError):
        await h.account.redeem_reset(issued.code, PASSWORD)


async def test_a_reset_code_dies_by_age_by_a_newer_one_and_by_a_password_change(h: Harness) -> None:
    user_id = await h.register()
    codes = []
    for _ in range(2):
        issued = await h.account.issue_reset(EMAIL)
        assert issued is not None
        codes.append(issued.code)
    with pytest.raises(ResetRefusedError):
        await h.account.redeem_reset(codes[0], NEW_PASSWORD)
    h.clock.advance(timedelta(hours=1))
    with pytest.raises(ResetRefusedError):
        await h.account.redeem_reset(codes[1], NEW_PASSWORD)

    issued = await h.account.issue_reset(EMAIL)
    assert issued is not None
    await h.account.change_password(user_id, PASSWORD, NEW_PASSWORD)
    with pytest.raises(ResetRefusedError):
        await h.account.redeem_reset(issued.code, PASSWORD)


async def test_a_reset_is_only_for_an_active_user_and_only_for_a_while(h: Harness) -> None:
    user_id = await h.register()
    assert await h.account.issue_reset("nobody@example.test") is None
    for ttl in (timedelta(0), MAX_RESET_TTL + timedelta(seconds=1)):
        with pytest.raises(ValueError, match="at most a day"):
            await h.account.issue_reset(EMAIL, ttl)
    issued = await h.account.issue_reset(EMAIL)
    assert issued is not None
    with pytest.raises(PasswordPolicyError):
        await h.account.redeem_reset(issued.code, "short")
    h.users.deactivate(user_id)
    with pytest.raises(ResetRefusedError):
        await h.account.redeem_reset(issued.code, NEW_PASSWORD)
    assert await h.account.issue_reset(EMAIL) is None


async def test_a_reset_leaves_two_step_sign_in_on(h: Harness) -> None:
    """Otherwise a reset code would be a way round the phone."""
    user_id, _ = await h.with_mfa()
    issued = await h.account.issue_reset(EMAIL)
    assert issued is not None
    await h.account.redeem_reset(issued.code, NEW_PASSWORD)
    outcome = await h.password_step(NEW_PASSWORD)
    assert isinstance(outcome, MfaChallenge)
    await h.finish(outcome.token, h.code(user_id))


# ---------------------------------------------------------------- every session ends


async def test_every_change_to_how_somebody_signs_in_ends_every_session(h: Harness) -> None:
    user_id = await h.register()
    sessions = [await h.sign_in(), await h.sign_in()]
    await h.account.begin_mfa(user_id, PASSWORD)
    await h.auth.authenticate_access(sessions[0].access_token)  # nothing has changed yet

    await h.account.enable_mfa(user_id, h.code(user_id))
    assert [await h.is_over(session) for session in sessions] == [True, True]
    h.clock.advance(timedelta(minutes=1))

    session = await h.sign_in()
    await h.account.change_password(user_id, PASSWORD, NEW_PASSWORD)
    assert await h.is_over(session)
    issued = await h.account.issue_reset(EMAIL)
    assert issued is not None
    h.clock.advance(timedelta(minutes=1))
    outcome = await h.password_step(NEW_PASSWORD)
    assert isinstance(outcome, MfaChallenge)
    session = await h.finish(outcome.token, h.code(user_id))
    await h.account.redeem_reset(issued.code, PASSWORD)
    assert await h.is_over(session)

    h.clock.advance(timedelta(minutes=1))
    session = await h.sign_in()
    h.clock.advance(timedelta(minutes=1))
    await h.account.disable_mfa(user_id, PASSWORD, h.code(user_id))
    assert await h.is_over(session)


async def test_a_sign_in_that_overlaps_the_change_is_over_too(h: Harness) -> None:
    """The slow request read the user, the password changed, and then it created its session."""
    user_id = await h.register()
    before = h.user(user_id)
    await h.account.change_password(user_id, PASSWORD, NEW_PASSWORD)
    overlapping = await h.auth._issue(before, h.clock.now, None, None)
    assert await h.is_over(overlapping)


async def test_a_replayed_token_from_a_live_session_is_still_a_theft(h: Harness) -> None:
    await h.register()
    session = await h.sign_in()
    await h.auth.refresh(session.refresh_token, ip=None, user_agent=None)
    with pytest.raises(RefreshReuseError):
        await h.auth.refresh(session.refresh_token, ip=None, user_agent=None)


async def test_somebody_deactivated_can_change_nothing(h: Harness) -> None:
    user_id = await h.register()
    h.users.rows[user_id] = dataclasses.replace(h.user(user_id), is_active=False)
    for attempt in (
        h.account.mfa_status(user_id),
        h.account.begin_mfa(user_id, PASSWORD),
        h.account.enable_mfa(user_id, "000000"),
        h.account.disable_mfa(user_id, PASSWORD, "000000"),
        h.account.change_password(user_id, PASSWORD, NEW_PASSWORD),
    ):
        with pytest.raises(NotAuthenticatedError):
            await attempt
