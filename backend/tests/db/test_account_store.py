"""Two-step sign-in and resets on real PostgreSQL. What matters here is what a fake cannot show:
that a code is spent by exactly one of the requests that present it at the same moment, and that
an operator's change and its audit entry are one transaction (ADR-040)."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from aegisnet.adapters.db.auth_store import (
    SqlRefreshTokenStore,
    SqlServiceTokenStore,
    SqlUserStore,
)
from aegisnet.adapters.db.session import make_session_factory
from aegisnet.domain import totp
from aegisnet.domain.auth import NotAuthenticatedError, hash_code
from aegisnet.domain.enums import UserRole
from aegisnet.domain.ports import UserRecord
from aegisnet.services.account_service import AccountService
from aegisnet.services.auth_service import AuthPolicy, AuthService, LoginOutcome, MfaChallenge
from tests.conftest import make_settings
from tests.fakes import TEST_HASHER, Clock, FakeDenylist

pytestmark = [pytest.mark.db, pytest.mark.integration]

T0 = datetime(2026, 9, 1, 12, tzinfo=UTC)
SALT = b"\x05" * 32
CODES = [hash_code(f"AAAA-BBBB-CCCC-DDD{letter}") for letter in "ABC"]
AT_ONCE = 8


@pytest.fixture
async def sessions(
    app_engine: AsyncEngine, migrator_engine: AsyncEngine
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    yield make_session_factory(app_engine)
    async with migrator_engine.begin() as connection:
        await connection.execute(text("TRUNCATE users, audit_log RESTART IDENTITY CASCADE"))


@pytest.fixture
def users(sessions: async_sessionmaker[AsyncSession]) -> SqlUserStore:
    return SqlUserStore(sessions)


@pytest.fixture
async def ana(users: SqlUserStore) -> UserRecord:
    return await users.create("ana@example.test", "Ana", "$argon2id$old", UserRole.analyst, T0)


async def _wins(attempt: Callable[[], Awaitable[bool]]) -> int:
    return sum(await asyncio.gather(*(attempt() for _ in range(AT_ONCE))))


async def _user(users: SqlUserStore, ana: UserRecord) -> UserRecord:
    found = await users.get(ana.id)
    assert found is not None
    return found


async def test_two_step_sign_in_is_set_up_turned_on_and_turned_off(
    users: SqlUserStore, ana: UserRecord
) -> None:
    assert ana.session_epoch == 0 and not ana.mfa_enabled
    assert await users.begin_mfa(ana.id, b"\x04" * 32, T0)
    assert await users.begin_mfa(ana.id, SALT, T0), "started again, before a code confirmed it"
    assert not await users.enable_mfa(ana.id, b"\x04" * 32, 10, CODES, T0), "the replaced one"
    assert await _wins(lambda: users.enable_mfa(ana.id, SALT, 10, CODES, T0)) == 1

    on = await _user(users, ana)
    assert (on.mfa_salt, on.mfa_enabled_at, on.session_epoch) == (SALT, T0, 1)
    assert await users.recovery_codes_left(ana.id) == 3
    assert not await users.begin_mfa(ana.id, b"\x06" * 32, T0)

    assert await users.disable_mfa(ana.id, T0) and not await users.disable_mfa(ana.id, T0)
    off = await _user(users, ana)
    assert (off.mfa_salt, off.mfa_enabled_at, off.session_epoch) == (None, None, 2)
    assert await users.recovery_codes_left(ana.id) == 0
    assert not await users.spend_recovery_code(ana.id, CODES[0], T0)
    assert not await users.spend_step(ana.id, 11)


async def test_a_code_presented_many_times_at_once_is_accepted_once(
    users: SqlUserStore, ana: UserRecord
) -> None:
    await users.begin_mfa(ana.id, SALT, T0)
    await users.enable_mfa(ana.id, SALT, 10, CODES, T0)
    assert not await users.spend_step(ana.id, 10), "the step that turned it on is spent"
    assert await _wins(lambda: users.spend_step(ana.id, 11)) == 1
    assert not await users.spend_step(ana.id, 10), "nor may the clock run backwards"
    assert await _wins(lambda: users.spend_recovery_code(ana.id, CODES[1], T0)) == 1
    assert await users.recovery_codes_left(ana.id) == 2

    bob = await users.create("bob@example.test", "Bob", "$argon2id$x", UserRole.admin, T0)
    assert not await users.spend_recovery_code(bob.id, CODES[0], T0), "not Bob's code"


async def test_a_reset_code_is_redeemed_once_and_sets_the_password_with_it(
    users: SqlUserStore, ana: UserRecord
) -> None:
    later, code = T0 + timedelta(hours=1), CODES[0]
    locked = replace(ana, failed_login_count=5, locked_until=later)
    assert await users.settle(ana.id, T0, lambda _: locked) == (ana, locked)
    assert await users.issue_reset("Ana@Example.test", code, T0, later) is not None
    assert await users.open_reset(code, T0) == ana.id
    assert await users.open_reset(code, later) is None, "too old"
    assert not await users.redeem_reset(code, "$argon2id$late", later)
    assert await _wins(lambda: users.redeem_reset(code, "$argon2id$new", T0)) == 1
    changed = await _user(users, ana)
    assert changed.password_hash == "$argon2id$new" and changed.session_epoch == 1
    assert changed.failed_login_count == 0 and changed.locked_until is None
    assert await users.open_reset(code, T0) is None


async def test_only_the_newest_reset_code_is_open_and_a_new_password_closes_it(
    users: SqlUserStore, ana: UserRecord
) -> None:
    later = T0 + timedelta(hours=1)
    await asyncio.gather(*(users.issue_reset(ana.email, code, T0, later) for code in CODES))
    assert sum([await users.open_reset(code, T0) is not None for code in CODES]) == 1
    await users.set_password(ana.id, "$argon2id$new", T0)
    assert [await users.open_reset(code, T0) for code in CODES] == [None, None, None]
    assert await users.issue_reset("nobody@example.test", b"\x01" * 32, T0, later) is None


async def test_issuing_a_code_while_another_is_used_does_not_deadlock(
    users: SqlUserStore, ana: UserRecord
) -> None:
    later = T0 + timedelta(hours=1)
    for turn in range(10):
        old, new = hash_code(f"old {turn}"), hash_code(f"new {turn}")
        await users.issue_reset(ana.email, old, T0, later)
        await asyncio.gather(
            users.redeem_reset(old, "$argon2id$new", T0),
            users.issue_reset(ana.email, new, T0, later),
        )
        # Whichever came first, the old code is finished and the new one is good.
        assert await users.open_reset(old, T0) is None
        assert await users.open_reset(new, T0) == ana.id


async def test_what_an_operator_does_is_audited_in_the_same_transaction(
    users: SqlUserStore, ana: UserRecord, sessions: async_sessionmaker[AsyncSession]
) -> None:
    async def trail() -> list[tuple[str, str]]:
        async with sessions() as session:
            query = text("SELECT action, target_id FROM audit_log ORDER BY id")
            return [(row.action, row.target_id) for row in await session.execute(query)]

    assert await users.reset_mfa(ana.email, T0) is None and await trail() == []
    await users.begin_mfa(ana.id, SALT, T0)
    await users.enable_mfa(ana.id, SALT, 10, CODES, T0)
    reset = await users.reset_mfa(ana.email, T0)
    assert reset is not None and not reset.mfa_enabled and reset.session_epoch == 2
    await users.issue_reset(ana.email, b"\x01" * 32, T0, T0 + timedelta(hours=1))
    expected = [("user.mfa_reset", str(ana.id)), ("user.password_reset_issued", str(ana.id))]
    assert await trail() == expected

    # The same digest again breaks the unique constraint, and takes the audit entry with it.
    with pytest.raises(IntegrityError):
        await users.issue_reset(ana.email, b"\x01" * 32, T0, T0 + timedelta(hours=1))
    assert await trail() == expected


async def test_closing_an_account_ends_what_it_had_open_and_says_so(
    users: SqlUserStore, ana: UserRecord, sessions: async_sessionmaker[AsyncSession]
) -> None:
    async def trail() -> list[dict[str, object]]:
        async with sessions() as session:
            query = text("SELECT detail FROM audit_log WHERE action = 'user.changed' ORDER BY id")
            return [row.detail for row in await session.execute(query)]

    later = T0 + timedelta(hours=1)
    assert await users.change("nobody@example.test", T0, active=False) is None
    await users.issue_reset(ana.email, CODES[0], T0, later)

    closed = await users.change(ana.email, T0, active=False)
    assert closed is not None and not closed.is_active and closed.role is ana.role
    assert closed.session_epoch == ana.session_epoch + 1
    assert await users.issue_reset(ana.email, CODES[1], T0, later) is None

    back = await users.change(ana.email, T0, role=UserRole.viewer, active=True)
    assert back is not None and back.is_active and back.role is UserRole.viewer
    assert back.session_epoch == closed.session_epoch, "nothing was open that could be ended"
    assert await users.open_reset(CODES[0], T0) is None, "the code did not come back with it"

    called = await users.change(ana.email, T0, name="Ana Papa")
    assert called is not None and called.display_name == "Ana Papa"
    assert called.role is UserRole.viewer and called.session_epoch == back.session_epoch

    role = ana.role.value
    assert await trail() == [
        {"via": "cli", "role": role, "is_active": False},
        {"via": "cli", "role": "viewer", "is_active": True},
        {"via": "cli", "role": "viewer", "is_active": True, "renamed": True},
    ]


async def test_the_schema_refuses_what_the_code_never_writes(
    users: SqlUserStore, ana: UserRecord, sessions: async_sessionmaker[AsyncSession]
) -> None:
    for assignment, constraint in (
        ("mfa_enabled_at = now()", "ck_users_mfa_enabled_has_salt"),
        ("mfa_salt = '\\x01'", "ck_users_mfa_salt_length"),
    ):
        async with sessions() as session:
            with pytest.raises(IntegrityError, match=constraint):
                await session.execute(text(f"UPDATE users SET {assignment}"))  # noqa: S608


async def test_both_services_run_end_to_end_on_the_sql_stores(
    users: SqlUserStore, sessions: async_sessionmaker[AsyncSession]
) -> None:
    clock = Clock()
    settings = make_settings()
    auth = AuthService(
        users,
        SqlRefreshTokenStore(sessions),
        SqlServiceTokenStore(sessions),
        FakeDenylist(),
        secret="db-test-signing-key-" + "0" * 16,
        policy=AuthPolicy.from_settings(settings),
        clock=clock,
        hasher=TEST_HASHER,
    )
    account = AccountService(users, auth, clock=clock)
    password, new_password = "correct horse battery", "a different long password"
    user = await auth.register_user("eve@example.test", "Eve", password, UserRole.analyst)

    def code() -> str:
        return totp.code_at(auth.totp_secret(user.id, salt), totp.step_at(clock.now))

    async def sign_in(with_password: str) -> LoginOutcome:
        clock.advance(timedelta(minutes=1))
        challenge = await auth.login(user.email, with_password, ip=None, user_agent=None)
        assert isinstance(challenge, MfaChallenge)
        step = auth.read_challenge(challenge.token)
        return await auth.complete_login(step, code(), ip=None, user_agent=None)

    await account.begin_mfa(user.id, password)
    salt = (await _user(users, user)).mfa_salt or b""
    await account.enable_mfa(user.id, code())
    session = await sign_in(password)
    session = await auth.refresh(session.refresh_token, ip=None, user_agent=None)
    issued = await account.issue_reset(user.email)
    assert issued is not None
    await account.redeem_reset(issued.code, new_password)
    with pytest.raises(NotAuthenticatedError):
        await auth.authenticate_access(session.access_token)
    session = await sign_in(new_password)
    assert (await auth.authenticate_access(session.access_token)).id == user.id
