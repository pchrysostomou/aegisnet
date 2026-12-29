"""The SQL user, refresh-token and service-token stores against PostgreSQL 16, and the
auth service running end to end on them."""

from __future__ import annotations

import asyncio
from collections import Counter
from collections.abc import AsyncIterator, Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from aegisnet.adapters.db.auth_store import (
    EmailTakenError,
    ServiceTokenNameTakenError,
    SqlRefreshTokenStore,
    SqlServiceTokenStore,
    SqlUserStore,
)
from aegisnet.adapters.db.session import make_session_factory
from aegisnet.domain.auth import (
    NotAuthenticatedError,
    RefreshReuseError,
    generate_token,
    hash_token,
)
from aegisnet.domain.enums import ServiceTokenRole, UserRole
from aegisnet.domain.ports import UserRecord
from aegisnet.services.auth_service import (
    AuthPolicy,
    AuthService,
    LoginOutcome,
    LoginRejectedError,
)
from tests.fakes import TEST_HASHER, Clock, FakeDenylist

pytestmark = [pytest.mark.db, pytest.mark.integration]

T0 = datetime(2026, 9, 5, 12, 0, tzinfo=UTC)
Stores = tuple[SqlUserStore, SqlRefreshTokenStore, SqlServiceTokenStore]


@pytest.fixture(autouse=True)
async def clean_tables(migrator_engine: AsyncEngine) -> AsyncIterator[None]:
    """The app role holds no DELETE, so the owner clears the auth tables between tests."""
    async with migrator_engine.begin() as connection:
        for table in ("refresh_tokens", "audit_log", "service_tokens", "users"):
            await connection.execute(text(f"DELETE FROM {table}"))  # noqa: S608 - fixed names
    yield


@pytest.fixture
def stores(app_engine: AsyncEngine) -> Stores:
    sessions = make_session_factory(app_engine)
    return SqlUserStore(sessions), SqlRefreshTokenStore(sessions), SqlServiceTokenStore(sessions)


def _one_more(locked_until: datetime | None = None) -> Callable[[UserRecord], UserRecord]:
    """What a wrong password makes of an account."""

    def judge(user: UserRecord) -> UserRecord:
        count = user.failed_login_count + 1
        return replace(user, failed_login_count=count, locked_until=locked_until)

    return judge


async def test_users_are_unique_by_email_and_track_failures_and_locks(stores: Stores) -> None:
    users, _, _ = stores
    user = await users.create("ana@example.test", "Ana", "$argon2id$x", UserRole.analyst, T0)
    assert user.role is UserRole.analyst and user.is_active and user.failed_login_count == 0
    assert await users.get(user.id) == user
    assert await users.get_by_email("ana@example.test") == user
    assert await users.get_by_email("nobody@example.test") is None
    assert await users.get(uuid4()) is None
    with pytest.raises(EmailTakenError):
        await users.create("ana@example.test", "Dup", "$argon2id$y", UserRole.viewer, T0)
    before, once = await users.settle(user.id, T0, _one_more())
    assert before == user and once.failed_login_count == 1 and once.locked_until is None
    before, locked = await users.settle(user.id, T0, _one_more(T0 + timedelta(minutes=15)))
    assert before == once and locked == await users.get(user.id)
    assert locked.failed_login_count == 2
    assert locked.is_locked(T0) and not locked.is_locked(T0 + timedelta(minutes=15))
    later = T0 + timedelta(hours=1)
    cleared = replace(locked, failed_login_count=0, locked_until=None, last_login_at=later)
    assert await users.settle(user.id, later, lambda _: cleared) == (locked, cleared)
    assert await users.get(user.id) == cleared
    assert await users.settle(user.id, later, lambda same: same) == (cleared, cleared)
    await users.create("bob@example.test", "Bob", "$argon2id$z", UserRole.viewer, T0 + timedelta(1))
    assert [u.email for u in await users.list()] == ["ana@example.test", "bob@example.test"]


async def test_refresh_tokens_rotate_and_revoke_as_a_chain(stores: Stores) -> None:
    users, refresh, _ = stores
    user = await users.create("ana@example.test", "Ana", "$argon2id$x", UserRole.analyst, T0)
    hashes = [hash_token(generate_token()[0]) for _ in range(3)]
    expires = T0 + timedelta(days=14)
    first = await refresh.create(user.id, hashes[0], T0, expires, b"\x01" * 32, None, 0)
    second = await refresh.create(
        user.id, hashes[1], T0 + timedelta(1), expires, None, b"\x02" * 32, 0
    )
    third = await refresh.create(user.id, hashes[2], T0 + timedelta(2), expires, None, None, 0)
    assert await refresh.get_by_hash(hashes[0]) == first
    assert await refresh.get_by_hash(b"\x00" * 32) is None
    assert first.rotated_to is None and first.revoked_at is None
    assert await refresh.rotate(first.id, second.id, T0 + timedelta(minutes=1))
    assert await refresh.rotate(second.id, third.id, T0 + timedelta(minutes=2))
    assert not await refresh.rotate(first.id, third.id, T0 + timedelta(minutes=2)), "spent"
    assert [await refresh.is_open(token.id) for token in (first, second, third)] == [True] * 3
    rotated = await refresh.get_by_hash(hashes[0])
    assert rotated is not None and rotated.rotated_to == second.id
    assert rotated.revoked_at == T0 + timedelta(minutes=1)
    # revoking from the head of the chain reaches the one still-live descendant
    assert await refresh.revoke_chain(first.id, T0 + timedelta(minutes=3)) == 1
    tail = await refresh.get_by_hash(hashes[2])
    assert tail is not None and tail.revoked_at == T0 + timedelta(minutes=3)
    assert await refresh.revoke_chain(first.id, T0 + timedelta(minutes=4)) == 0
    assert await refresh.revoke_chain(uuid4(), T0) == 0
    assert [await refresh.is_open(token.id) for token in (first, second, third)] == [False] * 3
    assert not await refresh.is_open(uuid4())


async def test_signing_out_waits_for_a_renewal_that_is_under_way(
    stores: Stores, app_engine: AsyncEngine
) -> None:
    """The token that the renewal is about to hand out belongs to the session that is ending."""
    users, refresh, _ = stores
    user = await users.create("ana@example.test", "Ana", "$argon2id$x", UserRole.viewer, T0)
    expires = T0 + timedelta(days=14)
    old, new = [
        await refresh.create(user.id, generate_token()[1], T0, expires, None, None, 0)
        for _ in range(2)
    ]
    async with app_engine.connect() as renewal:
        await renewal.execute(
            text("UPDATE refresh_tokens SET rotated_to = :new, revoked_at = :now WHERE id = :old"),
            {"new": new.id, "old": old.id, "now": T0},
        )
        signing_out = asyncio.create_task(refresh.revoke_chain(old.id, T0))
        await asyncio.sleep(0.2)
        assert not signing_out.done()
        await renewal.commit()
    assert await signing_out == 1
    assert not await refresh.is_open(new.id)


async def test_service_tokens_are_unique_by_name_and_track_use_and_revocation(
    stores: Stores,
) -> None:
    users, _, service = stores
    admin = await users.create("root@example.test", "Root", "$argon2id$x", UserRole.admin, T0)
    plaintext, digest = generate_token()
    role = ServiceTokenRole.ingest_service
    token = await service.create("sensor-a", digest, role, admin.id, T0 + timedelta(days=30), T0)
    assert token.role is role and token.created_by == admin.id and token.last_used_at is None
    assert await service.get_by_hash(digest) == token
    assert await service.get_by_hash(hash_token("nope")) is None
    with pytest.raises(ServiceTokenNameTakenError):
        await service.create("sensor-a", generate_token()[1], role, None, T0 + timedelta(1), T0)
    await service.touch(token.id, T0 + timedelta(hours=1))
    touched = await service.get_by_hash(digest)
    assert touched is not None and touched.last_used_at == T0 + timedelta(hours=1)
    revoked = await service.revoke(token.id, T0 + timedelta(hours=2))
    assert revoked is not None and revoked.revoked_at == T0 + timedelta(hours=2)
    again = await service.revoke(token.id, T0 + timedelta(hours=3))
    assert again is not None and again.revoked_at == T0 + timedelta(hours=2)  # first wins
    assert await service.revoke(uuid4(), T0) is None
    await service.create(
        "sensor-b", generate_token()[1], role, None, T0 + timedelta(1), T0 + timedelta(seconds=1)
    )
    listed = await service.list()
    assert [t.name for t in listed] == ["sensor-a", "sensor-b"]
    assert plaintext not in repr(listed)


def _auth(stores: Stores, clock: Clock) -> AuthService:
    users, refresh, service = stores
    return AuthService(
        users,
        refresh,
        service,
        FakeDenylist(),
        secret="db-suite-signing-key-" + "0" * 16,
        policy=AuthPolicy(
            issuer="aegisnet",
            access_ttl=timedelta(minutes=15),
            refresh_ttl=timedelta(days=14),
            max_failures=5,
            lockout=timedelta(minutes=15),
            lockout_ceiling=timedelta(minutes=60),
            failure_reset=timedelta(hours=24),
        ),
        clock=clock,
        hasher=TEST_HASHER,
    )


async def test_of_many_uses_of_one_refresh_token_at_once_one_counts(stores: Stores) -> None:
    auth = _auth(stores, Clock(T0))
    await auth.register_user("ana@example.test", "Ana", "correct horse battery", UserRole.viewer)
    first = await auth.login("ana@example.test", "correct horse battery", ip=None, user_agent=None)
    assert isinstance(first, LoginOutcome)
    outcomes = await asyncio.gather(
        *(auth.refresh(first.refresh_token, ip=None, user_agent=None) for _ in range(6)),
        return_exceptions=True,
    )
    renewed = [outcome for outcome in outcomes if isinstance(outcome, LoginOutcome)]
    assert len(renewed) == 1
    assert sum(isinstance(outcome, RefreshReuseError) for outcome in outcomes) == 5
    with pytest.raises(NotAuthenticatedError):  # five replays, so nobody keeps the session
        await auth.authenticate_access(renewed[0].access_token)


async def test_attempts_on_one_account_are_settled_one_after_another(stores: Stores) -> None:
    users, _, _ = stores
    user = await users.create("ana@example.test", "Ana", "$argon2id$x", UserRole.analyst, T0)
    settled = await asyncio.gather(*(users.settle(user.id, T0, _one_more()) for _ in range(20)))
    assert sorted(before.failed_login_count for before, _ in settled) == list(range(20))


async def test_the_lock_holds_against_passwords_that_arrive_together(stores: Stores) -> None:
    """Whoever sends twenty at once is told about five, and a right one that was still being
    checked when they locked the account is refused like the rest (T-2.1)."""
    users, refresh, service = stores
    email, password = "ana@example.test", "correct horse battery"
    auth = _auth(stores, Clock(T0))
    earlier = await auth.register_user(email, "Ana", password, UserRole.analyst)

    async def reason(auth: AuthService, typed: str) -> str:
        with pytest.raises(LoginRejectedError) as refused:
            await auth.login(email, typed, ip=None, user_agent=None)
        return refused.value.failure.reason

    told = await asyncio.gather(*(reason(auth, f"guess number {n:02}") for n in range(20)))
    assert Counter(told) == {"wrong_password": 5, "locked": 15}

    class ReadEarlier(SqlUserStore):
        async def get_by_email(self, email: str) -> UserRecord | None:
            return earlier

    late = _auth((ReadEarlier(users._sessions), refresh, service), Clock(T0))
    assert await reason(late, password) == "locked"
    account = await users.get(earlier.id)
    assert account is not None and account.failed_login_count == 5
    assert account.locked_until == T0 + timedelta(minutes=15) and account.last_login_at is None


async def test_the_auth_service_runs_end_to_end_on_the_sql_stores(stores: Stores) -> None:
    clock = Clock(T0)
    auth = _auth(stores, clock)
    user = await auth.register_user(
        "root@example.test", "Root", "correct horse battery", UserRole.admin
    )
    outcome = await auth.login(
        "root@example.test", "correct horse battery", ip="10.0.0.1", user_agent="db-suite"
    )
    principal = await auth.authenticate_access(outcome.access_token)
    assert principal.id == user.id and principal.role == "admin"
    clock.advance(timedelta(minutes=1))
    rotated = await auth.refresh(outcome.refresh_token, ip=None, user_agent=None)
    assert rotated.refresh_token != outcome.refresh_token
    with pytest.raises(RefreshReuseError):
        await auth.refresh(outcome.refresh_token, ip=None, user_agent=None)
    with pytest.raises(RefreshReuseError):  # the whole chain died with the replay
        await auth.refresh(rotated.refresh_token, ip=None, user_agent=None)
    plaintext, record = await auth.create_service_token(
        "sensor-db", created_by=user.id, ttl=timedelta(days=1)
    )
    assert (await auth.authenticate_service_token(plaintext)).id == record.id


async def test_unlock_writes_the_audit_entry_and_preserves_last_login(
    stores: Stores, app_engine: AsyncEngine
) -> None:
    users, _, _ = stores
    user = await users.create("ops@example.test", "Ops", "unused", UserRole.analyst, T0)
    await users.settle(user.id, T0, _one_more(T0 + timedelta(minutes=15)))
    account = await users.unlock(user.email, T0)
    assert account and account.last_login_at is None
    assert account.locked_until is None and account.failed_login_count == 0
    async with app_engine.connect() as connection:
        entry = (
            await connection.execute(
                text(
                    "SELECT target_id, result, detail FROM audit_log WHERE action = 'user.unlocked'"
                )
            )
        ).one()
    assert tuple(entry) == (str(user.id), "success", {"via": "cli"})
