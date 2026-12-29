"""SQLAlchemy implementations of the user, refresh-token and service-token ports.

All run as the runtime role. Every method is one short transaction. Refresh and service
tokens are looked up by the sha256 of the presented value, so the plaintext never touches
the database or a log line.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from uuid import UUID

from sqlalchemy import func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import aliased

from aegisnet.adapters.db.models import (
    AuditLog,
    MfaRecoveryCode,
    PasswordReset,
    RefreshToken,
    ServiceToken,
    User,
)
from aegisnet.domain.enums import AuditResult, ServiceTokenRole, UserRole
from aegisnet.domain.ports import RefreshTokenRecord, ServiceTokenRecord, UserRecord


class EmailTakenError(Exception):
    pass


class ServiceTokenNameTakenError(Exception):
    pass


def _user(row: User) -> UserRecord:
    return UserRecord(
        id=row.id,
        email=row.email,
        display_name=row.display_name,
        password_hash=row.password_hash,
        role=UserRole(row.role),
        is_active=row.is_active,
        failed_login_count=row.failed_login_count,
        locked_until=row.locked_until,
        last_login_at=row.last_login_at,
        created_at=row.created_at,
        session_epoch=row.session_epoch,
        mfa_salt=row.mfa_salt,
        mfa_enabled_at=row.mfa_enabled_at,
    )


def _by_operator(row: User, action: str, now: datetime, **detail: object) -> AuditLog:
    """The audit entry for a change made from the operator CLI. It is added to the transaction
    that makes the change, so neither can exist without the other."""
    return AuditLog(
        occurred_at=now,
        action=action,
        target_type="user",
        target_id=str(row.id),
        result=AuditResult.success,
        detail={"via": "cli", **detail},
    )


async def _spend_all(
    session: AsyncSession,
    table: type[MfaRecoveryCode] | type[PasswordReset],
    user_id: UUID,
    now: datetime,
) -> None:
    await session.execute(
        update(table).where(table.user_id == user_id, table.spent_at.is_(None)).values(spent_at=now)
    )


def _refresh(row: RefreshToken) -> RefreshTokenRecord:
    return RefreshTokenRecord(
        id=row.id,
        user_id=row.user_id,
        token_hash=row.token_hash,
        issued_at=row.issued_at,
        expires_at=row.expires_at,
        rotated_to=row.rotated_to,
        revoked_at=row.revoked_at,
        session_epoch=row.session_epoch,
    )


def _service(row: ServiceToken) -> ServiceTokenRecord:
    return ServiceTokenRecord(
        id=row.id,
        name=row.name,
        token_hash=row.token_hash,
        role=ServiceTokenRole(row.role),
        created_by=row.created_by,
        expires_at=row.expires_at,
        revoked_at=row.revoked_at,
        last_used_at=row.last_used_at,
        created_at=row.created_at,
    )


class SqlUserStore:
    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = session_factory

    async def create(
        self, email: str, display_name: str, password_hash: str, role: UserRole, now: datetime
    ) -> UserRecord:
        async with self._sessions() as session:
            try:
                async with session.begin():
                    row = User(
                        email=email,
                        display_name=display_name,
                        password_hash=password_hash,
                        role=role,
                        is_active=True,
                        failed_login_count=0,
                        created_at=now,
                        updated_at=now,
                    )
                    session.add(row)
                    await session.flush()
                    record = _user(row)
            except IntegrityError as error:
                if "uq_users_email" in str(error.orig):
                    raise EmailTakenError("email already registered") from error
                raise
            return record

    async def get(self, user_id: UUID) -> UserRecord | None:
        async with self._sessions() as session:
            row = await session.get(User, user_id)
            return None if row is None else _user(row)

    async def get_by_email(self, email: str) -> UserRecord | None:
        async with self._sessions() as session:
            row = (
                await session.execute(select(User).where(User.email == email))
            ).scalar_one_or_none()
            return None if row is None else _user(row)

    async def record_failure(
        self, user_id: UUID, now: datetime, *, lock_until: datetime | None, reset: bool = False
    ) -> None:
        values: dict[str, object] = {
            "failed_login_count": 1 if reset else User.failed_login_count + 1,
            "updated_at": now,
        }
        if lock_until is not None:
            values["locked_until"] = lock_until
        elif reset:
            # The forgiven lock is the thing that anchored the count; leaving it would forgive
            # the count again on the next failure and the account could never escalate.
            values["locked_until"] = None
        async with self._sessions() as session, session.begin():
            await session.execute(update(User).where(User.id == user_id).values(**values))

    async def unlock(self, email: str, now: datetime) -> UserRecord | None:
        statement = (
            update(User)
            .where(User.email == email)
            .values(failed_login_count=0, locked_until=None, updated_at=now)
            .returning(User)
        )
        async with self._sessions() as session, session.begin():
            row = (await session.scalars(statement)).one_or_none()
            if row is None:
                return None
            session.add(_by_operator(row, "user.unlocked", now))
            return _user(row)

    async def change(
        self,
        email: str,
        now: datetime,
        *,
        role: UserRole | None = None,
        active: bool | None = None,
        name: str | None = None,
    ) -> UserRecord | None:
        values: dict[str, object] = {"updated_at": now}
        if role is not None:
            values["role"] = role
        if active is not None:
            values["is_active"] = active
        if active is False:
            values["session_epoch"] = User.session_epoch + 1
        if name is not None:
            values["display_name"] = name
        statement = update(User).where(User.email == email).values(**values).returning(User)
        async with self._sessions() as session, session.begin():
            row = (await session.scalars(statement)).one_or_none()
            if row is None:
                return None
            if active is False:
                await _spend_all(session, PasswordReset, row.id, now)
            now_is = {"role": row.role.value, "is_active": row.is_active}
            if name is not None:
                now_is["renamed"] = True
            session.add(_by_operator(row, "user.changed", now, **now_is))
            return _user(row)

    async def record_success(self, user_id: UUID, now: datetime) -> None:
        async with self._sessions() as session, session.begin():
            await session.execute(
                update(User)
                .where(User.id == user_id)
                .values(failed_login_count=0, locked_until=None, last_login_at=now, updated_at=now)
            )

    async def list(self) -> tuple[UserRecord, ...]:
        async with self._sessions() as session:
            rows = (
                await session.execute(select(User).order_by(User.created_at, User.id))
            ).scalars()
            return tuple(_user(row) for row in rows)

    # ---------------------------------------------------------------- two-step sign-in
    async def begin_mfa(self, user_id: UUID, salt: bytes, now: datetime) -> bool:
        statement = (
            update(User)
            .where(User.id == user_id, User.mfa_enabled_at.is_(None))
            .values(mfa_salt=salt, updated_at=now)
            .returning(User.id)
        )
        async with self._sessions() as session, session.begin():
            return (await session.execute(statement)).scalar_one_or_none() is not None

    async def enable_mfa(
        self, user_id: UUID, salt: bytes, step: int, codes: Sequence[bytes], now: datetime
    ) -> bool:
        statement = (
            update(User)
            .where(User.id == user_id, User.mfa_enabled_at.is_(None), User.mfa_salt == salt)
            .values(
                mfa_enabled_at=now,
                mfa_last_step=step,
                session_epoch=User.session_epoch + 1,
                updated_at=now,
            )
            .returning(User.id)
        )
        async with self._sessions() as session, session.begin():
            if (await session.execute(statement)).scalar_one_or_none() is None:
                return False
            session.add_all(
                MfaRecoveryCode(user_id=user_id, code_hash=code, created_at=now) for code in codes
            )
            return True

    async def _turn_mfa_off(self, session: AsyncSession, user_id: UUID, now: datetime) -> bool:
        statement = (
            update(User)
            .where(User.id == user_id, User.mfa_enabled_at.is_not(None))
            .values(
                mfa_salt=None,
                mfa_enabled_at=None,
                mfa_last_step=None,
                session_epoch=User.session_epoch + 1,
                updated_at=now,
            )
            .returning(User.id)
        )
        if (await session.execute(statement)).scalar_one_or_none() is None:
            return False
        await _spend_all(session, MfaRecoveryCode, user_id, now)
        return True

    async def disable_mfa(self, user_id: UUID, now: datetime) -> bool:
        async with self._sessions() as session, session.begin():
            return await self._turn_mfa_off(session, user_id, now)

    async def reset_mfa(self, email: str, now: datetime) -> UserRecord | None:
        async with self._sessions() as session, session.begin():
            row = (await session.scalars(select(User).where(User.email == email))).one_or_none()
            if row is None or not await self._turn_mfa_off(session, row.id, now):
                return None
            session.add(_by_operator(row, "user.mfa_reset", now))
            await session.refresh(row)
            return _user(row)

    async def spend_step(self, user_id: UUID, step: int) -> bool:
        statement = (
            update(User)
            .where(
                User.id == user_id,
                User.mfa_enabled_at.is_not(None),
                or_(User.mfa_last_step.is_(None), User.mfa_last_step < step),
            )
            .values(mfa_last_step=step)
            .returning(User.id)
        )
        async with self._sessions() as session, session.begin():
            return (await session.execute(statement)).scalar_one_or_none() is not None

    async def spend_recovery_code(self, user_id: UUID, code_hash: bytes, now: datetime) -> bool:
        statement = (
            update(MfaRecoveryCode)
            .where(
                MfaRecoveryCode.user_id == user_id,
                MfaRecoveryCode.code_hash == code_hash,
                MfaRecoveryCode.spent_at.is_(None),
            )
            .values(spent_at=now)
            .returning(MfaRecoveryCode.id)
        )
        async with self._sessions() as session, session.begin():
            return (await session.execute(statement)).scalar_one_or_none() is not None

    async def recovery_codes_left(self, user_id: UUID) -> int:
        statement = (
            select(func.count())
            .select_from(MfaRecoveryCode)
            .where(MfaRecoveryCode.user_id == user_id, MfaRecoveryCode.spent_at.is_(None))
        )
        async with self._sessions() as session:
            return int((await session.execute(statement)).scalar_one())

    # ---------------------------------------------------------------- passwords
    async def _store_password(
        self, session: AsyncSession, user_id: UUID, password_hash: str, now: datetime
    ) -> None:
        await session.execute(
            update(User)
            .where(User.id == user_id)
            .values(
                password_hash=password_hash,
                session_epoch=User.session_epoch + 1,
                failed_login_count=0,
                locked_until=None,
                updated_at=now,
            )
        )
        await _spend_all(session, PasswordReset, user_id, now)

    async def set_password(self, user_id: UUID, password_hash: str, now: datetime) -> None:
        async with self._sessions() as session, session.begin():
            await self._store_password(session, user_id, password_hash, now)

    async def issue_reset(
        self, email: str, code_hash: bytes, now: datetime, expires_at: datetime
    ) -> UserRecord | None:
        async with self._sessions() as session, session.begin():
            # Locked, so that two codes issued at once cannot both stay open.
            row = (
                await session.scalars(
                    select(User).where(User.email == email, User.is_active).with_for_update()
                )
            ).one_or_none()
            if row is None:
                return None
            await _spend_all(session, PasswordReset, row.id, now)
            session.add(
                PasswordReset(
                    user_id=row.id, code_hash=code_hash, created_at=now, expires_at=expires_at
                )
            )
            session.add(_by_operator(row, "user.password_reset_issued", now))
            return _user(row)

    async def open_reset(self, code_hash: bytes, now: datetime) -> UUID | None:
        statement = (
            select(PasswordReset.user_id)
            .join(User, User.id == PasswordReset.user_id)
            .where(
                PasswordReset.code_hash == code_hash,
                PasswordReset.spent_at.is_(None),
                PasswordReset.expires_at > now,
                User.is_active,
            )
        )
        async with self._sessions() as session:
            return (await session.execute(statement)).scalar_one_or_none()

    async def redeem_reset(self, code_hash: bytes, password_hash: str, now: datetime) -> bool:
        # The user first and the code second, the order `issue_reset` takes its locks in, so that
        # an operator issuing a code while an older one is being used cannot deadlock the two.
        owner = (
            select(User.id)
            .join(PasswordReset, PasswordReset.user_id == User.id)
            .where(PasswordReset.code_hash == code_hash)
            .with_for_update(of=User)
        )
        statement = (
            update(PasswordReset)
            .where(
                PasswordReset.code_hash == code_hash,
                PasswordReset.spent_at.is_(None),
                PasswordReset.expires_at > now,
            )
            .values(spent_at=now)
            .returning(PasswordReset.user_id)
        )
        async with self._sessions() as session, session.begin():
            await session.execute(owner)
            user_id = (await session.execute(statement)).scalar_one_or_none()
            if user_id is None:
                return False
            await self._store_password(session, user_id, password_hash, now)
            return True


class SqlRefreshTokenStore:
    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = session_factory

    async def create(
        self,
        user_id: UUID,
        token_hash: bytes,
        issued_at: datetime,
        expires_at: datetime,
        user_agent_hash: bytes | None,
        ip_hash: bytes | None,
        session_epoch: int,
    ) -> RefreshTokenRecord:
        async with self._sessions() as session, session.begin():
            row = RefreshToken(
                user_id=user_id,
                token_hash=token_hash,
                issued_at=issued_at,
                expires_at=expires_at,
                user_agent_hash=user_agent_hash,
                ip_hash=ip_hash,
                session_epoch=session_epoch,
            )
            session.add(row)
            await session.flush()
            return _refresh(row)

    async def get_by_hash(self, token_hash: bytes) -> RefreshTokenRecord | None:
        async with self._sessions() as session:
            row = (
                await session.execute(
                    select(RefreshToken).where(RefreshToken.token_hash == token_hash)
                )
            ).scalar_one_or_none()
            return None if row is None else _refresh(row)

    async def rotate(self, old_id: UUID, new_id: UUID, now: datetime) -> bool:
        statement = (
            update(RefreshToken)
            .where(RefreshToken.id == old_id, RefreshToken.revoked_at.is_(None))
            .values(rotated_to=new_id, revoked_at=now)
            .returning(RefreshToken.id)
        )
        async with self._sessions() as session, session.begin():
            return (await session.execute(statement)).scalar_one_or_none() is not None

    async def revoke_chain(self, token_id: UUID, now: datetime) -> int:
        revoked = 0
        async with self._sessions() as session, session.begin():
            current: UUID | None = token_id
            seen: set[UUID] = set()
            while current is not None and current not in seen:
                seen.add(current)
                # Locked, so that a rotation under way is waited for and its new token found.
                row = await session.get(RefreshToken, current, with_for_update=True)
                if row is None:
                    break
                if row.revoked_at is None:
                    row.revoked_at = now
                    revoked += 1
                current = row.rotated_to
        return revoked

    async def is_open(self, token_id: UUID) -> bool:
        chain = (
            select(RefreshToken.id, RefreshToken.rotated_to, RefreshToken.revoked_at)
            .where(RefreshToken.id == token_id)
            .cte("chain", recursive=True)
        )
        later = aliased(RefreshToken)
        chain = chain.union(
            select(later.id, later.rotated_to, later.revoked_at).where(
                later.id == chain.c.rotated_to
            )
        )
        statement = select(chain.c.id).where(
            chain.c.rotated_to.is_(None), chain.c.revoked_at.is_(None)
        )
        async with self._sessions() as session:
            return (await session.execute(statement)).first() is not None


class SqlServiceTokenStore:
    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = session_factory

    async def create(
        self,
        name: str,
        token_hash: bytes,
        role: ServiceTokenRole,
        created_by: UUID | None,
        expires_at: datetime,
        now: datetime,
    ) -> ServiceTokenRecord:
        async with self._sessions() as session:
            try:
                async with session.begin():
                    row = ServiceToken(
                        name=name,
                        token_hash=token_hash,
                        role=role,
                        created_by=created_by,
                        expires_at=expires_at,
                        created_at=now,
                    )
                    session.add(row)
                    await session.flush()
                    record = _service(row)
            except IntegrityError as error:
                if "uq_service_tokens_name" in str(error.orig):
                    raise ServiceTokenNameTakenError("service token name already exists") from error
                raise
            return record

    async def get_by_hash(self, token_hash: bytes) -> ServiceTokenRecord | None:
        async with self._sessions() as session:
            row = (
                await session.execute(
                    select(ServiceToken).where(ServiceToken.token_hash == token_hash)
                )
            ).scalar_one_or_none()
            return None if row is None else _service(row)

    async def touch(self, token_id: UUID, now: datetime) -> None:
        async with self._sessions() as session, session.begin():
            await session.execute(
                update(ServiceToken).where(ServiceToken.id == token_id).values(last_used_at=now)
            )

    async def revoke(self, token_id: UUID, now: datetime) -> ServiceTokenRecord | None:
        async with self._sessions() as session, session.begin():
            row = await session.get(ServiceToken, token_id)
            if row is None:
                return None
            if row.revoked_at is None:
                row.revoked_at = now
            await session.flush()
            return _service(row)

    async def renew(
        self, name: str, token_hash: bytes, expires_at: datetime
    ) -> ServiceTokenRecord | None:
        async with self._sessions() as session, session.begin():
            row = (
                await session.execute(
                    update(ServiceToken)
                    .where(ServiceToken.name == name, ServiceToken.revoked_at.is_(None))
                    .values(token_hash=token_hash, expires_at=expires_at)
                    .returning(ServiceToken)
                )
            ).scalar_one_or_none()
            return None if row is None else _service(row)

    async def list(self) -> tuple[ServiceTokenRecord, ...]:
        async with self._sessions() as session:
            rows = (
                await session.execute(
                    select(ServiceToken).order_by(ServiceToken.created_at, ServiceToken.id)
                )
            ).scalars()
            return tuple(_service(row) for row in rows)
