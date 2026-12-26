"""Two-step sign-in, password resets, and a way to end every session of one user (ADR-040).

``users.session_epoch`` is the number that every session of a user carries. Raising it ends all
of them at once: the access tokens, which are not stored anywhere, as well as the refresh tokens.

``users.mfa_salt`` is not a secret. The secret in the person's phone is derived from it and from
``SECRET_KEY``, so a copy of this table on its own does not yield a working code.

Neither new table lets the runtime role DELETE. A code that has served is stamped ``spent_at``.

Revision ID: 0008_account_security
Revises: 0007_sensor_evidence
"""

from __future__ import annotations

import re
from typing import Any

import sqlalchemy as sa
from alembic import context, op
from sqlalchemy.dialects import postgresql as pg

revision = "0008_account_security"
down_revision = "0007_sensor_evidence"
branch_labels = None
depends_on = None

TABLES: tuple[str, ...] = ("mfa_recovery_codes", "password_resets")
_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
UUID = pg.UUID(as_uuid=True)
TZ = sa.DateTime(timezone=True)
NOW = sa.text("now()")
NEW_UUID = sa.text("gen_random_uuid()")


def _app_role() -> str:
    role = context.config.attributes.get("app_role")
    if not isinstance(role, str) or not _IDENTIFIER.fullmatch(role):
        raise RuntimeError("app_role must be a plain PostgreSQL identifier; refusing to GRANT")
    return op.get_bind().dialect.identifier_preparer.quote(role)


def _epoch() -> sa.Column[int]:
    return sa.Column("session_epoch", sa.Integer, nullable=False, server_default=sa.text("0"))


def _codes(table: str, *extra: sa.Column[Any]) -> None:
    """Both tables hold single-use codes, by digest, and differ only in what limits them."""
    op.create_table(
        table,
        sa.Column("id", UUID, primary_key=True, server_default=NEW_UUID),
        sa.Column(
            "user_id",
            UUID,
            sa.ForeignKey("users.id", ondelete="CASCADE", name=f"fk_{table}_user_id_users"),
            nullable=False,
        ),
        sa.Column("code_hash", sa.LargeBinary, nullable=False),
        sa.Column("created_at", TZ, nullable=False, server_default=NOW),
        *extra,
        sa.Column("spent_at", TZ, nullable=True),
        sa.UniqueConstraint("code_hash", name=f"uq_{table}_code_hash"),
        sa.CheckConstraint("octet_length(code_hash) = 32", name=f"ck_{table}_code_hash_length"),
    )
    op.create_index(f"ix_{table}_user_id", table, ["user_id"])


def upgrade() -> None:
    op.add_column("users", _epoch())
    op.add_column("users", sa.Column("mfa_salt", sa.LargeBinary, nullable=True))
    op.add_column("users", sa.Column("mfa_enabled_at", TZ, nullable=True))
    op.add_column("users", sa.Column("mfa_last_step", sa.BigInteger, nullable=True))
    op.create_check_constraint(
        "ck_users_mfa_enabled_has_salt", "users", "mfa_enabled_at IS NULL OR mfa_salt IS NOT NULL"
    )
    op.create_check_constraint("ck_users_mfa_salt_length", "users", "octet_length(mfa_salt) = 32")
    op.add_column("refresh_tokens", _epoch())

    _codes("mfa_recovery_codes")
    _codes("password_resets", sa.Column("expires_at", TZ, nullable=False))

    role = _app_role()
    for table in TABLES:
        op.execute(f"GRANT SELECT, INSERT, UPDATE ON TABLE {table} TO {role}")


def downgrade() -> None:
    for table in reversed(TABLES):
        op.drop_table(table)
    op.drop_column("refresh_tokens", "session_epoch")
    op.drop_constraint("ck_users_mfa_salt_length", "users", type_="check")
    op.drop_constraint("ck_users_mfa_enabled_has_salt", "users", type_="check")
    for column in ("mfa_last_step", "mfa_enabled_at", "mfa_salt", "session_epoch"):
        op.drop_column("users", column)
