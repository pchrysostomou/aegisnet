"""What each sensor last said about itself (ADR-050).

One row for each token that reports, written over every ten minutes. It is no history: how a sensor
did last month is in the log of that sensor.

Revision ID: 0010_sensor_reports
Revises: 0009_known_services
"""

from __future__ import annotations

import re

import sqlalchemy as sa
from alembic import context, op
from sqlalchemy.dialects import postgresql as pg

revision = "0010_sensor_reports"
down_revision = "0009_known_services"
branch_labels = None
depends_on = None

TABLE = "sensor_reports"
_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")


def _app_role() -> str:
    role = context.config.attributes.get("app_role")
    if not isinstance(role, str) or not _IDENTIFIER.fullmatch(role):
        raise RuntimeError("app_role must be a plain PostgreSQL identifier; refusing to GRANT")
    return op.get_bind().dialect.identifier_preparer.quote(role)


def upgrade() -> None:
    op.create_table(
        TABLE,
        sa.Column(
            "token_id",
            pg.UUID(as_uuid=True),
            sa.ForeignKey(
                "service_tokens.id",
                ondelete="CASCADE",
                name=f"fk_{TABLE}_token_id_service_tokens",
            ),
            primary_key=True,
        ),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("seconds", sa.Integer, nullable=False),
        sa.Column("packets", sa.BigInteger, nullable=False),
        sa.Column("lost", sa.BigInteger, nullable=False),
        sa.Column("signatures", sa.Integer, nullable=False),
        sa.Column("signatures_failed", sa.Integer, nullable=False),
        sa.CheckConstraint(
            "seconds > 0 AND packets >= 0 AND lost >= 0 "
            "AND signatures >= 0 AND signatures_failed >= 0",
            name=f"ck_{TABLE}_counts_non_negative",
        ),
    )
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON TABLE {TABLE} TO {_app_role()}")


def downgrade() -> None:
    op.drop_table(TABLE)
