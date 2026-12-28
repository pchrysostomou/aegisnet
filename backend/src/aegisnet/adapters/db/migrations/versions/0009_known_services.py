"""Services that somebody knows, so that nobody is told of them again (ADR-048).

One row is one relationship of D-004: a device, the network it calls, and the port. An alert about
an active one is stored as ``suppressed``, a status that was reserved until now, and refers to the
row, so that an alert which nobody was told of always says why.

The runtime role gets no DELETE. A service that is reported again is stamped ``removed_at``.

Revision ID: 0009_known_services
Revises: 0008_account_security
"""

from __future__ import annotations

import re
from typing import Any

import sqlalchemy as sa
from alembic import context, op
from sqlalchemy.dialects import postgresql as pg

revision = "0009_known_services"
down_revision = "0008_account_security"
branch_labels = None
depends_on = None

TABLE = "known_services"
_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
UUID = pg.UUID(as_uuid=True)
TZ = sa.DateTime(timezone=True)


def _app_role() -> str:
    role = context.config.attributes.get("app_role")
    if not isinstance(role, str) or not _IDENTIFIER.fullmatch(role):
        raise RuntimeError("app_role must be a plain PostgreSQL identifier; refusing to GRANT")
    return op.get_bind().dialect.identifier_preparer.quote(role)


def _user(column: str) -> sa.Column[Any]:
    name = f"fk_{TABLE}_{column}_users"
    return sa.Column(
        column, UUID, sa.ForeignKey("users.id", ondelete="SET NULL", name=name), nullable=True
    )


def upgrade() -> None:
    op.create_table(
        TABLE,
        sa.Column("id", UUID, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("device", pg.INET, nullable=False),
        sa.Column("network", pg.CIDR, nullable=False),
        sa.Column("port", sa.Integer, nullable=False),
        sa.Column(
            "incident_id",
            UUID,
            sa.ForeignKey(
                "incidents.id", ondelete="CASCADE", name=f"fk_{TABLE}_incident_id_incidents"
            ),
            nullable=False,
        ),
        _user("created_by"),
        sa.Column("created_at", TZ, nullable=False, server_default=sa.text("now()")),
        _user("removed_by"),
        sa.Column("removed_at", TZ, nullable=True),
        sa.CheckConstraint("port BETWEEN 0 AND 65535", name=f"ck_{TABLE}_port_range"),
    )
    op.create_index(
        f"uq_{TABLE}_active",
        TABLE,
        ["device", "network", "port"],
        unique=True,
        postgresql_where=sa.text("removed_at IS NULL"),
    )
    op.create_index(f"ix_{TABLE}_incident_id", TABLE, ["incident_id"])

    op.add_column("alerts", sa.Column("known_service_id", UUID, nullable=True))
    op.create_foreign_key(
        f"fk_alerts_known_service_id_{TABLE}", "alerts", TABLE, ["known_service_id"], ["id"]
    )
    op.create_check_constraint(
        "ck_alerts_suppressed_for_a_reason",
        "alerts",
        "(status = 'suppressed') = (known_service_id IS NOT NULL)",
    )
    op.create_index(
        "ix_alerts_known_service",
        "alerts",
        ["known_service_id", sa.text("last_seen DESC")],
        postgresql_where=sa.text("known_service_id IS NOT NULL"),
    )
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON TABLE {TABLE} TO {_app_role()}")


def downgrade() -> None:
    # An alert that was kept quiet is an open one to the version before this.
    op.drop_constraint("ck_alerts_suppressed_for_a_reason", "alerts", type_="check")
    op.execute("UPDATE alerts SET status = 'open' WHERE status = 'suppressed'")
    op.drop_index("ix_alerts_known_service", table_name="alerts")
    op.drop_column("alerts", "known_service_id")
    op.drop_table(TABLE)
