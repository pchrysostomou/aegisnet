"""PostgreSQL goes over the new events every 50,000 of them.

The statistics are read from an index alone, but only for rows of which PostgreSQL has noted that
everybody may see them. It does so when it goes over the table, and by itself it waits until a
fifth of the table is new. In a house with twenty devices that is six days of events. Until then
the statistics read those days from the table itself, and from a slow disk, or after a reboot, that
took longer than a question may.

Revision ID: 0012_events_autovacuum
Revises: 0011_alert_events_event_id
"""

from __future__ import annotations

from alembic import op

revision = "0012_events_autovacuum"
down_revision = "0011_alert_events_event_id"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "ALTER TABLE events SET (autovacuum_vacuum_insert_scale_factor = 0,"
        " autovacuum_vacuum_insert_threshold = 50000)"
    )


def downgrade() -> None:
    op.execute(
        "ALTER TABLE events RESET (autovacuum_vacuum_insert_scale_factor,"
        " autovacuum_vacuum_insert_threshold)"
    )
