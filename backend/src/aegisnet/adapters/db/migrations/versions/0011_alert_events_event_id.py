"""The index that finds the alerts of an event (ADR-033).

Whenever an event is deleted, PostgreSQL looks for the alerts that point at it. The primary key of
``alert_events`` begins with the alert, so every deleted event made it read the whole table. A house
with twenty devices has 135,000 events to delete each night, and after a year of alerts that took
longer than the job may run.

Revision ID: 0011_alert_events_event_id
Revises: 0010_sensor_reports
"""

from __future__ import annotations

from alembic import op

revision = "0011_alert_events_event_id"
down_revision = "0010_sensor_reports"
branch_labels = None
depends_on = None

INDEX = "ix_alert_events_event_id"


def upgrade() -> None:
    op.create_index(INDEX, "alert_events", ["event_id"])


def downgrade() -> None:
    op.drop_index(INDEX, table_name="alert_events")
