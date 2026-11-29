"""Add Zeek provenance and an index for tuple and time lookups."""

import sqlalchemy as sa
from alembic import op

revision = "0007_sensor_evidence"
down_revision = "0006_retention_role"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TYPE source_type ADD VALUE 'zeek_conn'")
    op.execute("ALTER TYPE source_type ADD VALUE 'zeek_dns'")
    op.execute("ALTER TYPE ingest_method ADD VALUE 'api_zeek_log'")
    op.add_column("events", sa.Column("sensor_uid", sa.Text(), nullable=True))
    op.create_index(
        "ix_events_connection_time",
        "events",
        ["src_ip", "dest_ip", "src_port", "dest_port", "proto", "event_time"],
    )


def downgrade() -> None:
    # Refuse transactionally if Zeek data exists. Relabelling it as EVE would corrupt provenance.
    op.execute("ALTER TYPE source_type RENAME TO source_type_v2")
    op.execute("CREATE TYPE source_type AS ENUM ('suricata_eve')")
    op.execute(
        "ALTER TABLE ingest_batches ALTER COLUMN source_type TYPE source_type "
        "USING source_type::text::source_type"
    )
    op.execute("DROP TYPE source_type_v2")
    op.execute("ALTER TYPE ingest_method RENAME TO ingest_method_v2")
    op.execute("CREATE TYPE ingest_method AS ENUM ('api_ndjson', 'api_file', 'registry_import')")
    op.execute(
        "ALTER TABLE ingest_batches ALTER COLUMN ingest_method TYPE ingest_method "
        "USING ingest_method::text::ingest_method"
    )
    op.execute("DROP TYPE ingest_method_v2")
    op.drop_column("events", "sensor_uid")
    op.drop_index("ix_events_connection_time", table_name="events")
