"""Read a bounded set of corroborating observations for one alert's saved samples."""

from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from aegisnet.adapters.db.models import EVENT_TYPE, SOURCE_TYPE
from aegisnet.domain.ports import SensorObservation

# Packet timestamps can differ slightly across decoders. Each row remains an individual
# observation. Limit each indexed lookup before joining the display fields.
_OBSERVATIONS = text("""
    WITH samples AS (
        SELECT e.id, e.event_time, e.event_type, e.src_ip, e.dest_ip, e.src_port,
               e.dest_port, e.proto, e.dns_query, e.dns_rrtype
        FROM alert_events a JOIN events e ON e.id = a.event_id
        WHERE a.alert_id = :alert_id
    ), related AS (
        SELECT s.id AS sample_id, s.id AS event_id FROM samples s
        UNION ALL
        SELECT s.id, z.id FROM samples s CROSS JOIN LATERAL (
            SELECT o.id FROM events o JOIN ingest_batches b ON b.id = o.batch_id
            WHERE b.source_type IN ('zeek_conn', 'zeek_dns')
              AND o.src_ip = s.src_ip AND o.dest_ip = s.dest_ip
              AND o.src_port = s.src_port AND o.dest_port = s.dest_port
              AND o.proto = upper(s.proto) AND o.event_type = s.event_type
              AND o.event_time BETWEEN s.event_time - interval '1 millisecond'
                                   AND s.event_time + interval '1 millisecond'
              AND (s.event_type = 'flow' OR
                   (s.event_type = 'dns' AND lower(o.dns_query) = lower(s.dns_query)
                    AND o.dns_rrtype = s.dns_rrtype))
            ORDER BY abs(extract(epoch FROM o.event_time - s.event_time)), o.id
            LIMIT 5
        ) z
    )
    SELECT r.sample_id, e.id AS event_id, b.id AS batch_id, b.source_type, b.source_label,
           e.sensor_uid, e.event_time, e.event_type, host(e.src_ip) AS src_ip,
           host(e.dest_ip) AS dest_ip, e.src_port, e.dest_port, e.proto, e.bytes_toserver,
           e.dns_query, e.sig_signature, e.sig_signature_id
    FROM related r JOIN samples s ON s.id = r.sample_id
    JOIN events e ON e.id = r.event_id JOIN ingest_batches b ON b.id = e.batch_id
    ORDER BY s.event_time, s.id, (e.id = s.id) DESC, e.event_time, e.id
""").columns(source_type=SOURCE_TYPE, event_type=EVENT_TYPE)


async def read_observations(session: AsyncSession, alert_id: UUID) -> tuple[SensorObservation, ...]:
    rows = await session.execute(_OBSERVATIONS, {"alert_id": alert_id})
    return tuple(SensorObservation(**row) for row in rows.mappings())
