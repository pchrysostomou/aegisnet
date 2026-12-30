"""What the stored events and the inventory say about an address or a signature (ADR-049).

Each lookup goes through an index, and for one address it reads ``_RECORDS_EACH`` records that carry
a name. A device that floods its network can still make either take long, and that is when somebody
opens the alert about it. So a lookup is given up after ``_PATIENCE_MS`` and the alert is shown
without names.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from datetime import datetime
from ipaddress import ip_address
from typing import Any, Final
from uuid import UUID

from sqlalchemy import Row, TextClause, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from aegisnet.adapters.db.engine import STATEMENT_TIMEOUT, sqlstate_of
from aegisnet.domain.enums import NameSource
from aegisnet.domain.ports import FirstContact, NameSeen, Service, SignatureName
from aegisnet.logging import get_logger

logger = get_logger(__name__)

_RECORDS_EACH: Final = 500
_PATIENCE_MS: Final = 2_000

# A resolver's answer names the address in its records. The device is at one end of that packet;
# which one depends on the version of the sensor.
_NAMES: Final = text("""
    WITH asked AS (
        SELECT a.address::inet AS address, a.answer::jsonb AS answer, a.in_full::jsonb AS in_full
        FROM unnest(CAST(:addresses AS text[]), CAST(:answers AS text[]), CAST(:in_full AS text[]))
             AS a (address, answer, in_full)
    ), given AS (
        SELECT asked.address, found.source, found.name
        FROM asked CROSS JOIN LATERAL (
            (SELECT e.event_type::text AS source,
                    CASE e.event_type WHEN 'tls' THEN e.payload #>> '{tls,sni}'
                                      ELSE e.http_host END AS name
             FROM events e
             WHERE e.src_ip = CAST(:device AS inet) AND e.dest_ip = asked.address
               AND (e.event_type = 'tls' AND e.payload #>> '{tls,sni}' <> ''
                    OR e.event_type = 'http' AND e.http_host <> '')
               AND e.event_time BETWEEN :since AND :until
             LIMIT :each)
            UNION ALL
            (SELECT 'dns', e.dns_query
             FROM events e
             WHERE CAST(:device AS inet) IN (e.src_ip, e.dest_ip) AND e.event_type = 'dns'
               AND e.dns_query <> ''
               AND (e.payload @> asked.answer OR e.payload @> asked.in_full)
               AND e.event_time BETWEEN :since AND :until
             LIMIT :each)
        ) AS found
    )
    SELECT host(address) AS address, source, name, count(*) AS times
    FROM given GROUP BY address, source, name
    UNION ALL
    SELECT host(asked.address), 'inventory', machine.hostname, 1
    FROM asked CROSS JOIN LATERAL (
        SELECT a.hostname
        FROM asset_networks n JOIN assets a ON a.id = n.asset_id
        WHERE a.is_active AND n.cidr >>= asked.address
        ORDER BY masklen(n.cidr) DESC, n.is_primary DESC, a.created_at, a.id
        LIMIT 1
    ) AS machine
    WHERE machine.hostname IS NOT NULL
""")

# The network is written as its first and last address, because only a range of single addresses
# can be looked up in the index that starts with both ends of a connection.
#
# The nightly deletion keeps an old event only if an alert points at it (ADR-033). The records of a
# device are whole from the first event at which none does. An older one says that the device was
# there, and not whom else it called, so it may not make a service look new.
#
# That first event is asked for as a range of one address, in the order of the index on the address
# and the time. Asked for with "=", PostgreSQL may walk through everybody's events from the oldest
# one on, which takes seconds for a device that joined the network long after the others.
_FIRST_CONTACTS: Final = text("""
    WITH asked AS (
        SELECT a.device, a.network, a.port
        FROM unnest(CAST(:devices AS text[]), CAST(:networks AS text[]), CAST(:ports AS int[]))
             AS a (device, network, port)
    ), whole AS MATERIALIZED (
        SELECT d.device, (
            SELECT e.event_time FROM events e
            WHERE e.src_ip BETWEEN d.device::inet AND d.device::inet
              AND NOT EXISTS (SELECT 1 FROM alert_events kept WHERE kept.event_id = e.id)
            ORDER BY e.src_ip DESC, e.event_time LIMIT 1
        ) AS since
        FROM (SELECT DISTINCT device FROM asked) AS d
    )
    SELECT asked.device, asked.network, asked.port, contact.at,
           least(contact.at, whole.since) AS since
    FROM asked JOIN whole USING (device) CROSS JOIN LATERAL (
        SELECT min(e.event_time) AS at FROM events e
        WHERE e.src_ip = asked.device::inet AND e.dest_port = asked.port
          AND e.dest_ip >= host(asked.network::cidr)::inet
          AND e.dest_ip <= host(broadcast(asked.network::cidr))::inet
    ) AS contact
    WHERE contact.at IS NOT NULL
""")


# A publisher may word a signature anew, and then the last match says what it is called now.
_SIGNATURES: Final = text("""
    SELECT DISTINCT ON (e.sig_signature_id) e.sig_signature_id AS id, e.sig_signature AS text
    FROM alert_events sample JOIN events e ON e.id = sample.event_id
    WHERE sample.alert_id = ANY(CAST(:alerts AS uuid[]))
      AND e.sig_signature_id IS NOT NULL AND e.sig_signature <> ''
    ORDER BY e.sig_signature_id, e.event_time DESC, e.id
""")

# For this one transaction, instead of the limit that the engine gave the connection.
_GIVE_UP_AFTER: Final = text("SELECT set_config('statement_timeout', :ms, true)")


def _answer(address: str) -> str:
    return json.dumps({"dns": {"answers": [{"rdata": address}]}})


class SqlAddressBook:
    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        patience_ms: int = _PATIENCE_MS,
    ) -> None:
        self._sessions = session_factory
        self._patience_ms = patience_ms

    async def names(
        self, addresses: Sequence[str], *, device: str | None, since: datetime, until: datetime
    ) -> tuple[NameSeen, ...]:
        if not addresses:
            return ()
        rows = await self._read(
            _NAMES,
            {
                "addresses": list(addresses),
                "answers": [_answer(address) for address in addresses],
                # An IPv6 address in an answer is written out in full.
                "in_full": [_answer(ip_address(a).exploded) for a in addresses],
                "device": device,
                "since": since,
                "until": until,
                "each": _RECORDS_EACH,
            },
        )
        return tuple(
            NameSeen(row.address, row.name, NameSource(row.source), row.times) for row in rows
        )

    async def first_contacts(self, services: Sequence[Service]) -> dict[Service, FirstContact]:
        if not services:
            return {}
        rows = await self._read(
            _FIRST_CONTACTS,
            {
                "devices": [service.device for service in services],
                "networks": [service.network for service in services],
                "ports": [service.port for service in services],
            },
        )
        return {
            Service(row.device, row.network, row.port): FirstContact(row.at, row.since)
            for row in rows
        }

    async def signatures(self, alerts: Sequence[UUID]) -> tuple[SignatureName, ...]:
        if not alerts:
            return ()
        rows = await self._read(_SIGNATURES, {"alerts": list(alerts)})
        return tuple(SignatureName(row.id, row.text) for row in rows)

    async def _read(
        self, statement: TextClause, values: Mapping[str, object]
    ) -> Sequence[Row[Any]]:
        try:
            async with self._sessions() as session, session.begin():
                await session.execute(_GIVE_UP_AFTER, {"ms": str(self._patience_ms)})
                return (await session.execute(statement, values)).all()
        except DBAPIError as error:
            if sqlstate_of(error) != STATEMENT_TIMEOUT:
                raise
            logger.warning("address_lookup_given_up", extra={"after_ms": self._patience_ms})
            return ()
