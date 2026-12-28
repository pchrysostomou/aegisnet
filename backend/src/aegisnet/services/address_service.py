"""What is on record about the addresses of some alerts, for whoever reads them (ADR-049)."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import timedelta
from ipaddress import ip_address
from typing import Final

from aegisnet.domain.known_services import services_of
from aegisnet.domain.names import addresses_in, best
from aegisnet.domain.ports import AddressBook, AddressFacts, AlertRecord

NAMES_FROM: Final = timedelta(days=1)
"""How long before an alert a device may have asked for the name of the server it calls. It does so
once, and then keeps the connection or the address."""


def _device(entity: str) -> str | None:
    try:
        return str(ip_address(entity))
    except ValueError:
        return None


class AddressService:
    def __init__(self, book: AddressBook) -> None:
        self._book = book

    async def about(self, alerts: Sequence[AlertRecord]) -> AddressFacts:
        """The names and first contacts for alerts about one entity, which is what a case holds."""
        if not alerts:
            return AddressFacts()
        entity = alerts[0].entity_value
        seen = await self._book.names(
            addresses_in(entity, (alert.evidence for alert in alerts)),
            device=_device(entity),
            since=min(alert.first_seen for alert in alerts) - NAMES_FROM,
            until=max(alert.last_seen for alert in alerts),
        )
        services = services_of((a.rule_id, a.entity_value, a.evidence) for a in alerts)
        return AddressFacts(best(seen), await self._book.first_contacts(services))
