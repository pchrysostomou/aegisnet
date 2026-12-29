"""Ports: what a use-case needs from the outside world, as Protocols and value objects.

Ports are abstract and pure, so they live in the domain: services call them, adapters
implement them, and the layering contract (entrypoints over services over adapters over
domain) holds in both directions (ADR-014). The ingest service writes through
:class:`IngestStore`; the production implementation is
:class:`aegisnet.adapters.db.ingest_store.SqlIngestStore`, tests use an in-memory fake.
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field, fields
from datetime import datetime
from typing import Any, Final, Protocol
from uuid import UUID

from aegisnet.domain.assets import AssetPatch, AssetSpec, IPAddress, IPNetwork, NetworkRecord
from aegisnet.domain.enums import (
    AlertAssetRole,
    AlertStatus,
    AssetEnvironment,
    AuditResult,
    BaselineMetric,
    BriefSource,
    BriefStatus,
    DetectorRunStatus,
    EntityType,
    EventType,
    IncidentAlertSource,
    IncidentStatus,
    IngestMethod,
    IngestStatus,
    NameSource,
    RejectReason,
    SampleRole,
    SensorProblem,
    ServiceTokenRole,
    SourceType,
    TimelineEntryType,
    Unfinished,
    UserRole,
)
from aegisnet.domain.incidents import Window
from aegisnet.domain.models import NormalizedEvent, Reject
from aegisnet.domain.pagination import DEFAULT_LIMIT


@dataclass(frozen=True)
class Page[T]:
    """One page of a keyset-paginated list; ``next_cursor`` is ``None`` on the last page."""

    items: tuple[T, ...]
    next_cursor: str | None = None


@dataclass(frozen=True, slots=True)
class BatchProvenance:
    """Who loaded what, from where (FR-1.6, T-1.8)."""

    source_type: SourceType
    source_label: str
    ingest_method: IngestMethod
    dataset_id: str | None = None
    dataset_licence: str | None = None
    dataset_citation: str | None = None
    actor_user_id: UUID | None = None
    actor_token_id: UUID | None = None


@dataclass(frozen=True, slots=True)
class BatchCounts:
    received: int = 0
    stored: int = 0
    duplicate: int = 0
    rejected: int = 0


@dataclass(frozen=True, slots=True)
class BatchSummary:
    batch_id: UUID
    status: IngestStatus
    source_label: str
    dataset_id: str | None
    counts: BatchCounts
    started_at: datetime
    finished_at: datetime | None
    source_type: SourceType = SourceType.suricata_eve


@dataclass(frozen=True, slots=True)
class ImportedBatch(BatchSummary):
    """A batch as the import that has just read its file knows it."""

    hours: frozenset[datetime] = frozenset()
    """The start of every hour in which something happened that its good lines tell of, whether
    they were new or already stored."""

    @classmethod
    def of(cls, batch: BatchSummary, hours: Iterable[datetime]) -> ImportedBatch:
        known = {item.name: getattr(batch, item.name) for item in fields(batch)}
        return cls(**known, hours=frozenset(hours))


@dataclass(frozen=True, slots=True)
class RejectedLine:
    line_number: int
    reject: Reject


OPEN_BATCH: Final = (IngestStatus.received, IngestStatus.normalizing)
"""A batch that somebody still has to finish."""


class IngestStore(Protocol):
    """Persistence for one ingest batch. Every method is one short transaction."""

    async def open_batch(
        self, provenance: BatchProvenance, started_at: datetime, batch_id: UUID | None = None
    ) -> UUID: ...

    async def mark_normalizing(self, batch_id: UUID, now: datetime) -> None: ...

    async def store_events(
        self, batch_id: UUID, events: Sequence[NormalizedEvent], ingested_at: datetime
    ) -> int:
        """Insert, skipping any ``event_hash`` already present. Returns how many were new."""
        ...

    async def count_events(self, batch_id: UUID, start: datetime, end: datetime) -> int:
        """How many events in ``[start, end)`` this batch was the first to bring."""
        ...

    async def store_rejects(self, batch_id: UUID, rejects: Sequence[RejectedLine]) -> None:
        """Insert, skipping any line number that the batch has already."""
        ...

    async def finish_batch(
        self, batch_id: UUID, status: IngestStatus, counts: BatchCounts, finished_at: datetime
    ) -> None: ...

    async def abandon_batch(
        self, batch_id: UUID, now: datetime, idle_since: datetime | None = None
    ) -> bool:
        """Mark a batch as failed if it is still open and, when ``idle_since`` is given, if nobody
        has begun or gone on with it after that. Both are asked in the statement itself, because
        somebody may be beginning or finishing it at this moment."""
        ...

    async def idle_batches(self, since: datetime) -> Sequence[UUID]:
        """The open batches that nobody has begun or gone on with after ``since``."""
        ...

    async def get_batch(self, batch_id: UUID) -> BatchSummary | None: ...

    async def list_batches(self, query: BatchFilter) -> Page[BatchSummary]: ...

    async def list_rejects(
        self, batch_id: UUID, *, limit: int, cursor: str | None
    ) -> Page[RejectRow]: ...


@dataclass(frozen=True, slots=True)
class BatchFilter:
    status: IngestStatus | None = None
    source_label: str | None = None
    time_from: datetime | None = None
    time_to: datetime | None = None
    limit: int = DEFAULT_LIMIT
    cursor: str | None = None


@dataclass(frozen=True, slots=True)
class RejectRow:
    line_number: int
    reason: RejectReason
    detail: str
    raw_excerpt: str | None
    created_at: datetime


# ---------------------------------------------------------------- assets (FR-3)


@dataclass(frozen=True, slots=True)
class NetworkView:
    id: UUID
    cidr: IPNetwork
    is_primary: bool


@dataclass(frozen=True, slots=True)
class AssetRecord:
    id: UUID
    hostname: str | None
    environment: AssetEnvironment
    owner: str | None
    criticality: int
    tags: tuple[str, ...]
    description: str | None
    is_active: bool
    created_at: datetime
    updated_at: datetime
    networks: tuple[NetworkView, ...]


@dataclass(frozen=True, slots=True)
class AssetFilter:
    environment: AssetEnvironment | None = None
    criticality_min: int | None = None
    tag: str | None = None
    q: str | None = None
    include_inactive: bool = False
    limit: int = DEFAULT_LIMIT
    cursor: str | None = None


@dataclass(frozen=True, slots=True)
class ResolvedAsset:
    asset: AssetRecord
    matched_cidr: IPNetwork


class AssetStore(Protocol):
    async def create(self, spec: AssetSpec, now: datetime) -> AssetRecord: ...

    async def create_many(
        self, specs: Sequence[AssetSpec], now: datetime
    ) -> tuple[AssetRecord, ...]:
        """All or nothing."""
        ...

    async def get(self, asset_id: UUID) -> AssetRecord | None: ...

    async def get_by_hostname(self, hostname: str) -> AssetRecord | None: ...

    async def list(self, query: AssetFilter) -> Page[AssetRecord]: ...

    async def update(
        self, asset_id: UUID, patch: AssetPatch, now: datetime
    ) -> AssetRecord | None: ...

    async def deactivate(self, asset_id: UUID, now: datetime) -> AssetRecord | None: ...

    async def networks(self, *, active_only: bool = True) -> tuple[NetworkRecord, ...]: ...

    async def resolve(self, address: IPAddress) -> ResolvedAsset | None: ...

    async def resolve_many(
        self, addresses: Collection[IPAddress]
    ) -> Mapping[IPAddress, ResolvedAsset]:
        """The same for many, with one question. An address that nobody has is not in the answer."""
        ...


# ---------------------------------------------------------------- events, read-only (M1 API)


@dataclass(frozen=True, slots=True)
class EventQuery:
    time_from: datetime
    time_to: datetime
    event_types: tuple[EventType, ...] = ()
    src_ip: IPAddress | IPNetwork | None = None
    dest_ip: IPAddress | IPNetwork | None = None
    dest_ports: tuple[int, ...] = ()
    flow_id: int | None = None
    batch_id: UUID | None = None
    asset_id: UUID | None = None
    limit: int = DEFAULT_LIMIT
    cursor: str | None = None
    include_payload: bool = False


@dataclass(frozen=True, slots=True)
class EventRow:
    id: UUID
    batch_id: UUID
    event_time: datetime
    ingested_at: datetime
    event_type: EventType
    flow_id: int | None
    src_ip: IPAddress | None
    dest_ip: IPAddress | None
    src_port: int | None
    dest_port: int | None
    proto: str | None
    app_proto: str | None
    bytes_toserver: int | None
    bytes_toclient: int | None
    pkts_toserver: int | None
    pkts_toclient: int | None
    dns_query: str | None
    dns_rrtype: str | None
    dns_rcode: str | None
    http_host: str | None
    http_url_path: str | None
    sig_signature: str | None
    sig_category: str | None
    sig_signature_id: int | None
    sig_severity: int | None
    payload: dict[str, Any] | None
    source_type: SourceType = SourceType.suricata_eve
    source_label: str = ""
    tcp_flags_toserver: int | None = None
    """This and the six below come out of the stored record. They are filled where a detection
    window is loaded and ``None`` everywhere else. A flow's flags say whether anybody answered."""
    tcp_flags_toclient: int | None = None
    direction: str | None = None
    """Of an alert, which side's packet raised it. After ``to_client`` it was the server's, and
    ``src_ip`` is the server."""
    publisher_severity: str | None = None
    """Of an alert, how bad whoever published the signature calls what it matches. This is not
    ``sig_severity``, which belongs to the signature's class."""
    publisher_confidence: str | None = None
    """And how often they say that it is right: high, medium or low."""
    http_status: int | None = None
    """Of an alert about a web page, what the server answered: 200 is a page, 301 sends the caller
    to another one and 404 says that there is none."""
    wrapped_in: tuple[IPAddress, IPAddress] | None = None
    """Of an alert whose packet came inside another one, who had sent that one and to whom."""


@dataclass(frozen=True, slots=True)
class EventStats:
    total: int
    by_type: tuple[tuple[str, int], ...]
    by_hour: tuple[tuple[datetime, int], ...]


class EventReadStore(Protocol):
    async def query(self, query: EventQuery) -> Page[EventRow]: ...

    async def get(self, event_id: UUID, *, include_payload: bool) -> EventRow | None: ...

    async def stats(self, query: EventQuery) -> EventStats: ...


# ---------------------------------------------------------------- detection (M2, FR-4/FR-5)


@dataclass(frozen=True, slots=True)
class RuleRecord:
    id: UUID
    rule_id: str
    name: str
    version: int
    enabled: bool
    base_severity: int
    window_seconds: int
    params: dict[str, Any]
    description: str
    mitre_hint: str | None
    updated_at: datetime


class RuleStore(Protocol):
    async def upsert(
        self,
        *,
        rule_id: str,
        name: str,
        version: int,
        base_severity: int,
        window_seconds: int,
        params: dict[str, Any],
        description: str,
        mitre_hint: str | None,
        now: datetime,
    ) -> RuleRecord:
        """Insert the rule or bring its row up to the code's version; ``enabled`` is the
        operator's and is never touched here."""
        ...

    async def list(self) -> tuple[RuleRecord, ...]: ...


@dataclass(frozen=True, slots=True)
class DetectorRunRecord:
    id: UUID
    rule_id: str
    window_start: datetime
    window_end: datetime
    events_examined: int
    alerts_created: int
    status: DetectorRunStatus
    error_detail: str | None
    duration_ms: int
    created_at: datetime


class DetectorRunStore(Protocol):
    async def record(
        self,
        *,
        rule_id: str,
        window_start: datetime,
        window_end: datetime,
        events_examined: int,
        alerts_created: int,
        status: DetectorRunStatus,
        error_detail: str | None,
        duration_ms: int,
        now: datetime,
    ) -> DetectorRunRecord: ...

    async def list(self, *, limit: int) -> tuple[DetectorRunRecord, ...]:
        """Newest first."""
        ...


@dataclass(frozen=True, slots=True)
class NewAlert:
    """What the sweep hands the store; ``dedup_key`` decides whether a row is created."""

    rule_id: str
    rule_version: int
    dedup_key: str
    severity: int
    confidence: float
    severity_rationale: dict[str, Any]
    entity_type: EntityType
    entity_value: str
    first_seen: datetime
    last_seen: datetime
    evidence: dict[str, Any]
    event_count: int
    samples: tuple[tuple[UUID, SampleRole], ...]
    assets: tuple[tuple[UUID, AlertAssetRole], ...]


@dataclass(frozen=True, slots=True)
class AlertRecord:
    id: UUID
    rule_id: str
    rule_version: int
    dedup_key: str
    severity: int
    confidence: float
    severity_rationale: dict[str, Any]
    entity_type: EntityType
    entity_value: str
    first_seen: datetime
    last_seen: datetime
    evidence: dict[str, Any]
    event_count: int
    status: AlertStatus
    created_at: datetime


@dataclass(frozen=True, slots=True)
class SensorObservation:
    sample_id: UUID
    event_id: UUID
    batch_id: UUID
    source_type: SourceType
    source_label: str
    sensor_uid: str | None
    event_time: datetime
    event_type: EventType
    src_ip: str | None
    dest_ip: str | None
    src_port: int | None
    dest_port: int | None
    proto: str | None
    bytes_toserver: int | None
    dns_query: str | None
    sig_signature: str | None
    sig_signature_id: int | None


@dataclass(frozen=True, slots=True, order=True)
class Service:
    """What D-004 calls one relationship: a device, the network it calls, and the port."""

    device: str
    network: str
    port: int

    def __str__(self) -> str:
        return f"{self.device} -> {self.network} port {self.port}"


@dataclass(frozen=True, slots=True)
class FirstContact:
    """How far back the stored events know a service, and the device that uses it."""

    at: datetime
    device_since: datetime
    """Since when the records of the device are whole. The two can be compared: a service that is
    younger than this is new to the device."""


@dataclass(frozen=True, slots=True)
class AddressName:
    """A name that a device asked for when it reached this address, or the one in the inventory."""

    address: str
    name: str
    source: NameSource


@dataclass(frozen=True, slots=True)
class NameSeen(AddressName):
    times: int = 1


@dataclass(frozen=True, slots=True)
class SignatureName:
    """What the publisher of a signature says that it recognises. For malware, that is its name."""

    id: int
    text: str


@dataclass(frozen=True, slots=True)
class AddressFacts:
    """What was found for the addresses and the signatures of some alerts."""

    names: tuple[AddressName, ...] = ()
    first_contacts: Mapping[Service, FirstContact] = field(default_factory=dict)
    signatures: tuple[SignatureName, ...] = ()


class AddressBook(Protocol):
    """What is on record about an address besides the alert. Looked up when somebody reads."""

    async def names(
        self, addresses: Sequence[str], *, device: str | None, since: datetime, until: datetime
    ) -> tuple[NameSeen, ...]:
        """The names in the inventory, and those that ``device`` asked for in that time."""
        ...

    async def first_contacts(self, services: Sequence[Service]) -> dict[Service, FirstContact]: ...

    async def signatures(self, alerts: Sequence[UUID]) -> tuple[SignatureName, ...]:
        """Every signature of which one of these alerts keeps a match, by its number."""
        ...


@dataclass(frozen=True, slots=True)
class KnownServiceRecord:
    """A regular connection that is not reported, and what is known about who decided it."""

    id: UUID
    service: Service
    incident_id: UUID
    case_number: str
    closure_reason: str | None
    """What was written when that case was closed: whose service it is, usually."""
    created_by: UUID | None
    created_at: datetime
    removed_by: UUID | None
    removed_at: datetime | None
    last_seen: datetime | None
    """When it was last at work since then; ``None`` if it has not been."""
    last_alert_id: UUID | None


@dataclass(frozen=True, slots=True)
class CaseRef:
    id: UUID
    case_number: str


@dataclass(frozen=True, slots=True)
class AlertDetail:
    alert: AlertRecord
    events: tuple[tuple[UUID, SampleRole], ...]
    assets: tuple[tuple[UUID, AlertAssetRole], ...]
    observations: tuple[SensorObservation, ...] = ()
    case: CaseRef | None = None
    known_service: KnownServiceRecord | None = None
    """Why nobody was told: this alert is about a service that somebody knows."""


@dataclass(frozen=True, slots=True)
class AlertFilter:
    severity_min: int | None = None
    rule_id: str | None = None
    entity_type: EntityType | None = None
    entity_value: str | None = None
    status: AlertStatus | None = None
    time_from: datetime | None = None
    time_to: datetime | None = None
    limit: int = DEFAULT_LIMIT
    cursor: str | None = None


class AlertStore(Protocol):
    async def create_many(self, alerts: Sequence[NewAlert], now: datetime) -> int:
        """Insert what is new by ``dedup_key`` with its sampled events and assets; returns
        how many rows were created.

        An alert already stored keeps its links and its beginning. Its ``last_seen`` moves on
        when this result saw it later, and it takes over what this result measured, severity
        included, when that covers more events and is no milder (ADR-044). What an analyst
        decided about its case is respected: after a closure as a false positive or as benign
        the alert stays as it was, and after a closure as a true positive activity seen since
        then is raised as a new alert. A signature that had not matched when the case was closed
        was not judged, and is raised as a new alert either way (ADR-046).

        An alert about a service that somebody knows is stored as ``suppressed``, so that no
        case is opened for it. Once that is taken back, activity seen since then is raised as a
        new alert as well (ADR-048)."""
        ...

    async def expected(self, alerts: Sequence[NewAlert]) -> frozenset[str]:
        """The keys of those that are about a service that somebody knows, so that nobody is told
        of them (ADR-048)."""
        ...

    async def stored(self, keys: Collection[str]) -> Mapping[str, tuple[datetime, int]]:
        """Those of the keys that an alert is stored under, with how far it has grown: when it was
        last seen, and from how many events."""
        ...

    async def list(self, query: AlertFilter) -> Page[AlertRecord]: ...

    async def get(
        self, alert_id: UUID, *, include_observations: bool = False
    ) -> AlertDetail | None: ...


class KnownServiceStore(Protocol):
    async def list(self, *, limit: int, cursor: str | None) -> Page[KnownServiceRecord]:
        """What is known at the moment, newest first."""
        ...

    async def forget(
        self, service_id: UUID, *, by: UUID | None, now: datetime
    ) -> KnownServiceRecord | None:
        """Have this service reported again. ``None`` when it is not known, or no longer. The row
        stays, stamped, because it says who had decided what (ADR-048)."""
        ...


# ---------------------------------------------------------------- incidents (M3, ADR-023)

DETAIL_TIMELINE_LIMIT: Final = 200
"""How much of a case's story one detail response carries. Past this the timeline endpoint
is the way to read it, so a case that ran for a week is bounded without being truncated."""


@dataclass(frozen=True, slots=True)
class IncidentRecord:
    id: UUID
    case_number: str
    title: str
    severity: int
    severity_rationale: dict[str, Any]
    status: IncidentStatus
    primary_asset_id: UUID | None
    correlation_key: str
    window_start: datetime
    window_end: datetime
    distinct_rule_count: int
    assigned_to: UUID | None
    closed_at: datetime | None
    closure_reason: str | None
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class NewTimelineEntry:
    """A line to append to a case's story. `alert_id` is set for `alert_fired`, which is what
    the UNIQUE constraint uses to keep a re-run from saying the same thing twice."""

    occurred_at: datetime
    entry_type: TimelineEntryType
    summary: str
    detail: dict[str, Any] = field(default_factory=dict)
    alert_id: UUID | None = None
    actor_user_id: UUID | None = None


@dataclass(frozen=True, slots=True)
class NewIncident:
    """A case to open, with the alerts that justify it. The case number is allocated by the
    store from a sequence, because two runs asking for "the next one" must not both get it."""

    correlation_key: str
    title: str
    severity: int
    severity_rationale: dict[str, Any]
    window_start: datetime
    window_end: datetime
    distinct_rule_count: int
    alert_ids: tuple[UUID, ...]
    primary_asset_id: UUID | None = None


@dataclass(frozen=True, slots=True)
class TimelineEntryRecord:
    id: UUID
    incident_id: UUID
    occurred_at: datetime
    entry_type: TimelineEntryType
    summary: str
    detail: dict[str, Any]
    alert_id: UUID | None
    actor_user_id: UUID | None
    created_at: datetime
    actor_name: str | None = None
    """What that account is called when the entry is read. Nothing stores it a second time."""


@dataclass(frozen=True, slots=True)
class NoteRecord:
    """What an analyst wrote on a case. Never edited (ADR-024): a note is a record of what
    somebody thought at the time, and a rewritten one is a worse witness than a wrong one."""

    id: UUID
    incident_id: UUID
    author_id: UUID | None
    body: str
    created_at: datetime
    author_name: str | None = None


@dataclass(frozen=True, slots=True)
class IncidentDetail:
    incident: IncidentRecord
    alert_ids: tuple[UUID, ...]
    timeline: tuple[TimelineEntryRecord, ...]
    alerts: tuple[AlertRecord, ...] = ()
    """The linked alerts themselves, so opening a case is one call rather than one per alert."""
    timeline_truncated: bool = False
    """The timeline here is the newest ``DETAIL_TIMELINE_LIMIT`` entries. When this is true the
    case has more of a story than the detail carries, and the timeline endpoint has the rest."""
    services: tuple[CaseService, ...] = ()
    """The regular connections that this case is about, which its closure can make known."""
    revision: int = 0
    """How much there is to judge: how severe its alerts are, and the signatures that each of
    them has a match of. Neither ever becomes less: an alert takes over nothing that is milder
    (ADR-044), and retention keeps the records that an alert points at. So the same number means
    that nothing has joined the case and that nothing in it has become worse."""


@dataclass(frozen=True, slots=True)
class CaseService:
    service: Service
    known_since: datetime | None
    """``None`` while it is reported."""


@dataclass(frozen=True, slots=True)
class StatusMoved:
    """A case after its status changed, and what that did to the services it is about."""

    incident: IncidentRecord
    remembered: tuple[Service, ...] = ()
    """Not known before, and known since this closure."""
    taken_back: tuple[Service, ...] = ()
    """Known since this case was closed, and reported again now that it is open."""


@dataclass(frozen=True, slots=True)
class IncidentFilter:
    status: IncidentStatus | None = None
    open_only: bool = False
    severity_min: int | None = None
    correlation_key: str | None = None
    limit: int = DEFAULT_LIMIT
    cursor: str | None = None


class IncidentStore(Protocol):
    def exclusive(self) -> AbstractAsyncContextManager[None]:
        """Held for a whole correlation run, so that runs take turns. Whether to open a case is
        a question about what is already there; two runs asking it at once would both be told
        that nothing is, and one of them would open a case with no alert in it."""
        ...

    async def open_case(
        self,
        incident: NewIncident,
        entries: Sequence[NewTimelineEntry],
        *,
        now: datetime,
        source: IncidentAlertSource = IncidentAlertSource.correlation_engine,
    ) -> IncidentRecord:
        """Allocate a case number, create the case, link its alerts and write its story."""
        ...

    async def open_near(self, correlation_key: str, near: Window) -> tuple[IncidentRecord, ...]:
        """The cases for this entity that are still open and were active at some time in this
        window, the latest first. A closed case is never among them: it must not absorb new
        alerts (ADR-023)."""
        ...

    async def closed_near(self, correlation_key: str, near: Window) -> tuple[IncidentRecord, ...]:
        """The *closed* ones, likewise. Never extended — a new case is opened beside them and
        names the latest, so the judgement somebody already made stays where they left it
        (ADR-023)."""
        ...

    async def extend(
        self,
        incident_id: UUID,
        alert_ids: Sequence[UUID],
        entries: Sequence[NewTimelineEntry],
        *,
        window: Window,
        now: datetime,
        source: IncidentAlertSource = IncidentAlertSource.correlation_engine,
    ) -> int:
        """Add alerts to an open case and grow it; returns how many links were new. The title,
        the severity and the rule count are derived again from every alert the case now holds,
        so a caller cannot describe a case by its newest alerts alone."""
        ...

    async def follow_alerts(self, now: datetime) -> int:
        """Bring every open case up to its alerts; returns how many cases changed. Its end moves
        on to the last time one of them was seen, never past the span a case may cover, and its
        severity rises with theirs. An alert that is still going keeps its case current without
        a new alert having to say so."""
        ...

    async def already_linked(self, alert_ids: Sequence[UUID]) -> set[UUID]:
        """Of these alerts, the ones already in some case. One alert belongs to one case."""
        ...

    async def set_status(
        self,
        incident_id: UUID,
        *,
        expected: IncidentStatus,
        target: IncidentStatus,
        closure_reason: str | None,
        entry: NewTimelineEntry,
        now: datetime,
        remember_services: bool = False,
        revision: int | None = None,
    ) -> StatusMoved | None:
        """Move a case from ``expected`` to ``target`` and write ``entry`` in the same
        transaction, or return ``None`` because the case was no longer in ``expected``.

        The expected status is part of the write rather than something the caller checked
        first: two analysts deciding at the same moment is the ordinary case in a shift
        handover, and the one who loses must be told, not silently overwritten (T-2.3).

        A closure judges the case. With a ``revision`` it is refused in the same way when the
        case holds more by now than whoever closes it has seen.

        ``remember_services`` makes every regular connection of the case known as it closes.
        A case that is opened again takes back what it had made known (ADR-048).
        """
        ...

    async def add_note(
        self,
        incident_id: UUID,
        *,
        body: str,
        author_id: UUID | None,
        entry: NewTimelineEntry,
        now: datetime,
    ) -> NoteRecord | None:
        """Append a note and its timeline line together; ``None`` when there is no such case."""
        ...

    async def add_timeline_entry(
        self, incident_id: UUID, entry: NewTimelineEntry, *, now: datetime
    ) -> None:
        """Append one line. For things that happen *to* a case without changing it — a brief
        being generated, an alert being linked — where there is no status move to carry it.

        ``report_exported`` is deliberately never written here: an export changes nothing,
        so it is audited and left out of the case's own story (ADR-032)."""
        ...

    async def list_notes(
        self, incident_id: UUID, *, limit: int, cursor: str | None
    ) -> Page[NoteRecord]:
        """Newest first, keyset-paginated."""
        ...

    async def list_timeline(
        self, incident_id: UUID, *, limit: int, cursor: str | None
    ) -> Page[TimelineEntryRecord]:
        """The whole story in the order it happened, keyset-paginated so a long case stays
        reachable past whatever the detail response carries."""
        ...

    async def list(self, query: IncidentFilter) -> Page[IncidentRecord]: ...

    async def get(
        self, incident_id: UUID, *, timeline_limit: int = DETAIL_TIMELINE_LIMIT
    ) -> IncidentDetail | None: ...

    async def get_by_case_number(
        self, case_number: str, *, timeline_limit: int = DETAIL_TIMELINE_LIMIT
    ) -> IncidentDetail | None: ...

    async def is_from_datasets(self, incident_id: UUID) -> bool:
        """Whether every event kept as evidence in this case came in with a registered dataset,
        so that the case is a demonstration or a measurement and nobody's own network. A case
        without a single event on record is not called one."""
        ...


# ---------------------------------------------------------------- briefs (M5, ADR-031)


@dataclass(frozen=True, slots=True)
class CitationRecord:
    citation_id: int
    url: str
    title: str


@dataclass(frozen=True, slots=True)
class NewBrief:
    """One attempt, complete or failed. The store allocates the version, because two requests
    asking for "the next one" must not both get it."""

    incident_id: UUID
    status: BriefStatus
    source: BriefSource
    packet_hash: str
    packet_truncated: bool
    model: str | None = None
    summary: str | None = None
    limitations: str | None = None
    claims: list[dict[str, Any]] = field(default_factory=list)
    recommendations: list[dict[str, Any]] = field(default_factory=list)
    has_unverified: bool = False
    failure_reason: str | None = None
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    requested_by: UUID | None = None
    citations: tuple[CitationRecord, ...] = ()


@dataclass(frozen=True, slots=True)
class BriefRecord:
    id: UUID
    incident_id: UUID
    version: int
    status: BriefStatus
    source: BriefSource
    packet_hash: str
    packet_truncated: bool
    model: str | None
    summary: str | None
    limitations: str | None
    claims: list[dict[str, Any]]
    recommendations: list[dict[str, Any]]
    has_unverified: bool
    failure_reason: str | None
    prompt_tokens: int | None
    completion_tokens: int | None
    requested_by: UUID | None
    created_at: datetime
    citations: tuple[CitationRecord, ...] = ()


class BriefStore(Protocol):
    """Append-only. There is no update and no delete, because a brief is a record of what a
    model said and of exactly what was sent to get it (ADR-031)."""

    async def create(self, brief: NewBrief, now: datetime) -> BriefRecord:
        """Allocate the next version for this case and write the brief with its citations."""
        ...

    async def list(self, incident_id: UUID) -> tuple[BriefRecord, ...]:
        """Newest version first."""
        ...

    async def get(self, incident_id: UUID, version: int) -> BriefRecord | None: ...

    async def latest(self, incident_id: UUID) -> BriefRecord | None: ...


@dataclass(frozen=True, slots=True)
class BaselineRecord:
    id: UUID
    asset_id: UUID
    metric: BaselineMetric
    window_days: int
    mean: float
    stddev: float
    p95: float
    sample_count: int
    computed_at: datetime


class BaselineStore(Protocol):
    async def upsert(
        self,
        *,
        asset_id: UUID,
        metric: BaselineMetric,
        window_days: int,
        mean: float,
        stddev: float,
        p95: float,
        sample_count: int,
        now: datetime,
    ) -> BaselineRecord: ...

    async def list(self, *, metric: BaselineMetric | None = None) -> tuple[BaselineRecord, ...]: ...


class OutboundHistoryStore(Protocol):
    async def hourly_outbound_bytes(
        self,
        networks: Sequence[IPNetwork],
        start: datetime,
        end: datetime,
        *,
        home: Sequence[IPNetwork] = (),
    ) -> tuple[tuple[datetime, int], ...]:
        """``(hour, bytes_toserver)`` per hour for flows whose source lies in any of
        ``networks`` and whose destination is neither internal nor in one of the operator's own
        public networks (``home``), oldest first; hours with no such flow are omitted."""
        ...


class EventWindowStore(Protocol):
    async def load(
        self, start: datetime, end: datetime, *, max_events: int
    ) -> tuple[tuple[EventRow, ...], bool]:
        """Events with ``start <= event_time < end`` ordered by ``(event_time, id)``, at most
        ``max_events`` of them; the flag says whether the cap cut the window short."""
        ...


# ---------------------------------------------------------------- users, tokens (FR-10)


@dataclass(frozen=True, slots=True)
class UserRecord:
    id: UUID
    email: str
    display_name: str
    password_hash: str
    role: UserRole
    is_active: bool
    failed_login_count: int
    locked_until: datetime | None
    last_login_at: datetime | None
    created_at: datetime
    session_epoch: int = 0
    """Every session carries it; one that carries an older number is over (ADR-040)."""
    mfa_salt: bytes | None = None
    mfa_enabled_at: datetime | None = None

    @property
    def mfa_enabled(self) -> bool:
        return self.mfa_enabled_at is not None

    def is_locked(self, now: datetime) -> bool:
        return self.locked_until is not None and self.locked_until > now


class UserStore(Protocol):
    async def create(
        self, email: str, display_name: str, password_hash: str, role: UserRole, now: datetime
    ) -> UserRecord: ...

    async def get(self, user_id: UUID) -> UserRecord | None: ...

    async def get_by_email(self, email: str) -> UserRecord | None: ...

    async def settle(
        self, user_id: UUID, now: datetime, judge: Callable[[UserRecord], UserRecord]
    ) -> tuple[UserRecord, UserRecord]:
        """Let ``judge`` decide one attempt to sign in on the account as it is now, and keep what
        that makes of its failure count, its lock and its last sign-in. Returns the account before
        and after.

        One attempt at a time for each account. Checking a password takes long enough for many
        more to arrive, and all of them have read the account before the first is counted (T-2.1).
        """
        ...

    async def unlock(self, email: str, now: datetime) -> UserRecord | None:
        """Clear the account lock and append its operator audit entry atomically."""
        ...

    async def change(
        self,
        email: str,
        now: datetime,
        *,
        role: UserRole | None = None,
        active: bool | None = None,
        name: str | None = None,
    ) -> UserRecord | None:
        """The operator's: another role or name, or the account closed or reopened, with its audit
        entry. It says that the name is new and not what it was: rows are kept, names may go.
        Closing it also ends every session and any reset code, so reopening it brings none of them
        back. ``None`` when there is no such user."""
        ...

    async def list(self) -> tuple[UserRecord, ...]: ...

    # Each of the following is one transaction. Those that change how somebody signs in also
    # raise ``session_epoch``, so the change and the end of every session are the same event.

    async def begin_mfa(self, user_id: UUID, salt: bytes, now: datetime) -> bool:
        """Keep ``salt`` for a set-up still waiting for its first code, replacing any earlier
        one. False when two-step sign-in is already on."""
        ...

    async def enable_mfa(
        self, user_id: UUID, salt: bytes, step: int, codes: Sequence[bytes], now: datetime
    ) -> bool:
        """Turn it on with these recovery codes, and spend ``step``. False when it is on
        already or ``salt`` is no longer the one waiting."""
        ...

    async def disable_mfa(self, user_id: UUID, now: datetime) -> bool:
        """Turn it off and spend the recovery codes left. False when it was not on."""
        ...

    async def reset_mfa(self, email: str, now: datetime) -> UserRecord | None:
        """The operator's version for a lost phone, with its audit entry. ``None`` when there
        is no such user or two-step sign-in is not on."""
        ...

    async def spend_step(self, user_id: UUID, step: int) -> bool:
        """Accept a code's time step if it is later than the last one accepted. Comparing and
        storing are one statement, so two requests with the same code cannot both win."""
        ...

    async def spend_recovery_code(self, user_id: UUID, code_hash: bytes, now: datetime) -> bool:
        """Use up one of the codes left. False when it is not one of them."""
        ...

    async def recovery_codes_left(self, user_id: UUID) -> int: ...

    async def set_password(self, user_id: UUID, password_hash: str, now: datetime) -> None:
        """Store it, clear the lock, and spend any reset code still open."""
        ...

    async def issue_reset(
        self, email: str, code_hash: bytes, now: datetime, expires_at: datetime
    ) -> UserRecord | None:
        """Store a reset code with its audit entry, in place of any still open. ``None`` when
        there is no active user with that address."""
        ...

    async def open_reset(self, code_hash: bytes, now: datetime) -> UUID | None:
        """Whose reset code this is, if it could still be used."""
        ...

    async def redeem_reset(self, code_hash: bytes, password_hash: str, now: datetime) -> bool:
        """Spend the code and set the password, or do neither."""
        ...


@dataclass(frozen=True, slots=True)
class RefreshTokenRecord:
    id: UUID
    user_id: UUID
    token_hash: bytes
    issued_at: datetime
    expires_at: datetime
    rotated_to: UUID | None
    revoked_at: datetime | None
    session_epoch: int = 0


class RefreshTokenStore(Protocol):
    async def create(
        self,
        user_id: UUID,
        token_hash: bytes,
        issued_at: datetime,
        expires_at: datetime,
        user_agent_hash: bytes | None,
        ip_hash: bytes | None,
        session_epoch: int,
    ) -> RefreshTokenRecord: ...

    async def get_by_hash(self, token_hash: bytes) -> RefreshTokenRecord | None: ...

    async def rotate(self, old_id: UUID, new_id: UUID, now: datetime) -> bool:
        """Mark ``old_id`` rotated to ``new_id`` and revoked. False, with nothing changed, when it
        was spent or revoked already: of two uses at the same moment only one gets it."""
        ...

    async def revoke_chain(self, token_id: UUID, now: datetime) -> int:
        """Revoke ``token_id`` and every token it was rotated into. Returns how many."""
        ...

    async def is_open(self, token_id: UUID) -> bool:
        """Whether the session that ``token_id`` began or carried on is still going: the token it
        ends in has not been revoked. False for a token that does not exist."""
        ...


@dataclass(frozen=True, slots=True)
class ServiceTokenRecord:
    id: UUID
    name: str
    token_hash: bytes
    role: ServiceTokenRole
    created_by: UUID | None
    expires_at: datetime
    revoked_at: datetime | None
    last_used_at: datetime | None
    created_at: datetime


class ServiceTokenStore(Protocol):
    async def create(
        self,
        name: str,
        token_hash: bytes,
        role: ServiceTokenRole,
        created_by: UUID | None,
        expires_at: datetime,
        now: datetime,
    ) -> ServiceTokenRecord: ...

    async def get_by_hash(self, token_hash: bytes) -> ServiceTokenRecord | None: ...

    async def touch(self, token_id: UUID, now: datetime) -> None: ...

    async def revoke(self, token_id: UUID, now: datetime) -> ServiceTokenRecord | None: ...

    async def renew(
        self, name: str, token_hash: bytes, expires_at: datetime
    ) -> ServiceTokenRecord | None:
        """A new secret and a new end for a token that nobody revoked. The old secret is worth
        nothing from then on."""
        ...

    async def list(self) -> tuple[ServiceTokenRecord, ...]: ...


# ---------------------------------------------------------------- sensors (ADR-050)


@dataclass(frozen=True, slots=True)
class SensorReport:
    """What a sensor counted since its last report, and the signatures that it knows."""

    seconds: int
    packets: int
    lost: int
    signatures: int
    signatures_failed: int


@dataclass(frozen=True, slots=True)
class SensorRecord:
    """A token that has reported about its sensor at least once."""

    id: UUID
    name: str
    expires_at: datetime
    heard_at: datetime
    """The last time that this token was used, for records or for a report."""
    reported_at: datetime
    report: SensorReport
    refused: bool = False
    """Whether AegisNet took none of the records that it has sent of late."""


@dataclass(frozen=True, slots=True)
class UnfinishedRun:
    """Hours that a rule was not able to examine, or not to tell of in full."""

    rule_id: str
    window_start: datetime
    window_end: datetime
    why: Unfinished


@dataclass(frozen=True, slots=True)
class RulesRecord:
    ran_at: datetime | None
    unfinished: UnfinishedRun | None
    without_case: int = 0
    """Alerts that should have a case by now and that nobody finds in the queue."""


@dataclass(frozen=True, slots=True)
class SensorHealth:
    sensors: tuple[tuple[SensorRecord, tuple[SensorProblem, ...]], ...]
    rules: RulesRecord
    rules_stopped: bool


class SensorStore(Protocol):
    async def write(self, token_id: UUID, report: SensorReport, now: datetime) -> None:
        """Keep this report in place of the last one."""
        ...

    async def sensors(self, *, since: datetime) -> tuple[SensorRecord, ...]:
        """By name, without those whose token was revoked. ``refused`` speaks of what a sensor
        has sent since then."""
        ...

    async def rules(self, *, since: datetime, raised: tuple[datetime, datetime]) -> RulesRecord:
        """What the rules did not finish since then, and how many of the alerts that were raised
        between the two moments still have no case."""
        ...


# ---------------------------------------------------------------- audit (FR-10.3, T-2.5)


@dataclass(frozen=True, slots=True)
class AuditEntry:
    occurred_at: datetime
    action: str
    target_type: str
    target_id: str | None
    result: AuditResult
    detail: dict[str, Any]
    actor_user_id: UUID | None = None
    actor_token_id: UUID | None = None
    actor_ip: IPAddress | None = None
    correlation_id: UUID | None = None


@dataclass(frozen=True, slots=True)
class AuditRow:
    id: int
    entry: AuditEntry
    actor_name: str | None = None
    """What the account or the token is called now. The entry holds its id and never its name."""


@dataclass(frozen=True, slots=True)
class AuditFilter:
    action: str | None = None
    actor_user_id: UUID | None = None
    result: AuditResult | None = None
    time_from: datetime | None = None
    time_to: datetime | None = None
    limit: int = DEFAULT_LIMIT
    cursor: str | None = None


class AuditSink(Protocol):
    async def write(self, entry: AuditEntry) -> None:
        """Append one row in its own short transaction, so a rolled-back request still
        leaves its audit trail."""
        ...


class AuditReadStore(Protocol):
    async def list(self, query: AuditFilter) -> Page[AuditRow]: ...


# ---------------------------------------------------------------- rate limits, denylist


@dataclass(frozen=True, slots=True)
class RateLimitDecision:
    allowed: bool
    remaining: int
    retry_after: int
    """Seconds until the window resets; meaningful when ``allowed`` is false."""


class RateLimiter(Protocol):
    async def hit(
        self, name: str, subject: str, *, limit: int, window_seconds: int, cost: int = 1
    ) -> RateLimitDecision: ...


class TokenDenylist(Protocol):
    """Sign-in challenges that have been used, so that none starts a second session."""

    async def add(self, token_id: str, ttl_seconds: int) -> None: ...

    async def contains(self, token_id: str) -> bool: ...
