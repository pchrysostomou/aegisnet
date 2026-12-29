"""Request and response DTOs for the v1 API (``docs/api-milestone-1.md`` through
``api-milestone-5.md``; the sections below say which milestone each group belongs to).

Every inbound body forbids unknown fields. Response models are built from the domain
value objects by the ``from_*`` constructors, so a route never hand-assembles a dict.
"""

from __future__ import annotations

import re
from dataclasses import asdict
from datetime import datetime
from typing import Annotated, Any, Final, Literal
from uuid import UUID

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

from aegisnet.domain.assets import MAX_BULK, AssetSpec
from aegisnet.domain.briefs import told_apart, told_as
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
    IncidentStatus,
    IngestMethod,
    IngestStatus,
    RejectReason,
    SampleRole,
    SensorProblem,
    SourceType,
    TimelineEntryType,
)
from aegisnet.domain.incidents import (
    MAX_CLOSURE_REASON_CHARS,
    MAX_NOTE_CHARS,
    allowed_from,
    is_closed,
)
from aegisnet.domain.names import names_in
from aegisnet.domain.ports import (
    AddressFacts,
    AddressName,
    AlertDetail,
    AlertRecord,
    AssetRecord,
    AuditRow,
    BaselineRecord,
    BatchSummary,
    BriefRecord,
    DetectorRunRecord,
    EventRow,
    EventStats,
    FirstContact,
    IncidentDetail,
    IncidentRecord,
    KnownServiceRecord,
    NoteRecord,
    Page,
    RejectRow,
    ResolvedAsset,
    RuleRecord,
    SensorHealth,
    SensorObservation,
    SensorRecord,
    SensorReport,
    SignatureName,
    TimelineEntryRecord,
    UnfinishedRun,
    UserRecord,
)
from aegisnet.domain.storable import in_utc, storable_text

SOURCE_LABEL: Final = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
DATASET_ID: Final = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")


def _in_range(value: datetime) -> datetime:
    if value.tzinfo is not None:
        in_utc(value)
    return value


# What a caller typed and a query receives.
SearchText = Annotated[str, AfterValidator(storable_text)]
Moment = Annotated[datetime, AfterValidator(_in_range)]


class Inbound(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ---------------------------------------------------------------- auth


_PASSWORD: Final[Any] = Field(min_length=1, max_length=128)
_CODE: Final[Any] = Field(min_length=1, max_length=64)


class LoginRequest(Inbound):
    email: SearchText = Field(min_length=3, max_length=254)
    password: str = _PASSWORD


class TokenResponse(BaseModel):
    access_token: str

    # `S105` is a false positive here: this is the OAuth 2.0 `token_type` *response field*
    # (RFC 6749 §5.1), and "bearer" is the scheme it names, not a credential.
    token_type: Literal["bearer"] = "bearer"  # noqa: S105
    expires_in: int


class MfaChallengeOut(BaseModel):
    """The password was right; ``POST /auth/login/mfa`` finishes the job with a code."""

    mfa_required: Literal[True] = True
    challenge: str
    expires_in: int


class MfaLoginRequest(Inbound):
    challenge: str = Field(min_length=1, max_length=1024)
    code: str = _CODE


class PasswordProof(Inbound):
    password: str = _PASSWORD


class CodeProof(Inbound):
    code: str = _CODE


class MfaDisableRequest(Inbound):
    password: str = _PASSWORD
    code: str = _CODE


class PasswordChangeRequest(Inbound):
    current_password: str = _PASSWORD
    new_password: str = _PASSWORD


class PasswordResetRequest(Inbound):
    code: str = _CODE
    new_password: str = _PASSWORD


class MfaStatusOut(BaseModel):
    enabled: bool
    enabled_at: datetime | None
    recovery_codes_left: int


class MfaSetupOut(BaseModel):
    """Shown once. ``uri`` is what a QR code carries; ``secret`` is the same thing to type."""

    secret: str
    uri: str


class RecoveryCodesOut(BaseModel):
    recovery_codes: tuple[str, ...]


class UserOut(BaseModel):
    id: UUID
    email: str
    display_name: str
    role: str

    @classmethod
    def from_record(cls, user: UserRecord) -> UserOut:
        return cls(
            id=user.id, email=user.email, display_name=user.display_name, role=user.role.value
        )


# ---------------------------------------------------------------- ingest


class ImportRequest(Inbound):
    dataset_id: str = Field(pattern=DATASET_ID.pattern)
    source_label: str = Field(pattern=SOURCE_LABEL.pattern)


class CountsOut(BaseModel):
    received: int
    stored: int
    duplicate: int
    rejected: int


class BatchOut(BaseModel):
    source_type: SourceType
    batch_id: UUID
    status: IngestStatus
    source_label: str
    dataset_id: str | None
    counts: CountsOut
    started_at: datetime
    finished_at: datetime | None

    @classmethod
    def from_summary(cls, summary: BatchSummary) -> BatchOut:
        return cls(
            batch_id=summary.batch_id,
            source_type=summary.source_type,
            status=summary.status,
            source_label=summary.source_label,
            dataset_id=summary.dataset_id,
            counts=CountsOut(
                received=summary.counts.received,
                stored=summary.counts.stored,
                duplicate=summary.counts.duplicate,
                rejected=summary.counts.rejected,
            ),
            started_at=summary.started_at,
            finished_at=summary.finished_at,
        )


class IngestAccepted(BaseModel):
    batch_id: UUID
    status: Literal["received"] = "received"
    bytes_received: int
    accepted_at: datetime
    poll_url: str


class BatchPage(BaseModel):
    items: list[BatchOut]
    next_cursor: str | None

    @classmethod
    def from_page(cls, page: Page[BatchSummary]) -> BatchPage:
        return cls(
            items=[BatchOut.from_summary(s) for s in page.items], next_cursor=page.next_cursor
        )


class RejectOut(BaseModel):
    line_number: int
    reason_code: RejectReason
    detail: str
    raw_excerpt: str | None
    created_at: datetime

    @classmethod
    def from_row(cls, row: RejectRow) -> RejectOut:
        return cls(
            line_number=row.line_number,
            reason_code=row.reason,
            detail=row.detail,
            raw_excerpt=row.raw_excerpt,
            created_at=row.created_at,
        )


class RejectPage(BaseModel):
    items: list[RejectOut]
    next_cursor: str | None


# ---------------------------------------------------------------- assets


class NetworkOut(BaseModel):
    id: UUID
    cidr: str
    is_primary: bool


class AssetOut(BaseModel):
    id: UUID
    hostname: str | None
    environment: AssetEnvironment
    owner: str | None
    criticality: int
    tags: list[str]
    description: str | None
    is_active: bool
    created_at: datetime
    updated_at: datetime
    networks: list[NetworkOut]

    @classmethod
    def from_record(cls, record: AssetRecord) -> AssetOut:
        return cls(
            id=record.id,
            hostname=record.hostname,
            environment=record.environment,
            owner=record.owner,
            criticality=record.criticality,
            tags=list(record.tags),
            description=record.description,
            is_active=record.is_active,
            created_at=record.created_at,
            updated_at=record.updated_at,
            networks=[
                NetworkOut(id=n.id, cidr=str(n.cidr), is_primary=n.is_primary)
                for n in record.networks
            ],
        )


class AssetPage(BaseModel):
    items: list[AssetOut]
    next_cursor: str | None

    @classmethod
    def from_page(cls, page: Page[AssetRecord]) -> AssetPage:
        return cls(
            items=[AssetOut.from_record(a) for a in page.items], next_cursor=page.next_cursor
        )


class BulkAssetsRequest(Inbound):
    assets: list[AssetSpec] = Field(min_length=1, max_length=MAX_BULK)


class BulkAssetsOut(BaseModel):
    created: list[AssetOut]


class ResolveOut(BaseModel):
    matched: bool
    ip: str
    asset: AssetOut | None = None
    matched_cidr: str | None = None

    @classmethod
    def from_resolution(cls, ip: str, resolved: ResolvedAsset | None) -> ResolveOut:
        if resolved is None:
            return cls(matched=False, ip=ip)
        return cls(
            matched=True,
            ip=ip,
            asset=AssetOut.from_record(resolved.asset),
            matched_cidr=str(resolved.matched_cidr),
        )


# ---------------------------------------------------------------- events


class EventOut(BaseModel):
    source_type: SourceType
    source_label: str
    id: UUID
    batch_id: UUID
    event_time: datetime
    ingested_at: datetime
    event_type: EventType
    flow_id: int | None
    src_ip: str | None
    dest_ip: str | None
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
    payload: dict[str, Any] | None = None

    @classmethod
    def from_row(cls, row: EventRow) -> EventOut:
        return cls(
            id=row.id,
            batch_id=row.batch_id,
            event_time=row.event_time,
            ingested_at=row.ingested_at,
            source_type=row.source_type,
            source_label=row.source_label,
            event_type=row.event_type,
            flow_id=row.flow_id,
            src_ip=None if row.src_ip is None else str(row.src_ip),
            dest_ip=None if row.dest_ip is None else str(row.dest_ip),
            src_port=row.src_port,
            dest_port=row.dest_port,
            proto=row.proto,
            app_proto=row.app_proto,
            bytes_toserver=row.bytes_toserver,
            bytes_toclient=row.bytes_toclient,
            pkts_toserver=row.pkts_toserver,
            pkts_toclient=row.pkts_toclient,
            dns_query=row.dns_query,
            dns_rrtype=row.dns_rrtype,
            dns_rcode=row.dns_rcode,
            http_host=row.http_host,
            http_url_path=row.http_url_path,
            sig_signature=row.sig_signature,
            sig_category=row.sig_category,
            sig_signature_id=row.sig_signature_id,
            sig_severity=row.sig_severity,
            payload=row.payload,
        )


class EventPage(BaseModel):
    items: list[EventOut]
    next_cursor: str | None


class HourBucket(BaseModel):
    hour: datetime
    count: int


class StatsOut(BaseModel):
    total: int
    by_type: dict[str, int]
    by_hour: list[HourBucket]

    @classmethod
    def from_stats(cls, stats: EventStats) -> StatsOut:
        return cls(
            total=stats.total,
            by_type=dict(stats.by_type),
            by_hour=[HourBucket(hour=moment, count=count) for moment, count in stats.by_hour],
        )


# ---------------------------------------------------------------- detection (M2)

RULE_ID: Final = re.compile(r"^D-\d{3}$")


class AlertOut(BaseModel):
    id: UUID
    rule_id: str
    rule_version: int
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
    dedup_key: str
    created_at: datetime

    @classmethod
    def from_record(cls, record: AlertRecord) -> AlertOut:
        return cls(
            id=record.id,
            rule_id=record.rule_id,
            rule_version=record.rule_version,
            severity=record.severity,
            confidence=record.confidence,
            severity_rationale=record.severity_rationale,
            entity_type=record.entity_type,
            entity_value=record.entity_value,
            first_seen=record.first_seen,
            last_seen=record.last_seen,
            evidence=record.evidence,
            event_count=record.event_count,
            status=record.status,
            dedup_key=record.dedup_key,
            created_at=record.created_at,
        )


class AlertEventLink(BaseModel):
    event_id: UUID
    role: SampleRole


class AlertAssetLink(BaseModel):
    asset_id: UUID
    role: AlertAssetRole


class KnownServiceOut(BaseModel):
    id: UUID
    device: str
    network: str
    port: int
    incident_id: UUID
    """The case that was closed with "do not open a case for this again"."""
    case_number: str
    closure_reason: str | None
    created_at: datetime
    removed_at: datetime | None
    last_seen: datetime | None
    last_alert_id: UUID | None

    @classmethod
    def from_record(cls, record: KnownServiceRecord) -> KnownServiceOut:
        return cls(
            id=record.id,
            device=record.service.device,
            network=record.service.network,
            port=record.service.port,
            incident_id=record.incident_id,
            case_number=record.case_number,
            closure_reason=record.closure_reason,
            created_at=record.created_at,
            removed_at=record.removed_at,
            last_seen=record.last_seen,
            last_alert_id=record.last_alert_id,
        )


class KnownServicePage(BaseModel):
    items: list[KnownServiceOut]
    next_cursor: str | None

    @classmethod
    def from_page(cls, page: Page[KnownServiceRecord]) -> KnownServicePage:
        items = [KnownServiceOut.from_record(record) for record in page.items]
        return cls(items=items, next_cursor=page.next_cursor)


class FirstContactOut(BaseModel):
    at: datetime
    device_since: datetime
    """Since when the records of the device itself are whole. A contact as old as that says
    little."""

    @classmethod
    def of(cls, contact: FirstContact | None) -> FirstContactOut | None:
        return None if contact is None else cls(at=contact.at, device_since=contact.device_since)


class AlertDetailOut(AlertOut):
    incident_id: UUID | None
    case_number: str | None
    observations: list[SensorObservation]
    events: list[AlertEventLink]
    assets: list[AlertAssetLink]
    names: list[AddressName]
    """What the addresses of this alert are called: asked for by the device, or in the inventory."""
    signatures: list[SignatureName]
    """What the signatures behind it recognise, in the words of their publisher."""
    first_contact: FirstContactOut | None
    """When the device first called the service that this alert is about, as far as is on record."""
    known_service: KnownServiceOut | None
    """Why this alert has no case: somebody knows the service that it is about."""

    @classmethod
    def from_detail(cls, detail: AlertDetail, facts: AddressFacts) -> AlertDetailOut:
        base = AlertOut.from_record(detail.alert).model_dump()
        known, case = detail.known_service, detail.case
        return cls(
            **base,
            incident_id=None if case is None else case.id,
            case_number=None if case is None else case.case_number,
            names=list(facts.names),
            signatures=list(facts.signatures),
            first_contact=FirstContactOut.of(next(iter(facts.first_contacts.values()), None)),
            known_service=None if known is None else KnownServiceOut.from_record(known),
            observations=list(detail.observations),
            events=[AlertEventLink(event_id=e, role=r) for e, r in detail.events],
            assets=[AlertAssetLink(asset_id=a, role=r) for a, r in detail.assets],
        )


class AlertPage(BaseModel):
    items: list[AlertOut]
    next_cursor: str | None

    @classmethod
    def from_page(cls, page: Page[AlertRecord]) -> AlertPage:
        return cls(
            items=[AlertOut.from_record(a) for a in page.items], next_cursor=page.next_cursor
        )


class RuleOut(BaseModel):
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

    @classmethod
    def from_record(cls, record: RuleRecord) -> RuleOut:
        return cls(
            rule_id=record.rule_id,
            name=record.name,
            version=record.version,
            enabled=record.enabled,
            base_severity=record.base_severity,
            window_seconds=record.window_seconds,
            params=record.params,
            description=record.description,
            mitre_hint=record.mitre_hint,
            updated_at=record.updated_at,
        )


_COUNT: Final[Any] = Field(ge=0, le=2**63 - 1)
_SMALL_COUNT: Final[Any] = Field(ge=0, le=2**31 - 1)


class SensorReportIn(Inbound):
    """What a sensor counted since its last report, and the signatures that it knows (ADR-050)."""

    seconds: int = Field(ge=1, le=2**31 - 1)
    packets: int = _COUNT
    lost: int = _COUNT
    signatures: int = _SMALL_COUNT
    signatures_failed: int = _SMALL_COUNT

    def to_report(self) -> SensorReport:
        return SensorReport(**self.model_dump())


class SensorReportOut(BaseModel):
    received_at: datetime
    seconds: int
    packets: int
    lost: int
    signatures: int
    signatures_failed: int


class SensorOut(BaseModel):
    id: UUID
    name: str
    heard_at: datetime
    """The last time that this sensor sent anything, records or a report."""
    token_expires_at: datetime
    report: SensorReportOut
    problems: list[SensorProblem]
    """What is wrong with it, the worst first."""

    @classmethod
    def of(cls, sensor: SensorRecord, problems: tuple[SensorProblem, ...]) -> SensorOut:
        return cls(
            id=sensor.id,
            name=sensor.name,
            heard_at=sensor.heard_at,
            token_expires_at=sensor.expires_at,
            report=SensorReportOut(received_at=sensor.reported_at, **asdict(sensor.report)),
            problems=list(problems),
        )


class RulesOut(BaseModel):
    ran_at: datetime | None
    """When a rule last did its work."""
    stopped: bool
    unfinished: UnfinishedRun | None
    """The newest hours of the last day that a rule was not able to examine or to tell in full."""
    without_case: int
    """Alerts of the last week that have waited for their case for more than an hour."""


class SensorHealthOut(BaseModel):
    sensors: list[SensorOut]
    rules: RulesOut

    @classmethod
    def from_health(cls, health: SensorHealth) -> SensorHealthOut:
        return cls(
            sensors=[SensorOut.of(sensor, problems) for sensor, problems in health.sensors],
            rules=RulesOut(
                ran_at=health.rules.ran_at,
                stopped=health.rules_stopped,
                unfinished=health.rules.unfinished,
                without_case=health.rules.without_case,
            ),
        )


class DetectorRunOut(BaseModel):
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

    @classmethod
    def from_record(cls, record: DetectorRunRecord) -> DetectorRunOut:
        return cls(
            id=record.id,
            rule_id=record.rule_id,
            window_start=record.window_start,
            window_end=record.window_end,
            events_examined=record.events_examined,
            alerts_created=record.alerts_created,
            status=record.status,
            error_detail=record.error_detail,
            duration_ms=record.duration_ms,
            created_at=record.created_at,
        )


class BaselineOut(BaseModel):
    asset_id: UUID
    metric: BaselineMetric
    window_days: int
    mean: float
    stddev: float
    p95: float
    sample_count: int
    computed_at: datetime

    @classmethod
    def from_record(cls, record: BaselineRecord) -> BaselineOut:
        return cls(
            asset_id=record.asset_id,
            metric=record.metric,
            window_days=record.window_days,
            mean=record.mean,
            stddev=record.stddev,
            p95=record.p95,
            sample_count=record.sample_count,
            computed_at=record.computed_at,
        )


class BaselineRecomputeRequest(Inbound):
    window_days: int = Field(default=7, ge=1, le=90)


class BaselineRecomputeAccepted(BaseModel):
    window_days: int
    queued: Literal[True] = True
    message_id: str


class SweepRequest(Inbound):
    time_from: Moment = Field(alias="from")
    time_to: Moment = Field(alias="to")


class SweepAccepted(BaseModel):
    window_start: datetime
    window_end: datetime
    queued: Literal[True] = True
    message_id: str


# ---------------------------------------------------------------- incidents (M3, ADR-024)


class IncidentOut(BaseModel):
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

    @classmethod
    def from_record(cls, record: IncidentRecord) -> IncidentOut:
        return cls(
            id=record.id,
            case_number=record.case_number,
            title=record.title,
            severity=record.severity,
            severity_rationale=record.severity_rationale,
            status=record.status,
            primary_asset_id=record.primary_asset_id,
            correlation_key=record.correlation_key,
            window_start=record.window_start,
            window_end=record.window_end,
            distinct_rule_count=record.distinct_rule_count,
            assigned_to=record.assigned_to,
            closed_at=record.closed_at,
            closure_reason=record.closure_reason,
            created_at=record.created_at,
            updated_at=record.updated_at,
        )


class IncidentPage(BaseModel):
    items: list[IncidentOut]
    next_cursor: str | None

    @classmethod
    def from_page(cls, page: Page[IncidentRecord]) -> IncidentPage:
        return cls(
            items=[IncidentOut.from_record(i) for i in page.items], next_cursor=page.next_cursor
        )


class TimelineEntryOut(BaseModel):
    id: UUID
    occurred_at: datetime
    entry_type: TimelineEntryType
    summary: str
    detail: dict[str, Any]
    alert_id: UUID | None
    actor_user_id: UUID | None
    actor_name: str | None
    created_at: datetime

    @classmethod
    def from_record(cls, record: TimelineEntryRecord) -> TimelineEntryOut:
        return cls(
            id=record.id,
            occurred_at=record.occurred_at,
            entry_type=record.entry_type,
            summary=record.summary,
            detail=record.detail,
            alert_id=record.alert_id,
            actor_user_id=record.actor_user_id,
            actor_name=record.actor_name,
            created_at=record.created_at,
        )


class TimelinePage(BaseModel):
    items: list[TimelineEntryOut]
    next_cursor: str | None

    @classmethod
    def from_page(cls, page: Page[TimelineEntryRecord]) -> TimelinePage:
        return cls(
            items=[TimelineEntryOut.from_record(e) for e in page.items],
            next_cursor=page.next_cursor,
        )


class CaseServiceOut(BaseModel):
    device: str
    network: str
    port: int
    known_since: datetime | None
    first_contact: FirstContactOut | None
    names: list[str]
    """What the addresses of this network are called."""


class IncidentDetailOut(IncidentOut):
    services: list[CaseServiceOut]
    """The regular connections that this case is about. Closing it as benign can make them known."""
    names: list[AddressName]
    """What the addresses in its alerts are called."""
    signatures: list[SignatureName]
    """What the signatures behind its alerts recognise, in the words of their publisher."""
    alerts: list[AlertOut]
    timeline: list[TimelineEntryOut]
    timeline_truncated: bool
    revision: int
    """Grows when an alert joins the case or another signature matches. A closure that hands it
    back judges what this answer shows, and is refused when the case holds more by then."""
    allowed_transitions: list[IncidentStatus]
    """Where this case may go next, read from the same table the server enforces. It crosses
    the wire so a client never has to keep its own copy of the workflow and drift from it."""
    brief_offer: BriefSource | None
    """Where a brief about this case would come from if somebody asked now; null when nobody can
    be asked, and then an ask is refused."""

    @classmethod
    def from_detail(
        cls, detail: IncidentDetail, facts: AddressFacts, *, brief_offer: BriefSource | None
    ) -> IncidentDetailOut:
        base = IncidentOut.from_record(detail.incident).model_dump()
        return cls(
            **base,
            services=[
                CaseServiceOut(
                    device=found.service.device,
                    network=found.service.network,
                    port=found.service.port,
                    known_since=found.known_since,
                    first_contact=FirstContactOut.of(facts.first_contacts.get(found.service)),
                    names=list(names_in(found.service.network, facts.names)),
                )
                for found in detail.services
            ],
            names=list(facts.names),
            signatures=list(facts.signatures),
            brief_offer=brief_offer,
            alerts=[AlertOut.from_record(a) for a in detail.alerts],
            timeline=[TimelineEntryOut.from_record(e) for e in detail.timeline],
            timeline_truncated=detail.timeline_truncated,
            revision=detail.revision,
            # In the order of the workflow, which is the order they are declared in.
            allowed_transitions=[
                status
                for status in IncidentStatus
                if status in allowed_from(detail.incident.status)
            ],
        )


class NoteOut(BaseModel):
    id: UUID
    incident_id: UUID
    author_id: UUID | None
    author_name: str | None
    body: str
    created_at: datetime

    @classmethod
    def from_record(cls, record: NoteRecord) -> NoteOut:
        return cls(
            id=record.id,
            incident_id=record.incident_id,
            author_id=record.author_id,
            author_name=record.author_name,
            body=record.body,
            created_at=record.created_at,
        )


class NotePage(BaseModel):
    items: list[NoteOut]
    next_cursor: str | None

    @classmethod
    def from_page(cls, page: Page[NoteRecord]) -> NotePage:
        return cls(items=[NoteOut.from_record(n) for n in page.items], next_cursor=page.next_cursor)


class BriefCitationOut(BaseModel):
    id: int
    url: str
    title: str


class BriefClaimOut(BaseModel):
    text: str
    kind: str
    """`observed` retells the evidence, `reading` is what the writer makes of it, and `external`
    is about the world outside. A writer has only the first and the last word for its claims; the
    second is AegisNet's, for one that says more than the evidence does (ADR-041)."""
    citations: list[int]
    verified: bool
    """False means that the claim needs a source and has none that is accepted, or states what
    nobody could have told the writer. Rendered `UNVERIFIED`; never silently dropped (ADR-030)."""


class BriefRecommendationOut(BaseModel):
    action: str
    detail: str


class BriefOut(BaseModel):
    id: UUID
    incident_id: UUID
    version: int
    status: BriefStatus
    source: BriefSource
    packet_hash: str
    packet_truncated: bool
    model: str | None
    summary: str | None
    summary_evidence: str
    """The sentences of the summary that keep to the words evidence can be told in."""
    summary_reading: str
    """The ones that say more: what the writer makes of it. In any text of a brief, `[UNVERIFIED]`
    stands behind a sentence that states what nobody could have told the writer (ADR-041)."""
    limitations: str | None
    claims: list[BriefClaimOut]
    recommendations: list[BriefRecommendationOut]
    citations: list[BriefCitationOut]
    has_unverified: bool
    """Whether anything in it is marked: a claim, or a sentence of any other text."""
    failure_reason: str | None
    created_at: datetime

    @classmethod
    def from_record(cls, record: BriefRecord) -> BriefOut:
        evidence, reading = told_apart(record.summary or "")
        return cls(
            id=record.id,
            incident_id=record.incident_id,
            version=record.version,
            status=record.status,
            source=record.source,
            packet_hash=record.packet_hash,
            packet_truncated=record.packet_truncated,
            model=record.model,
            summary=record.summary,
            summary_evidence=evidence,
            summary_reading=reading,
            limitations=record.limitations,
            claims=[
                BriefClaimOut(
                    text=str(claim.get("text", "")),
                    kind=told_as(str(claim.get("kind", "observed")), str(claim.get("text", ""))),
                    citations=[int(c) for c in claim.get("citations", [])],
                    verified=bool(claim.get("verified", False)),
                )
                for claim in record.claims
            ],
            recommendations=[
                BriefRecommendationOut(
                    action=str(item.get("action", "")), detail=str(item.get("detail", ""))
                )
                for item in record.recommendations
            ],
            citations=[
                BriefCitationOut(id=c.citation_id, url=c.url, title=c.title)
                for c in record.citations
            ],
            has_unverified=record.has_unverified,
            failure_reason=record.failure_reason,
            created_at=record.created_at,
        )


class StatusChangeRequest(Inbound):
    status: IncidentStatus
    from_status: IncidentStatus | None = None
    """The status that was looked at. With it a move that somebody else overtook is refused."""
    closure_reason: str | None = Field(default=None, max_length=MAX_CLOSURE_REASON_CHARS)
    remember_services: bool = False
    """Open no case again for the regular connections that this one is about (ADR-048)."""
    revision: int | None = Field(default=None, ge=0)
    """The ``revision`` of the case that was looked at. Only a closure asks for it."""

    @model_validator(mode="after")
    def reason_belongs_to_a_closure(self) -> StatusChangeRequest:
        # A reason attached to a move that does not close anything would be stored on a case
        # that is still open, where it reads as a decision nobody made.
        if self.closure_reason is not None and not is_closed(self.status):
            raise ValueError("closure_reason is only for a closing status")
        return self

    @model_validator(mode="after")
    def only_what_is_benign_is_known(self) -> StatusChangeRequest:
        # "It was a false alarm" is about the rule, and "it was real" is about an attack. Only
        # "it is what it should be" says something about the service.
        if self.remember_services and self.status is not IncidentStatus.closed_benign:
            raise ValueError("remember_services is only for closed_benign")
        if self.remember_services and self.revision is None:
            raise ValueError("remember_services needs the revision of the case that was looked at")
        return self


class NoteRequest(Inbound):
    body: str = Field(min_length=1, max_length=MAX_NOTE_CHARS)


# ---------------------------------------------------------------- audit


class AuditOut(BaseModel):
    id: int
    occurred_at: datetime
    action: str
    target_type: str
    target_id: str | None
    result: AuditResult
    detail: dict[str, Any]
    actor_user_id: UUID | None
    actor_token_id: UUID | None
    actor_name: str | None
    actor_ip: str | None
    correlation_id: UUID | None

    @classmethod
    def from_row(cls, row: AuditRow) -> AuditOut:
        entry = row.entry
        return cls(
            id=row.id,
            occurred_at=entry.occurred_at,
            action=entry.action,
            target_type=entry.target_type,
            target_id=entry.target_id,
            result=entry.result,
            detail=entry.detail,
            actor_user_id=entry.actor_user_id,
            actor_token_id=entry.actor_token_id,
            actor_name=row.actor_name,
            actor_ip=None if entry.actor_ip is None else str(entry.actor_ip),
            correlation_id=entry.correlation_id,
        )


class AuditPage(BaseModel):
    items: list[AuditOut]
    next_cursor: str | None


__all__ = [
    "AlertDetailOut",
    "AlertOut",
    "AlertPage",
    "AssetOut",
    "AssetPage",
    "AuditOut",
    "AuditPage",
    "BaselineOut",
    "BaselineRecomputeAccepted",
    "BaselineRecomputeRequest",
    "BatchOut",
    "BatchPage",
    "BriefOut",
    "BulkAssetsOut",
    "BulkAssetsRequest",
    "DetectorRunOut",
    "EventOut",
    "EventPage",
    "ImportRequest",
    "IncidentDetailOut",
    "IncidentOut",
    "IncidentPage",
    "IngestAccepted",
    "IngestMethod",
    "LoginRequest",
    "NoteOut",
    "NotePage",
    "NoteRequest",
    "RejectOut",
    "RejectPage",
    "ResolveOut",
    "RuleOut",
    "SensorHealthOut",
    "SensorReportIn",
    "SourceType",
    "StatsOut",
    "StatusChangeRequest",
    "SweepAccepted",
    "SweepRequest",
    "TimelineEntryOut",
    "TimelinePage",
    "TokenResponse",
    "UserOut",
]
