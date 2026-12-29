"""In-memory implementations of the ports, and a services factory that wires them into
the real FastAPI app. The routes under test are the production routes; only the edges
(database, Redis, queue, spool directory) are replaced."""

from __future__ import annotations

import asyncio
import math
from collections.abc import AsyncIterator, Collection, Iterable, Sequence
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

from argon2 import PasswordHasher
from redis.asyncio import Redis
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy.ext.asyncio import AsyncEngine

from aegisnet.adapters.db.auth_store import EmailTakenError
from aegisnet.adapters.files.spool import Spool
from aegisnet.adapters.perplexity import PerplexityClient
from aegisnet.api.deps import AppServices
from aegisnet.config import Settings
from aegisnet.domain.assets import (
    AssetPatch,
    AssetSpec,
    IPAddress,
    IPNetwork,
    NetworkRecord,
    resolve_ip,
)
from aegisnet.domain.correlation import MAX_INCIDENT_SPAN
from aegisnet.domain.detectors.addresses import is_internal
from aegisnet.domain.enums import (
    AlertAssetRole,
    AlertStatus,
    BaselineMetric,
    DetectorRunStatus,
    EventType,
    IncidentAlertSource,
    IncidentStatus,
    IngestStatus,
    SampleRole,
    ServiceTokenRole,
    TimelineEntryType,
    UserRole,
)
from aegisnet.domain.incidents import (
    Window,
    case_number,
    describe_case,
    is_closed,
    severity_rose,
)
from aegisnet.domain.known_services import now_known, reported_again, service_of, services_of
from aegisnet.domain.models import NormalizedEvent
from aegisnet.domain.pagination import decode_time_id, encode_time_id
from aegisnet.domain.ports import (
    DETAIL_TIMELINE_LIMIT,
    OPEN_BATCH,
    AlertDetail,
    AlertFilter,
    AlertRecord,
    AssetFilter,
    AssetRecord,
    AuditEntry,
    AuditFilter,
    AuditRow,
    BaselineRecord,
    BatchCounts,
    BatchFilter,
    BatchProvenance,
    BatchSummary,
    BriefRecord,
    CaseRef,
    CaseService,
    DetectorRunRecord,
    EventQuery,
    EventRow,
    EventStats,
    FirstContact,
    IncidentDetail,
    IncidentFilter,
    IncidentRecord,
    KnownServiceRecord,
    NameSeen,
    NetworkView,
    NewAlert,
    NewBrief,
    NewIncident,
    NewTimelineEntry,
    NoteRecord,
    Page,
    RateLimitDecision,
    RefreshTokenRecord,
    RejectedLine,
    RejectRow,
    ResolvedAsset,
    RuleRecord,
    RulesRecord,
    SensorRecord,
    SensorReport,
    Service,
    ServiceTokenRecord,
    SignatureName,
    StatusMoved,
    TimelineEntryRecord,
    UserRecord,
)
from aegisnet.services.account_service import AccountService
from aegisnet.services.address_service import AddressService
from aegisnet.services.asset_service import AssetService
from aegisnet.services.audit_service import AuditReadService, AuditService
from aegisnet.services.auth_service import AuthPolicy, AuthService
from aegisnet.services.baseline_service import BaselineService
from aegisnet.services.brief_service import BriefService
from aegisnet.services.detection_service import DetectionService
from aegisnet.services.event_read_service import EventReadService
from aegisnet.services.incident_service import IncidentService
from aegisnet.services.ingest_service import IngestService, limits_from_settings
from aegisnet.services.known_services import KnownServices
from aegisnet.services.report_service import ReportService
from aegisnet.services.sensor_service import SensorService


class FakeIngestStore:
    """The IngestStore port, in memory, with a call log for chunking assertions."""

    def __init__(self) -> None:
        self.batches: dict[UUID, dict[str, object]] = {}
        self.events: dict[bytes, tuple[UUID, NormalizedEvent, datetime]] = {}
        self.rejects: list[tuple[UUID, RejectedLine]] = []
        self.event_calls: list[int] = []
        self.fail_on_store = False

    async def open_batch(
        self, provenance: BatchProvenance, started_at: datetime, batch_id: UUID | None = None
    ) -> UUID:
        batch_id = batch_id or uuid4()
        self.batches[batch_id] = {
            "provenance": provenance,
            "status": IngestStatus.received,
            "counts": BatchCounts(),
            "started_at": started_at,
            "finished_at": None,
            "updated_at": started_at,
        }
        return batch_id

    async def mark_normalizing(self, batch_id: UUID, now: datetime) -> None:
        self.batches[batch_id].update(status=IngestStatus.normalizing, updated_at=now)

    async def abandon_batch(
        self, batch_id: UUID, now: datetime, idle_since: datetime | None = None
    ) -> bool:
        batch = self.batches.get(batch_id)
        if batch is None or batch["status"] not in OPEN_BATCH:
            return False
        if idle_since is not None and batch_id not in await self.idle_batches(idle_since):
            return False
        batch.update(status=IngestStatus.failed, finished_at=now, updated_at=now)
        return True

    async def idle_batches(self, since: datetime) -> list[UUID]:
        idle = []
        for batch_id, batch in self.batches.items():
            touched = batch["updated_at"]
            assert isinstance(touched, datetime)
            if batch["status"] in OPEN_BATCH and touched <= since:
                idle.append(batch_id)
        return idle

    async def store_events(
        self, batch_id: UUID, events: Sequence[NormalizedEvent], ingested_at: datetime
    ) -> int:
        if self.fail_on_store:
            raise RuntimeError("storage unavailable")
        self.event_calls.append(len(events))
        new = 0
        for event in events:
            if event.event_hash not in self.events:
                self.events[event.event_hash] = (batch_id, event, ingested_at)
                new += 1
        return new

    async def count_events(self, batch_id: UUID, start: datetime, end: datetime) -> int:
        return sum(
            owner == batch_id and start <= event.event_time < end
            for owner, event, _ in self.events.values()
        )

    async def store_rejects(self, batch_id: UUID, rejects: Sequence[RejectedLine]) -> None:
        known = {item.line_number for owner, item in self.rejects if owner == batch_id}
        self.rejects.extend((batch_id, item) for item in rejects if item.line_number not in known)

    async def finish_batch(
        self, batch_id: UUID, status: IngestStatus, counts: BatchCounts, finished_at: datetime
    ) -> None:
        self.batches[batch_id].update(
            status=status, counts=counts, finished_at=finished_at, updated_at=finished_at
        )

    async def list_batches(self, query: BatchFilter) -> Page[BatchSummary]:
        summaries = [await self.get_batch(batch_id) for batch_id in self.batches]
        rows = [s for s in summaries if s is not None]
        if query.status is not None:
            rows = [s for s in rows if s.status is query.status]
        if query.source_label is not None:
            rows = [s for s in rows if s.source_label == query.source_label]
        if query.time_to is not None:
            rows = [s for s in rows if s.started_at <= query.time_to]
        rows.sort(key=lambda s: (s.started_at, s.batch_id), reverse=True)
        return Page(items=tuple(rows[: query.limit]), next_cursor=None)

    async def list_rejects(
        self, batch_id: UUID, *, limit: int, cursor: str | None
    ) -> Page[RejectRow]:
        rows = [
            RejectRow(
                line_number=item.line_number,
                reason=item.reject.reason,
                detail=item.reject.detail,
                raw_excerpt=item.reject.raw_excerpt,
                created_at=STUB_TIME,
            )
            for owner, item in self.rejects
            if owner == batch_id
        ]
        return Page(items=tuple(rows[:limit]), next_cursor=None)

    async def get_batch(self, batch_id: UUID) -> BatchSummary | None:
        row = self.batches.get(batch_id)
        if row is None:
            return None
        provenance = row["provenance"]
        assert isinstance(provenance, BatchProvenance)
        counts = row["counts"]
        assert isinstance(counts, BatchCounts)
        status = row["status"]
        assert isinstance(status, IngestStatus)
        started = row["started_at"]
        assert isinstance(started, datetime)
        finished = row["finished_at"]
        assert finished is None or isinstance(finished, datetime)
        return BatchSummary(
            source_type=provenance.source_type,
            batch_id=batch_id,
            status=status,
            source_label=provenance.source_label,
            dataset_id=provenance.dataset_id,
            counts=counts,
            started_at=started,
            finished_at=finished,
        )


class FakeAssetStore:
    def __init__(self) -> None:
        self.rows: dict[UUID, AssetRecord] = {}
        self.create_many_calls = 0

    def _build(self, spec: AssetSpec, now: datetime, asset_id: UUID | None = None) -> AssetRecord:
        return AssetRecord(
            id=asset_id or uuid4(),
            hostname=spec.hostname,
            environment=spec.environment,
            owner=spec.owner,
            criticality=spec.criticality,
            tags=tuple(spec.tags),
            description=spec.description,
            is_active=True,
            created_at=now,
            updated_at=now,
            networks=tuple(NetworkView(uuid4(), n.cidr, n.is_primary) for n in spec.networks),
        )

    async def create(self, spec: AssetSpec, now: datetime) -> AssetRecord:
        record = self._build(spec, now)
        self.rows[record.id] = record
        return record

    async def create_many(
        self, specs: Sequence[AssetSpec], now: datetime
    ) -> tuple[AssetRecord, ...]:
        self.create_many_calls += 1
        created = tuple(self._build(spec, now) for spec in specs)
        for record in created:
            self.rows[record.id] = record
        return created

    async def get(self, asset_id: UUID) -> AssetRecord | None:
        return self.rows.get(asset_id)

    async def get_by_hostname(self, hostname: str) -> AssetRecord | None:
        return next((r for r in self.rows.values() if r.hostname == hostname), None)

    async def list(self, query: AssetFilter) -> Page[AssetRecord]:
        rows = [r for r in self.rows.values() if query.include_inactive or r.is_active]
        return Page(items=tuple(rows[: query.limit]), next_cursor=None)

    async def update(self, asset_id: UUID, patch: AssetPatch, now: datetime) -> AssetRecord | None:
        current = self.rows.get(asset_id)
        if current is None:
            return None
        values = {field: getattr(current, field) for field in current.__dataclass_fields__}
        for field in patch.model_fields_set:
            if field == "networks":
                assert patch.networks is not None
                values["networks"] = tuple(
                    NetworkView(uuid4(), n.cidr, n.is_primary) for n in patch.networks
                )
            elif field == "tags":
                values["tags"] = tuple(patch.tags or ())
            else:
                values[field] = getattr(patch, field)
        values["updated_at"] = now
        self.rows[asset_id] = AssetRecord(**values)
        return self.rows[asset_id]

    async def deactivate(self, asset_id: UUID, now: datetime) -> AssetRecord | None:
        return await self.update(asset_id, AssetPatch(is_active=False), now)

    async def networks(self, *, active_only: bool = True) -> tuple[NetworkRecord, ...]:
        return tuple(
            NetworkRecord(r.id, n.cidr, n.is_primary, r.created_at)
            for r in self.rows.values()
            if r.is_active or not active_only
            for n in r.networks
        )

    async def resolve(self, address: IPAddress) -> ResolvedAsset | None:
        hit = resolve_ip(address, await self.networks())
        return None if hit is None else ResolvedAsset(self.rows[hit.asset_id], hit.cidr)

    async def resolve_many(
        self, addresses: Collection[IPAddress]
    ) -> dict[IPAddress, ResolvedAsset]:
        found = {address: await self.resolve(address) for address in addresses}
        return {address: owner for address, owner in found.items() if owner is not None}


def event_row_stub(
    event_id: UUID | None = None, payload: dict[str, object] | None = None
) -> EventRow:
    return EventRow(
        id=event_id or uuid4(),
        batch_id=uuid4(),
        event_time=STUB_TIME,
        ingested_at=STUB_TIME,
        event_type=EventType.dns,
        flow_id=1,
        src_ip=None,
        dest_ip=None,
        src_port=None,
        dest_port=None,
        proto=None,
        app_proto=None,
        bytes_toserver=None,
        bytes_toclient=None,
        pkts_toserver=None,
        pkts_toclient=None,
        dns_query="www.example.test",
        dns_rrtype="A",
        dns_rcode=None,
        http_host=None,
        http_url_path=None,
        sig_signature=None,
        sig_category=None,
        sig_signature_id=None,
        sig_severity=None,
        payload=payload,
    )


class FakeEventStore:
    def __init__(self) -> None:
        self.queries: list[EventQuery] = []
        self.rows: dict[UUID, EventRow] = {}

    async def query(self, query: EventQuery) -> Page[EventRow]:
        self.queries.append(query)
        return Page(items=tuple(self.rows.values()), next_cursor=None)

    async def get(self, event_id: UUID, *, include_payload: bool) -> EventRow | None:
        row = self.rows.get(event_id)
        if row is None:
            return None
        # The SQL store returns the row it has, minus the payload column. Building a fresh
        # stub here would answer differently from the port this stands in for — every other
        # field would be a new uuid or a stub time, which is how a real caller of
        # `row.batch_id` gets a batch that does not exist (fakes.py, the same class of
        # defect as `FakeAlertStore.get` raising where the store returns empty tuples).
        return row if include_payload else replace(row, payload=None)

    async def load(
        self, start: datetime, end: datetime, *, max_events: int
    ) -> tuple[tuple[EventRow, ...], bool]:
        rows = sorted(
            (r for r in self.rows.values() if start <= r.event_time < end),
            key=lambda r: (r.event_time, r.id.int),
        )
        return tuple(rows[:max_events]), len(rows) > max_events

    async def hourly_outbound_bytes(
        self,
        networks: Sequence[IPNetwork],
        start: datetime,
        end: datetime,
        *,
        home: Sequence[IPNetwork] = (),
    ) -> tuple[tuple[datetime, int], ...]:
        totals: dict[datetime, int] = {}
        for r in self.rows.values():
            if r.event_type is not EventType.flow or r.src_ip is None or r.dest_ip is None:
                continue
            if not (start <= r.event_time < end) or not r.bytes_toserver:
                continue
            if is_internal(r.dest_ip, home) or not any(r.src_ip in n for n in networks):
                continue
            hour = r.event_time.replace(minute=0, second=0, microsecond=0)
            totals[hour] = totals.get(hour, 0) + r.bytes_toserver
        return tuple(sorted(totals.items()))

    async def stats(self, query: EventQuery) -> EventStats:
        self.queries.append(query)
        return EventStats(total=len(self.rows), by_type=(("dns", len(self.rows)),), by_hour=())


# Cheap Argon2 parameters: the tests prove the flow, not the hardness.
REPO_ROOT = Path(__file__).resolve().parents[2]
"""The checkout, for the committed samples the offline brief lives in."""

TEST_HASHER = PasswordHasher(time_cost=1, memory_cost=8 * 1024, parallelism=1)
STUB_TIME = datetime(2026, 9, 1, tzinfo=UTC)


class Clock:
    """A settable clock shared by every fake and service in one app."""

    def __init__(self, start: datetime | None = None) -> None:
        self.now = start or datetime(2026, 9, 5, 12, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, delta: timedelta) -> None:
        self.now = self.now + delta

    def timestamp(self) -> float:
        return self.now.timestamp()


class FakeUserStore:
    def __init__(self) -> None:
        self.rows: dict[UUID, UserRecord] = {}
        self.last_steps: dict[UUID, int] = {}
        self.recovery_codes: dict[UUID, set[bytes]] = {}
        self.resets: dict[bytes, tuple[UUID, datetime]] = {}
        """Reset codes still open. The database keeps the spent ones; nothing here asks."""

    async def create(
        self, email: str, display_name: str, password_hash: str, role: UserRole, now: datetime
    ) -> UserRecord:
        if any(r.email == email for r in self.rows.values()):
            raise EmailTakenError("email already registered")
        record = UserRecord(
            uuid4(), email, display_name, password_hash, role, True, 0, None, None, now
        )
        self.rows[record.id] = record
        return record

    async def get(self, user_id: UUID) -> UserRecord | None:
        return self.rows.get(user_id)

    def name(self, user_id: UUID | None) -> str | None:
        """What the other stores look up beside their own rows."""
        row = None if user_id is None else self.rows.get(user_id)
        return None if row is None else row.display_name

    async def get_by_email(self, email: str) -> UserRecord | None:
        return next((r for r in self.rows.values() if r.email == email), None)

    def _replace(self, user_id: UUID, **changes: object) -> None:
        current = self.rows[user_id]
        values = {f: getattr(current, f) for f in current.__dataclass_fields__}
        values.update(changes)
        self.rows[user_id] = UserRecord(**values)  # type: ignore[arg-type]

    async def record_failure(
        self, user_id: UUID, now: datetime, *, lock_until: datetime | None, reset: bool = False
    ) -> None:
        current = self.rows[user_id]
        changes: dict[str, object] = {
            "failed_login_count": 1 if reset else current.failed_login_count + 1
        }
        if lock_until is not None:
            changes["locked_until"] = lock_until
        elif reset:
            changes["locked_until"] = None
        self._replace(user_id, **changes)

    async def unlock(self, email: str, now: datetime) -> UserRecord | None:
        user = await self.get_by_email(email)
        if user is None:
            return None
        self._replace(user.id, failed_login_count=0, locked_until=None)
        return self.rows[user.id]

    async def change(
        self,
        email: str,
        now: datetime,
        *,
        role: UserRole | None = None,
        active: bool | None = None,
        name: str | None = None,
    ) -> UserRecord | None:
        user = await self.get_by_email(email)
        if user is None:
            return None
        self._replace(
            user.id,
            role=user.role if role is None else role,
            is_active=user.is_active if active is None else active,
            display_name=user.display_name if name is None else name,
        )
        if active is False:
            self._end_sessions(user.id)
            self.resets = {code: row for code, row in self.resets.items() if row[0] != user.id}
        return self.rows[user.id]

    async def record_success(self, user_id: UUID, now: datetime) -> None:
        self._replace(user_id, failed_login_count=0, locked_until=None, last_login_at=now)

    async def list(self) -> tuple[UserRecord, ...]:
        return tuple(self.rows.values())

    def _end_sessions(self, user_id: UUID, **changes: object) -> None:
        self._replace(user_id, session_epoch=self.rows[user_id].session_epoch + 1, **changes)

    async def begin_mfa(self, user_id: UUID, salt: bytes, now: datetime) -> bool:
        if self.rows[user_id].mfa_enabled:
            return False
        self._replace(user_id, mfa_salt=salt)
        return True

    async def enable_mfa(
        self, user_id: UUID, salt: bytes, step: int, codes: Sequence[bytes], now: datetime
    ) -> bool:
        user = self.rows[user_id]
        if user.mfa_enabled or user.mfa_salt != salt:
            return False
        self._end_sessions(user_id, mfa_enabled_at=now)
        self.last_steps[user_id] = step
        self.recovery_codes[user_id] = set(codes)
        return True

    async def disable_mfa(self, user_id: UUID, now: datetime) -> bool:
        if not self.rows[user_id].mfa_enabled:
            return False
        self._end_sessions(user_id, mfa_salt=None, mfa_enabled_at=None)
        self.last_steps.pop(user_id)
        self.recovery_codes.pop(user_id)
        return True

    async def reset_mfa(self, email: str, now: datetime) -> UserRecord | None:
        user = await self.get_by_email(email)
        if user is None or not await self.disable_mfa(user.id, now):
            return None
        return self.rows[user.id]

    async def spend_step(self, user_id: UUID, step: int) -> bool:
        if user_id not in self.last_steps or self.last_steps[user_id] >= step:
            return False
        self.last_steps[user_id] = step
        return True

    async def spend_recovery_code(self, user_id: UUID, code_hash: bytes, now: datetime) -> bool:
        codes = self.recovery_codes.get(user_id, set())
        if code_hash not in codes:
            return False
        codes.remove(code_hash)
        return True

    async def recovery_codes_left(self, user_id: UUID) -> int:
        return len(self.recovery_codes.get(user_id, set()))

    async def set_password(self, user_id: UUID, password_hash: str, now: datetime) -> None:
        self._end_sessions(
            user_id, password_hash=password_hash, failed_login_count=0, locked_until=None
        )
        self.resets = {code: row for code, row in self.resets.items() if row[0] != user_id}

    async def issue_reset(
        self, email: str, code_hash: bytes, now: datetime, expires_at: datetime
    ) -> UserRecord | None:
        user = await self.get_by_email(email)
        if user is None or not user.is_active:
            return None
        self.resets = {code: row for code, row in self.resets.items() if row[0] != user.id}
        self.resets[code_hash] = (user.id, expires_at)
        return user

    async def open_reset(self, code_hash: bytes, now: datetime) -> UUID | None:
        user_id, expires_at = self.resets.get(code_hash, (None, now))
        if user_id is None or expires_at <= now or not self.rows[user_id].is_active:
            return None
        return user_id

    async def redeem_reset(self, code_hash: bytes, password_hash: str, now: datetime) -> bool:
        user_id = await self.open_reset(code_hash, now)
        if user_id is None:
            return False
        await self.set_password(user_id, password_hash, now)
        return True

    def deactivate(self, user_id: UUID) -> None:
        self._replace(user_id, is_active=False)


class FakeRefreshTokenStore:
    def __init__(self) -> None:
        self.rows: dict[UUID, RefreshTokenRecord] = {}

    async def create(
        self,
        user_id: UUID,
        token_hash: bytes,
        issued_at: datetime,
        expires_at: datetime,
        user_agent_hash: bytes | None,
        ip_hash: bytes | None,
        session_epoch: int,
    ) -> RefreshTokenRecord:
        record = RefreshTokenRecord(
            uuid4(), user_id, token_hash, issued_at, expires_at, None, None, session_epoch
        )
        self.rows[record.id] = record
        return record

    async def get_by_hash(self, token_hash: bytes) -> RefreshTokenRecord | None:
        return next((r for r in self.rows.values() if r.token_hash == token_hash), None)

    def _replace(self, token_id: UUID, **changes: object) -> None:
        current = self.rows[token_id]
        values = {f: getattr(current, f) for f in current.__dataclass_fields__}
        values.update(changes)
        self.rows[token_id] = RefreshTokenRecord(**values)  # type: ignore[arg-type]

    async def rotate(self, old_id: UUID, new_id: UUID, now: datetime) -> bool:
        if self.rows[old_id].revoked_at is not None:
            return False
        self._replace(old_id, rotated_to=new_id, revoked_at=now)
        return True

    async def revoke_chain(self, token_id: UUID, now: datetime) -> int:
        revoked = 0
        current: UUID | None = token_id
        seen: set[UUID] = set()
        while current is not None and current not in seen and current in self.rows:
            seen.add(current)
            row = self.rows[current]
            if row.revoked_at is None:
                self._replace(current, revoked_at=now)
                revoked += 1
            current = row.rotated_to
        return revoked

    async def is_open(self, token_id: UUID) -> bool:
        row = self.rows.get(token_id)
        while row is not None and row.rotated_to is not None:
            row = self.rows.get(row.rotated_to)
        return row is not None and row.revoked_at is None


class FakeServiceTokenStore:
    def __init__(self) -> None:
        self.rows: dict[UUID, ServiceTokenRecord] = {}

    async def create(
        self,
        name: str,
        token_hash: bytes,
        role: ServiceTokenRole,
        created_by: UUID | None,
        expires_at: datetime,
        now: datetime,
    ) -> ServiceTokenRecord:
        record = ServiceTokenRecord(
            uuid4(), name, token_hash, role, created_by, expires_at, None, None, now
        )
        self.rows[record.id] = record
        return record

    async def get_by_hash(self, token_hash: bytes) -> ServiceTokenRecord | None:
        return next((r for r in self.rows.values() if r.token_hash == token_hash), None)

    def _replace(self, token_id: UUID, **changes: object) -> None:
        current = self.rows[token_id]
        values = {f: getattr(current, f) for f in current.__dataclass_fields__}
        values.update(changes)
        self.rows[token_id] = ServiceTokenRecord(**values)  # type: ignore[arg-type]

    async def touch(self, token_id: UUID, now: datetime) -> None:
        self._replace(token_id, last_used_at=now)

    async def revoke(self, token_id: UUID, now: datetime) -> ServiceTokenRecord | None:
        if token_id not in self.rows:
            return None
        self._replace(token_id, revoked_at=now)
        return self.rows[token_id]

    async def renew(
        self, name: str, token_hash: bytes, expires_at: datetime
    ) -> ServiceTokenRecord | None:
        for row in self.rows.values():
            if row.name == name and row.revoked_at is None:
                self._replace(row.id, token_hash=token_hash, expires_at=expires_at)
                return self.rows[row.id]
        return None

    async def list(self) -> tuple[ServiceTokenRecord, ...]:
        return tuple(self.rows.values())


class FakeSensorStore:
    def __init__(self, tokens: FakeServiceTokenStore) -> None:
        self._tokens = tokens
        self.reports: dict[UUID, tuple[datetime, SensorReport]] = {}
        self.state = RulesRecord(None, None)

    async def write(self, token_id: UUID, report: SensorReport, now: datetime) -> None:
        self.reports[token_id] = (now, report)

    async def sensors(self, *, since: datetime) -> tuple[SensorRecord, ...]:
        rows = [(self._tokens.rows[key], *value) for key, value in self.reports.items()]
        return tuple(
            SensorRecord(
                token.id, token.name, token.expires_at, token.last_used_at or at, at, report
            )
            for token, at, report in sorted(rows, key=lambda row: row[0].name)
            if token.revoked_at is None
        )

    async def rules(self, *, since: datetime, raised: tuple[datetime, datetime]) -> RulesRecord:
        return self.state


class FakeAuditStore:
    def __init__(
        self, users: FakeUserStore | None = None, tokens: FakeServiceTokenStore | None = None
    ) -> None:
        self._users = FakeUserStore() if users is None else users
        self._tokens = FakeServiceTokenStore() if tokens is None else tokens
        self.entries: list[AuditEntry] = []

    def _name(self, entry: AuditEntry) -> str | None:
        token = self._tokens.rows.get(entry.actor_token_id) if entry.actor_token_id else None
        return self._users.name(entry.actor_user_id) or (None if token is None else token.name)

    async def write(self, entry: AuditEntry) -> None:
        self.entries.append(entry)

    async def list(self, query: AuditFilter) -> Page[AuditRow]:
        rows = [
            AuditRow(index + 1, entry, self._name(entry))
            for index, entry in enumerate(self.entries)
        ]
        if query.action is not None:
            rows = [r for r in rows if r.entry.action == query.action]
        if query.result is not None:
            rows = [r for r in rows if r.entry.result is query.result]
        if query.actor_user_id is not None:
            rows = [r for r in rows if r.entry.actor_user_id == query.actor_user_id]
        rows.reverse()
        if query.cursor is not None:
            from aegisnet.domain.pagination import decode_int

            last = decode_int(query.cursor)
            rows = [r for r in rows if r.id < last]
        has_more = len(rows) > query.limit
        rows = rows[: query.limit]
        from aegisnet.domain.pagination import encode_int

        return Page(items=tuple(rows), next_cursor=encode_int(rows[-1].id) if has_more else None)

    def actions(self) -> list[str]:
        return [entry.action for entry in self.entries]


class FakeRateLimiter:
    """Fixed windows over the shared fake clock; can be told to fail like a dead Redis."""

    def __init__(self, clock: Clock) -> None:
        self.clock = clock
        self.counts: dict[tuple[str, str, int], int] = {}
        self.broken = False

    async def hit(
        self, name: str, subject: str, *, limit: int, window_seconds: int, cost: int = 1
    ) -> RateLimitDecision:
        if self.broken:
            raise RedisConnectionError("redis is down")
        now = self.clock.timestamp()
        index = int(now // window_seconds)
        key = (name, subject, index)
        self.counts[key] = self.counts.get(key, 0) + cost
        count = self.counts[key]
        retry_after = max(1, math.ceil((index + 1) * window_seconds - now))
        return RateLimitDecision(
            allowed=count <= limit,
            remaining=max(limit - count, 0),
            retry_after=retry_after if count > limit else 0,
        )


class FakeDenylist:
    def __init__(self) -> None:
        self.denied: set[str] = set()
        self.broken = False

    def _answer(self) -> None:
        if self.broken:
            raise RedisConnectionError("redis is down")

    async def add(self, token_id: str, ttl_seconds: int) -> None:
        self._answer()
        self.denied.add(token_id)

    async def contains(self, token_id: str) -> bool:
        self._answer()
        return token_id in self.denied


class FakeRuleStore:
    def __init__(self) -> None:
        self.rows: dict[str, RuleRecord] = {}

    async def upsert(
        self,
        *,
        rule_id: str,
        name: str,
        version: int,
        base_severity: int,
        window_seconds: int,
        params: dict[str, object],
        description: str,
        mitre_hint: str | None,
        now: datetime,
    ) -> RuleRecord:
        current = self.rows.get(rule_id)
        record = RuleRecord(
            id=current.id if current else uuid4(),
            rule_id=rule_id,
            name=name,
            version=version,
            enabled=current.enabled if current else True,
            base_severity=base_severity,
            window_seconds=window_seconds,
            params=dict(params),
            description=description,
            mitre_hint=mitre_hint,
            updated_at=now,
        )
        self.rows[rule_id] = record
        return record

    async def list(self) -> tuple[RuleRecord, ...]:
        return tuple(self.rows[k] for k in sorted(self.rows))

    def set_enabled(self, rule_id: str, enabled: bool) -> None:
        current = self.rows[rule_id]
        values = {f: getattr(current, f) for f in current.__dataclass_fields__}
        values["enabled"] = enabled
        self.rows[rule_id] = RuleRecord(**values)  # type: ignore[arg-type]


class FakeDetectorRunStore:
    def __init__(self) -> None:
        self.rows: list[DetectorRunRecord] = []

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
    ) -> DetectorRunRecord:
        record = DetectorRunRecord(
            uuid4(),
            rule_id,
            window_start,
            window_end,
            events_examined,
            alerts_created,
            status,
            error_detail,
            duration_ms,
            now,
        )
        self.rows.append(record)
        return record

    async def list(self, *, limit: int) -> tuple[DetectorRunRecord, ...]:
        return tuple(reversed(self.rows))[:limit]


class FakeIncidentStore:
    """The incident store in memory, with the two constraints that matter kept honest: an
    alert belongs to one case, and a case says the same thing about an alert once."""

    def __init__(
        self,
        alert_store: FakeAlertStore | None = None,
        asset_store: FakeAssetStore | None = None,
        users: FakeUserStore | None = None,
    ) -> None:
        self._users = FakeUserStore() if users is None else users
        self.rows: dict[UUID, IncidentRecord] = {}
        self.alerts: dict[UUID, UUID] = {}
        """alert id -> incident id, which is the UNIQUE that makes a re-run a no-op."""
        self.timeline: dict[UUID, list[TimelineEntryRecord]] = {}
        self.notes: dict[UUID, list[NoteRecord]] = {}
        self.from_datasets: set[UUID] = set()
        self.ordinal = 0
        self._turn = asyncio.Lock()
        self._alert_store = alert_store
        """Where the linked alerts come from on a detail; ``None`` means the detail carries
        their ids only, which is all the correlation tests ever look at."""
        self._asset_store = asset_store
        self.known = FakeKnownServiceStore() if alert_store is None else alert_store.known

    @asynccontextmanager
    async def exclusive(self) -> AsyncIterator[None]:
        async with self._turn:
            yield

    async def open_case(
        self,
        incident: NewIncident,
        entries: Sequence[NewTimelineEntry],
        *,
        now: datetime,
        source: IncidentAlertSource = IncidentAlertSource.correlation_engine,
    ) -> IncidentRecord:
        self.ordinal += 1
        record = IncidentRecord(
            id=uuid4(),
            case_number=case_number(now.year, self.ordinal),
            title=incident.title,
            severity=incident.severity,
            severity_rationale=dict(incident.severity_rationale),
            status=IncidentStatus.new,
            primary_asset_id=incident.primary_asset_id,
            correlation_key=incident.correlation_key,
            window_start=incident.window_start,
            window_end=incident.window_end,
            distinct_rule_count=incident.distinct_rule_count,
            assigned_to=None,
            closed_at=None,
            closure_reason=None,
            created_at=now,
            updated_at=now,
        )
        self.rows[record.id] = record
        self.timeline[record.id] = []
        if self._link(record.id, incident.alert_ids) and self._members(record.id):
            self._describe(record.id, now)
        self._append(record.id, entries, now)
        return self.rows[record.id]

    async def open_near(self, correlation_key: str, near: Window) -> tuple[IncidentRecord, ...]:
        return self._near(correlation_key, near, closed=False)

    async def closed_near(self, correlation_key: str, near: Window) -> tuple[IncidentRecord, ...]:
        return self._near(correlation_key, near, closed=True)

    def _near(
        self, correlation_key: str, near: Window, *, closed: bool
    ) -> tuple[IncidentRecord, ...]:
        rows = [
            row
            for row in self.rows.values()
            if row.correlation_key == correlation_key
            and is_closed(row.status) is closed
            and row.window_end >= near.start
            and row.window_start <= near.end
        ]
        return tuple(sorted(rows, key=lambda r: (r.window_end, r.created_at), reverse=True))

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
        # Mirrors the SQL store's row-locked re-read: a case an analyst closed between
        # correlation's read and its write absorbs nothing (ADR-023).
        current = self.rows.get(incident_id)
        if current is None or is_closed(current.status):
            return 0
        linked = self._link(incident_id, alert_ids)
        self._append(incident_id, entries, now)
        if linked:
            grown = Window(current.window_start, current.window_end).extended_to(
                window.start, window.end
            )
            self.rows[incident_id] = replace(
                current, window_start=grown.start, window_end=grown.end
            )
            self._describe(incident_id, now)
        return linked

    def _describe(self, incident_id: UUID, now: datetime) -> None:
        current, members = self.rows[incident_id], self._members(incident_id)
        machine = self._machine(members)
        described = describe_case(
            current.correlation_key,
            [(alert.rule_id, alert.severity) for alert in members],
            hostname=None if machine is None else machine.hostname,
        )
        self.rows[incident_id] = replace(
            current,
            severity=described.severity.value,
            severity_rationale=dict(described.severity.rationale()),
            title=described.title,
            primary_asset_id=current.primary_asset_id if machine is None else machine.id,
            distinct_rule_count=described.severity.distinct_rules,
            updated_at=now,
        )

    def _machine(self, members: Sequence[AlertRecord]) -> AssetRecord | None:
        if self._alert_store is None or self._asset_store is None:
            return None
        for alert in sorted(members, key=lambda a: (a.first_seen, a.id.int), reverse=True):
            for asset_id, _ in self._alert_store.links.get(alert.id, ((), ()))[1]:
                return self._asset_store.rows.get(asset_id)
        return None

    async def follow_alerts(self, now: datetime) -> int:
        changed = 0
        for case in list(self.rows.values()):
            members = self._members(case.id)
            if is_closed(case.status) or not members:
                continue
            latest = max(alert.last_seen for alert in members)
            end = max(case.window_end, min(latest, case.window_start + MAX_INCIDENT_SPAN))
            current = replace(case, window_end=end)
            known = case.severity_rationale.get("member_max")
            if isinstance(known, int) and max(alert.severity for alert in members) > known:
                described = describe_case(
                    case.correlation_key, [(a.rule_id, a.severity) for a in members]
                )
                current = replace(
                    current,
                    severity=described.severity.value,
                    severity_rationale=dict(described.severity.rationale()),
                )
                if current.severity != case.severity:
                    line = NewTimelineEntry(
                        occurred_at=now,
                        entry_type=TimelineEntryType.observation,
                        summary=severity_rose(case.severity, current.severity),
                    )
                    self._append(case.id, [line], now)
            if current != case:
                self.rows[case.id] = replace(current, updated_at=now)
                changed += 1
        return changed

    async def already_linked(self, alert_ids: Sequence[UUID]) -> set[UUID]:
        return {alert_id for alert_id in alert_ids if alert_id in self.alerts}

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
        current = self.rows.get(incident_id)
        # The compare half of the compare-and-set: a caller working from a stale read loses.
        if current is None or current.status is not expected:
            return None
        closing = is_closed(target)
        if closing and revision is not None and revision != self._revision(incident_id):
            return None
        updated = replace(
            current,
            status=target,
            closed_at=now if closing else None,
            closure_reason=closure_reason if closing else None,
            updated_at=now,
        )
        self.rows[incident_id] = updated
        self._append_one(incident_id, entry, now)
        by = entry.actor_user_id
        remembered: tuple[Service, ...] = ()
        taken_back: tuple[Service, ...] = ()
        if remember_services:
            remembered = self.known.remember(updated, self._services(incident_id), by, now)
        elif not closing:
            taken_back = self.known.take_back(incident_id, by, now)
        for services, tell in ((remembered, now_known), (taken_back, reported_again)):
            if services:
                line = NewTimelineEntry(
                    occurred_at=now + timedelta.resolution,
                    entry_type=TimelineEntryType.observation,
                    summary=tell(len(services)),
                    actor_user_id=by,
                )
                self._append_one(incident_id, line, now)
        return StatusMoved(updated, remembered=remembered, taken_back=taken_back)

    def _services(self, incident_id: UUID) -> tuple[Service, ...]:
        members = self._members(incident_id)
        return services_of((a.rule_id, a.entity_value, a.evidence) for a in members)

    async def add_note(
        self,
        incident_id: UUID,
        *,
        body: str,
        author_id: UUID | None,
        entry: NewTimelineEntry,
        now: datetime,
    ) -> NoteRecord | None:
        if incident_id not in self.rows:
            return None
        note = NoteRecord(
            id=uuid4(),
            incident_id=incident_id,
            author_id=author_id,
            body=body,
            created_at=now,
            author_name=self._users.name(author_id),
        )
        self.notes.setdefault(incident_id, []).append(note)
        self._append_one(
            incident_id, replace(entry, detail={**entry.detail, "note_id": str(note.id)}), now
        )
        self.rows[incident_id] = replace(self.rows[incident_id], updated_at=now)
        return note

    async def add_timeline_entry(
        self, incident_id: UUID, entry: NewTimelineEntry, *, now: datetime
    ) -> None:
        if incident_id in self.rows:
            self._append_one(incident_id, entry, now)

    async def list_notes(
        self, incident_id: UUID, *, limit: int, cursor: str | None
    ) -> Page[NoteRecord]:
        rows = sorted(
            self.notes.get(incident_id, []), key=lambda n: (n.created_at, n.id.int), reverse=True
        )
        if cursor is not None:
            moment, last_id = decode_time_id(cursor)
            rows = [n for n in rows if (n.created_at, n.id.int) < (moment, last_id.int)]
        has_more = len(rows) > limit
        rows = rows[:limit]
        return Page(
            items=tuple(rows),
            next_cursor=(
                encode_time_id(rows[-1].created_at, rows[-1].id) if has_more and rows else None
            ),
        )

    async def list_timeline(
        self, incident_id: UUID, *, limit: int, cursor: str | None
    ) -> Page[TimelineEntryRecord]:
        rows = self._ordered_timeline(incident_id)
        if cursor is not None:
            moment, last_id = decode_time_id(cursor)
            rows = [e for e in rows if (e.occurred_at, e.id.int) > (moment, last_id.int)]
        has_more = len(rows) > limit
        rows = rows[:limit]
        return Page(
            items=tuple(rows),
            next_cursor=(
                encode_time_id(rows[-1].occurred_at, rows[-1].id) if has_more and rows else None
            ),
        )

    async def list(self, query: IncidentFilter) -> Page[IncidentRecord]:
        rows = list(self.rows.values())
        if query.status is not None:
            rows = [r for r in rows if r.status is query.status]
        if query.open_only:
            rows = [r for r in rows if not is_closed(r.status)]
        if query.severity_min is not None:
            rows = [r for r in rows if r.severity >= query.severity_min]
        if query.correlation_key is not None:
            rows = [r for r in rows if r.correlation_key == query.correlation_key]
        rows.sort(key=lambda r: (r.created_at, r.id.int), reverse=True)
        if query.cursor is not None:
            moment, last_id = decode_time_id(query.cursor)
            rows = [r for r in rows if (r.created_at, r.id.int) < (moment, last_id.int)]
        has_more = len(rows) > query.limit
        rows = rows[: query.limit]
        cursor = encode_time_id(rows[-1].created_at, rows[-1].id) if has_more and rows else None
        return Page(items=tuple(rows), next_cursor=cursor)

    async def get(
        self, incident_id: UUID, *, timeline_limit: int = DETAIL_TIMELINE_LIMIT
    ) -> IncidentDetail | None:
        row = self.rows.get(incident_id)
        return None if row is None else self._detail(row, timeline_limit)

    async def get_by_case_number(
        self, case_number_value: str, *, timeline_limit: int = DETAIL_TIMELINE_LIMIT
    ) -> IncidentDetail | None:
        for row in self.rows.values():
            if row.case_number == case_number_value:
                return self._detail(row, timeline_limit)
        return None

    async def is_from_datasets(self, incident_id: UUID) -> bool:
        return incident_id in self.from_datasets

    # ---- internals

    def _detail(self, row: IncidentRecord, timeline_limit: int) -> IncidentDetail:
        alerts = tuple(a for a, incident in self.alerts.items() if incident == row.id)
        records = self._members(row.id)
        ordered = self._ordered_timeline(row.id)
        known = {service: self.known.active(service) for service in self._services(row.id)}
        return IncidentDetail(
            services=tuple(CaseService(s, k and k.created_at) for s, k in known.items()),
            incident=row,
            alert_ids=alerts,
            timeline=tuple(ordered[-timeline_limit:]),
            alerts=records,
            timeline_truncated=len(ordered) > timeline_limit,
            revision=self._revision(row.id),
        )

    def _revision(self, incident_id: UUID) -> int:
        """The alerts alone: there is no record of a sensor here that a signature could be on."""
        known = self._alert_store.rows if self._alert_store is not None else {}
        mine = [alert for alert, case in self.alerts.items() if case == incident_id]
        return sum(known[alert].severity if alert in known else 1 for alert in mine)

    def _members(self, incident_id: UUID) -> tuple[AlertRecord, ...]:
        if self._alert_store is None:
            return ()
        known = self._alert_store.rows
        return tuple(known[a] for a, i in self.alerts.items() if i == incident_id and a in known)

    def _ordered_timeline(self, incident_id: UUID) -> list[TimelineEntryRecord]:
        return sorted(self.timeline.get(incident_id, []), key=lambda e: (e.occurred_at, e.id.int))

    def _link(self, incident_id: UUID, alert_ids: Sequence[UUID]) -> int:
        linked = 0
        for alert_id in alert_ids:
            if alert_id in self.alerts:
                continue
            self.alerts[alert_id] = incident_id
            linked += 1
            # The SQL store marks the alert as claimed, and correlation loads open alerts only.
            # Leaving that out here once hid a defect that every real second run had.
            if self._alert_store is not None and alert_id in self._alert_store.rows:
                claimed = self._alert_store.rows[alert_id]
                self._alert_store.rows[alert_id] = replace(claimed, status=AlertStatus.correlated)
                case = CaseRef(incident_id, self.rows[incident_id].case_number)
                self._alert_store.cases[alert_id] = case
        return linked

    def _append(
        self, incident_id: UUID, entries: Sequence[NewTimelineEntry], now: datetime
    ) -> None:
        # The UNIQUE is (incident_id, entry_type, alert_id) and PostgreSQL counts NULLs as
        # distinct, so it only ever suppresses a repeat about the *same alert*. Entries
        # without one — a status change, a note — are never deduplicated by it.
        existing = {
            (e.entry_type, e.alert_id)
            for e in self.timeline.get(incident_id, [])
            if e.alert_id is not None
        }
        for entry in entries:
            if entry.alert_id is not None and (entry.entry_type, entry.alert_id) in existing:
                continue
            if entry.alert_id is not None:
                existing.add((entry.entry_type, entry.alert_id))
            self._append_one(incident_id, entry, now)

    def _append_one(self, incident_id: UUID, entry: NewTimelineEntry, now: datetime) -> None:
        self.timeline.setdefault(incident_id, []).append(
            TimelineEntryRecord(
                id=uuid4(),
                incident_id=incident_id,
                occurred_at=entry.occurred_at,
                entry_type=entry.entry_type,
                summary=entry.summary,
                detail=dict(entry.detail),
                alert_id=entry.alert_id,
                actor_user_id=entry.actor_user_id,
                created_at=now,
                actor_name=self._users.name(entry.actor_user_id),
            )
        )


class FakeBriefStore:
    """Append-only in memory, with the same version allocation the SQL store does."""

    def __init__(self) -> None:
        self.rows: list[BriefRecord] = []

    async def create(self, brief: NewBrief, now: datetime) -> BriefRecord:
        version = 1 + max(
            (r.version for r in self.rows if r.incident_id == brief.incident_id), default=0
        )
        record = BriefRecord(
            id=uuid4(),
            incident_id=brief.incident_id,
            version=version,
            status=brief.status,
            source=brief.source,
            packet_hash=brief.packet_hash,
            packet_truncated=brief.packet_truncated,
            model=brief.model,
            summary=brief.summary,
            limitations=brief.limitations,
            claims=list(brief.claims),
            recommendations=list(brief.recommendations),
            has_unverified=brief.has_unverified,
            failure_reason=brief.failure_reason,
            prompt_tokens=brief.prompt_tokens,
            completion_tokens=brief.completion_tokens,
            requested_by=brief.requested_by,
            created_at=now,
            citations=tuple(brief.citations),
        )
        self.rows.append(record)
        return record

    async def list(self, incident_id: UUID) -> tuple[BriefRecord, ...]:
        found = [r for r in self.rows if r.incident_id == incident_id]
        return tuple(sorted(found, key=lambda r: r.version, reverse=True))

    async def get(self, incident_id: UUID, version: int) -> BriefRecord | None:
        return next(
            (r for r in self.rows if r.incident_id == incident_id and r.version == version), None
        )

    async def latest(self, incident_id: UUID) -> BriefRecord | None:
        found = await self.list(incident_id)
        return found[0] if found else None


class FakeAddressBook:
    """Answers with what a test wrote into it, and remembers what it was asked."""

    def __init__(self) -> None:
        self.seen: list[NameSeen] = []
        self.contacts: dict[Service, FirstContact] = {}
        self.matched: dict[UUID, list[SignatureName]] = {}
        self.asked: list[dict[str, object]] = []

    async def names(
        self, addresses: Sequence[str], *, device: str | None, since: datetime, until: datetime
    ) -> tuple[NameSeen, ...]:
        self.asked.append(
            {"addresses": tuple(addresses), "device": device, "since": since, "until": until}
        )
        return tuple(name for name in self.seen if name.address in addresses)

    async def first_contacts(self, services: Sequence[Service]) -> dict[Service, FirstContact]:
        return {s: contact for s, contact in self.contacts.items() if s in services}

    async def signatures(self, alerts: Sequence[UUID]) -> tuple[SignatureName, ...]:
        found = {s.id: s for alert in alerts for s in self.matched.get(alert, ())}
        return tuple(found[number] for number in sorted(found))


class FakeKnownServiceStore:
    """What the partial index of the real table promises holds here as well: a service is known
    once at a time."""

    def __init__(self) -> None:
        self.rows: dict[UUID, KnownServiceRecord] = {}

    def active(self, service: Service | None) -> KnownServiceRecord | None:
        found = (r for r in self.rows.values() if r.service == service and r.removed_at is None)
        return next(found, None)

    def remember(
        self, case: IncidentRecord, services: Iterable[Service], by: UUID | None, now: datetime
    ) -> tuple[Service, ...]:
        added = tuple(service for service in services if self.active(service) is None)
        for service in added:
            record = KnownServiceRecord(
                id=uuid4(),
                service=service,
                incident_id=case.id,
                case_number=case.case_number,
                closure_reason=case.closure_reason,
                created_by=by,
                created_at=now,
                removed_by=None,
                removed_at=None,
                last_seen=None,
                last_alert_id=None,
            )
            self.rows[record.id] = record
        return added

    def take_back(self, case_id: UUID, by: UUID | None, now: datetime) -> tuple[Service, ...]:
        mine = [r for r in self.rows.values() if r.incident_id == case_id and r.removed_at is None]
        for record in mine:
            self.rows[record.id] = replace(record, removed_by=by, removed_at=now)
        return tuple(record.service for record in mine)

    async def list(self, *, limit: int, cursor: str | None) -> Page[KnownServiceRecord]:
        rows = [record for record in self.rows.values() if record.removed_at is None]
        rows.sort(key=lambda r: (r.created_at, r.id.int), reverse=True)
        if cursor is not None:
            moment, last_id = decode_time_id(cursor)
            rows = [r for r in rows if (r.created_at, r.id.int) < (moment, last_id.int)]
        more, rows = len(rows) > limit, rows[:limit]
        return Page(tuple(rows), encode_time_id(rows[-1].created_at, rows[-1].id) if more else None)

    async def forget(
        self, service_id: UUID, *, by: UUID | None, now: datetime
    ) -> KnownServiceRecord | None:
        record = self.rows.get(service_id)
        if record is None or record.removed_at is not None:
            return None
        self.rows[service_id] = replace(record, removed_by=by, removed_at=now)
        return self.rows[service_id]


class FakeAlertStore:
    def __init__(self) -> None:
        self.known = FakeKnownServiceStore()
        self.cases: dict[UUID, CaseRef] = {}
        """alert id -> the case that holds it, which the incident store writes down"""
        self.quiet: dict[UUID, UUID] = {}
        """alert id -> the known service that it was kept quiet for"""
        self.judged: set[str] = set()
        """the keys of those whose case was closed as benign, which stay as they are"""
        self.handed_over = 0
        self.rows: dict[UUID, AlertRecord] = {}
        self.links: dict[
            UUID,
            tuple[tuple[tuple[UUID, SampleRole], ...], tuple[tuple[UUID, AlertAssetRole], ...]],
        ] = {}

    async def create_many(self, alerts: Sequence[NewAlert], now: datetime) -> int:
        existing = {row.dedup_key: row.id for row in self.rows.values()}
        created = 0
        self.handed_over += len(alerts)
        for alert in alerts:
            if alert.dedup_key in self.judged:
                continue
            if alert.dedup_key in existing:
                stored = self.rows[existing[alert.dedup_key]]
                if stored.last_seen < alert.last_seen:
                    stored = replace(stored, last_seen=alert.last_seen)
                if stored.event_count < alert.event_count and stored.severity <= alert.severity:
                    stored = replace(
                        stored,
                        rule_version=alert.rule_version,
                        severity=alert.severity,
                        confidence=alert.confidence,
                        severity_rationale=dict(alert.severity_rationale),
                        evidence=dict(alert.evidence),
                        event_count=alert.event_count,
                    )
                self.rows[stored.id] = stored
                continue
            known = self.known.active(service_of(alert.rule_id, alert.entity_value, alert.evidence))
            record = AlertRecord(
                id=uuid4(),
                rule_id=alert.rule_id,
                rule_version=alert.rule_version,
                dedup_key=alert.dedup_key,
                severity=alert.severity,
                confidence=alert.confidence,
                severity_rationale=dict(alert.severity_rationale),
                entity_type=alert.entity_type,
                entity_value=alert.entity_value,
                first_seen=alert.first_seen,
                last_seen=alert.last_seen,
                evidence=dict(alert.evidence),
                event_count=alert.event_count,
                status=AlertStatus.open if known is None else AlertStatus.suppressed,
                created_at=now,
            )
            self.rows[record.id] = record
            if known is not None:
                self.quiet[record.id] = known.id
            self.links[record.id] = (alert.samples, alert.assets)
            existing[alert.dedup_key] = record.id
            created += 1
        return created

    async def expected(self, alerts: Sequence[NewAlert]) -> frozenset[str]:
        return frozenset(
            alert.dedup_key
            for alert in alerts
            if self.known.active(service_of(alert.rule_id, alert.entity_value, alert.evidence))
        )

    async def stored(self, keys: Collection[str]) -> dict[str, tuple[datetime, int]]:
        return {
            row.dedup_key: (row.last_seen, row.event_count)
            for row in self.rows.values()
            if row.dedup_key in keys
        }

    async def list(self, query: AlertFilter) -> Page[AlertRecord]:
        rows = list(self.rows.values())
        if query.severity_min is not None:
            rows = [r for r in rows if r.severity >= query.severity_min]
        if query.rule_id is not None:
            rows = [r for r in rows if r.rule_id == query.rule_id]
        if query.entity_type is not None:
            rows = [r for r in rows if r.entity_type is query.entity_type]
        if query.entity_value is not None:
            rows = [r for r in rows if r.entity_value == query.entity_value]
        if query.status is not None:
            rows = [r for r in rows if r.status is query.status]
        if query.time_from is not None:
            rows = [r for r in rows if r.first_seen >= query.time_from]
        if query.time_to is not None:
            rows = [r for r in rows if r.first_seen < query.time_to]
        rows.sort(key=lambda r: (r.first_seen, r.id.int), reverse=True)
        if query.cursor is not None:
            moment, last_id = decode_time_id(query.cursor)
            rows = [r for r in rows if (r.first_seen, r.id.int) < (moment, last_id.int)]
        has_more = len(rows) > query.limit
        rows = rows[: query.limit]
        cursor = encode_time_id(rows[-1].first_seen, rows[-1].id) if has_more and rows else None
        return Page(items=tuple(rows), next_cursor=cursor)

    async def get(
        self, alert_id: UUID, *, include_observations: bool = False
    ) -> AlertDetail | None:
        record = self.rows.get(alert_id)
        if record is None:
            return None
        # An alert with no link rows is a real state, and the SQL store returns empty tuples
        # for it rather than raising — a test that puts a row in `rows` directly should get the
        # same answer here.
        events, assets = self.links.get(alert_id, ((), ()))
        known = self.known.rows[self.quiet[alert_id]] if alert_id in self.quiet else None
        return AlertDetail(
            alert=record,
            events=events,
            assets=assets,
            case=self.cases.get(alert_id),
            known_service=known,
        )


class FakeBaselineStore:
    def __init__(self) -> None:
        self.rows: dict[tuple[UUID, BaselineMetric, int], BaselineRecord] = {}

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
    ) -> BaselineRecord:
        key = (asset_id, metric, window_days)
        current = self.rows.get(key)
        record = BaselineRecord(
            id=current.id if current else uuid4(),
            asset_id=asset_id,
            metric=metric,
            window_days=window_days,
            mean=mean,
            stddev=stddev,
            p95=p95,
            sample_count=sample_count,
            computed_at=now,
        )
        self.rows[key] = record
        return record

    async def list(self, *, metric: BaselineMetric | None = None) -> tuple[BaselineRecord, ...]:
        rows = [r for r in self.rows.values() if metric is None or r.metric is metric]
        return tuple(sorted(rows, key=lambda r: (r.asset_id.int, r.metric.value, r.window_days)))


class FakeWiring:
    """Everything the app needs, in memory, plus what tests need to inspect it."""

    def __init__(self, settings: Settings, spool_dir: Path) -> None:
        self.settings = settings
        self.clock = Clock()
        self.users = FakeUserStore()
        self.refresh_tokens = FakeRefreshTokenStore()
        self.service_tokens = FakeServiceTokenStore()
        self.audit_store = FakeAuditStore(self.users, self.service_tokens)
        self.ingest_store = FakeIngestStore()
        self.asset_store = FakeAssetStore()
        self.event_store = FakeEventStore()
        self.limiter = FakeRateLimiter(self.clock)
        self.denylist = FakeDenylist()
        self.spool = Spool(spool_dir)
        self.enqueued: list[tuple[str, UUID, str, str]] = []
        self.auth = AuthService(
            self.users,
            self.refresh_tokens,
            self.service_tokens,
            self.denylist,
            secret=settings.secret_key.get_secret_value(),
            policy=AuthPolicy.from_settings(settings),
            clock=self.clock,
            hasher=TEST_HASHER,
        )
        self.account = AccountService(self.users, self.auth, clock=self.clock)
        self.audit = AuditService(self.audit_store, clock=self.clock)
        self.ingest = IngestService(
            self.ingest_store, limits_from_settings(settings), clock=self.clock
        )
        self.assets = AssetService(self.asset_store, clock=self.clock)
        self.events = EventReadService(self.event_store)
        self.rule_store = FakeRuleStore()
        self.run_store = FakeDetectorRunStore()
        self.alert_store = FakeAlertStore()
        self.baseline_store = FakeBaselineStore()
        self.detection = DetectionService(
            self.rule_store,
            self.run_store,
            self.alert_store,
            self.event_store,
            self.assets,
            baselines=self.baseline_store,
            clock=self.clock,
        )
        self.baselines = BaselineService(
            self.asset_store, self.event_store, self.baseline_store, clock=self.clock
        )
        self.incident_store = FakeIncidentStore(self.alert_store, self.asset_store, self.users)
        self.incidents = IncidentService(self.incident_store, clock=self.clock)
        self.known_services = KnownServices(self.alert_store.known, clock=self.clock)
        self.address_book = FakeAddressBook()
        self.addresses = AddressService(self.address_book)
        self.sensor_store = FakeSensorStore(self.service_tokens)
        self.sensors = SensorService(
            self.sensor_store,
            cadence=timedelta(minutes=settings.sweep_cadence_minutes),
            clock=self.clock,
        )
        self.brief_store = FakeBriefStore()
        self.reports = ReportService(
            self.incident_store,
            self.brief_store,
            alerts=self.alert_store,
            events=self.event_store,
            ingest=self.ingest_store,
            assets=self.assets,
            addresses=self.addresses,
        )
        self.briefs = BriefService(
            self.incident_store,
            self.brief_store,
            PerplexityClient(settings),
            samples_dir=REPO_ROOT / "samples",
            clock=self.clock,
        )
        self.sweeps: list[tuple[datetime, datetime]] = []
        self.baseline_requests: list[int] = []
        self.queue_is_down = False

    def lose_redis(self) -> None:
        """All that a dead Redis takes with it: the counters, the used challenges, the queue."""
        self.limiter.broken = self.denylist.broken = self.queue_is_down = True

    def _queue(self) -> None:
        if self.queue_is_down:
            raise RedisConnectionError("redis is down")

    def services(self) -> AppServices:
        async def enqueue_upload(batch_id: UUID, spool_name: str, source_label: str) -> str:
            self._queue()
            self.enqueued.append(("import_upload", batch_id, spool_name, source_label))
            return f"msg-{len(self.enqueued)}"

        async def enqueue_import(batch_id: UUID, dataset_id: str, source_label: str) -> str:
            self._queue()
            self.enqueued.append(("import_dataset", batch_id, dataset_id, source_label))
            return f"msg-{len(self.enqueued)}"

        async def enqueue_sweep(start: datetime, end: datetime) -> str:
            self._queue()
            self.sweeps.append((start, end))
            return f"sweep-{len(self.sweeps)}"

        async def enqueue_baselines(window_days: int) -> str:
            self._queue()
            self.baseline_requests.append(window_days)
            return f"baselines-{len(self.baseline_requests)}"

        return AppServices(
            settings=self.settings,
            auth=self.auth,
            account=self.account,
            audit=self.audit,
            audit_read=AuditReadService(self.audit_store),
            ingest=self.ingest,
            assets=self.assets,
            events=self.events,
            limiter=self.limiter,
            spool=self.spool,
            enqueue_upload=enqueue_upload,
            enqueue_import=enqueue_import,
            detection=self.detection,
            enqueue_sweep=enqueue_sweep,
            baselines=self.baselines,
            enqueue_baselines=enqueue_baselines,
            incidents=self.incidents,
            known_services=self.known_services,
            addresses=self.addresses,
            briefs=self.briefs,
            reports=self.reports,
            sensors=self.sensors,
        )

    def factory(self) -> object:
        """The ``services_factory`` for ``create_app``; ignores the engine and cache."""

        def build(settings: Settings, engine: AsyncEngine, cache: Redis) -> AppServices:
            return self.services()

        return build

    # ---------------------------------------------------------------- helpers
    async def add_user(
        self,
        email: str,
        role: UserRole,
        password: str = "correct horse battery",  # noqa: S107
    ) -> UserRecord:
        return await self.auth.register_user(email, email.split("@")[0], password, role)

    async def login_headers(
        self,
        email: str,
        password: str = "correct horse battery",  # noqa: S107
    ) -> dict[str, str]:
        outcome = await self.auth.login(email, password, ip="127.0.0.1", user_agent="tests")
        return {"Authorization": f"Bearer {outcome.access_token}"}

    async def service_token_headers(self, name: str = "ingest-1") -> dict[str, str]:
        plaintext, _ = await self.auth.create_service_token(
            name, created_by=None, ttl=timedelta(days=1)
        )
        return {"X-Ingest-Token": plaintext}

    def audit_actions(self) -> Sequence[str]:
        return self.audit_store.actions()
