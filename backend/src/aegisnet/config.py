"""Application configuration.

Every secret is a ``SecretStr`` so it cannot be printed by accident. The settings
object refuses to load when any secret still holds a ``.env.example`` placeholder and
the environment is not ``test`` — this is what makes ``make bootstrap`` mandatory
rather than optional (decision F-1 / ADR-011).
"""

from __future__ import annotations

from enum import StrEnum
from functools import lru_cache
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network
from pathlib import Path
from typing import Annotated, Literal

from pydantic import (
    Field,
    SecretStr,
    ValidationInfo,
    computed_field,
    field_validator,
    model_validator,
)
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import URL

from aegisnet.domain.briefs.sources import MAX_SOURCES, is_host_name

PLACEHOLDER_MARKER = "REPLACE_ME"
"""Any secret containing this substring is treated as unset."""


def _listed(value: str) -> list[str]:
    """The entries of a comma-separated setting, trimmed, without the empty ones."""
    return [entry for entry in (part.strip() for part in value.split(",")) if entry]


class Environment(StrEnum):
    development = "development"
    test = "test"
    production = "production"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
        # A refusal would quote what it was given, and that is every setting at once, passwords too.
        hide_input_in_errors=True,
    )

    # ---- application
    env: Environment = Environment.development
    debug: bool = False
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    app_name: str = "aegisnet"

    # ---- api
    api_cors_origins: str = "http://127.0.0.1:3000"
    secret_key: SecretStr = SecretStr(f"__{PLACEHOLDER_MARKER}__")

    # ---- postgres
    postgres_host: str = "db"
    postgres_port: int = 5432
    postgres_db: str = "aegisnet"
    postgres_app_user: str = "aegisnet_app"
    postgres_app_password: SecretStr = SecretStr(f"__{PLACEHOLDER_MARKER}__")
    postgres_migrator_user: str = "aegisnet_migrator"
    postgres_migrator_password: SecretStr = SecretStr(f"__{PLACEHOLDER_MARKER}__")
    # The only role in this deployment that can delete a row. It exists so the runtime role
    # does not have to: `audit_log` and the brief tables are append-only for the app, and a
    # retention job is not a reason to give that up (ADR-033).
    postgres_retention_user: str = "aegisnet_retention"
    postgres_retention_password: SecretStr = SecretStr(f"__{PLACEHOLDER_MARKER}__")
    # How long any one statement may run (T-2.6). Two budgets, because two workloads share
    # one *principal*: the API, the actors and the CLI all connect as `aegisnet_app`, and
    # a value loose enough for a 200 000-event sweep load is far too loose to bound a request.
    # A privilege belongs to a role, which is why the grants live in a migration; a statement
    # budget belongs to a workload, so it is set where the engine is built.
    db_statement_timeout_ms: Annotated[int, Field(ge=1000, le=120_000)] = 5_000
    # The worker, the CLI and the retention prune. The actors already carry a 30-minute
    # Dramatiq time limit, so five minutes per *statement* sits an order of magnitude below the
    # per-job ceiling and still bounds one runaway.
    db_job_statement_timeout_ms: Annotated[int, Field(ge=1000, le=3_600_000)] = 300_000

    # ---- redis
    redis_host: str = "redis"
    redis_port: int = 6379
    redis_password: SecretStr = SecretStr(f"__{PLACEHOLDER_MARKER}__")

    # ---- operational limits used by the health probes
    probe_timeout_seconds: Annotated[float, Field(gt=0, le=30)] = 3.0

    # ---- datasets and ingest (docs/api-milestone-1.md; THREAT_MODEL T-1.4, T-1.5, T-1.7)
    samples_dir: Path = Path("samples")
    ingest_max_body_bytes: Annotated[int, Field(ge=1024)] = 50 * 1024 * 1024
    ingest_max_lines: Annotated[int, Field(ge=1)] = 200_000
    ingest_max_line_bytes: Annotated[int, Field(ge=256)] = 64 * 1024
    ingest_max_json_depth: Annotated[int, Field(ge=2, le=64)] = 12
    ingest_max_keys_per_object: Annotated[int, Field(ge=8)] = 200
    ingest_timestamp_max_past_days: Annotated[int, Field(ge=1)] = 3650
    ingest_timestamp_max_future_hours: Annotated[int, Field(ge=0)] = 24
    ingest_sync_max_lines: Annotated[int, Field(ge=1)] = 1000
    # Every other ingest limit bounds a size; this one bounds time. It is the only thing that
    # can refuse a body delivered one byte at a time, which no byte cap ever reaches (T-1.4).
    # Read together with INGEST_MAX_BODY_BYTES it states the slowest upload this deployment is
    # prepared to wait for.
    ingest_upload_timeout_seconds: Annotated[float, Field(gt=0, le=3600)] = 120.0
    spool_dir: Path = Path("spool")

    # ---- authentication and rate limits (docs/api-milestone-1.md; T-2.1, T-2.4; ADR-016, ADR-040)
    jwt_issuer: str = "aegisnet"
    access_ttl_seconds: Annotated[int, Field(ge=60, le=3600)] = 900
    refresh_ttl_days: Annotated[int, Field(ge=1, le=90)] = 14
    login_max_failures: Annotated[int, Field(ge=1)] = 5
    login_lockout_minutes: Annotated[int, Field(ge=1)] = 15
    # The first lock is `login_lockout_minutes`; each further failure past the threshold doubles
    # it, up to this ceiling (T-2.1). The ceiling is an hour rather than a day because anyone who
    # knows an address can keep it locked by guessing, so it is also the longest a stranger can
    # shut somebody out without trying again. `make unlock-user` clears a lock at once.
    login_lockout_max_minutes: Annotated[int, Field(ge=1)] = 60
    # A lock that ended this long ago is forgotten, so the escalation is not permanent for an
    # account that never manages a successful login.
    login_failure_reset_hours: Annotated[int, Field(ge=1)] = 24
    cookie_secure: bool = True
    # Per account. The per-address budget below is a *different* control with a different
    # failure mode, and one number served both until Chunk 28: raising it because a dozen
    # analysts share one NAT address would also have widened how many guesses an attacker gets
    # against a single account. They are separate settings now, at the same default, so an
    # operator can move one without moving the other (T-2.1).
    rate_limit_login_per_15min: Annotated[int, Field(ge=1)] = 5
    # Per client address. Proxy headers are not trusted, so behind a NAT or a reverse proxy this
    # is one budget for everybody — see R-9. Raise it for such a deployment; the per-account
    # limit above and the lengthening lockout are what bound guessing at one account.
    rate_limit_login_ip_per_15min: Annotated[int, Field(ge=1)] = 5
    rate_limit_ingest_per_min: Annotated[int, Field(ge=1)] = 30
    rate_limit_ingest_bytes_per_hour: Annotated[int, Field(ge=1024)] = 200 * 1024 * 1024
    rate_limit_read_per_min: Annotated[int, Field(ge=1)] = 120
    rate_limit_default_per_min: Annotated[int, Field(ge=1)] = 60

    # ---- schedule and post-ingest sweeps (ADR-020)
    # The scheduler fires a sweep every SWEEP_CADENCE_MINUTES (must divide 60 so the ticks
    # sit on a fixed grid) over the last SWEEP_LOOKBACK_MINUTES, and from there back to the full
    # hour; late-arriving events are picked up by the overlap, duplicates are absorbed by the
    # alert dedup key.
    sweep_cadence_minutes: Annotated[int, Field(ge=1, le=60)] = 10
    sweep_lookback_minutes: Annotated[int, Field(ge=10, le=1440)] = 60
    # The nightly baseline recompute: hour on the scheduler's clock (UTC in the image).
    baseline_recompute_hour: Annotated[int, Field(ge=0, le=23)] = 2

    # ---- retention (docs/data-model.md; ADR-033). Off by default, because it is the only
    # thing this project does that cannot be undone: a lab that has been running a while
    # should not lose its history because somebody started the stack.
    retention_enabled: bool = False
    retention_hour: Annotated[int, Field(ge=0, le=23)] = 3
    retention_events_days: Annotated[int, Field(ge=1)] = 90
    retention_rejects_days: Annotated[int, Field(ge=1)] = 30
    retention_detector_runs_days: Annotated[int, Field(ge=1)] = 30
    retention_audit_days: Annotated[int, Field(ge=30)] = 365
    """Never below thirty days: an audit trail shorter than a month cannot answer the question
    it exists for, and a retention setting is exactly where somebody would shorten it."""
    retention_batch_rows: Annotated[int, Field(ge=100, le=50_000)] = 5_000
    retention_max_batches: Annotated[int, Field(ge=1, le=10_000)] = 200
    """One run's ceiling, so a first prune of a long-neglected table finishes and leaves the
    rest for tomorrow rather than holding locks until somebody notices."""
    baseline_window_days: Annotated[int, Field(ge=1, le=90)] = 7
    # A scheduled message older than this when a worker picks it up is skipped, so a
    # worker that was down does not replay a backlog of stale ticks.
    schedule_skip_delay_seconds: Annotated[int, Field(ge=30, le=3600)] = 300
    # Queue a sweep over a batch's event-time span as soon as the batch completes.
    post_ingest_sweep: bool = True

    # ---- detection (docs/detection-rules.md; ADR-039)
    # Addresses and networks this deployment's machines contact on a timer for good reason: a
    # push service, a vendor's update endpoint, a monitoring provider. D-004 passes over them.
    beacon_allowed_destinations: str = ""
    # Networks of this deployment whose addresses are public: a rented server's own address, the
    # IPv6 prefix of a house. They count as inside, as the private ranges do without being named.
    home_networks: str = ""

    # ---- the investigation brief (TB-3, TB-4; ADR-029, ADR-030)
    # Off unless somebody turns it on. This is the only feature that sends anything outside
    # the deployment, so the default has to be the one that does not.
    brief_enabled: bool = False
    perplexity_api_key: SecretStr | None = None
    perplexity_base_url: str = "https://api.perplexity.ai"
    perplexity_model: Annotated[str, Field(min_length=1, max_length=64)] = "perplexity/sonar"
    # The first request of a new shape takes the API up to 30 seconds more, by its own account.
    # Three attempts of this length end before the dashboard stops waiting.
    perplexity_timeout_seconds: Annotated[float, Field(gt=0, le=120)] = 45.0
    perplexity_max_retries: Annotated[int, Field(ge=0, le=5)] = 2
    # For everything the model writes in one run: what it searches for, and the brief.
    perplexity_max_tokens: Annotated[int, Field(ge=64, le=4096)] = 2000
    # An answer larger than this is given up at this size (T-4.5).
    perplexity_max_response_bytes: Annotated[int, Field(ge=1024)] = 256 * 1024
    # A hard stop on spend and on exposure: past this many calls in a day, the answer is no.
    brief_daily_budget: Annotated[int, Field(ge=0, le=10_000)] = 50
    # The budget above is one number for the whole deployment, which is not a limit on anybody
    # in particular: one analyst could spend the day, and a loop on one case could spend it in
    # a minute. These two bound *asking* — per analyst and per case, over the same UTC day the
    # budget uses (T-3.4). An ask that is answered from cache or from the committed offline
    # sample still writes an append-only brief row and a timeline line, and a loop that writes
    # rows nobody can delete is the same denial of service as a loop that spends money.
    brief_user_daily_limit: Annotated[int, Field(ge=1, le=10_000)] = 20
    brief_incident_daily_limit: Annotated[int, Field(ge=1, le=10_000)] = 10
    # Where the model may look things up and what a brief may link to: these sites and the ones
    # below them. Places whose own staff write what is on them; a site that publishes what
    # strangers send in, as the CVE list does, is a place to plant a page.
    brief_source_domains: str = (
        "attack.mitre.org,csrc.nist.gov,cisa.gov,ncsc.gov.uk,enisa.europa.eu,rfc-editor.org"
        ",iana.org,docs.suricata.io,docs.zeek.org"
    )

    @field_validator("perplexity_base_url")
    @classmethod
    def _https_only_known_host(cls, value: str) -> str:
        """T-3.6: no plaintext, no redirection to somewhere else, no custom CA bypass flag —
        there is no setting to turn verification off because there is no code that reads one."""
        allowed = {"https://api.perplexity.ai"}
        cleaned = value.rstrip("/")
        if cleaned not in allowed:
            raise ValueError(f"perplexity_base_url must be one of {sorted(allowed)}")
        return cleaned

    @field_validator("perplexity_model")
    @classmethod
    def _model_with_its_provider(cls, value: str) -> str:
        """The API knows a model as ``provider/model``. An ``.env`` from before 2.2.0 says
        ``sonar``, and nobody should have to edit it for a feature that is switched off."""
        return value if "/" in value else f"perplexity/{value}"

    @field_validator("sweep_cadence_minutes")
    @classmethod
    def _cadence_divides_the_hour(cls, value: int) -> int:
        if 60 % value:
            raise ValueError("SWEEP_CADENCE_MINUTES must divide 60")
        return value

    @field_validator("beacon_allowed_destinations", "home_networks")
    @classmethod
    def _lists_of_networks(cls, value: str, info: ValidationInfo) -> str:
        """Refused at startup rather than ignored: an entry with a typo would leave the alerts
        the operator meant to settle, and one as wide as 0.0.0.0/0 would switch rules off
        without saying so, which is what a rule's own ``enabled`` flag is for. A machine prints
        its own address with the size of its network, 203.0.113.5/24, and at a provider the other
        255 belong to strangers."""
        name = str(info.field_name).upper()
        for entry in _listed(value):
            try:
                network = ip_network(entry, strict=False)
            except ValueError as error:
                raise ValueError(f"{name}: {entry!r} is not an address or a network") from error
            address = ip_address(entry.partition("/")[0])
            in_ipv4 = address.ipv4_mapped if address.version == 6 else None
            if in_ipv4:
                network = ip_network(f"{in_ipv4}/{max(0, network.prefixlen - 96)}", strict=False)
            if network.prefixlen < (8 if network.version == 4 else 16):
                raise ValueError(f"{name}: {entry} is too wide")
            if in_ipv4:
                raise ValueError(f"{name}: {entry} belongs to IPv4: write {network}")
            if address != network.network_address:
                raise ValueError(
                    f"{name}: {entry} may mean one address or a whole network: "
                    f"write {address} or {network}"
                )
        return value

    @field_validator("brief_source_domains")
    @classmethod
    def _brief_sources_are_host_names(cls, value: str) -> str:
        """An empty list would let the model search everywhere, which is the one thing this
        setting exists to prevent, so it is a refusal and not a default."""
        entries = tuple(_listed(value))
        if not 1 <= len(entries) <= MAX_SOURCES:
            raise ValueError(f"BRIEF_SOURCE_DOMAINS: name between 1 and {MAX_SOURCES} sites")
        for entry in entries:
            if not is_host_name(entry):
                raise ValueError(f"BRIEF_SOURCE_DOMAINS: {entry!r} is not a bare host name")
        return value

    @field_validator("api_cors_origins")
    @classmethod
    def _strip_origins(cls, value: str) -> str:
        return value.strip()

    @model_validator(mode="after")
    def _reject_placeholders(self) -> Settings:
        """Refuse to run with template secrets outside the test environment."""
        if self.env is Environment.test:
            return self
        offenders = [
            name
            for name, value in (
                ("SECRET_KEY", self.secret_key),
                ("POSTGRES_APP_PASSWORD", self.postgres_app_password),
                ("POSTGRES_MIGRATOR_PASSWORD", self.postgres_migrator_password),
                ("POSTGRES_RETENTION_PASSWORD", self.postgres_retention_password),
                ("REDIS_PASSWORD", self.redis_password),
            )
            if PLACEHOLDER_MARKER in value.get_secret_value()
        ]
        if offenders:
            raise ValueError(
                "refusing to start with placeholder secrets: "
                + ", ".join(sorted(offenders))
                + " — run `make bootstrap` to generate a local .env"
            )
        return self

    @model_validator(mode="after")
    def _background_budget_is_never_tighter_than_the_request_budget(self) -> Settings:
        """A typo that inverted these would stop the sweep and the import while leaving the
        request path unbounded — the opposite of what both numbers are for (T-2.6)."""
        if self.db_job_statement_timeout_ms < self.db_statement_timeout_ms:
            raise ValueError(
                "DB_JOB_STATEMENT_TIMEOUT_MS must not be tighter than DB_STATEMENT_TIMEOUT_MS"
            )
        return self

    @model_validator(mode="after")
    def _lockout_ceiling_is_never_below_the_first_lock(self) -> Settings:
        """A ceiling under the first lock would make the curve a shrink (T-2.1)."""
        if self.login_lockout_max_minutes < self.login_lockout_minutes:
            raise ValueError("LOGIN_LOCKOUT_MAX_MINUTES must not be below LOGIN_LOCKOUT_MINUTES")
        return self

    @model_validator(mode="after")
    def _debug_forbidden_in_production(self) -> Settings:
        if self.env is Environment.production and self.debug:
            raise ValueError("DEBUG must be false when ENV=production")
        return self

    @computed_field  # type: ignore[prop-decorator]
    @property
    def cors_origin_list(self) -> list[str]:
        return _listed(self.api_cors_origins)

    @property
    def allowed_beacon_networks(self) -> tuple[str, ...]:
        return tuple(_listed(self.beacon_allowed_destinations))

    @property
    def own_networks(self) -> tuple[IPv4Network | IPv6Network, ...]:
        return tuple(ip_network(entry, strict=False) for entry in _listed(self.home_networks))

    @property
    def brief_sources(self) -> tuple[str, ...]:
        return tuple(_listed(self.brief_source_domains))

    @computed_field  # type: ignore[prop-decorator]
    @property
    def is_production(self) -> bool:
        return self.env is Environment.production

    def _url_for(self, username: str, password: SecretStr) -> URL:
        """The three database roles differ only in who connects. Built via ``URL.create`` so
        credentials are escaped correctly."""
        return URL.create(
            drivername="postgresql+asyncpg",
            username=username,
            password=password.get_secret_value(),
            host=self.postgres_host,
            port=self.postgres_port,
            database=self.postgres_db,
        )

    @property
    def database_url(self) -> URL:
        """Async SQLAlchemy URL for the runtime role."""
        return self._url_for(self.postgres_app_user, self.postgres_app_password)

    @property
    def migration_url(self) -> URL:
        """Async SQLAlchemy URL for the migrator role, used only by Alembic (T-5.3)."""
        return self._url_for(self.postgres_migrator_user, self.postgres_migrator_password)

    @property
    def retention_url(self) -> URL:
        """Async SQLAlchemy URL for the retention role — the one principal that may DELETE, and
        only from the four tables with a period (ADR-033)."""
        return self._url_for(self.postgres_retention_user, self.postgres_retention_password)

    @property
    def redis_url(self) -> str:
        return f"redis://{self.redis_host}:{self.redis_port}/0"

    def secret_values(self) -> frozenset[str]:
        """Literal secret values, used by the log scrubber to guarantee they never appear."""
        values = {
            self.secret_key.get_secret_value(),
            self.postgres_app_password.get_secret_value(),
            self.postgres_migrator_password.get_secret_value(),
            self.postgres_retention_password.get_secret_value(),
            self.redis_password.get_secret_value(),
        }
        # The Perplexity key is the one secret that is also sent somewhere, so it is the one
        # most likely to end up in an exception string or a debug line (T-3.3).
        if self.perplexity_api_key is not None:
            values.add(self.perplexity_api_key.get_secret_value())
        return frozenset(v for v in values if len(v) >= 8)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
