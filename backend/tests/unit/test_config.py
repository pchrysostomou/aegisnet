"""Settings behaviour that ADR-011 relies on."""

from __future__ import annotations

from ipaddress import ip_network

import pytest
from pydantic import ValidationError

from aegisnet.config import PLACEHOLDER_MARKER, Environment, Settings, get_settings
from tests.conftest import make_settings

pytestmark = pytest.mark.unit

REAL = "not-a-placeholder-0123456789"
SECRET_NAMES = (
    "SECRET_KEY",
    "POSTGRES_APP_PASSWORD",
    "POSTGRES_MIGRATOR_PASSWORD",
    "POSTGRES_RETENTION_PASSWORD",
    "REDIS_PASSWORD",
)


@pytest.mark.usefixtures("no_secret_env")
@pytest.mark.parametrize("env", [Environment.development, Environment.production])
def test_placeholder_secrets_are_refused_outside_test(env: Environment) -> None:
    with pytest.raises(ValidationError) as excinfo:
        make_settings(env=env)
    message = str(excinfo.value)
    assert "make bootstrap" in message
    for name in SECRET_NAMES:
        assert name in message


@pytest.mark.usefixtures("no_secret_env")
def test_refusal_names_only_the_offending_variables() -> None:
    with pytest.raises(ValidationError) as excinfo:
        make_settings(
            env=Environment.development,
            secret_key=REAL,
            postgres_app_password=REAL,
            postgres_migrator_password=REAL,
            postgres_retention_password=REAL,
        )
    message = str(excinfo.value)
    assert "REDIS_PASSWORD" in message
    assert "SECRET_KEY" not in message


@pytest.mark.usefixtures("no_secret_env")
def test_a_refusal_quotes_no_secret() -> None:
    """What a refusal says goes to the terminal and to the container's log."""
    with pytest.raises(ValidationError) as excinfo:
        make_settings(env=Environment.development, perplexity_api_key="pplx-" + "k" * 12)
    assert "pplx-" not in str(excinfo.value)
    assert "k" * 12 not in str(excinfo.value)


@pytest.mark.usefixtures("no_secret_env")
def test_test_environment_tolerates_placeholders() -> None:
    settings = make_settings(env=Environment.test)
    assert PLACEHOLDER_MARKER in settings.secret_key.get_secret_value()


@pytest.mark.usefixtures("no_secret_env")
def test_real_secrets_are_accepted_outside_test() -> None:
    settings = make_settings(
        env=Environment.development,
        secret_key=REAL,
        postgres_app_password=REAL,
        postgres_migrator_password=REAL,
        postgres_retention_password=REAL,
        redis_password=REAL,
    )
    assert settings.env is Environment.development
    assert settings.is_production is False


@pytest.mark.usefixtures("no_secret_env")
def test_debug_is_forbidden_in_production() -> None:
    with pytest.raises(ValidationError, match="DEBUG"):
        make_settings(
            env=Environment.production,
            debug=True,
            secret_key=REAL,
            postgres_app_password=REAL,
            postgres_migrator_password=REAL,
            postgres_retention_password=REAL,
            redis_password=REAL,
        )


def test_secrets_never_appear_in_repr() -> None:
    settings = make_settings(secret_key=REAL, redis_password=REAL)
    assert REAL not in repr(settings)
    assert REAL not in str(settings)
    assert REAL not in settings.model_dump_json()


def test_cors_origins_are_split_and_trimmed() -> None:
    settings = make_settings(api_cors_origins=" http://127.0.0.1:3000 , ,http://localhost:3000,")
    assert settings.cors_origin_list == ["http://127.0.0.1:3000", "http://localhost:3000"]


def test_beacon_destinations_are_split_trimmed_and_empty_by_default() -> None:
    assert make_settings().allowed_beacon_networks == ()
    settings = make_settings(beacon_allowed_destinations=" 203.0.113.5 ,198.51.100.0/24, ,")
    assert settings.allowed_beacon_networks == ("203.0.113.5", "198.51.100.0/24")
    assert make_settings(beacon_allowed_destinations="2001:db8::/32").allowed_beacon_networks


def test_the_operators_own_networks_are_split_and_empty_by_default() -> None:
    assert make_settings().own_networks == ()
    settings = make_settings(home_networks=" 203.0.113.5 ,2001:db8:1::/64, ,")
    assert settings.own_networks == (ip_network("203.0.113.5/32"), ip_network("2001:db8:1::/64"))


@pytest.mark.parametrize("setting", ["beacon_allowed_destinations", "home_networks"])
@pytest.mark.parametrize(
    ("value", "message"),
    [
        ("198.51.100.0/24,push.example.test", "'push.example.test' is not an address or a network"),
        ("0.0.0.0/0", "0.0.0.0/0 is too wide"),
        ("198.0.0.0/7", "198.0.0.0/7 is too wide"),
        ("::/0", "::/0 is too wide"),
        ("2000::/15", "2000::/15 is too wide"),
        # As `ip address` prints them. The neighbours at a provider are strangers.
        ("203.0.113.5/24", "203.0.113.5/24 .+ write 203.0.113.5 or 203.0.113.0/24"),
        ("2001:db8:1::50/64", "2001:db8:1::50/64 .+ write 2001:db8:1::50 or 2001:db8:1::/64"),
        ("::ffff:203.0.113.5", "::ffff:203.0.113.5 .+ write 203.0.113.5"),
        ("::ffff:203.0.113.0/120", "::ffff:203.0.113.0/120 .+ write 203.0.113.0/24"),
        ("::ffff:203.0.113.5/64", "::ffff:203.0.113.5/64 is too wide"),
    ],
)
def test_a_network_that_cannot_be_meant_is_refused_by_name(
    setting: str, value: str, message: str
) -> None:
    with pytest.raises(ValidationError, match=f"{setting.upper()}: {message}"):
        make_settings(**{setting: value})
    assert make_settings(**{setting: "198.0.0.0/8,2001::/16"})


def test_a_model_of_perplexity_may_be_named_as_it_was_before() -> None:
    """Every .env that was made before 2.2.0 says ``sonar``, which the API of today refuses."""
    assert make_settings().perplexity_model == "perplexity/sonar"
    assert make_settings(perplexity_model="sonar").perplexity_model == "perplexity/sonar"
    assert make_settings(perplexity_model="other/model").perplexity_model == "other/model"


def test_the_sites_a_brief_may_link_to_are_a_short_list_of_curated_ones() -> None:
    sites = make_settings().brief_sources
    assert "attack.mitre.org" in sites
    # Anybody can have a description published on these.
    assert not {"cve.org", "nvd.nist.gov", "github.com", "wikipedia.org"} & set(sites)
    assert make_settings(brief_source_domains=" a.example ,b.example, ").brief_sources == (
        "a.example",
        "b.example",
    )


@pytest.mark.parametrize(
    ("value", "message"),
    [
        ("", "between 1 and 20 sites"),
        (" , ", "between 1 and 20 sites"),
        (",".join(f"s{n}.example" for n in range(21)), "between 1 and 20 sites"),
        ("https://attack.mitre.org", "not a bare host name"),
        ("attack.mitre.org,*.example", "not a bare host name"),
        ("10.0.0.1", "not a bare host name"),
        ("com", "not a bare host name"),
    ],
)
def test_a_list_of_sites_that_would_not_narrow_anything_is_refused(
    value: str, message: str
) -> None:
    """Refused at startup: an empty list sent to the API means the whole web."""
    with pytest.raises(ValidationError, match=message):
        make_settings(brief_source_domains=value)


def test_database_url_uses_asyncpg_and_escapes_credentials() -> None:
    settings = make_settings(postgres_app_password="p@ss:w/rd#1234")
    url = settings.database_url
    assert url.drivername == "postgresql+asyncpg"
    assert url.username == "aegisnet_app"
    assert url.password == "p@ss:w/rd#1234"
    rendered = url.render_as_string(hide_password=False)
    assert "p%40ss%3Aw%2Frd%231234" in rendered
    # The default rendering (what would reach a log line) hides the password.
    assert "p@ss" not in str(url)
    assert "1234" not in str(url)


def test_redis_url_carries_no_credential() -> None:
    # Host and port are explicit: the test-runner container points REDIS_HOST at an
    # unresolvable name on purpose, and the assertion must not depend on that.
    settings = make_settings(redis_host="redis", redis_port=6379, redis_password=REAL)
    assert settings.redis_url == "redis://redis:6379/0"
    assert REAL not in settings.redis_url


def test_secret_values_skips_short_strings() -> None:
    settings = make_settings(secret_key="short", redis_password=REAL)
    values = settings.secret_values()
    assert REAL in values
    assert "short" not in values


def test_probe_timeout_is_bounded() -> None:
    with pytest.raises(ValidationError):
        make_settings(probe_timeout_seconds=0)
    with pytest.raises(ValidationError):
        make_settings(probe_timeout_seconds=31)


def test_get_settings_is_cached(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "test")
    get_settings.cache_clear()
    try:
        assert get_settings() is get_settings()
        assert isinstance(get_settings(), Settings)
    finally:
        get_settings.cache_clear()


@pytest.mark.parametrize("cadence", [1, 5, 10, 15, 30, 60])
def test_sweep_cadence_must_divide_the_hour(cadence: int) -> None:
    assert make_settings(sweep_cadence_minutes=cadence).sweep_cadence_minutes == cadence


@pytest.mark.parametrize("cadence", [7, 25, 45])
def test_a_cadence_off_the_hour_grid_is_refused(cadence: int) -> None:
    with pytest.raises(ValidationError, match="divide 60"):
        make_settings(sweep_cadence_minutes=cadence)


def test_schedule_defaults_are_the_documented_ones() -> None:
    settings = make_settings()
    assert (settings.sweep_cadence_minutes, settings.sweep_lookback_minutes) == (10, 60)
    assert (settings.baseline_recompute_hour, settings.baseline_window_days) == (2, 7)
    assert settings.schedule_skip_delay_seconds == 300 and settings.post_ingest_sweep is True
