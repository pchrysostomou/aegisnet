"""T-5.1 / T-5.2 / T-5.4: the committed Compose manifests declare a loopback-only, hardened stack.

These tests read the manifests as data. They prove what the files declare, not what a
running stack does.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.conftest import REPO_ROOT, make_settings

pytestmark = pytest.mark.security

COMPOSE = REPO_ROOT / "docker-compose.yml"
TEST_COMPOSE = REPO_ROOT / "docker-compose.test.yml"
OVERRIDE_EXAMPLE = REPO_ROOT / "docker-compose.override.yml.example"
# The opt-in lab manifest (ADR-021) is held to the rules that are true of every manifest in
# the repository: loopback-only ports, no host namespace, no Docker socket, no secret
# literal. What is specific to the lab — the internal network, the one capability the
# sensor adds back, IDS-only — lives in test_lab_policy.py.
LAB_COMPOSE = REPO_ROOT / "infra" / "lab" / "docker-compose.lab.yml"
ALL_MANIFESTS = [COMPOSE, TEST_COMPOSE, OVERRIDE_EXAMPLE, LAB_COMPOSE]

LOOPBACK_PORT = re.compile(r"^127\.0\.0\.1:\d{2,5}:\d{2,5}$")
SECRET_KEY_NAME = re.compile(r"(PASSWORD|SECRET|TOKEN|API[_-]?KEY)", re.IGNORECASE)
INTERPOLATION = re.compile(r"^\$\{[A-Z0-9_]+(:-[^}]*)?\}$")


def _load(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _services(path: Path) -> dict[str, dict[str, Any]]:
    services = _load(path).get("services", {})
    assert isinstance(services, dict)
    return services


def _environment(service: dict[str, Any]) -> dict[str, str]:
    env = service.get("environment", {})
    if isinstance(env, list):
        return dict(item.split("=", 1) for item in env)
    return {str(k): str(v) for k, v in env.items()}


@pytest.mark.parametrize("path", ALL_MANIFESTS, ids=lambda p: p.name)
def test_every_published_port_binds_to_loopback(path: Path) -> None:
    for name, service in _services(path).items():
        for entry in service.get("ports", []):
            assert LOOPBACK_PORT.match(str(entry)), f"{path.name}:{name} publishes {entry!r}"


def test_datastores_worker_and_scheduler_publish_no_port() -> None:
    services = _services(COMPOSE)
    for name in ("db", "redis", "worker", "scheduler"):
        assert "ports" not in services[name], f"{name} must not publish a host port"
        assert "expose" not in services[name]


@pytest.mark.parametrize("path", [COMPOSE, TEST_COMPOSE], ids=lambda p: p.name)
def test_every_service_drops_all_capabilities_and_privilege_escalation(path: Path) -> None:
    for name, service in _services(path).items():
        assert service.get("cap_drop") == ["ALL"], f"{path.name}:{name}"
        assert "no-new-privileges:true" in service.get("security_opt", []), f"{path.name}:{name}"
        assert not service.get("privileged"), f"{path.name}:{name}"
        assert not service.get("cap_add"), f"{path.name}:{name}"


@pytest.mark.parametrize("path", ALL_MANIFESTS, ids=lambda p: p.name)
def test_no_host_namespace_or_docker_socket(path: Path) -> None:
    for name, service in _services(path).items():
        for key in ("network_mode", "pid", "ipc"):
            assert service.get(key) != "host", f"{path.name}:{name} uses host {key}"
        for volume in service.get("volumes", []):
            assert "docker.sock" not in str(volume), f"{path.name}:{name} mounts the Docker socket"


@pytest.mark.parametrize("path", ALL_MANIFESTS, ids=lambda p: p.name)
def test_no_inline_secret_literals(path: Path) -> None:
    """Closes the gap recorded in CHANGELOG: the test runner manifest is covered too."""
    for name, service in _services(path).items():
        for key, value in _environment(service).items():
            if SECRET_KEY_NAME.search(key):
                assert INTERPOLATION.match(value), f"{path.name}:{name} sets {key} to a literal"
        for token in service.get("command", []) if isinstance(service.get("command"), list) else []:
            if SECRET_KEY_NAME.search(str(token)) and "=" in str(token):
                _, _, value = str(token).partition("=")
                assert INTERPOLATION.match(value), f"{path.name}:{name} command carries a literal"


def test_redis_requires_a_password_and_it_never_appears_in_the_command_line() -> None:
    """Two properties, and the second is the one this test used to get wrong.

    It asserted the *shape*: that `--requirepass` was followed by the literal
    `${REDIS_PASSWORD}` in argv. That does prove the password is not hard-coded, but it also
    pinned the arrangement that put the real secret on the service's command line, where
    `/proc/<pid>/cmdline`, the daemon's stored container config and `docker inspect`'s `Cmd`
    all expose it — `redis-cli` warns about `-a` on a command line for the same reason.

    The password is expanded by a shell inside the container now, so what is asserted is the
    property: redis demands a password, the password comes from the environment, and the
    interpolated value is nowhere in argv.
    """
    redis = _services(COMPOSE)["redis"]
    command = redis["command"]
    joined = " ".join(command)

    assert "--requirepass" in joined, "redis would accept unauthenticated clients"
    assert "REDIS_PASSWORD" in redis["environment"], "the password reaches redis some other way"

    # `${REDIS_PASSWORD}` is what Compose interpolates *before* the container starts, so its
    # presence in the command means the real secret is in argv. `$$REDIS_PASSWORD` is what
    # Compose leaves alone for the container's own shell to expand, which is the point.
    assert "${REDIS_PASSWORD}" not in joined, "the real password is interpolated into argv"
    assert "$$REDIS_PASSWORD" in joined or "$REDIS_PASSWORD" in joined, (
        "the command does not read the password from the environment at all"
    )


def test_api_and_web_start_only_after_their_dependencies_are_healthy() -> None:
    services = _services(COMPOSE)
    assert services["api"]["depends_on"] == {
        "db": {"condition": "service_healthy"},
        "redis": {"condition": "service_healthy"},
    }
    assert services["web"]["depends_on"] == {"api": {"condition": "service_healthy"}}
    assert services["worker"]["depends_on"] == {
        "db": {"condition": "service_healthy"},
        "redis": {"condition": "service_healthy"},
    }


def test_samples_are_mounted_read_only_and_nowhere_else() -> None:
    """T-1.6: the only dataset source is ./samples, read-only, in the two services that ingest."""
    services = _services(COMPOSE)
    for name in ("api", "worker"):
        assert "./samples:/app/samples:ro,z" in services[name]["volumes"], name
        assert _environment(services[name])["SAMPLES_DIR"] == "/app/samples", name
    for name in ("db", "redis", "web"):
        assert not any("samples" in str(v) for v in services[name].get("volumes", [])), name


def test_every_service_declares_a_healthcheck() -> None:
    for name, service in _services(COMPOSE).items():
        assert "healthcheck" in service, name
        assert service["healthcheck"].get("test"), name


def test_what_a_service_prints_is_not_kept_for_ever() -> None:
    """Docker sets no limit of its own, and the stack is meant to run for years beside a sensor that
    hands over every minute. That came to 2 GB of log a year."""
    for name, service in _services(COMPOSE).items():
        logging = service.get("logging", {})
        # Named, because another driver would refuse the two options and the service with them.
        assert logging.get("driver") == "json-file", name
        size, files = logging["options"]["max-size"], logging["options"]["max-file"]
        assert re.fullmatch(r"[1-9]\dm", size) and 2 <= int(files) <= 10, (name, size, files)


def test_worker_liveness_probe_cannot_match_its_own_shell() -> None:
    """Regression: `pgrep -f 'dramatiq ...'` matched the sh -c wrapper and always passed."""
    test = _services(COMPOSE)["worker"]["healthcheck"]["test"]
    assert test[0] == "CMD-SHELL"
    assert "pgrep -f '[d]ramatiq aegisnet.workers.main'" in test[1]


def test_worker_runs_the_dedicated_entrypoint_module() -> None:
    command = _services(COMPOSE)["worker"]["command"]
    assert command[:2] == ["dramatiq", "aegisnet.workers.main"]


def test_scheduler_runs_periodiq_against_the_same_entrypoint_and_mounts_nothing() -> None:
    """ADR-020: the scheduler only sends; it needs Redis, no volume, no database."""
    scheduler = _services(COMPOSE)["scheduler"]
    assert scheduler["command"] == ["periodiq", "aegisnet.workers.main"]
    assert "volumes" not in scheduler and "ports" not in scheduler
    assert scheduler["depends_on"] == {"redis": {"condition": "service_healthy"}}
    test = scheduler["healthcheck"]["test"]
    assert test[0] == "CMD-SHELL"
    assert "pgrep -f '[p]eriodiq aegisnet.workers.main'" in test[1]


def test_test_runner_has_no_secrets_and_cannot_reach_a_datastore() -> None:
    env = _environment(_services(TEST_COMPOSE)["tests"])
    assert env["ENV"] == "test"
    assert not any(SECRET_KEY_NAME.search(key) for key in env)
    assert env["POSTGRES_HOST"].endswith("-unused")
    assert env["REDIS_HOST"].endswith("-unused")
    assert "env_file" not in _services(TEST_COMPOSE)["tests"]


def test_ephemeral_test_database_is_opt_in_hardened_and_unpublished() -> None:
    """F-2: the database suite's PostgreSQL mirrors the real db and leaves nothing behind."""
    services = _services(TEST_COMPOSE)
    db = services["db-test"]
    assert db["profiles"] == ["db"]
    assert db["image"] == services_main()["db"]["image"]
    assert db.get("user") == "postgres"
    assert "ports" not in db and "expose" not in db
    assert db["volumes"] == ["./infra/postgres/init:/docker-entrypoint-initdb.d:ro,z"]
    assert "healthcheck" in db
    for key, value in _environment(db).items():
        assert INTERPOLATION.match(value), f"db-test sets {key} to a literal"


def test_database_suite_runner_targets_only_the_ephemeral_database() -> None:
    runner = _services(TEST_COMPOSE)["tests-db"]
    env = _environment(runner)
    assert runner["profiles"] == ["db"]
    assert runner["depends_on"] == {"db-test": {"condition": "service_healthy"}}
    assert env["ENV"] == "test"
    assert env["AEGISNET_DB_TESTS"] == "1"
    assert env["POSTGRES_HOST"] == "db-test"
    assert env["REDIS_HOST"].endswith("-unused")
    assert runner["command"][:3] == ["pytest", "-m", "db"]
    assert not any(SECRET_KEY_NAME.search(key) for key in env)


def services_main() -> dict[str, dict[str, Any]]:
    return _services(COMPOSE)


def test_postgres_init_scripts_are_mounted_read_only() -> None:
    volumes = _services(COMPOSE)["db"]["volumes"]
    init = [v for v in volumes if "docker-entrypoint-initdb.d" in str(v)]
    assert init == ["./infra/postgres/init:/docker-entrypoint-initdb.d:ro,z"]


@pytest.mark.parametrize("path", ALL_MANIFESTS, ids=lambda p: p.name)
def test_containers_can_read_the_checkout_where_selinux_is_on(path: Path) -> None:
    """Fedora's own Docker shows a container a folder of the computer, and then refuses to let it
    read there unless the mount says `z`. The database never started."""
    of_the_checkout = 0
    for name, service in _services(path).items():
        for volume in map(str, service.get("volumes", [])):
            source, _, *options = volume.split(":")
            if source.startswith("."):
                of_the_checkout += 1
                assert "z" in ",".join(options).split(","), f"{path.name}:{name}: {volume}"
    assert of_the_checkout, "this file mounts nothing of the checkout any more"


def test_official_images_are_started_as_their_service_user() -> None:
    """Regression: postgres/redis entrypoints start as root and drop privileges with
    gosu/setpriv, which needs CAP_SETUID and fails under cap_drop ALL. Declaring the
    service user up front means no privilege switch is attempted."""
    services = _services(COMPOSE)
    assert services["db"].get("user") == "postgres"
    assert services["redis"].get("user") == "redis"


def test_the_upload_spool_is_a_named_volume_shared_by_api_and_worker_only() -> None:
    """T-1.4 / TB-5: uploads wait in a private named volume; a message carries only the
    spool name, and only the two services that need the bytes can reach them."""
    services = _services(COMPOSE)
    for name in ("api", "worker"):
        assert "ingest_spool:/app/spool" in services[name]["volumes"], name
        assert _environment(services[name])["SPOOL_DIR"] == "/app/spool", name
    for name, service in services.items():
        if name not in ("api", "worker"):
            assert not any("spool" in str(v) for v in service.get("volumes", [])), name
    assert "ingest_spool" in _load(COMPOSE)["volumes"]
    assert not any(
        "spool" in str(v) for s in _services(TEST_COMPOSE).values() for v in s.get("volumes", [])
    )


# ---------------------------------------------------------------- read-only rootfs (T-5.1)

READ_ONLY_EXCEPTIONS: dict[str, str] = {}
"""Services in the shipped stack that cannot run on a read-only root filesystem, and why.

Empty, and meant to stay that way. A name added here costs a sentence, which is the point: it
turns "this one writes to its rootfs" from something nobody notices into a decision somebody
made in the open — the same shape as the lab sensor's single `NET_RAW` capability (ADR-021).
"""

WRITABLE_PATHS: dict[str, set[str]] = {
    "db": {"/run/postgresql"},
    "redis": set(),
    "api": {"/tmp"},  # noqa: S108 - a path inside a container, not a host temp file
    "worker": {"/tmp"},  # noqa: S108 - as above
    "scheduler": {"/tmp"},  # noqa: S108 - as above
    "web": {"/app/.next/cache"},
}
"""Exactly what each service may write outside its volumes, pinned so a deletion fails the
suite rather than the stack.

These are measured rather than assumed: `docker diff` against a stack that had been up for
seven hours reported db writing only its socket directory, api/worker/scheduler writing only
under /tmp — dramatiq's Prometheus counters when this was measured, and dramatiq 2.x has since
    removed Prometheus — and redis and web writing nothing at all. The web
entry is insurance and the manifest says so.
"""


def _tmpfs_paths(service: dict[str, Any]) -> set[str]:
    """The mount points of a service's tmpfs entries, without their options."""
    return {str(entry).split(":", 1)[0] for entry in service.get("tmpfs", [])}


def test_every_service_runs_on_a_read_only_root_filesystem() -> None:
    """T-5.1. Two of the mitigation's five clauses were unwritten until Chunk 30; this is one.

    A read-only rootfs does not stop an attacker who reaches code execution, but it removes the
    quiet half of most persistence: dropping a binary, editing an entrypoint, leaving something
    behind that survives a restart. Everything this stack legitimately writes goes to a named
    volume or a sized tmpfs, both of which are declared here.
    """
    offenders = {
        name: service.get("read_only")
        for name, service in _services(COMPOSE).items()
        if name not in READ_ONLY_EXCEPTIONS and service.get("read_only") is not True
    }
    assert not offenders, f"these services do not set read_only: {offenders}"


def test_an_exception_to_the_read_only_rule_has_to_give_a_reason() -> None:
    services = _services(COMPOSE)
    for name, reason in READ_ONLY_EXCEPTIONS.items():
        assert name in services, f"{name} is excepted and is not a service"
        assert reason.strip(), f"{name} is excepted without saying why"


def test_each_service_writes_only_where_the_manifest_says_it_may() -> None:
    """The other half: `read_only: true` with an unexamined pile of tmpfs mounts underneath it
    would be hardening in name only."""
    for name, service in _services(COMPOSE).items():
        assert _tmpfs_paths(service) == WRITABLE_PATHS[name], (
            f"{name}'s writable paths changed; measure what it writes with `docker diff` and "
            "update WRITABLE_PATHS with the reason, rather than widening it quietly"
        )


def test_every_tmpfs_is_sized_because_a_tmpfs_is_memory() -> None:
    """An unbounded tmpfs turns a write path into a way to exhaust the host's RAM — which is
    the DoS half of T-1.4 and T-2.6 arriving by the back door."""
    for name, service in _services(COMPOSE).items():
        for entry in service.get("tmpfs", []):
            assert "size=" in str(entry), f"{name} mounts {entry} with no size"


def test_the_api_can_spool_the_largest_upload_it_accepts() -> None:
    """Starlette rolls a multipart part over 1 MiB onto disk, which on the api is now a tmpfs.
    Sizing it below `INGEST_MAX_BODY_BYTES` would mean a legitimate upload refused by the mount
    rather than by the documented cap — so the number is read from the settings, not repeated.
    """
    tmpfs = _services(COMPOSE)["api"]["tmpfs"]
    entry = next(e for e in tmpfs if str(e).startswith("/tmp"))  # noqa: S108 - container path
    size = re.search(r"size=(\d+)([kmg])", str(entry), re.IGNORECASE)
    assert size, f"the api's tmpfs has no parsable size: {entry}"
    multiplier = {"k": 1024, "m": 1024**2, "g": 1024**3}[size.group(2).lower()]
    assert int(size.group(1)) * multiplier >= make_settings().ingest_max_body_bytes


def test_the_hardened_manifests_are_the_shipped_ones_only() -> None:
    """`read_only` is deliberately not asserted on the test runner or the lab, and the reason is
    worth writing down rather than leaving as an omission. The test runner's whole job is to
    write into a bind-mounted checkout — `make format` rewrites files — and it is never shipped.
    The lab's sensor writes a pid file and its own capture, which is T-5.7's territory.
    """
    for manifest in (TEST_COMPOSE, LAB_COMPOSE):
        for service in _services(manifest).values():
            assert "read_only" not in service or service["read_only"] is False
