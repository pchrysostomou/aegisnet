"""The operator CLI: argument handling and the database-free commands."""

from __future__ import annotations

import asyncio
import json
import logging
import socket
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID

import pytest
from sqlalchemy.exc import DBAPIError

from aegisnet.cli import EXIT_FAILED, EXIT_OK, EXIT_USAGE, build_parser, main
from aegisnet.domain.enums import AuditResult, BriefSource, BriefStatus
from aegisnet.services.audit_service import AuditService
from tests.conftest import REPO_ROOT, TEST_SECRET_KEY, make_settings
from tests.fakes import FakeAuditStore, FakeWiring

pytestmark = pytest.mark.unit

SAMPLES = REPO_ROOT / "samples"


def test_datasets_lists_the_committed_registry(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--samples-dir", str(SAMPLES), "datasets"]) == 0
    payload = json.loads(capsys.readouterr().out.strip())
    ids = [entry["id"] for entry in payload["datasets"]]
    # The generated corpus, the one sanitised capture the isolated lab produced (ADR-021),
    # and the multi-stage correlation scenario (ADR-025).
    assert ids == [
        "synthetic-benign-baseline-01",
        "lab-capture-01",
        "demo-scenario-multi-stage-01",
        "demo-scenario-zeek-conn",
    ]
    assert payload["datasets"][0]["licence"].startswith("MIT")


def test_datasets_with_a_missing_registry_fails_without_a_path(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--samples-dir", str(tmp_path), "datasets"]) == EXIT_FAILED
    out = capsys.readouterr().out
    assert json.loads(out) == {"error": "registry file is missing or unreadable"}
    assert str(tmp_path) not in out


def test_import_rejects_an_overlong_label_before_touching_anything(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = main(["--samples-dir", str(SAMPLES), "import-dataset", "x", "--source-label", "l" * 65])
    assert code == EXIT_USAGE
    assert "1 to 64" in json.loads(capsys.readouterr().out)["error"]


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["import-dataset"],
        ["import-dataset", "x"],
        ["import-dataset", "x", "--source-label", "y", "--mode", "later"],
        ["batch", "not-a-uuid"],
        ["unknown"],
    ],
)
def test_usage_errors_exit_with_status_two(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        build_parser().parse_args(argv)
    assert excinfo.value.code == 2


def test_help_documents_every_command() -> None:
    """Every one, taken from the parser rather than from a list somebody keeps up to date.

    It used to name five of the thirty, so a subcommand could ship undocumented — and seven had:
    `correlate`, `incidents`, `incident`, `brief`, `export`, `retention` and `eval-correlation`
    were absent from `backend/README.md`'s enumeration while this test stayed green.
    """
    parser = build_parser()
    text = parser.format_help()
    commands = sorted(
        name
        # argparse exposes no public API for enumerating subcommands.
        for action in parser._subparsers._group_actions
        for name in action.choices
    )
    assert len(commands) == 35, f"the parser declares {len(commands)} subcommands"
    missing = [command for command in commands if command not in text]
    assert not missing, f"undocumented in --help: {missing}"


@pytest.mark.parametrize(
    ("argv", "missing"),
    [
        (["users"], "PostgreSQL"),
        (["recompute-baselines", "--mode", "async"], "Redis"),
    ],
)
def test_a_stack_that_is_not_running_is_one_line_and_not_a_traceback(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
    missing: str,
) -> None:
    from aegisnet import cli

    # The client waits longer before each new try; how long is not what is tested here.
    monkeypatch.setattr("redis.backoff.ExponentialWithJitterBackoff.compute", lambda *_: 0)
    with socket.socket() as taken:  # bound and not listening, so whoever connects is refused
        taken.bind(("127.0.0.1", 0))
        port = taken.getsockname()[1]
        nowhere = make_settings(
            secret_key=TEST_SECRET_KEY,
            postgres_host="127.0.0.1",
            postgres_port=port,
            redis_host="127.0.0.1",
            redis_port=port,
        )
        monkeypatch.setattr(cli, "get_settings", lambda: nowhere)
        assert main(argv) == EXIT_FAILED
    answer = json.loads(capsys.readouterr().out)
    assert answer["error"].startswith(f"{missing} cannot be reached")


@pytest.mark.parametrize(
    ("sqlstate", "one_line"),
    [
        pytest.param("42703", "Run `make migrate`", id="the tables are of another version"),
        pytest.param("53100", "disk of the database is full", id="there is no room"),
        pytest.param("23505", "", id="a fault of the program"),
    ],
)
def test_a_trouble_of_the_database_that_somebody_can_end_is_one_line(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    sqlstate: str,
    one_line: str,
) -> None:
    from aegisnet import cli

    def _raise(*_: object) -> int:
        raise DBAPIError("SELECT mfa_salt FROM users", {}, SimpleNamespace(sqlstate=sqlstate))

    monkeypatch.setattr(cli, "get_settings", lambda: make_settings(secret_key=TEST_SECRET_KEY))
    monkeypatch.setattr(cli, "dispatch", _raise)
    if not one_line:  # it keeps its traceback
        with pytest.raises(DBAPIError):
            main(["users"])
        return
    assert main(["users"]) == EXIT_FAILED
    said = json.loads(capsys.readouterr().out)["error"]
    assert one_line in said and "mfa_salt" not in said


def test_an_import_answers_with_the_batch_and_nothing_that_only_python_can_read(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """It is the first answer that whoever tries the quickstart gets to see."""
    from aegisnet import cli

    wiring = FakeWiring(make_settings(secret_key=TEST_SECRET_KEY), tmp_path)
    monkeypatch.setattr(cli, "_run", lambda _settings, action: asyncio.run(action(wiring)))
    asked = ["import-dataset", "demo-scenario-zeek-conn", "--source-label", "demo-zeek"]

    assert main(["--samples-dir", str(SAMPLES), *asked]) == EXIT_OK

    batch = json.loads(capsys.readouterr().out.splitlines()[-1])  # the log lines come before it
    assert batch["counts"] == {"received": 1, "stored": 1, "duplicate": 0, "rejected": 0}
    assert (batch["status"], batch["source_label"]) == ("complete", "demo-zeek")
    assert "(" not in json.dumps(batch), "a value that JSON has no word for is no answer"


# ---------------------------------------------------------------- the report export


def test_export_writes_the_document_and_not_json(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Every other command prints sorted JSON through `_emit`. This one must not: the point of
    an export is its bytes, and a JSON wrapper would put an escaping layer between the operator
    and the thing `make export > case.md` is supposed to produce (ADR-032)."""
    from io import StringIO

    from aegisnet import cli

    document = "# AEG\\-2026\\-0001 — a case\n\n> not redacted\n"
    monkeypatch.setattr(cli, "_run", lambda _settings, _action: ("AEG-2026-0001", document))

    out = StringIO()
    assert cli.cmd_export(object(), "AEG-2026-0001", out) == 0  # type: ignore[arg-type]
    assert out.getvalue() == document, "byte for byte, with nothing added"
    assert capsys.readouterr().out == "", "and nothing on stdout beside it"


def test_what_is_logged_during_an_export_stands_beside_the_document_and_never_in_it(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """`make export REF=… > case.md` keeps what is printed. A warning on the way, here of names that
    could not be looked up in time, was the first line of the report."""
    from aegisnet import cli

    document = "# AEG\\-2026\\-0001 — a case\n"

    def export(_settings: object, _action: object) -> tuple[str, str]:
        logging.getLogger("aegisnet.adapters.db.address_book").warning("address_lookup_given_up")
        return "AEG-2026-0001", document

    monkeypatch.setattr(cli, "_run", export)
    monkeypatch.setattr(cli, "get_settings", make_settings)
    root = logging.getLogger()
    monkeypatch.setattr(root, "handlers", list(root.handlers))
    monkeypatch.setattr(root, "level", root.level)

    assert cli.main(["export", "AEG-2026-0001"]) == EXIT_OK
    printed = capsys.readouterr()
    assert printed.out == document
    assert json.loads(printed.err)["message"] == "address_lookup_given_up"


def test_a_brief_and_an_export_leave_the_same_trace_as_through_the_api(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """One sends a summary of the case out, and the other takes the whole of it away. The audit log
    has both, and says that they came from the command line, where nobody signs in."""
    from io import StringIO

    from aegisnet import cli

    case, trail = UUID(int=7), FakeAuditStore()
    brief = SimpleNamespace(
        incident_id=case,
        version=2,
        status=BriefStatus.failed,
        source=BriefSource.perplexity,
        packet_hash="5f2c" * 16,
        has_unverified=False,
        failure_reason="budget_exhausted",
    )

    async def found(_reference: object) -> object:
        return SimpleNamespace(incident=SimpleNamespace(id=case))

    async def generate(_incident_id: UUID) -> object:
        return brief

    async def markdown(_incident_id: UUID) -> tuple[str, str]:
        return "AEG-2026-0001", "# υπόθεση\n"

    services = SimpleNamespace(
        audit=AuditService(trail),
        incidents=SimpleNamespace(get_by_case_number=found),
        briefs=SimpleNamespace(generate=generate),
        reports=SimpleNamespace(markdown=markdown),
    )
    monkeypatch.setattr(cli, "_run", lambda _settings, action: asyncio.run(action(services)))
    monkeypatch.setattr(cli, "_emit", lambda _value: None)

    assert cli.cmd_brief(object(), "AEG-2026-0001") == 0  # type: ignore[arg-type]
    assert cli.cmd_export(object(), "AEG-2026-0001", StringIO()) == 0  # type: ignore[arg-type]

    asked, taken = trail.entries
    assert (asked.action, asked.result) == ("brief.generated", AuditResult.error)
    assert asked.detail["packet_hash"] == brief.packet_hash
    assert asked.detail["reason"] == "budget_exhausted"
    assert (taken.action, taken.result) == ("report.exported", AuditResult.success)
    assert taken.detail["bytes"] == len("# υπόθεση\n".encode())
    for entry in (asked, taken):
        assert entry.target_id == str(case) and entry.detail["via"] == "cli"


def test_a_renewed_token_is_printed_once_and_the_change_is_written_down(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from aegisnet import cli

    wiring = FakeWiring(make_settings(secret_key=TEST_SECRET_KEY), tmp_path)
    monkeypatch.setattr(cli, "_run", lambda _settings, action: asyncio.run(action(wiring)))
    old, record = asyncio.run(
        wiring.auth.create_service_token("sensor-1", created_by=None, ttl=timedelta(days=1))
    )

    assert main(["renew-service-token", "sensor-1", "--ttl-days", "30"]) == EXIT_OK

    printed = json.loads(capsys.readouterr().out)
    assert printed["id"] == str(record.id) and printed["token"] != old
    assert printed["expires_at"] == (wiring.clock.now + timedelta(days=30)).isoformat()
    [entry] = wiring.audit_store.entries
    assert (entry.action, entry.target_id) == ("service_token.renewed", str(record.id))
    assert entry.detail["name"] == "sensor-1" and printed["token"] not in repr(entry)

    assert main(["renew-service-token", "sensor-2"]) == EXIT_FAILED
    assert json.loads(capsys.readouterr().out) == {
        "error": "no service token in force has that name"
    }
    assert len(wiring.audit_store.entries) == 1


def test_a_case_that_does_not_exist_is_reported_in_the_terminal_and_never_in_the_document(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """`make export REF=… > case.md` keeps what is printed. The error of a mistyped number stood
    in the file, and the terminal said nothing but `Error 1`. The answer also says where the right
    numbers are."""
    from aegisnet import cli

    monkeypatch.setattr(cli, "_run", lambda _settings, _action: None)
    monkeypatch.setattr(cli, "get_settings", make_settings)
    monkeypatch.setattr(cli, "configure_logging", lambda **_kwargs: None)
    said = {"error": "no incident AEG-2026-9999: `make incidents` lists the cases"}

    assert cli.main(["export", "AEG-2026-9999"]) == EXIT_FAILED
    printed = capsys.readouterr()
    assert (printed.out, json.loads(printed.err)) == ("", said)

    for command in ("incident", "brief"):
        assert cli.main([command, "AEG-2026-9999"]) == EXIT_FAILED, command
        assert json.loads(capsys.readouterr().out) == said, command


def test_export_of_a_uuid_that_is_not_a_case_prints_an_envelope_not_a_traceback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A case *number* that does not exist comes back as `None` and is handled in the command.
    A well-formed uuid that does not exist takes the other branch, reaches the store, and comes
    back as an exception — which `main` has to know about, or the operator gets a stack trace
    where every other command prints `{"error": ...}`. `brief` had the same hole."""
    from aegisnet import cli
    from aegisnet.adapters.db.engine import DatabaseUnreachableError
    from aegisnet.services.brief_service import BriefIncidentNotFoundError, BriefsOffError
    from aegisnet.services.report_service import ReportIncidentNotFoundError

    missing = "00000000-0000-0000-0000-000000000000"
    nobody = f"no incident {missing}: `make incidents` lists the cases"
    unreachable = DatabaseUnreachableError("The database cannot be reached.")
    for command, error, said in (
        ("export", ReportIncidentNotFoundError(missing), nobody),
        ("export", unreachable, str(unreachable)),
        ("brief", BriefIncidentNotFoundError(missing), nobody),
        ("brief", BriefsOffError(), str(BriefsOffError())),
    ):

        def raise_it(_settings: object, _action: object, err: Exception = error) -> None:
            raise err

        monkeypatch.setattr(cli, "_run", raise_it)
        monkeypatch.setattr(cli, "get_settings", make_settings)
        monkeypatch.setattr(cli, "configure_logging", lambda **_kwargs: None)
        assert cli.main([command, missing]) == EXIT_FAILED, command
        printed = capsys.readouterr()
        # What an export prints is the document, so its errors go to stderr.
        kept, told = (printed.err, printed.out) if command == "export" else printed
        assert (json.loads(kept), told) == ({"error": said}, ""), command
