"""The sender that a sensor runs: it loses no line, sends none twice without need, and hands its
token to nobody else. Uploads go to a small server in this process, over a real socket."""

from __future__ import annotations

import importlib.util
import json
import os
import shlex
import subprocess
import sys
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from aegisnet.domain.eve.normalizer import UNSUPPORTED_EVENT_TYPES
from tests.conftest import REPO_ROOT

pytestmark = pytest.mark.unit

TOOL = REPO_ROOT / "tools" / "send_events.py"
TOKEN = "a-token-for-this-test"


def _load() -> Any:
    spec = importlib.util.spec_from_file_location("send_events", TOOL)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


tool = _load()


def record(number: int, kind: str = "flow") -> bytes:
    text = json.dumps({"timestamp": f"t{number}", "event_type": kind}, separators=(",", ":"))
    return text.encode() + b"\n"


class Answers(HTTPServer):
    """Gives the prepared answers in turn, then 202, and remembers what it was sent."""

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.prepared: list[tuple[int, dict[str, str]]] = []
        self.seen: list[tuple[str, str | None, bytes]] = []

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_port}"

    @property
    def bodies(self) -> list[bytes]:
        return [body for _, _, body in self.seen]


class _Handler(BaseHTTPRequestHandler):
    server: Answers

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.seen.append((self.path, self.headers.get("X-Ingest-Token"), body))
        status, headers = self.server.prepared.pop(0) if self.server.prepared else (202, {})
        answer = json.dumps({"error": {"message": "said by the test"}}).encode()
        self.send_response(status)
        for name, value in {**headers, "Content-Length": str(len(answer))}.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(answer)

    def do_GET(self) -> None:
        self.server.seen.append((self.path, self.headers.get("X-Ingest-Token"), b""))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args: object) -> None:
        return None


@pytest.fixture()
def server() -> Iterator[Answers]:
    with Answers() as running:
        thread = threading.Thread(target=running.serve_forever, daemon=True)
        thread.start()
        yield running
        running.shutdown()
        thread.join()


def follow_once(log: Any, server: Answers) -> tuple[list[float], list[str]]:
    """Send what is there now. Returns the pauses it took and what it said."""
    address = tool.ingest_address(server.url, "sensor-1", allow_http=False)
    pauses: list[float] = []
    said: list[str] = []
    tool.follow(
        log,
        lambda lines: tool.upload(address, TOKEN, lines),
        every=60,
        once=True,
        pause=pauses.append,
        say=said.append,
    )
    return pauses, said


def test_a_growing_file_is_sent_line_by_line_and_never_twice(
    tmp_path: Path, server: Answers
) -> None:
    path = tmp_path / "eve.json"
    path.write_bytes(record(1) + record(2) + record(3)[:9])
    log = tool.Log(path)
    follow_once(log, server)
    follow_once(log, server)
    with path.open("ab") as stream:
        stream.write(record(3)[9:] + record(4))
    follow_once(log, server)
    assert server.bodies == [record(1) + record(2), record(3) + record(4)]
    assert {(where, token) for where, token, _ in server.seen} == {
        ("/api/v1/ingest/eve?source_label=sensor-1", TOKEN)
    }


def test_an_old_file_is_finished_before_the_new_one_is_begun(
    tmp_path: Path, server: Answers
) -> None:
    path = tmp_path / "eve.json"
    path.write_bytes(record(1))
    log = tool.Log(path)
    follow_once(log, server)
    old = path.rename(tmp_path / "eve.json.1")
    follow_once(log, server)  # between the two files there is none
    path.touch()
    with old.open("ab") as stream:  # the sensor has not let go of it yet
        stream.write(record(2))
    follow_once(log, server)
    with old.open("ab") as stream:
        stream.write(record(3))
    path.write_bytes(record(4))
    follow_once(log, server)
    assert b"".join(server.bodies) == record(1) + record(2) + record(3) + record(4)


def test_a_file_that_was_emptied_is_read_from_its_beginning(
    tmp_path: Path, server: Answers
) -> None:
    path = tmp_path / "eve.json"
    path.write_bytes(record(1) + record(2))
    log = tool.Log(path)
    follow_once(log, server)
    path.write_bytes(record(3))
    follow_once(log, server)
    assert server.bodies[-1] == record(3)


def test_only_what_comes_from_now_on(tmp_path: Path, server: Answers) -> None:
    path = tmp_path / "eve.json"
    path.write_bytes(record(1))
    log = tool.Log(path, new_only=True)
    with path.open("ab") as stream:
        stream.write(record(2))
    follow_once(log, server)
    assert server.bodies == [record(2)]


def test_what_the_sensor_says_about_itself_stays_there(tmp_path: Path, server: Answers) -> None:
    """The list has to be the one that AegisNet would reject, no more and no less."""
    path = tmp_path / "eve.json"
    own = [record(number, kind) for number, kind in enumerate(sorted(UNSUPPORTED_EVENT_TYPES))]
    path.write_bytes(b"".join([own[0], record(7), *own[1:], record(8, "alert")]))
    follow_once(tool.Log(path), server)
    assert server.bodies == [record(7) + record(8, "alert")]
    assert len(tool.ABOUT_THE_SENSOR) == len(UNSUPPORTED_EVENT_TYPES)
    path.write_bytes(own[0])
    follow_once(tool.Log(path), server)
    assert len(server.seen) == 1, "a block with nothing in it is not worth an upload"


def test_a_long_file_goes_in_several_uploads_cut_between_lines(
    tmp_path: Path, server: Answers, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tool, "UPLOAD_BYTES", 100)
    path = tmp_path / "eve.json"
    lines = [record(number) for number in range(9)]
    path.write_bytes(b"".join(lines))
    follow_once(tool.Log(path), server)
    assert b"".join(server.bodies) == b"".join(lines)
    assert len(server.bodies) > 3
    assert all(len(body) <= 100 and body.endswith(b"\n") for body in server.bodies)
    path.write_bytes(b"x" * 101)
    with pytest.raises(tool.RefusedError, match="a line of more than 100 bytes"):
        follow_once(tool.Log(path), server)


def test_lines_wait_while_aegisnet_is_away_or_asks_for_a_pause(
    tmp_path: Path, server: Answers
) -> None:
    path = tmp_path / "eve.json"
    path.write_bytes(record(1))
    server.prepared = [(503, {"Retry-After": "30"}), (429, {"Retry-After": "900"})]
    server.prepared += [(502, {}), (500, {})]
    pauses, said = follow_once(tool.Log(path), server)
    assert server.bodies == [record(1)] * 5
    # as long as it was asked to, and otherwise longer every time
    assert pauses == [30, 900, 20, 40]
    assert said[0] == "AegisNet answered 503: said by the test; trying again in 30 s"
    assert said[-1] == "sent 1 records"


def test_an_unreachable_server_is_a_reason_to_wait(tmp_path: Path) -> None:
    with Answers() as gone:
        address = gone.url
    with pytest.raises(tool.NotNowError, match="cannot be reached"):
        tool.upload(address, TOKEN, record(1))


def test_the_token_does_not_follow_a_redirect(server: Answers) -> None:
    for status in (301, 302, 303, 307, 308):
        server.prepared = [(status, {"Location": f"{server.url}/elsewhere"})]
        with pytest.raises(tool.RefusedError, match=str(status)):
            tool.upload(f"{server.url}/first", TOKEN, record(1))
    assert {where for where, _, _ in server.seen} == {"/first"}


def test_the_token_does_not_go_through_a_proxy(
    server: Answers, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")
    reloaded = _load()
    reloaded.upload(f"{server.url}/first", TOKEN, record(1))
    assert server.bodies == [record(1)]


@pytest.mark.parametrize(
    ("url", "allowed"),
    [
        ("http://127.0.0.1:8000", True),
        ("http://localhost:8000/", True),
        ("http://[::1]:8000", True),
        ("https://aegisnet.example.test", True),
        ("http://192.0.2.10:8000", False),
        ("http://127.0.0.1.example.test", False),
        ("ftp://127.0.0.1", False),
        ("127.0.0.1:8000", False),
    ],
)
def test_the_token_does_not_cross_a_network_unencrypted(url: str, allowed: bool) -> None:
    if allowed:
        address = tool.ingest_address(url, "sensor-1", allow_http=False)
        assert address == f"{url.rstrip('/')}/api/v1/ingest/eve?source_label=sensor-1"
    else:
        with pytest.raises(tool.RefusedError):
            tool.ingest_address(url, "sensor-1", allow_http=False)


def test_the_operator_may_decide_that_the_network_is_safe() -> None:
    address = tool.ingest_address("http://192.0.2.10:8000", "a b", allow_http=True)
    assert address == "http://192.0.2.10:8000/api/v1/ingest/eve?source_label=a+b"


def run(*arguments: str, token: str | None = TOKEN) -> subprocess.CompletedProcess[str]:
    environment = {k: v for k, v in os.environ.items() if k != "AEGISNET_INGEST_TOKEN"}
    if token is not None:
        environment["AEGISNET_INGEST_TOKEN"] = token
    return subprocess.run(  # noqa: S603 - fixed Python executable, local test file
        [sys.executable, str(TOOL), *arguments],
        env=environment,
        text=True,
        capture_output=True,
        timeout=30,
    )


def test_the_documented_command(tmp_path: Path, server: Answers) -> None:
    path = tmp_path / "eve.json"
    path.write_bytes(record(1) + record(2))
    sent = run(str(path), "--label", "sensor-1", "--url", server.url, "--once")
    assert sent.returncode == 0, sent.stderr
    assert server.bodies == [record(1) + record(2)]
    assert "sent 2 records" in sent.stdout


def test_the_service_starts_the_tool_the_way_the_tool_expects() -> None:
    """The unit file that docs/live-sensor.md installs: the options are taken, and what stops it
    here is only that no token is set."""
    unit = (REPO_ROOT / "infra/sensor/aegisnet-sender.service").read_text(encoding="utf-8")
    [command] = [line for line in unit.splitlines() if line.startswith("ExecStart=")]
    program, *arguments = shlex.split(command.removeprefix("ExecStart="))
    guide = (REPO_ROOT / "docs/live-sensor.md").read_text(encoding="utf-8")
    assert f"tools/send_events.py {program}" in guide
    started = run(*arguments, token=None)
    assert started.returncode == 2 and "AEGISNET_INGEST_TOKEN is not set" in started.stderr
    assert "Restart=always" in unit and "DynamicUser=yes" in unit


def test_a_wrong_token_ends_it_and_is_not_repeated(tmp_path: Path, server: Answers) -> None:
    path = tmp_path / "eve.json"
    path.write_bytes(record(1))
    server.prepared = [(401, {})]
    refused = run(str(path), "--label", "sensor-1", "--url", server.url, "--once")
    assert refused.returncode == 1
    assert refused.stderr == "send_events: AegisNet answered 401: said by the test\n"
    assert TOKEN not in refused.stdout + refused.stderr


def test_it_does_not_begin_without_a_token_or_a_file(tmp_path: Path) -> None:
    path = tmp_path / "eve.json"
    missing = run(str(path), "--label", "sensor-1", "--once")
    assert missing.returncode == 1 and "No such file" in missing.stderr
    path.touch()
    for token in (None, "  "):
        without = run(str(path), "--label", "sensor-1", "--once", token=token)
        assert without.returncode == 2 and "AEGISNET_INGEST_TOKEN is not set" in without.stderr
    hurried = run(str(path), "--label", "sensor-1", "--every", "0")
    assert hurried.returncode == 2 and "at least 1 second" in hurried.stderr
