"""The sender that a sensor runs: it loses no line, sends none twice without need, and hands its
token to nobody else. Uploads go to a small server in this process, over a real socket."""

from __future__ import annotations

import gzip
import importlib.util
import json
import os
import random
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from aegisnet.api.schemas import SensorReportIn
from aegisnet.config import Settings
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


class Sensor:
    """Writes a log and has it rotated. Times are given out here, because two files that a test
    writes one after the other can get the same one."""

    def __init__(self, directory: Path) -> None:
        self.time = 0
        self.log = directory / "eve.json"
        self.log.touch()
        self._stamp(self.log)

    def _stamp(self, file: Path) -> None:
        self.time += 1_000_000
        os.utime(file, ns=(self.time, self.time))

    def write(self, *numbers: int, to: Path | None = None) -> None:
        file = to or self.log
        with file.open("ab") as stream:
            stream.writelines(record(number) for number in numbers)
        self._stamp(file)

    def older(self) -> list[Path]:
        """The newest first."""
        found = [file for file in self.log.parent.iterdir() if file.name.startswith("eve.json.")]
        return sorted(found, key=lambda file: int(file.name.split(".")[2]))

    def rotate(self, *, copy: bool = False) -> Path:
        for file in reversed(self.older()):
            _, _, number, *compressed = file.name.split(".")
            file.rename(file.with_name(".".join(["eve.json", str(int(number) + 1), *compressed])))
        first = self.log.with_name("eve.json.1")
        if copy:
            shutil.copyfile(self.log, first)
            self._stamp(first)
            os.truncate(self.log, 0)
        else:
            self.log.rename(first)
            self.log.touch()
        self._stamp(self.log)
        return first

    def compress(self, file: Path) -> Path:
        smaller = file.with_name(f"{file.name}.gz")
        smaller.write_bytes(gzip.compress(file.read_bytes()))
        os.utime(smaller, ns=(file.stat().st_mtime_ns,) * 2)
        file.unlink()
        return smaller


@pytest.fixture()
def sensor(tmp_path: Path) -> Sensor:
    return Sensor(tmp_path)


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
        usual = 204 if self.path.endswith("/sensors/report") else 202
        status, headers = self.server.prepared.pop(0) if self.server.prepared else (usual, {})
        answer = json.dumps({"error": {"message": "said by the test"}}).encode()
        answer = b"" if status == 204 else answer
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
    address = f"{tool.checked(server.url, allow_http=False)}/ingest/eve?source_label=sensor-1"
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


def taken(log: Any, notes: Path | None = None) -> list[int]:
    """The numbers of the records that a look at the log hands over, with nothing in between."""
    sent: list[bytes] = []
    tool.follow(log, sent.append, every=60, once=True, notes=notes, say=lambda _: None)
    return [int(json.loads(line)["timestamp"][1:]) for line in b"".join(sent).splitlines()]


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


def test_a_file_that_was_emptied_does_not_hide_behind_its_size(sensor: Sensor) -> None:
    """It is longer again than it was at the last look, but these are other lines."""
    sensor.write(1, 2)
    log = tool.Log(sensor.log)
    assert taken(log) == [1, 2]
    os.truncate(sensor.log, 0)
    sensor.write(3, 4, 5)
    assert taken(log) == [3, 4, 5]


def test_a_file_that_begins_like_the_last_one_but_is_shorter_is_another_one(
    sensor: Sensor, tmp_path: Path
) -> None:
    """The same recording read again writes the same first line."""
    notes = tmp_path / "place"
    sensor.write(1, 2, 3)
    log = tool.Log(sensor.log)
    assert taken(log, notes) == [1, 2, 3]
    os.truncate(sensor.log, 0)
    sensor.write(1, 2)
    assert taken(log) == [1, 2]
    assert taken(tool.Log(sensor.log, place=tool.read_notes(notes, print))) == [1, 2]


def test_a_copy_that_took_the_place_of_the_log_is_read_on(sensor: Sensor, tmp_path: Path) -> None:
    sensor.write(1, 2)
    log = tool.Log(sensor.log)
    assert taken(log) == [1, 2]
    copied = tmp_path / "copy"
    shutil.copyfile(sensor.log, copied)
    copied.rename(sensor.log)
    sensor.write(3)
    assert taken(log) == [3]


def test_a_sensor_that_does_not_notice_the_rotation_is_still_read(sensor: Sensor) -> None:
    """It writes to a file that no longer has a name, until it is told to begin a new one."""
    sensor.write(1)
    log = tool.Log(sensor.log)
    with sensor.log.open("ab") as held:
        sensor.compress(sensor.rotate())
        assert taken(log) == [1]
        held.write(record(2))
        held.flush()
        assert taken(log) == [2]
        replaced = log._replaced

        def in_between() -> bool:
            log._replaced = replaced
            held.write(record(3))
            held.flush()
            sensor.write(4)
            return bool(replaced())

        log._replaced = in_between
        assert taken(log) == [3, 4], "what it wrote after the first look is not left behind"


@pytest.mark.parametrize("copy", [True, False])
@pytest.mark.parametrize(
    ("step", "call"), [("_mark_of", 1), ("_mark_of", 3), ("_open", 5)], ids=["first", "half", "end"]
)
def test_a_rotation_at_the_very_moment_costs_a_look_and_no_line(
    sensor: Sensor, monkeypatch: pytest.MonkeyPatch, step: str, call: int, copy: bool
) -> None:
    """The names are the same as before, and each belongs to the next younger file now."""
    sensor.write(0)
    sensor.rotate()
    sensor.write(1)
    log = tool.Log(sensor.log)
    assert taken(log) == [1]
    sensor.write(2)
    sensor.rotate()
    sensor.write(3)
    sensor.rotate()
    sensor.write(4)
    log.close()
    original, calls = getattr(tool, step), []

    def late(file: Path) -> Any:
        calls.append(file)
        if len(calls) == call:
            sensor.rotate(copy=copy)
            sensor.older()[-1].unlink()  # it keeps three
            sensor.write(5)
        return original(file)

    monkeypatch.setattr(tool, step, late)
    looks = [taken(log) for _ in range(4)]
    assert [number for look in looks for number in look] == [2, 3, 4, 5]
    assert looks[0] == [], "it waited for the next look"


def test_logs_that_came_and_went_while_aegisnet_was_away_are_sent_in_order(
    sensor: Sensor,
) -> None:
    sensor.write(1)
    log = tool.Log(sensor.log)
    assert taken(log) == [1]
    sensor.write(2)
    for number in (3, 5, 7):
        first = sensor.rotate()
        sensor.write(number, to=first)  # the sensor has not let go of it yet
        sensor.compress(first)
        sensor.write(number + 1)
    assert [file.name for file in sensor.older()] == [
        "eve.json.1.gz",
        "eve.json.2.gz",
        "eve.json.3.gz",
    ]
    assert taken(log) == [2, 3, 4, 5, 6, 7, 8]
    assert taken(log) == []


def test_a_copy_that_logrotate_made_is_read_to_its_end(sensor: Sensor) -> None:
    """With ``copytruncate`` the old lines are in the copy, and the open file has new ones."""
    sensor.write(1, 2)
    log = tool.Log(sensor.log)
    assert taken(log) == [1, 2]
    sensor.write(3)
    sensor.compress(sensor.rotate(copy=True))
    sensor.write(4, 5, 6, 7)
    assert taken(log) == [3, 4, 5, 6, 7]


def test_while_the_new_file_is_empty_the_old_one_is_not_let_go(sensor: Sensor) -> None:
    sensor.write(1)
    log = tool.Log(sensor.log)
    sensor.write(2, to=sensor.rotate())
    assert taken(log) == [1, 2]
    sensor.write(3, to=sensor.older()[0])
    assert taken(log) == [3]
    sensor.write(4)
    assert taken(log) == [4]


def test_with_notes_a_restart_goes_on_where_the_last_run_stopped(
    sensor: Sensor, tmp_path: Path
) -> None:
    notes = tmp_path / "place"

    def restarted() -> Any:
        return tool.Log(sensor.log, place=tool.read_notes(notes, print))

    assert tool.read_notes(notes, print) is None
    sensor.write(1, 2)
    assert taken(restarted(), notes) == [1, 2]
    assert taken(restarted(), notes) == []
    sensor.write(3)
    assert taken(restarted(), notes) == [3]
    sensor.write(4)
    sensor.compress(sensor.rotate())
    sensor.write(5)
    sensor.compress(sensor.rotate())
    sensor.write(6)
    assert taken(restarted(), notes) == [4, 5, 6]
    sensor.write(7)
    before = notes.read_bytes()
    assert taken(restarted(), notes) == [7]
    notes.write_bytes(before)  # it was stopped after an upload and before the note about it
    assert taken(restarted(), notes) == [7], "twice is harmless, and never would not be"


def test_when_its_own_file_is_gone_everything_newer_is_sent(sensor: Sensor, tmp_path: Path) -> None:
    """Rotation keeps a log for two weeks. A sender that was away for longer said nothing about what
    had been deleted in the meantime, and went on as if nothing were missing."""
    notes, said = tmp_path / "place", []
    since = time.strftime("%Y-%m-%d %H:%M", time.localtime(0))  # these files are as old as that
    sensor.write(1)
    sensor.compress(sensor.rotate())
    sensor.write(2)
    assert taken(tool.Log(sensor.log), notes) == [2]
    sensor.write(3)
    for number in (4, 5):
        sensor.compress(sensor.rotate())
        sensor.write(number)
    (sensor.log.parent / "eve.json.2.gz").unlink()  # with number 3 in it
    for numbers in ([4, 5], []):
        log = tool.Log(sensor.log, place=tool.read_notes(notes, print), say=said.append)
        assert taken(log, notes) == numbers
        assert len(said) == 1 and f"gone; what came after {since} may be lost" in said[0]

    log = tool.Log(sensor.log, say=said.append)
    assert taken(log) == [5]
    for number in (6, 7, 8):
        sensor.compress(sensor.rotate())
        sensor.write(number)
    for number in (2, 3):
        (sensor.log.parent / f"eve.json.{number}.gz").unlink()  # with 5 and 6 in them
    assert taken(log) == [7, 8]
    assert len(said) == 2


def test_it_speaks_of_a_loss_only_when_something_may_be_missing(
    sensor: Sensor, tmp_path: Path
) -> None:
    """Somebody made room on the disk, and of the old files none is left that could be sent."""
    notes, said = tmp_path / "place", []
    sensor.write(1)
    assert taken(tool.Log(sensor.log), notes) == [1]
    sensor.write(2)
    sensor.rotate().unlink()  # while the sender was off, with number 2 in it
    sensor.write(3)
    log = tool.Log(sensor.log, place=tool.read_notes(notes, print), say=said.append)
    assert taken(log, notes) == [3]
    assert len(said) == 1 and "the file it was reading is gone" in said[0]

    sensor.rotate().unlink()  # this one it had open, and had read to its end
    sensor.write(4)
    assert taken(log, notes) == [4]
    assert len(said) == 1


def test_notes_that_make_no_sense_cost_time_and_no_line(sensor: Sensor, tmp_path: Path) -> None:
    notes = tmp_path / "place"
    sensor.write(1)
    sensor.compress(sensor.rotate())
    sensor.write(2)
    for text in (b"", b"[]", b"{}", b'{"first": "", "at": "x", "written": 0}', b"\xff\x00"):
        notes.write_bytes(text)
        said: list[str] = []
        place = tool.read_notes(notes, said.append)
        assert said == [f"{notes} cannot be understood; sending everything that is still there"]
        assert taken(tool.Log(sensor.log, place=place)) == [1, 2]


def test_what_precedes_a_damaged_spot_is_saved(sensor: Sensor) -> None:
    sensor.write(1)
    said: list[str] = []
    log = tool.Log(sensor.log, say=said.append)
    assert taken(log) == [1]
    sensor.compress(sensor.rotate())
    sensor.write(*range(2, 9000))
    damaged = sensor.compress(sensor.rotate())
    when = damaged.stat().st_mtime_ns
    damaged.write_bytes(damaged.read_bytes()[:-2000])
    os.utime(damaged, ns=(when, when))
    sensor.write(9000)
    [*saved, last] = taken(log)
    assert saved == list(range(2, 2 + len(saved))) and len(saved) > 4000 and last == 9000
    assert len(said) == 1 and "eve.json.1.gz is damaged, and the rest of it is lost" in said[0]
    assert taken(log) == [] and len(said) == 1


def test_an_older_file_that_cannot_be_read_does_not_stop_the_rest(sensor: Sensor) -> None:
    sensor.write(1)
    said: list[str] = []
    log = tool.Log(sensor.log, say=said.append)
    assert taken(log) == [1]
    names = {}
    for number, what in ((2, "cut off"), (3, "not compressed at all"), (4, "fine")):
        sensor.compress(sensor.rotate())
        sensor.write(*[number] * 9)
        names[what] = number
    sensor.compress(sensor.rotate())
    sensor.write(5)
    cut_off, senseless = (
        sensor.log.with_name("eve.json.3.gz"),
        sensor.log.with_name("eve.json.2.gz"),
    )
    cut_off.write_bytes(cut_off.read_bytes()[:-9])
    senseless.write_bytes(b"this was gzip once")
    for file, age in ((cut_off, 3), (senseless, 2)):
        when = sensor.log.stat().st_mtime_ns - age * 1_000
        os.utime(file, ns=(when, when))
    os.utime(sensor.log.with_name("eve.json.1.gz"), ns=(sensor.log.stat().st_mtime_ns - 1_000,) * 2)
    assert taken(log) == [4] * 9 + [5]
    assert (
        len(said) == 2 and "eve.json.3.gz" in said[0] and "eve.json.2.gz cannot be read" in said[1]
    )
    assert taken(log) == [] and len(said) == 2


def test_a_compressed_copy_counts_when_the_original_is_gone(sensor: Sensor) -> None:
    sensor.write(1)
    log = tool.Log(sensor.log, say=pytest.fail)
    assert taken(log) == [1]
    sensor.write(2)
    log.close()  # as after a restart: it has to find the file again
    first = sensor.rotate()
    half = first.with_name(f"{first.name}.gz")
    half.write_bytes(gzip.compress(first.read_bytes())[:20])
    sensor.write(3)
    assert taken(log) == [2, 3]


def test_names_that_have_nothing_to_do_with_the_log_are_left_alone(sensor: Sensor) -> None:
    for name in ("eve.json.bak", "eve.json.1.xz", "eve.json~", "eve.json1", "stats.log.1"):
        sensor.write(9, to=sensor.log.with_name(name))
    for name in ("eve.json-20261225.gz", "eve.json-20261226"):
        file = sensor.log.with_name(name)
        file.write_bytes(gzip.compress(record(1)) if name.endswith(".gz") else record(2))
        sensor._stamp(file)
    sensor.write(3)
    assert taken(tool.Log(sensor.log, place=tool.Place())) == [1, 2, 3]
    assert taken(tool.Log(sensor.log.with_name("eve.json-20261225.gz"))) == [1]


@pytest.mark.parametrize("seed", range(80))
def test_no_line_is_lost_whatever_happens_to_the_files(seed: int, tmp_path: Path) -> None:
    """Any order of writing, rotating, looking and restarting. Every record arrives, in order, and
    twice only when the sender was stopped between an upload and the note about it."""
    chance = random.Random(seed)
    sensor, notes = Sensor(tmp_path), tmp_path / "place"
    log = tool.Log(sensor.log, say=pytest.fail)
    tool.write_notes(notes, log.place)
    written, received, repeats = 0, [], False

    def write(to: Path | None = None) -> None:
        nonlocal written
        more = chance.randint(1, 3)
        sensor.write(*range(written, written + more), to=to)
        written += more

    def rotate() -> None:
        # Cut to nothing and filled again, a file that was empty at the last look is no different
        # to the sender. That takes a whole life of the file between two looks, and is left out.
        copied = chance.random() < 0.4 and log.place.first != ""
        first = sensor.rotate(copy=copied)
        if not copied and chance.random() < 0.5:
            write(to=first)
        if chance.random() < 0.6:
            sensor.compress(first)

    def restart() -> None:
        nonlocal log
        log.close()
        log = tool.Log(sensor.log, place=tool.read_notes(notes, pytest.fail), say=pytest.fail)

    def look() -> None:
        received.extend(taken(log, notes))

    def look_and_forget() -> None:
        nonlocal repeats
        before = notes.read_bytes()
        look()
        notes.write_bytes(before)
        repeats = True
        restart()

    steps: list[Callable[[], None]] = [write, write, write, rotate, rotate, look, look, restart]
    steps += [look_and_forget] if seed % 2 else []
    for _ in range(40):
        chance.choice(steps)()
    write()
    look()

    assert list(dict.fromkeys(received)) == list(range(written))
    assert repeats or len(received) == written


def test_only_what_comes_from_now_on(sensor: Sensor, tmp_path: Path) -> None:
    notes = tmp_path / "place"
    sensor.write(1)
    with sensor.log.open("ab") as stream:
        stream.write(record(2)[:9])
    log = tool.Log(sensor.log, new_only=True)
    with sensor.log.open("ab") as stream:
        stream.write(record(2)[9:])
    tool.write_notes(notes, log.place)
    log = tool.Log(sensor.log, new_only=True, place=tool.read_notes(notes, print))
    assert taken(log) == [2], "with notes, only the first start skips anything"


def test_a_last_line_without_an_end_is_sent_if_nothing_is_missing_from_it(
    sensor: Sensor, server: Answers
) -> None:
    sensor.log.write_bytes(record(1) + b"\n" + record(2).rstrip())
    _, said = follow_once(tool.Log(sensor.log, say=pytest.fail), server)
    assert server.bodies == [record(1), record(2).rstrip()] and said == ["sent 1 records"] * 2
    sensor.log.write_bytes(record(3) + record(4)[:-3])
    follow_once(tool.Log(sensor.log, say=said.append), server)
    assert server.bodies[2:] == [record(3)]
    assert said[-1] == f"the last line of {sensor.log} is not finished and was left out"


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


def stats(at: float, **changes: int) -> bytes:
    """What Suricata 7 writes about itself every eight seconds, less what nobody here reads."""
    n = {"uptime": 600, "packets": 90_000, "drops": 30, "loaded": 53_754, "failed": 2, **changes}
    written = datetime.fromtimestamp(at, UTC).strftime("%Y-%m-%dT%H:%M:%S.%f%z")
    engine = {"id": 0, "rules_loaded": n["loaded"], "rules_failed": n["failed"]}
    said = {
        "uptime": n["uptime"],
        "capture": {"kernel_packets": n["packets"], "kernel_drops": n["drops"], "errors": 0},
        "decoder": {"pkts": n["packets"] - n["drops"]},
        "detect": {"engines": [engine], "alert": 4},
    }
    line = {"timestamp": written, "event_type": "stats", "stats": said}
    return json.dumps(line, separators=(",", ":")).encode() + b"\n"


class Reports:
    """The program's reports about its sensor, with a clock that the test moves."""

    def __init__(self) -> None:
        self.now = 1_800_000_000.0
        self.taken: list[dict[str, int]] = []
        self.said: list[str] = []
        self.refusal: Exception | None = None
        self._health = tool.Health(self._tell, say=self.said.append, clock=lambda: self.now)

    def _tell(self, numbers: dict[str, int]) -> None:
        SensorReportIn.model_validate(numbers)
        if self.refusal is not None:
            raise self.refusal
        self.taken.append(numbers)

    def look(self, block: bytes = b"", *, after: float = 0) -> None:
        self.now += after
        self._health.read(block)
        self._health.report()


def test_a_report_counts_from_the_last_one() -> None:
    sensor = Reports()
    sensor.look(record(1))
    assert sensor.taken == [], "the sensor has not said anything about itself yet"
    sensor.look(stats(sensor.now, packets=1) + stats(sensor.now) + record(2))
    first = {"seconds": 600, "packets": 90_000, "lost": 30, "signatures": 53_754}
    assert sensor.taken == [first | {"signatures_failed": 2}]
    sensor.look(stats(sensor.now + 300, uptime=900), after=300)
    assert len(sensor.taken) == 1, "one every ten minutes"
    sensor.look(stats(sensor.now + 300, uptime=1200, packets=91_000, drops=80), after=300)
    second = {"seconds": 600, "packets": 1_000, "lost": 50, "signatures": 53_754}
    assert sensor.taken[1:] == [second | {"signatures_failed": 2}]


def test_a_sensor_that_was_started_again_counts_from_the_beginning() -> None:
    sensor = Reports()
    sensor.look(stats(sensor.now))
    sensor.look(stats(sensor.now + 900, uptime=700, packets=8, drops=0, loaded=0), after=900)
    assert sensor.taken[1] == {
        "seconds": 700, "packets": 8, "lost": 0, "signatures": 0, "signatures_failed": 2,
    }  # fmt: skip


def test_a_report_that_is_not_taken_is_left_to_the_next_one() -> None:
    sensor = Reports()
    sensor.look(stats(sensor.now))
    for sensor.refusal in (tool.NotNowError("away"), tool.RefusedError("AegisNet answered 404")):
        sensor.look(stats(sensor.now + 600, uptime=1200, packets=91_000), after=600)
    sensor.refusal = None
    sensor.look(stats(sensor.now + 60, uptime=1860, packets=92_000), after=60)
    assert len(sensor.taken) == 1 and len(sensor.said) == 2, "it does not insist"
    sensor.look(stats(sensor.now + 540, uptime=2400, packets=93_000), after=540)
    assert sensor.taken[1]["packets"] == 3_000 and sensor.taken[1]["seconds"] == 1800
    assert sensor.said[1] == "the report about the sensor was not taken: AegisNet answered 404"


def test_what_a_sensor_said_long_ago_is_no_report() -> None:
    """After an outage the program reads the days in between, and they say nothing about now. A
    sensor that has died goes on being silent, although this program is still running."""
    sensor = Reports()
    sensor.look(stats(sensor.now - 86_400))
    sensor.look(stats(sensor.now))
    for _ in range(9):
        sensor.look(after=600)
    assert len(sensor.taken) == 1
    sensor.look(stats(sensor.now - 7200), after=-7200)  # the clock of the machine was put right
    assert len(sensor.taken) == 2


@pytest.mark.parametrize(
    "line",
    [
        b'{"event_type":"stats"}',
        b'{"event_type":"stats","timestamp":"yesterday","stats":{}}',
        b'{"event_type":"stats","timestamp":7,"stats":[]}',
        b'{"event_type":"stats","stats":',
    ],
)
def test_numbers_that_make_no_sense_are_not_reported(line: bytes) -> None:
    sensor = Reports()
    sensor.look(line)
    sensor.look(stats(sensor.now).replace(b'"uptime":600', b'"uptime":"long"'))
    assert sensor.taken == []


def test_a_sensor_without_a_card_of_its_own_says_what_it_decoded() -> None:
    """Suricata counts what the card lost only when it reads from one."""
    sensor = Reports()
    line = json.loads(stats(sensor.now))
    del line["stats"]["capture"], line["stats"]["detect"]
    sensor.look(json.dumps(line, separators=(",", ":")).encode())
    [numbers] = sensor.taken
    assert (numbers["packets"], numbers["lost"], numbers["signatures"]) == (89_970, 0, 0)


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
    path.write_bytes(b"x" * 130 + b"\n" + record(9))
    server.seen.clear()
    follow_once(tool.Log(path), server)
    # in pieces that AegisNet turns away and lists, so that it stops nothing and is not kept quiet
    assert server.bodies == [b"x" * 100, b"x" * 30 + b"\n" + record(9)]


def test_an_upload_arrives_in_time_over_a_slow_line() -> None:
    """AegisNet waits two minutes for an upload. One that is cut off is sent again from its first
    byte, so on a line that cannot carry it within that time nothing would ever get through."""
    seconds = Settings.model_fields["ingest_upload_timeout_seconds"].default
    a_quarter_of_a_megabit = 250_000 / 8
    assert tool.UPLOAD_BYTES / a_quarter_of_a_megabit < seconds / 1.5


def test_lines_wait_while_aegisnet_is_away_or_asks_for_a_pause(
    tmp_path: Path, server: Answers
) -> None:
    path = tmp_path / "eve.json"
    path.write_bytes(record(1))
    server.prepared = [(503, {"Retry-After": "30"}), (429, {"Retry-After": "900"})]
    server.prepared += [(502, {}), (500, {}), (408, {}), (503, {"Retry-After": "soon"})]
    pauses, said = follow_once(tool.Log(path), server)
    assert server.bodies == [record(1)] * 7
    # as long as it was asked to, and otherwise longer every time, up to a minute
    assert pauses == [30, 900, 20, 40, 60, 60]
    assert said[0] == "AegisNet answered 503: said by the test; trying again in 30 s"
    assert said[-1] == "sent 1 records"


def test_what_piled_up_during_an_outage_does_not_wait_another_minute(sensor: Sensor) -> None:
    sensor.write(1)
    events: list[object] = []

    def send(lines: bytes) -> None:
        if not events:
            events.append("away")
            raise tool.NotNowError("AegisNet cannot be reached")
        events.append(lines)

    def pause(seconds: float) -> None:
        events.append(seconds)
        if seconds == 60:
            raise KeyboardInterrupt
        sensor.write(2)

    with pytest.raises(KeyboardInterrupt):
        tool.follow(tool.Log(sensor.log), send, every=60, pause=pause, say=lambda _: None)
    assert events == ["away", 5, record(1), record(2), 60]


def test_an_unreachable_server_is_a_reason_to_wait(tmp_path: Path) -> None:
    with Answers() as gone:
        address = gone.url
    with pytest.raises(tool.NotNowError, match="cannot be reached"):
        tool.upload(address, TOKEN, record(1))


def hang_up_after(answer: bytes, *, read_all: bool, reset: bool = False) -> str:
    """A server that answers once and hangs up, whether or not it was listening to the end."""
    listener = socket.create_server(("127.0.0.1", 0))

    def serve() -> None:
        with listener, listener.accept()[0] as peer:
            head = b""
            while b"\r\n\r\n" not in head:
                head += peer.recv(65536)
            size = int(head.split(b"Content-Length: ")[1].split(b"\r\n")[0])
            left = size - len(head.split(b"\r\n\r\n", 1)[1]) if read_all else 0
            while left > 0:
                left -= len(peer.recv(65536))
            peer.sendall(answer)
            if reset:
                peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))

    threading.Thread(target=serve, daemon=True).start()
    return f"http://127.0.0.1:{listener.getsockname()[1]}/first"


@pytest.mark.parametrize("read_all", [True, False])
def test_a_refusal_is_heard_although_nobody_listened_to_the_end(read_all: bool) -> None:
    """AegisNet looks at the token first. A program that is still sending two megabytes then would
    see a broken connection, and wait for ever where it has to say that the token ran out."""
    said = b'{"error": {"message": "Authentication required."}}'
    answer = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: %d\r\n\r\n%s" % (len(said), said)
    with pytest.raises(tool.RefusedError, match=r"^AegisNet answered 401: Authentication requ"):
        tool.upload(hang_up_after(answer, read_all=read_all), TOKEN, b"x" * tool.UPLOAD_BYTES)


def test_an_answer_that_breaks_off_still_says_whether_to_wait() -> None:
    cut_off = b"HTTP/1.1 503 Unavailable\r\nRetry-After: 7\r\nContent-Length: 90\r\n\r\n{"
    for reset in (False, True):
        with pytest.raises(tool.NotNowError, match=r"^AegisNet answered 503$") as later:
            tool.upload(hang_up_after(cut_off, read_all=True, reset=reset), TOKEN, record(1))
        assert later.value.seconds == 7
    taken_all_the_same = b"HTTP/1.1 202 Accepted\r\nContent-Length: 90\r\n\r\n{"
    tool.upload(hang_up_after(taken_all_the_same, read_all=True), TOKEN, record(1))
    with pytest.raises(tool.NotNowError, match="cannot be reached"):
        tool.upload(hang_up_after(b"", read_all=True), TOKEN, record(1))


def test_only_aegisnet_s_own_answer_means_that_the_lines_are_safe(server: Answers) -> None:
    server.prepared = [(200, {})]  # any page behind a wrong --url says this
    with pytest.raises(tool.RefusedError, match="answered 200"):
        tool.upload(f"{server.url}/first", TOKEN, record(1))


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
    for name in ("no_proxy", "NO_PROXY"):  # which would keep this machine out of it anyway
        monkeypatch.delenv(name, raising=False)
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
        ("http://127.0.0.1:80000", False),
        ("http://[::1", False),
    ],
)
def test_the_token_does_not_cross_a_network_unencrypted(url: str, allowed: bool) -> None:
    if allowed:
        assert tool.checked(url, allow_http=False) == f"{url.rstrip('/')}/api/v1"
    else:
        with pytest.raises(tool.RefusedError):
            tool.checked(url, allow_http=False)


def test_the_operator_may_decide_that_the_network_is_safe() -> None:
    assert (
        tool.checked("http://192.0.2.10:8000", allow_http=True) == "http://192.0.2.10:8000/api/v1"
    )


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
    path.write_bytes(record(1) + stats(time.time(), uptime=30) + record(2))
    sent = run(str(path), "--label", "sensor 1", "--url", server.url, "--once")
    assert sent.returncode == 0, sent.stderr
    assert [(where, token) for where, token, _ in server.seen] == [
        ("/api/v1/ingest/eve?source_label=sensor+1", TOKEN),
        ("/api/v1/sensors/report", TOKEN),
    ]
    assert server.bodies[0] == record(1) + record(2)
    assert SensorReportIn.model_validate_json(server.bodies[1]).seconds == 30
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
    # it keeps its place across restarts, in the one directory that it may write to
    assert "StateDirectory=aegisnet-sender" in unit
    assert "--notes %S/aegisnet-sender/place" in command


def test_a_wrong_token_ends_it_and_is_not_repeated(tmp_path: Path, server: Answers) -> None:
    path = tmp_path / "eve.json"
    path.write_bytes(record(1))
    server.prepared = [(401, {})]
    refused = run(str(path), "--label", "sensor-1", "--url", server.url, "--once")
    assert refused.returncode == 1
    assert refused.stderr == "send_events: AegisNet answered 401: said by the test\n"
    assert TOKEN not in refused.stdout + refused.stderr


def test_a_token_that_is_not_one_is_never_printed(tmp_path: Path, server: Answers) -> None:
    path = tmp_path / "eve.json"
    path.write_bytes(record(1))
    for wrong in (f"docker compose run\n{TOKEN}", f"{TOKEN} x", f"{TOKEN}\u20ac", f"{TOKEN}\x7f"):
        refused = run(str(path), "--label", "sensor-1", "--url", server.url, "--once", token=wrong)
        assert refused.returncode == 2 and "has to be one word" in refused.stderr
        assert TOKEN not in refused.stdout + refused.stderr
    assert server.seen == []


def test_the_documented_command_with_notes(tmp_path: Path, server: Answers) -> None:
    path, notes = tmp_path / "eve.json", tmp_path / "place"
    path.write_bytes(record(1))
    command = [str(path), "--label", "sensor-1", "--url", server.url, "--once"]
    for more in (b"", record(2)):
        with path.open("ab") as stream:
            stream.write(more)
        sent = run(*command, "--notes", str(notes))
        assert sent.returncode == 0, sent.stderr
    assert server.bodies == [record(1), record(2)]
    nowhere = run(*command, "--notes", str(tmp_path / "missing" / "place"))
    assert nowhere.returncode == 1 and "No such file" in nowhere.stderr
    assert len(server.bodies) == 2, "it finds out before it sends anything"


def test_it_does_not_begin_without_a_token_or_a_file(tmp_path: Path) -> None:
    path, notes = tmp_path / "eve.json", tmp_path / "place"
    tool.write_notes(notes, tool.Place("of a log", 7, 7))
    for more in ([], ["--notes", str(notes)]):
        missing = run(str(path), "--label", "sensor-1", "--once", *more)
        assert missing.returncode == 1 and "No such file" in missing.stderr
    path.touch()
    for token in (None, "  "):
        without = run(str(path), "--label", "sensor-1", "--once", token=token)
        assert without.returncode == 2 and "AEGISNET_INGEST_TOKEN is not set" in without.stderr
    hurried = run(str(path), "--label", "sensor-1", "--every", "0")
    assert hurried.returncode == 2 and "at least 1 second" in hurried.stderr
