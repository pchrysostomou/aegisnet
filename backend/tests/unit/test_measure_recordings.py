"""Measure small recordings through the tool's command line, as the documents describe."""

import csv
import importlib.util
import json
import subprocess
import sys
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from types import ModuleType

import pytest

from aegisnet.domain.eve.normalizer import normalize_line
from tests.conftest import REPO_ROOT

pytestmark = pytest.mark.unit

SERVER = "198.51.100.7"


def connection(at: datetime, source: str, destination: str, port: int = 443) -> str:
    """One answered connection, as the sensor writes it."""
    clock = at.strftime("%Y-%m-%dT%H:%M:%S.%f+0000")
    flow = {"start": clock, "end": clock, "bytes_toserver": 900, "bytes_toclient": 800}
    record = {"timestamp": clock, "event_type": "flow", "proto": "TCP", "src_ip": source}
    record |= {"src_port": 40000, "dest_ip": destination, "dest_port": port, "flow": flow}
    return json.dumps(record | {"tcp": {"tcp_flags_ts": "1b", "tcp_flags_tc": "1b"}})


def timer(start: datetime, source: str, destination: str, count: int = 30) -> list[str]:
    return [
        connection(start + timedelta(minutes=index), source, destination) for index in range(count)
    ]


@pytest.fixture()
def folder(tmp_path: Path) -> Path:
    epoch, noon = datetime(1970, 1, 1, tzinfo=UTC), datetime(2018, 6, 13, 12, tzinfo=UTC)
    infected = timer(epoch, "10.0.2.15", SERVER)
    infected += infected[:3]  # the same record twice is one connection
    infected += timer(epoch + timedelta(hours=3), "10.0.2.15", SERVER, 4)
    infected += timer(epoch + timedelta(hours=30), "10.0.2.15", "203.0.113.9")
    statistics = {"timestamp": "2026-12-27T10:00:00.000000+0000", "event_type": "stats"}
    recordings = {
        "device": ("held-out", "check-ins", "", f"{SERVER}:443", timer(epoch, "10.0.0.5", SERVER)),
        "bot": (
            "held-out",
            "infected",
            "",
            f"{SERVER}:443",
            [*infected, json.dumps(statistics)],
        ),
        "desk": ("held-out", "clean", "10.0.0.8", "", timer(noon, "10.0.0.8", "203.0.113.1", 5)),
        "house": (
            "held-out",
            "network",
            "",
            "",
            [*timer(noon, "10.0.0.1", "203.0.113.1"), *timer(noon, "10.0.0.2", "203.0.113.2")],
        ),
        "seen": ("design", "clean", "", "", timer(noon, "10.0.0.9", "203.0.113.1")),
    }
    with (tmp_path / "list.csv").open("w", newline="") as stream:
        table = csv.writer(stream)
        columns = ["recording", "split", "kind", "recorded", "machines", "servers", "source"]
        table.writerow([*columns, "sha256"])
        for name, (split, kind, machines, servers, lines) in recordings.items():
            row = [name, split, kind, "2018-06-13", machines, servers, "https://example.org", ""]
            table.writerow(row)
            (tmp_path / name).mkdir()
            (tmp_path / name / "eve.json").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return tmp_path


@pytest.fixture()
def tool(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    where = REPO_ROOT / "tools/measure_recordings.py"
    spec = importlib.util.spec_from_file_location("measure_recordings", where)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    return module


def measure(folder: Path, *options: str) -> subprocess.CompletedProcess[str]:
    script = str(REPO_ROOT / "tools/measure_recordings.py")
    return subprocess.run(  # noqa: S603 - trusted interpreter and local script
        [sys.executable, script, str(folder / "list.csv"), str(folder), *options],
        text=True,
        capture_output=True,
        check=False,
    )


def test_each_kind_of_recording_is_counted_its_own_way(folder: Path) -> None:
    run = measure(folder)
    assert run.returncode == 0, run.stderr
    report = json.loads(run.stdout)
    device, bot, desk, house = report["recordings"]
    assert device["check_ins"]["hours"] == device["check_ins"]["recognised"] == 1
    assert "machines" not in device, "a device's check-ins alone do not say what else it did"

    assert bot["check_ins"] == {
        "hours": 2,
        "hours with 10 connections": 1,
        "connections": 34,
        "recognised": 1,
        "recognised as regular": 1,
    }
    assert bot["events"] == 34 and bot["machines"] == {"10.0.2.15": {"D-004": 1}}, "first day only"
    assert desk["machines"] == {"10.0.0.8": {}} and house["alerts"] == {"D-004": 2}
    assert house["raised"] == [
        "D-004:src_ip=10.0.0.1:203.0.113.0/24:443:2018-06-13T00:00:00+00:00",
        "D-004:src_ip=10.0.0.2:203.0.113.0/24:443:2018-06-13T00:00:00+00:00",
    ]

    totals = report["totals"]
    assert totals["check_ins"]["hours"] == 3 and totals["check_ins"]["recognised"] == 2
    assert totals["infected"]["named by any rule"] == totals["infected"]["machines"] == 1
    assert totals["clean"]["named by any rule"] == 0 and totals["clean"]["machines"] == 1
    assert totals["network"]["alerts"] == {"D-004": 2} and totals["network"]["machines"] == 0
    assert set(report["rules"]) == {f"D-00{number}" for number in range(1, 7)}


def test_a_running_system_judges_an_hour_before_it_is_over(folder: Path) -> None:
    """A device that keeps time for fifteen minutes and then does not is no timer in the end, and
    the alert of the first fifteen minutes is there all the same."""
    noon = datetime(2018, 6, 13, 12, tzinfo=UTC)
    calls = timer(noon, "10.0.0.1", "203.0.113.1", 15)
    calls += [
        connection(noon + timedelta(minutes=15, seconds=2 * second**2), "10.0.0.1", "203.0.113.1")
        for second in range(1, 36)
    ]
    (folder / "house" / "eve.json").write_text("\n".join(calls) + "\n", encoding="utf-8")
    afterwards, live = (
        json.loads(measure(folder, *options).stdout) for options in ((), ("--live",))
    )
    assert (afterwards["live"], live["live"]) == (False, True)
    assert afterwards["totals"]["network"]["alerts"] == {}
    assert live["totals"]["network"]["alerts"] == {"D-004": 1}
    for report in (afterwards, live):
        assert report["totals"]["network"]["events"] == 50
        assert report["recordings"][1]["machines"] == {"10.0.2.15": {"D-004": 1}}
        assert report["totals"]["clean"]["named by any rule"] == 0


@pytest.mark.parametrize(
    ("protocol", "state", "silence"),
    [
        ("TCP", "new", 60),
        ("TCP", "established", 600),
        ("TCP", "closed", 60),
        ("UDP", "new", 30),
        ("UDP", "established", 300),
        ("ICMP", "established", 300),
    ],
)
def test_a_connection_is_written_down_when_it_has_been_silent_for_long_enough(
    tool: ModuleType, protocol: str, state: str, silence: int
) -> None:
    noon = datetime(2018, 6, 13, 12, tzinfo=UTC)
    record = json.loads(connection(noon, "10.0.0.1", SERVER)) | {"proto": protocol}
    record["flow"] |= {"end": "2018-06-13T12:05:00.000000+0000", "state": state}
    event = normalize_line(json.dumps(record), now=noon + timedelta(days=1))
    assert tool.written_down(event) == noon + timedelta(minutes=5, seconds=silence)


def test_an_hour_that_a_sweep_would_leave_out_is_left_out(
    folder: Path, tool: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A sweep examines no hour that holds more events than it may load, however loud it was."""
    [_, bot, _, _] = tool.recordings(folder / "list.csv", "held-out")

    whole = tool.measure(bot, folder / "bot" / "eve.json")
    assert whole["machines"] == {"10.0.2.15": {"D-004": 1}}
    assert whole["hours too full to examine"] == 0
    monkeypatch.setattr(tool, "MAX_WINDOW_EVENTS", 29)
    cut = tool.measure(bot, folder / "bot" / "eve.json")
    assert cut["machines"] == {"10.0.2.15": {}}, "the hour with the thirty calls was too full"
    assert cut["hours too full to examine"] == 1
    assert cut["events"] == whole["events"] and cut["check_ins"] == whole["check_ins"]
    live = tool.measure(bot, folder / "bot" / "eve.json", live=True)
    assert live["machines"] == {"10.0.2.15": {"D-004": 1}}, "it was not too full from the start"


def test_a_signature_written_later_did_not_exist_on_the_day(folder: Path) -> None:
    """Today's signatures know the malware of a recording that was made years before them."""
    clock = datetime(2018, 6, 13, 12, tzinfo=UTC).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")
    record = {"timestamp": clock, "event_type": "alert", "proto": "TCP", "src_port": 40000}
    record |= {"src_ip": "10.0.0.8", "dest_ip": SERVER, "dest_port": 80}
    hits = []
    for number, (category, written) in enumerate(
        [
            ("A Network Trojan was detected", "2018_06_13"),
            ("Malware Command and Control Activity Detected", "2018_06_14"),
            ("Crypto Currency Mining Activity Detected", None),
        ]
    ):
        hit = {"signature": "s", "signature_id": number, "category": category, "severity": 1}
        hit["metadata"] = {"created_at": [written]} if written else {}
        hits.append(json.dumps(record | {"alert": hit}))
    (folder / "desk" / "eve.json").write_text("\n".join(hits) + "\n", encoding="utf-8")
    today, then = (
        json.loads(measure(folder, *options).stdout)
        for options in ((), ("--signatures-of-the-day",))
    )
    assert (today["signatures of the day"], then["signatures of the day"]) == (False, True)
    assert today["recordings"][2]["machines"] == {"10.0.0.8": {"D-006": 3}}
    assert then["recordings"][2]["machines"] == {"10.0.0.8": {"D-006": 2}}
    assert then["recordings"][1]["machines"] == {"10.0.2.15": {"D-004": 1}}, "the rest stays"


def test_design_and_held_out_recordings_are_never_mixed(folder: Path) -> None:
    report = json.loads(measure(folder, "--split", "design").stdout)
    assert [recording["recording"] for recording in report["recordings"]] == ["seen"]


def test_a_recording_the_sensor_has_not_read_is_an_error_and_not_a_zero(folder: Path) -> None:
    (folder / "desk" / "eve.json").unlink()
    run = measure(folder)
    assert run.returncode == 2 and not run.stdout
    assert "not read by the sensor yet" in run.stderr and "desk" in run.stderr


def test_the_committed_list_holds_no_recording_twice() -> None:
    with (REPO_ROOT / "tools/recordings.csv").open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert len({row["recording"] for row in rows}) == len(rows) == len({r["source"] for r in rows})
    assert {row["split"] for row in rows} == {"design", "held-out"}
    assert all(date(2009, 1, 1) < date.fromisoformat(row["recorded"]) for row in rows)
    digests = [row["sha256"] for row in rows if row["sha256"]]
    assert len(set(digests)) == len(digests), "a copy of a recording is not a second recording"
