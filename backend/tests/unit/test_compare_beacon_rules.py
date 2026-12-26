"""Score small recorded-traffic look-alikes through the offline evaluator's command line."""

import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta

import pytest

from tests.conftest import REPO_ROOT

pytestmark = pytest.mark.unit

FIELDS = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "conn_state"]
HEADER = "#fields\t" + "\t".join(FIELDS) + "   label   detailed-label"
NOON = 1725192000


def evaluate(*arguments: str, lines: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - trusted interpreter and local script
        [sys.executable, str(REPO_ROOT / "tools/compare_beacon_rules.py"), *arguments],
        input="\n".join(lines) + "\n",
        text=True,
        capture_output=True,
        check=False,
    )


def connection(second: float, label: str, *, server: str = "198.51.100.4") -> str:
    uid = f"C{server}{second}"
    return f"{NOON + second}\t{uid}\t192.0.2.1\t40001\t{server}\t443\ttcp\tS0   {label}"


def test_every_connection_of_a_labelled_hour_is_scored_once() -> None:
    """Sparse hours stay in the denominator, unlabelled rows of the hour count towards its
    rhythm, and a row that appears twice is one connection."""
    lines = [HEADER]
    for index in range(11):
        labelled = index in {0, 10}
        second = 3600 if index == 10 else 60 * index
        lines.append(connection(second, "Malicious   C&C-HeartBeat" if labelled else "Benign   -"))
    lines.append(lines[2])
    result = evaluate("iot23", lines=lines)
    assert json.loads(result.stdout) == {
        "check_in_rows": 2,
        "endpoint_hours": 2,
        "endpoint_hours_with_10_connections": 1,
        "connections_in_those_hours": 11,
        "hours_recognised": {"version_1": 1, "version_2": 1},
        "hours_lost_since_version_1": 0,
        "servers": 1,
        "servers_recognised": {"version_1": 1, "version_2": 1},
        "version_2_patterns": {"regular": 1},
    }


def test_unanswered_pairs_separate_the_two_versions_and_a_download_is_not_a_check_in() -> None:
    lines, second = [HEADER], 0.0
    for index in range(60):
        lines.append(connection(second, "Malicious   C&C-HeartBeat"))
        second += 3.8 if index % 2 else 7.2
    lines.append(connection(30, "Malicious   C&C-FileDownload", server="198.51.100.9"))
    scored = json.loads(evaluate("iot23", lines=lines).stdout)
    assert scored["endpoint_hours"] == 1, "fetching a file is not a check-in"
    assert scored["hours_recognised"] == {"version_1": 0, "version_2": 1}
    assert scored["version_2_patterns"] == {"regular_pairs": 1}


def test_benign_alerts_are_counted_the_way_each_version_raises_them() -> None:
    """Two hours of one keep-alive: version 1 raised it twice, version 2 raises it once, and
    counted the same way they saw the same thing."""
    start = datetime(2026, 9, 1, 10, tzinfo=UTC)
    lines = []
    for index in range(110):
        at = (start + timedelta(minutes=index)).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")
        flow = {"start": at, "end": at, "bytes_toserver": 80, "bytes_toclient": 80}
        record = {"timestamp": at, "flow_id": index + 1, "event_type": "flow", "proto": "TCP"}
        record |= {"src_ip": "192.0.2.7", "src_port": 40000 + index, "flow": flow}
        record |= {"dest_ip": f"198.51.100.{4 + index // 60}", "dest_port": 5223}
        lines.append(json.dumps(record))
    clock = ("--from", "2026-09-01T10:00Z", "--until", "2026-09-01T12:00Z")
    result = evaluate("benign", "--clients", "192.0.2.0/24", *clock, lines=lines)
    assert json.loads(result.stdout) == {
        "canonical_events": 110,
        "hours": 2,
        "alerts": {"version_1": 2, "version_2": 1},
        "source_hours": {"version_1": 2, "version_2": 2},
        "relationship_days": {"version_1": 1, "version_2": 1},
    }, result.stderr


def test_the_capture_that_names_its_label_column_differently_is_read_too() -> None:
    header = HEADER.replace("detailed-label", "det_label")
    result = evaluate("iot23", lines=[header, connection(0, "Malicious   C&C")])
    assert json.loads(result.stdout)["endpoint_hours"] == 1, result.stderr


def test_unlabelled_log_is_rejected_before_reporting_any_counts() -> None:
    result = evaluate("iot23", lines=["#fields\tts\tuid\tid.orig_h\tid.resp_h\tid.resp_p"])
    assert result.returncode != 0
    assert "expected an IoT-23 labelled Zeek connection header" in result.stderr
    assert not result.stdout
