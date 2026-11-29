"""Score a mixed-label passive fixture through the offline evaluator's command line."""

import json
import subprocess
import sys

import pytest

from tests.conftest import REPO_ROOT

pytestmark = pytest.mark.unit


def test_positive_hours_include_other_labels_sparse_hours_and_duplicate_observations() -> None:
    fields = [
        "ts",
        "uid",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "proto",
        "conn_state",
    ]
    header = "#fields\t" + "\t".join(fields) + "   label   detailed-label"
    lines = [header]
    for index in range(11):
        seconds = 3600 if index == 10 else 60 * index
        stamp = 1725148800 + seconds
        label = "Malicious   C&C-HeartBeat" if index in {0, 10} else "Benign   -"
        lines.append(f"{stamp}\tC{index}\t192.0.2.1\t40001\t198.51.100.4\t443\ttcp\tSF   {label}")
    lines.append(lines[2])
    result = subprocess.run(  # noqa: S603 - trusted interpreter and local script
        [sys.executable, str(REPO_ROOT / "tools/compare_beacon_rules.py"), "iot23"],
        input="\n".join(lines) + "\n",
        text=True,
        capture_output=True,
        check=True,
    )
    assert json.loads(result.stdout) == {
        "heartbeat_rows": 2,
        "labelled_endpoint_hours": 2,
        "flows_in_labelled_endpoint_hours": 11,
        "baseline_hits": 1,
        "candidate_hits": 0,
        "lost": 1,
        "gained": 0,
    }


def test_unlabelled_log_is_rejected_before_reporting_any_counts() -> None:
    result = subprocess.run(  # noqa: S603 - trusted interpreter and local script
        [sys.executable, str(REPO_ROOT / "tools/compare_beacon_rules.py"), "iot23"],
        input="#fields\tts\tuid\tid.orig_h\tid.resp_h\tid.resp_p\n",
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode != 0
    assert "expected an IoT-23 labelled Zeek connection header" in result.stderr
    assert not result.stdout
