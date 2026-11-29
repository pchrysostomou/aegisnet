"""Exercise the offline evaluator through its documented command line."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from tests.conftest import REPO_ROOT

pytestmark = pytest.mark.unit


def test_holdout_never_enters_history_and_repeated_sources_count_once(tmp_path: Path) -> None:
    source = tmp_path / "flow.ndjson"
    event = {
        "timestamp": "2026-09-05T12:00:01Z",
        "event_type": "flow",
        "src_ip": "192.0.2.1",
        "dest_ip": "198.51.100.4",
        "flow": {"bytes_toserver": 500},
    }
    source.write_text(json.dumps(event) + "\n")
    run = subprocess.run(  # noqa: S603 - fixed Python executable, local test fixture
        [
            sys.executable,
            str(REPO_ROOT / "tools/measure_benign_hours.py"),
            "--clients",
            "192.0.2.1/32",
            "--train-from",
            "2026-09-04T12:00Z",
            "--holdout-from",
            "2026-09-05T12:00Z",
            "--holdout-until",
            "2026-09-05T13:00Z",
            str(source),
            str(source),
        ],
        check=True,
        text=True,
        capture_output=True,
    )
    report = json.loads(run.stdout)
    assert report["training_events"] == 0 and report["heldout_events"] == 1
    assert report["abstained_asset_hours"] == 1 and report["judged_asset_hours"] == 0
    assert report["example"] is None and report["rules"]["D-005"]["alerts"] == 0
