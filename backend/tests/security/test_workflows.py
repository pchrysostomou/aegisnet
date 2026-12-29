"""What every workflow of the repository has in common."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from tests.conftest import REPO_ROOT

pytestmark = pytest.mark.security

WORKFLOWS = sorted((REPO_ROOT / ".github" / "workflows").glob("*.yml"))


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda path: path.name)
def test_a_check_that_hangs_is_stopped(path: Path) -> None:
    """Without a limit of its own a job may run for six hours. A download that never ended once
    held the checks of a pull request, and nobody could tell it from a slow test."""
    jobs = yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"]
    limits = {name: job.get("timeout-minutes") for name, job in jobs.items()}
    assert limits and all(limit in range(5, 31) for limit in limits.values()), limits
