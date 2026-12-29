"""What somebody copies out of the documents has to work for them as it stands."""

from __future__ import annotations

import re

import pytest

from tests.conftest import REPO_ROOT

pytestmark = pytest.mark.unit

PAGES = (
    "*.md",
    "docs/**/*.md",
    "backend/*.md",
    "frontend/*.md",
    "infra/lab/*.md",
    "samples/**/*.md",
)
# These record what was done or decided on a certain day. Nobody follows them.
RECORDS = ("CHANGELOG.md", "docs/adr/", "docs/history/", "docs/fresh-clone-transcript.md")


def _read(*patterns: str) -> dict[str, str]:
    paths = {path for pattern in patterns for path in REPO_ROOT.glob(pattern)}
    named = {path.relative_to(REPO_ROOT).as_posix(): path for path in sorted(paths)}
    return {
        name: path.read_text(encoding="utf-8")
        for name, path in named.items()
        if not name.startswith(RECORDS)
    }


def test_no_command_asks_for_a_case_of_a_certain_year() -> None:
    """A case number begins with the year in which the case was opened, so `REF=AEG-2026-0001`
    finds nothing on a stack that was filled in another year. The browser suite looks its cases
    up in the same way."""
    texts = _read(*PAGES, "Makefile", "frontend/e2e/*.ts")
    assert {"README.md", "Makefile", "frontend/e2e/screenshots.spec.ts"} <= texts.keys()

    of_one_year = re.compile(r"REF=AEG-\d{4}|/AEG-\d{4}-\d{4}/")
    assert [
        f"{name}: {line.strip()}"
        for name, text in texts.items()
        for line in text.splitlines()
        if of_one_year.search(line)
    ] == []
