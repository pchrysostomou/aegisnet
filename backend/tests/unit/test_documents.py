"""What somebody copies out of the documents has to work for them as it stands."""

from __future__ import annotations

import re
from collections.abc import Iterator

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
# Its commands are for the sensor, which is an Ubuntu machine with bash.
FOR_A_SENSOR = "docs/live-sensor.md"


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


def test_the_guide_says_how_to_see_that_a_job_of_the_sensor_fails() -> None:
    """A job that a timer starts fails where nobody looks. Signatures that had stopped coming for a
    year looked like today's: as many as before, and nothing on the dashboard."""
    guide = " ".join(_read(FOR_A_SENSOR)[FOR_A_SENSOR].split())
    jobs = [path.stem for path in (REPO_ROOT / "infra/sensor").glob("*.timer")]
    assert jobs
    for job in jobs:
        assert f"`systemctl --failed` on the sensor should not name `{job}`" in guide, job
        assert f"`journalctl -u {job}` says why" in guide, job


def test_the_guide_says_at_which_hours_the_computer_has_to_be_on() -> None:
    """The scheduler makes up for nothing. On a computer that is off at two in the morning D-005
    never had the averages it needs, nothing old was ever deleted, and no page said why."""
    guide = " ".join(_read(FOR_A_SENSOR)[FOR_A_SENSOR].split())
    advice = re.search(r"\*\*Is the computer with AegisNet off .*?\?\*\*(.*?) - \*\*", guide)
    assert advice is not None
    settings = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
    for name in ("BASELINE_RECOMPUTE_HOUR", "RETENTION_HOUR"):
        hour = re.search(rf"^{name}=(\d+)$", settings, re.MULTILINE)
        assert hour is not None, name
        assert f"at {int(hour[1]):02}:00 UTC" in advice[1], name
        assert f"`{name}`" in advice[1], name


def _commands(text: str) -> Iterator[str]:
    """The lines that somebody may paste into a terminal."""
    language = None
    for line in text.splitlines():
        if fence := re.match(r"\s*```(\w*)", line):
            language = fence[1] if language is None else None
        elif language in {"bash", "sh"} or (
            language == "" and re.match(r"\s*(make|pnpm|uv|docker|git|curl) ", line)
        ):
            yield line


def test_no_command_has_a_comment_behind_it() -> None:
    """In the terminal of a Mac, `#` is a word like any other. `make up  # builds the images` ends
    with `No rule to make target '#'`, a comment with brackets keeps the command from running at
    all, and one with `-> file` empties that file. The words belong beside the commands."""
    pages = _read(*PAGES)
    assert list(_commands(pages["README.md"])), "it reads the blocks"
    assert [
        f"{name}: {line.strip()}"
        for name, text in pages.items()
        if name != FOR_A_SENSOR
        for line in _commands(text)
        if re.search(r"(^|\s)#(\s|$)", line)
    ] == []


def test_the_steps_of_an_update_fetch_the_patches_of_every_image() -> None:
    """The images are pinned by tag so that security patches arrive (R-10). `make up` takes what is
    there, so whoever followed the steps kept the PostgreSQL and the Redis of the first day."""
    texts = _read("README.md", "Makefile", "docs/live-sensor.md")
    build = re.search(r"^build:.*\n((?:\t.*\n)+)", texts.pop("Makefile"), re.MULTILINE)
    assert build is not None
    assert "$(COMPOSE) pull --ignore-buildable\n" in build[1], "PostgreSQL and Redis"
    assert "$(COMPOSE) build --pull\n" in build[1], "what our own images are built on"

    for name, text in texts.items():
        steps = re.search(r"`git pull`[^.]*`make up`", text)
        assert steps is not None, f"{name} says how to update"
        assert "`make build`" in steps[0], name


def test_whoever_updates_is_told_how_to_have_the_space_back() -> None:
    """Every update leaves behind what it replaced. Nearly all of that is in the builder's cache,
    and the README named only `docker image prune`, which does not look there."""
    texts = _read("README.md", ".github/workflows/ci.yml")
    readme, checks = texts["README.md"], texts[".github/workflows/ci.yml"]
    update = re.search(r"\*\*Updating an older version\?\*\*(.*?)\n>\n", readme, re.DOTALL)
    assert update is not None
    commands = re.findall(r"`(docker [a-z ]+)`", update[1])
    assert commands == ["docker image prune", "docker builder prune"]
    for command in commands:
        assert f" {command} --force\n" in checks, "and there the data has to stay"


def test_the_steps_of_an_update_run_on_a_real_docker() -> None:
    """No other check runs `make build`, so a mistake in it would show only on the machine of
    somebody who updates."""
    texts = _read("README.md", ".github/workflows/ci.yml")
    steps = re.search(r"run `git pull`([^.]*)\.", texts["README.md"])
    assert steps is not None, "the README says how to update"
    commands = re.findall(r"`(make [a-z]+)`", steps[1])
    in_this_order = "".join(f"          {command}\n" for command in commands)
    assert commands and in_this_order in texts[".github/workflows/ci.yml"]
