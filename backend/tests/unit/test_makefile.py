"""A command as somebody types it at a terminal. Every other check hands it over through a pipe."""

from __future__ import annotations

import os
import pty
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.conftest import REPO_ROOT

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(shutil.which("make") is None, reason="there is no make here"),
]


def test_the_password_of_a_new_account_is_the_one_that_was_typed(tmp_path: Path) -> None:
    """The question for it went into the pipe and was taken for the answer. So the last command of
    the quickstart failed for everybody who typed it, and nobody saw a question."""
    (tmp_path / ".env").touch()
    account, compose = tmp_path / "account", tmp_path / "compose"
    compose.write_text(f'#!/bin/sh\ncat > "{account}"\n')
    compose.chmod(0o755)

    keyboard, terminal = pty.openpty()
    try:
        os.write(keyboard, b"four words are enough\n")
        command = ["make", "-f", str(REPO_ROOT / "Makefile"), "create-user"]
        done = subprocess.run(  # noqa: S603 - the Makefile of this repository, no shell
            [*command, "EMAIL=somebody@example.test", f"COMPOSE={compose}"],
            cwd=tmp_path,
            stdin=terminal,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    finally:
        os.close(keyboard)
        os.close(terminal)

    assert done.returncode == 0, done.stderr
    assert account.read_text() == "four words are enough\n"
    assert "Password for somebody@example.test" in done.stderr
