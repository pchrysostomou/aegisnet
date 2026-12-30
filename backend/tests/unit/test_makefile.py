"""Commands of the Makefile as somebody types them, on a computer that is not set up like CI's."""

from __future__ import annotations

import os
import pty
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.conftest import REPO_ROOT

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(shutil.which("make") is None, reason="there is no make here"),
]


@pytest.mark.parametrize(
    ("command", "manifest"),
    [("up", "docker-compose.yml"), ("lab-up", "infra/lab/docker-compose.lab.yml")],
)
def test_the_containers_can_read_what_a_strict_umask_closed(
    command: str, manifest: str, tmp_path: Path
) -> None:
    """With a umask of 027 or 077 git keeps every file for whoever cloned. The database runs under
    a user of its own and could not read the script that makes its roles, so it never came up."""
    mounted = re.findall(r"^ +- \./([^:]+):", (REPO_ROOT / manifest).read_text(), re.MULTILINE)
    mounts = {Path(manifest).parent / path for path in mounted}
    assert mounts, "no container reads anything of the checkout any more"
    checkout = tmp_path / "aegisnet"
    checkout.mkdir()
    (checkout / ".env").touch()
    for mount in mounts:
        file = checkout / mount / "a file" if (REPO_ROOT / mount).is_dir() else checkout / mount
        file.parent.mkdir(parents=True, exist_ok=True)
        file.touch()
    for path in [checkout, *checkout.rglob("*")]:
        path.chmod(0o700 if path.is_dir() else 0o600)

    subprocess.run(  # noqa: S603 - the Makefile of this repository, no shell
        ["make", "-f", str(REPO_ROOT / "Makefile"), command, "COMPOSE=true"],  # noqa: S607
        cwd=checkout,
        capture_output=True,
        timeout=30,
        check=True,
    )

    for mount in mounts:
        for path in [checkout / mount, *(checkout / mount).rglob("*")]:
            needed = 0o005 if path.is_dir() else 0o004
            assert path.stat().st_mode & needed == needed, f"closed to the container: {path}"
    assert (checkout / ".env").stat().st_mode & 0o077 == 0
    assert checkout.stat().st_mode & 0o077 == 0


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


def test_every_base_image_gets_a_line_with_its_digest(tmp_path: Path) -> None:
    """Docker prints a digest without a line break, and the name of the next image stuck to it."""
    docker = tmp_path / "docker"
    docker.write_text('#!/bin/sh\ncase "$4" in redis*) exit 1 ;; esac\nprintf "sha256:%s" "$4"\n')
    docker.chmod(0o755)

    printed = subprocess.run(  # noqa: S603 - the Makefile of this repository, no shell
        ["make", "-f", str(REPO_ROOT / "Makefile"), "pin-digests"],  # noqa: S607
        env=os.environ | {"PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    ).stdout

    digests = dict(line.split() for line in printed.splitlines())
    assert digests.pop("redis:7-alpine") == "(unavailable)"
    assert len(digests) == 4
    assert all(digest == f"sha256:{image}" for image, digest in digests.items()), printed
