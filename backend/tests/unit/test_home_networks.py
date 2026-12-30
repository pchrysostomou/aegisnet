"""The tool that tells a sensor which addresses are the network's own. Without the public ones the
signatures about malware say nothing about a device that speaks IPv6, or about a rented server."""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

import pytest

from tests.conftest import REPO_ROOT, make_settings

pytestmark = pytest.mark.unit

TOOL = REPO_ROOT / "tools" / "home_networks.py"
PRIVATE = "192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,fc00::/7,fe80::/10"
UBUNTU = """\
vars:
  # more specific is better for alert accuracy and performance
  address-groups:
    HOME_NET: "[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]"
    #HOME_NET: "[192.168.0.0/16]"
    #HOME_NET: "any"

    EXTERNAL_NET: "!$HOME_NET"
"""


def _load() -> Any:
    spec = importlib.util.spec_from_file_location("home_networks", TOOL)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


tool = _load()


def card(*addresses: str, name: str = "eth0") -> dict[str, Any]:
    entries = []
    for address in addresses:
        local, _, length = address.partition("/")
        scope = "link" if local.startswith("fe80") else "host" if name == "lo" else "global"
        entries.append({"local": local, "prefixlen": int(length), "scope": scope})
    return {"ifname": name, "addr_info": entries}


HOUSE = [
    card("127.0.0.1/8", "::1/128", name="lo"),
    card(
        "192.168.1.20/24",
        "2001:db8:1:1::20/64",
        "2001:db8:1:1:59ab:1:2:3/64",
        "fd00:1::20/64",
        "fe80::20/64",
    ),
    card("172.17.0.1/16", name="docker0"),
    {"ifname": "down"},
]
RENTED = [card("127.0.0.1/8", name="lo"), card("203.0.113.5/24", "2001:db8:9:9::1/128")]


@pytest.fixture
def machine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    """Puts an ``ip`` of its own first in the path, which says what a test wants it to say."""
    programs = tmp_path / "bin"
    programs.mkdir()
    monkeypatch.setenv("PATH", f"{programs}:{os.environ['PATH']}")

    def says(interfaces: list[dict[str, Any]], code: int = 0) -> None:
        program = programs / "ip"
        program.write_text(
            f"#!/bin/sh\n[ \"$*\" = '-json address' ] || exit 9\n"
            f"cat <<'END'\n{json.dumps(interfaces)}\nEND\necho 'not today' >&2\nexit {code}\n",
            encoding="utf-8",
        )
        program.chmod(0o755)

    return says


@pytest.fixture
def yaml_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    assert str(tool.CONFIGURATION) == "/etc/suricata/suricata.yaml"
    path = tmp_path / "suricata.yaml"
    path.write_text(UBUNTU, encoding="utf-8")
    path.chmod(0o640)
    monkeypatch.setattr(tool, "CONFIGURATION", path)
    return path


def test_the_public_networks_are_those_in_which_the_machine_has_an_address() -> None:
    def networks(cards: list[dict[str, Any]]) -> list[str]:
        return tool.in_order(tool.public_networks(cards))  # type: ignore[no-any-return]

    assert networks(HOUSE) == ["2001:db8:1:1::/64"], "both of its addresses are in it"
    assert networks(RENTED) == ["203.0.113.5/32", "2001:db8:9:9::/64"]
    assert networks([card("192.168.1.20/24")]) == []


def test_they_go_beside_the_private_ranges_and_nothing_else_changes(
    machine: Any, yaml_file: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    machine(HOUSE)
    assert tool.main(["--write"]) == 0
    written = yaml_file.read_text(encoding="utf-8")
    line = f'    HOME_NET: "[{PRIVATE},2001:db8:1:1::/64]"    {tool.REMARK}'
    assert written.splitlines()[3] == line
    assert [
        (old, new)
        for old, new in zip(UBUNTU.splitlines(), written.splitlines(), strict=True)
        if old != new
    ] == [(UBUNTU.splitlines()[3], line)]
    assert stat.S_IMODE(yaml_file.stat().st_mode) == 0o640
    assert sorted(p.name for p in yaml_file.parent.iterdir()) == ["bin", "suricata.yaml"]
    assert f"[{PRIVATE},2001:db8:1:1::/64]" in capsys.readouterr().out


def test_another_day_brings_another_prefix(machine: Any, yaml_file: Path) -> None:
    machine(HOUSE)
    tool.main(["--write"])
    first = yaml_file.stat()
    tool.main(["--write"])
    again = yaml_file.stat()  # not all of it: reading the file moves the time of its last reading
    unchanged = (again.st_ino, again.st_mtime_ns) == (first.st_ino, first.st_mtime_ns)
    assert unchanged, "a file that says it already is left alone"
    machine([card("192.168.1.20/24", "2001:db8:2:2::20/64")])
    tool.main(["--write"])
    written = yaml_file.read_text(encoding="utf-8")
    assert "2001:db8:2:2::/64" in written and "2001:db8:1:1::" not in written
    assert written.count(tool.REMARK) == 1


def test_a_network_stays_while_the_machine_has_no_address_of_its_kind(
    machine: Any, yaml_file: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The daily job may run right after a start, when IPv6 is not there yet. The line would lose
    the prefix of the house, and the signatures would say nothing about it until the next day."""
    write = ["--write"]
    machine(RENTED)
    tool.main(write)
    before = yaml_file.read_text(encoding="utf-8")
    for cards in ([card("203.0.113.5/24")], [card("2001:db8:9:9::1/128")], [card("10.0.0.7/8")]):
        machine(cards)
        capsys.readouterr()
        assert tool.main(write) == 0
        assert yaml_file.read_text(encoding="utf-8") == before, cards
        assert "203.0.113.5/32,2001:db8:9:9::/64]" in capsys.readouterr().out
    machine([card("192.0.2.9/24")])
    tool.main(write)
    now = yaml_file.read_text(encoding="utf-8")
    assert f'"[{PRIVATE},192.0.2.9/32,2001:db8:9:9::/64]"' in now, "another address of its kind"
    yaml_file.write_text(before.replace("203.0.113.5/32", "nonsense"), encoding="utf-8")
    assert tool.main(write) == 0 and "nonsense" not in yaml_file.read_text(encoding="utf-8")


def test_the_line_that_counts_is_the_last_one(machine: Any, yaml_file: Path) -> None:
    """Of two lines with one name Suricata reads the last."""
    shipped, own = UBUNTU.splitlines()[3], '    HOME_NET: "[192.168.7.0/24]"'
    machine(HOUSE)
    for first, last in ((shipped, own), (own, shipped)):
        before = UBUNTU.replace(shipped, f"{first}\n{last}")
        yaml_file.write_text(before, encoding="utf-8")
        assert tool.main(["--write"]) == 0
        lines = yaml_file.read_text(encoding="utf-8").splitlines()
        assert lines[3] == first and (lines[4] == own) == (last == own)
        assert (tool.REMARK in lines[4]) == (last == shipped)


def test_a_file_with_the_line_ends_of_windows_keeps_them(machine: Any, yaml_file: Path) -> None:
    yaml_file.write_bytes(UBUNTU.replace("\n", "\r\n").encode())
    machine(HOUSE)
    for _ in range(2):
        assert tool.main(["--write"]) == 0
        written = yaml_file.read_bytes()
        assert written.count(b"\r\n") == written.count(b"\n") == UBUNTU.count("\n")
        assert b"2001:db8:1:1::/64" in written and written.count(tool.REMARK.encode()) == 1


@pytest.mark.parametrize(
    "own",
    [
        '    HOME_NET: "[192.168.7.0/24]"',
        "    HOME_NET: any",
        '    HOME_NET: "[192.168.0.0/16]"    # only the living room',
        f'    HOME_NET: "[{PRIVATE},2001:db8:1:1::/64,2001:db8:3::/48]"',
    ],
)
def test_a_line_that_somebody_wrote_stays(
    machine: Any, yaml_file: Path, own: str, capsys: pytest.CaptureFixture[str]
) -> None:
    before = UBUNTU.replace(UBUNTU.splitlines()[3], own)
    yaml_file.write_text(before, encoding="utf-8")
    machine(HOUSE)
    assert tool.main(["--write"]) == 0
    assert yaml_file.read_text(encoding="utf-8") == before
    said = capsys.readouterr().out
    assert "by hand and stays" in said and "2001:db8:1:1::/64" in said, "so that they can add it"


def test_what_cannot_be_done_is_said_and_changes_nothing(
    machine: Any,
    yaml_file: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    write = ["--write"]
    machine(HOUSE, code=1)
    assert tool.main(write) == 1 and "not today" in capsys.readouterr().err
    machine(HOUSE)
    yaml_file.unlink()
    assert tool.main(write) == 1 and str(yaml_file) in capsys.readouterr().err
    yaml_file.write_text("vars: {}\n", encoding="utf-8")
    assert tool.main(write) == 1 and "has no line HOME_NET" in capsys.readouterr().err
    monkeypatch.setenv("PATH", str(yaml_file.parent))
    assert tool.main(write) == 1 and "apt install iproute2" in capsys.readouterr().err
    assert yaml_file.read_text(encoding="utf-8") == "vars: {}\n"


def test_nobody_can_hand_it_another_file(yaml_file: Path, tmp_path: Path) -> None:
    """It runs as root. The one file that it writes to is not a matter of who calls it."""
    other = tmp_path / "other.yaml"
    other.write_text(UBUNTU, encoding="utf-8")
    with pytest.raises(SystemExit):
        tool.main(["--write", str(other)])
    assert other.read_text(encoding="utf-8") == yaml_file.read_text(encoding="utf-8") == UBUNTU


def test_the_public_ones_are_what_aegisnet_wants_to_be_told(
    machine: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    machine(RENTED)
    assert tool.main(["--public"]) == 0
    said = capsys.readouterr().out.strip()
    assert [str(n) for n in make_settings(home_networks=said).own_networks] == [
        "203.0.113.5/32",
        "2001:db8:9:9::/64",
    ]
    machine([card("192.168.1.20/24")])
    assert tool.main(["--public"]) == 0 and capsys.readouterr().out == "\n"
    assert tool.main([]) == 0 and capsys.readouterr().out == f"HOME_NET: [{PRIVATE}]\n"
