#!/usr/bin/env python3
"""Tell Suricata which addresses belong to the network that it listens to.

Nearly every signature about malware asks whether one of the two machines is yours, and Suricata
calls your addresses HOME_NET. Ubuntu fills that with the private IPv4 ranges. Over IPv6 a device
has public addresses as well, and a rented server has no others, so about those the signatures would
say nothing at all.

Run it on the machine that has the sensor (docs/live-sensor.md):

    sudo python3 tools/home_networks.py --write

It puts the private ranges into that line of /etc/suricata/suricata.yaml, and beside them the
public networks in which this machine itself has an address. The sensor does it again every day,
because a provider may give a house another prefix at any time. While the machine has no public
address over IPv6, or none over IPv4, what the line said about that kind stays. A line that
somebody wrote by hand stays as it is.

    python3 tools/home_networks.py             # says what it would write, and writes nothing
    python3 tools/home_networks.py --public    # only the public ones, for HOME_NETWORKS in .env

Standard library only, so it runs on a sensor that has nothing but Python 3.9 or newer.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # Python 3.9 cannot read this line
    Networks = set[IPv4Network | IPv6Network]

CONFIGURATION = Path("/etc/suricata/suricata.yaml")
"""The one file that it writes to. It runs as root, so nobody can hand it another one."""
PRIVATE = ("192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "fc00::/7", "fe80::/10")
AS_SHIPPED = '"[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]"'
REMARK = "# kept up to date by aegisnet-home-networks, unless you delete this remark"
LINE = re.compile(
    r"""^(?P<begin>[ \t]+HOME_NET:[ \t]*)(?P<value>"[^"\n]*"|'[^'\n]*'|[^\s#]+)"""
    r"""[ \t]*(?P<remark>#[^\r\n]*)?(?=\r?$)""",
    re.M,
)
"""The commented examples below that line begin with a ``#`` and do not match. The end of the line
may be that of Windows, and Suricata reads such a file too."""


class HomeNetworksError(Exception):
    """Something that only whoever runs this can put right."""


def in_order(networks: Networks) -> list[str]:
    return [str(n) for n in sorted(networks, key=lambda n: (n.version, int(n[0])))]


def public_networks(interfaces: list[dict[str, Any]]) -> Networks:
    """From what ``ip -json address`` says. Of IPv6 the whole /64, because the devices beside this
    one have their addresses in it too. Of IPv4 the address alone: whoever has the next one may be
    a stranger."""
    found: Networks = set()
    for interface in interfaces:
        for entry in interface.get("addr_info", []):
            if entry.get("scope") != "global":
                continue
            address = ip_address(entry["local"])
            if not any(address in ip_network(network) for network in PRIVATE):
                size = 64 if address.version == 6 else 32
                found.add(ip_network(f"{address}/{size}", strict=False))
    return found


def this_machine() -> list[dict[str, Any]]:
    try:
        said = subprocess.run(  # nothing in it comes from outside
            ["ip", "-json", "address"],  # noqa: S607 - wherever the system has it
            capture_output=True,
            check=True,
        )
    except FileNotFoundError as error:
        raise HomeNetworksError("`ip` is missing: sudo apt install iproute2") from error
    except subprocess.CalledProcessError as error:
        raise HomeNetworksError(f"`ip` failed: {error.stderr.decode(errors='replace')}") from error
    interfaces: list[dict[str, Any]] = json.loads(said.stdout)
    return interfaces


def home_net(public: Networks) -> str:
    return f"[{','.join((*PRIVATE, *in_order(public)))}]"


def public_ones_of(value: str) -> Networks:
    """The public networks that a line of this program names."""
    found: Networks = set()
    for name in value.strip("\"'[]").split(","):
        if name not in PRIVATE:
            with contextlib.suppress(ValueError):
                found.add(ip_network(name))
    return found


def rewritten(configuration: str, public: Networks) -> tuple[str, str] | None:
    """The configuration with these networks in its HOME_NET, and what that says now. Nothing when
    somebody has written that line by hand."""
    lines = list(LINE.finditer(configuration))
    if not lines:
        raise HomeNetworksError("the file has no line HOME_NET")
    line = lines[-1]  # of two with one name Suricata reads the last
    if line["value"] != AS_SHIPPED and line["remark"] != REMARK:
        return None
    # Right after a start a machine may not have its address over IPv6 yet. The house still has
    # the network that the line says.
    kinds = {network.version for network in public}
    said = {network for network in public_ones_of(line["value"]) if network.version not in kinds}
    networks = home_net(public | said)
    new = f'{line["begin"]}"{networks}"    {REMARK}'
    return configuration[: line.start()] + new + configuration[line.end() :], networks


def replace(path: Path, text: str) -> None:
    """In one step, so that Suricata never reads half a file."""
    before = path.stat()
    handle, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    new = Path(name)
    try:
        with os.fdopen(handle, "w", encoding="utf-8", errors="surrogateescape", newline="") as file:
            file.write(text)
        os.chown(new, before.st_uid, before.st_gid)
        new.chmod(stat.S_IMODE(before.st_mode))
        new.replace(path)
    except BaseException:
        new.unlink()
        raise


def write(public: Networks) -> str:
    """Puts the networks into the file, and returns what there is to say about it."""
    with CONFIGURATION.open(encoding="utf-8", errors="surrogateescape", newline="") as file:
        before = file.read()
    done = rewritten(before, public)
    if done is None:
        return f"HOME_NET was written by hand and stays. This would be: {home_net(public)}"
    after, networks = done
    if after != before:
        replace(CONFIGURATION.resolve(), after)
    return f"HOME_NET: {networks}"


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    what = parser.add_mutually_exclusive_group()
    what.add_argument("--write", action="store_true", help=f"put it into {CONFIGURATION}")
    what.add_argument("--public", action="store_true", help="say only the public networks")
    options = parser.parse_args(arguments)
    try:
        public = public_networks(this_machine())
        if options.public:
            said = ",".join(in_order(public))
        elif options.write:
            said = write(public)
        else:
            said = f"HOME_NET: {home_net(public)}"
    except (HomeNetworksError, OSError) as error:
        sys.stderr.write(f"home_networks: {error}\n")
        return 1
    sys.stdout.write(f"{said}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
