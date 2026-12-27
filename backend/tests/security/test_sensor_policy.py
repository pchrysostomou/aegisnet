"""What somebody installs on a sensor of their own (docs/live-sensor.md) does what SECURITY.md says
and no more. The sender itself is tested in tests/unit/test_send_events.py."""

from __future__ import annotations

import re

import pytest

from aegisnet.domain.detectors.auth_burst import AuthBurstParams
from tests.conftest import REPO_ROOT

pytestmark = pytest.mark.security

SENSOR = REPO_ROOT / "infra" / "sensor"
SIGNATURES = [
    line
    for line in (SENSOR / "aegisnet.rules").read_text(encoding="utf-8").splitlines()
    if line and not line.startswith("#")
]


def settings(unit: str) -> set[str]:
    return set((SENSOR / unit).read_text(encoding="utf-8").splitlines())


def test_a_signature_only_ever_reports() -> None:
    sids = [int(sid) for line in SIGNATURES for sid in re.findall(r"\bsid:(\d+);", line)]

    assert len(SIGNATURES) == len(sids) == len(set(sids)) == 7
    assert all(line.startswith("alert ") for line in SIGNATURES)
    assert all(9_200_001 <= sid <= 9_200_099 for sid in sids), "the range the file claims"


def test_d_002_counts_every_alert_that_the_signatures_raise() -> None:
    raised = [line for line in SIGNATURES if "flowbits:noalert" not in line]
    said = [re.findall(r'msg:"([^"]+)"', line)[0].lower() for line in raised]

    assert len(said) == 4, "HTTP, FTP, Telnet and SSH"
    for text in said:
        assert any(pattern in text for pattern in AuthBurstParams().signature_patterns), text


def test_over_http_only_a_password_that_was_sent_and_refused_counts() -> None:
    """With Digest and NTLM a 401 is one step of a login that succeeds, and an alert for it would
    name somebody who knew the password."""
    about_passwords = [line for line in SIGNATURES if "aegisnet.password" in line]
    unset, noted, counted = about_passwords

    assert 'content:!"Authorization|3a 20|Basic "; nocase; flowbits:unset' in unset
    assert 'content:"Authorization|3a 20|Basic "; nocase; flowbits:set' in noted
    assert 'flowbits:isset,aegisnet.password; http.stat_code; content:"401"' in counted


def test_over_ftp_only_a_login_that_was_refused_counts() -> None:
    """A server without encryption answers 530 to a program that asks for it, too. FileZilla asks
    twice before every login, and somebody who knew the password would be named. A login begins
    with the name, and a server that knows whom it lets in refuses it before any password."""
    noted, counted = [line for line in SIGNATURES if "aegisnet.ftp" in line]

    assert noted.startswith("alert tcp-pkt any any -> any 21 ")
    assert 'content:"USER "; nocase; flowbits:set,aegisnet.ftp; flowbits:noalert;' in noted
    assert counted.startswith("alert tcp-pkt any 21 -> any any ")
    assert 'flowbits:isset,aegisnet.ftp; content:"530"; startswith;' in counted
    assert "flowbits:unset,aegisnet.ftp;" in counted, "one alert for one login"


def test_the_sender_has_no_privileges_to_lose() -> None:
    assert settings("aegisnet-sender.service") >= {
        "DynamicUser=yes",
        "CapabilityBoundingSet=",
        "NoNewPrivileges=yes",
        "ProtectHome=yes",
        "ProtectSystem=strict",
        "RestrictAddressFamilies=AF_INET AF_INET6",
    }


def test_the_guide_leaves_the_tunnel_s_key_one_port_and_no_shell() -> None:
    """``restrict`` alone still lets the key run commands, and ``port-forwarding`` lets it open
    ports on AegisNet's machine, and Unix sockets, which only the server's own setting forbids.
    Each option here was tried against an OpenSSH server."""
    guide = (REPO_ROOT / "docs" / "live-sensor.md").read_text(encoding="utf-8")
    [options] = re.findall(r"^restrict,.*$", guide, re.M)

    assert options.split(",") == [
        "restrict",
        "port-forwarding",
        'permitopen="127.0.0.1:8000"',
        'permitlisten="127.0.0.1:1"',
        'command="/usr/sbin/nologin"',
    ]
    assert "\necho 'AllowStreamLocalForwarding no' | sudo tee /etc/ssh/sshd_config.d/" in guide


def test_the_tunnel_opens_no_port_to_the_network() -> None:
    (command,) = [
        line for line in settings("aegisnet-tunnel.service") if line.startswith("ExecStart=")
    ]

    assert "-L 127.0.0.1:8000:127.0.0.1:8000 " in command
    assert not re.search(r" -(g|R|D)\b|GatewayPorts", command)
