"""What somebody installs on a sensor of their own (docs/live-sensor.md) does what SECURITY.md says
and no more. The sender itself is tested in tests/unit/test_send_events.py."""

from __future__ import annotations

import re
import shlex
import subprocess
from pathlib import Path

import pytest
import yaml

from aegisnet.domain.detectors.auth_burst import AuthBurstParams
from aegisnet.domain.detectors.known_malware import THREATS
from tests.conftest import REPO_ROOT

pytestmark = pytest.mark.security

SENSOR = REPO_ROOT / "infra" / "sensor"
SIGNATURES = [
    line
    for line in (SENSOR / "aegisnet.rules").read_text(encoding="utf-8").splitlines()
    if line and not line.startswith("#")
]


TRIAL = "known-malware.aegisnet.test"


def settings(unit: str) -> set[str]:
    return set((SENSOR / unit).read_text(encoding="utf-8").splitlines())


def guide() -> str:
    return (REPO_ROOT / "docs" / "live-sensor.md").read_text(encoding="utf-8")


def test_a_signature_only_ever_reports() -> None:
    sids = [int(sid) for line in SIGNATURES for sid in re.findall(r"\bsid:(\d+);", line)]

    assert len(SIGNATURES) == len(sids) == len(set(sids)) == 8
    assert all(line.startswith("alert ") for line in SIGNATURES)
    assert all(9_200_001 <= sid <= 9_200_099 for sid in sids), "the range the file claims"


def test_d_002_counts_every_alert_that_the_signatures_raise() -> None:
    raised = [line for line in SIGNATURES if "flowbits:noalert" not in line and TRIAL not in line]
    said = [re.findall(r'msg:"([^"]+)"', line)[0].lower() for line in raised]

    assert len(said) == 4, "HTTP, FTP, Telnet and SSH"
    for text in said:
        assert any(pattern in text for pattern in AuthBurstParams().signature_patterns), text


def test_the_guide_s_trial_is_known_malware_to_d_006_and_to_nobody_else() -> None:
    """Looking up one name shows that everything between the network and the queue works. The name
    ends in ``.test``, which nobody can register (RFC 2606)."""
    [trial] = [line for line in SIGNATURES if TRIAL in line]

    assert f"\nnslookup {TRIAL}\n" in guide()
    assert trial.startswith("alert dns $HOME_NET any -> any any ") and f'content:"{TRIAL}"' in trial
    assert "classtype:trojan-activity;" in trial, "which Suricata writes as the category below"
    assert THREATS["a network trojan was detected"] == "malware"
    assert "not malware" in trial, "whoever opens the case reads that it was a trial"
    assert "`HOME_NET`" in guide(), "and what to do when it is silent about a computer"
    assert not any(pattern in trial.lower() for pattern in AuthBurstParams().signature_patterns)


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
    [options] = re.findall(r"^restrict,.*$", guide(), re.M)

    assert options.split(",") == [
        "restrict",
        "port-forwarding",
        'permitopen="127.0.0.1:8000"',
        'permitlisten="127.0.0.1:1"',
        'command="/usr/sbin/nologin"',
    ]
    assert "\necho 'AllowStreamLocalForwarding no' | sudo tee /etc/ssh/sshd_config.d/" in guide()


def test_the_tunnel_opens_no_port_to_the_network() -> None:
    (command,) = [
        line for line in settings("aegisnet-tunnel.service") if line.startswith("ExecStart=")
    ]

    assert "-L 127.0.0.1:8000:127.0.0.1:8000 " in command
    assert not re.search(r" -(g|R|D)\b|GatewayPorts", command)


def test_the_signatures_of_the_day_leave_the_project_s_own_in_place() -> None:
    """suricata-update writes one file with every signature that Suricata reads. What is not in its
    sources is gone the next morning, and D-002 with it."""
    update = yaml.safe_load((SENSOR / "update.yaml").read_text(encoding="utf-8"))
    [copied] = re.findall(r"^sudo cp (.+) /etc/suricata/$", guide(), re.M)

    assert set(update) == {"local", "reload-command"}, "its other settings stay as they come"
    assert update["local"] == ["/etc/suricata/aegisnet.rules"]
    assert update["reload-command"].endswith(" suricata"), "it goes on listening while it reads"
    assert copied.split() == [
        "infra/sensor/aegisnet.rules",
        "infra/sensor/*.conf",
        "infra/sensor/update.yaml",
    ]


def test_nobody_waits_until_suricata_has_read_the_signatures() -> None:
    """On a small computer that takes minutes, and systemd gives a command 90 seconds. So the daily
    job was called a failure every day, and ``suricata-update`` by hand said the same, although
    Suricata read on and had the new signatures a little later."""
    update = yaml.safe_load((SENSOR / "update.yaml").read_text(encoding="utf-8"))
    asks = "systemctl --no-block try-reload-or-restart suricata"

    assert update["reload-command"] == asks
    assert f"ExecStopPost=/usr/bin/{asks}" in settings("aegisnet-signatures.service")


def test_no_signature_of_somebody_else_makes_the_sensor_act() -> None:
    """``reject`` sends packets to both ends of a connection even when Suricata only listens.
    suricata-update gives every signature to ``re.sub`` with the two texts of such a line. On Ubuntu
    24.04 it made alerts of ``reject`` and ``drop``. The three others are here for a newer version:
    that one does not know them and leaves their signatures out."""
    [line] = [line for line in settings("modify.conf") if line and not line.startswith("#")]
    whom, pattern, becomes = re.fullmatch(r'(\S+) "(.+)" "(.+)"', line).groups()  # type: ignore[union-attr]

    assert whom == "re:.", "every one"
    for action in ("reject", "rejectsrc", "rejectdst", "rejectboth", "drop", "alert"):
        signature = ' tcp any any -> any any (msg:"please reject this drop"; sid:1;)'
        assert re.sub(pattern, becomes, action + signature) == "alert" + signature


def test_only_what_no_rule_reads_is_switched_off() -> None:
    """Suricata's remarks about packets come from files of its own, all of them named *-events."""
    assert {line for line in settings("disable.conf") if line and not line.startswith("#")} == {
        "group:*-events.rules"
    }


def test_a_day_without_a_connection_costs_no_signature() -> None:
    """Without ``--fail``, suricata-update takes a source that it could not fetch for an empty one.
    Tried on Ubuntu 24.04 with the connection cut: only our own were left of 53,434."""
    unit = settings("aegisnet-signatures.service")
    [command] = [line for line in unit if line.startswith("ExecStart=")]
    timer = settings("aegisnet-signatures.timer")

    assert "--fail" in command.split()
    assert unit >= {"Type=oneshot", "NoNewPrivileges=yes", "ProtectHome=yes"}
    assert unit >= {"ProtectSystem=strict", "ReadWritePaths=/etc/suricata /var/lib/suricata"}
    assert timer >= {"OnCalendar=daily", "Persistent=yes", "WantedBy=timers.target"}


def test_a_computer_that_is_off_at_night_gets_the_signatures_soon_after_its_start() -> None:
    """``Persistent=`` makes up for a missed run, but only after the timer's delay, which it counts
    from the start of the machine. With the 12 hours that stood here, an Ubuntu 24.04 that had been
    off for two days would have fetched them nine hours after its start, when many are off again."""
    timer = settings("aegisnet-signatures.timer")

    assert "RandomizedDelaySec=30min" in timer
    assert "within half an hour after the computer is back" in guide()


@pytest.mark.parametrize("connected_at_look", [1, 4])
def test_the_daily_fetch_waits_until_a_computer_that_wakes_up_has_a_connection(
    connected_at_look: int, tmp_path: Path
) -> None:
    """Its hour passed while the computer slept, so it runs in the second in which that wakes up. It
    failed for want of a connection then, and the next day again."""
    done, looks = waiting(tmp_path, connected_at_look)

    assert done == 0
    assert looks == ["hosts rules.emergingthreats.net"] * connected_at_look


def test_the_daily_fetch_does_not_wait_for_ever(tmp_path: Path) -> None:
    """After a while it goes on, because ``suricata-update`` says best what is wrong."""
    done, looks = waiting(tmp_path, connected_at_look=None, limit="0.3")

    assert done == 124, "stopped by the limit, which the hyphen in front of the line forgives"
    assert len(looks) > 1


def waiting(
    tmp_path: Path, connected_at_look: int | None, limit: str = ""
) -> tuple[int, list[str]]:
    """Runs the unit's own line that waits, with a stand-in for the name server and short pauses."""
    unit = (SENSOR / "aegisnet-signatures.service").read_text(encoding="utf-8")
    [line] = re.findall(r"^ExecStartPre=-(/usr/bin/timeout .+)$", unit, re.MULTILINE)
    assert unit.index(line) < unit.index("aegisnet-home-networks") < unit.index("ExecStart=")
    timeout, seconds, *what = shlex.split(line)
    asked = tmp_path / "asked"
    enough = connected_at_look or 1_000_000
    for name, does in {
        "getent": f'echo "$*" >> {asked}\ntest "$(wc -l < {asked})" -ge {enough}\n',
        "sleep": "exec /bin/sleep 0.01\n",
    }.items():
        (tmp_path / name).write_text(f"#!/bin/sh\n{does}", encoding="utf-8")
        (tmp_path / name).chmod(0o755)
    done = subprocess.run(  # noqa: S603 - a line of our own unit
        [timeout, limit or seconds, *what],
        env={"PATH": f"{tmp_path}:/usr/bin:/bin"},
        check=False,
    )
    return done.returncode, asked.read_text(encoding="utf-8").splitlines()


def test_the_sensor_learns_every_day_which_addresses_are_the_network_s_own() -> None:
    """Nearly every signature about malware asks for ``$HOME_NET``, and Ubuntu fills it with private
    IPv4 ranges only. The daily job must read it again even when no signature is new, and its own
    failure must not cost the signatures of the day."""
    [installed] = re.findall(r"^sudo install -m 755 tools/home_networks.py (\S+)$", guide(), re.M)
    [written] = re.findall(r"^sudo aegisnet-home-networks (\S+)", guide(), re.M)
    unit = settings("aegisnet-signatures.service")
    [fetch] = [line for line in unit if line.startswith("ExecStart=")]

    assert (SENSOR.parents[1] / "tools" / "home_networks.py").is_file()
    assert f"ExecStartPre=-{installed} {written}" in unit
    assert "--no-reload" in fetch.split(), "once a day is enough: it takes a minute of a core"
    reload = "/usr/bin/systemctl --no-block try-reload-or-restart suricata"
    assert f"ExecStopPost={reload}" in unit, "which runs on a day without a connection too"


def test_the_sensor_opens_no_packet_that_a_stranger_wrapped_in_another() -> None:
    """It would name the addresses that it finds inside, and those are whatever the sender wrote. In
    Ubuntu's file much else is ``enabled: true``, and that stays."""
    [change] = re.findall(r"^sudo sed -i '(/.decoder:/.+)' /etc/suricata/\S+yaml", guide(), re.M)
    kinds = "\n".join(f"  {kind}:\n    enabled: true\n" for kind in ("teredo", "vxlan", "geneve"))
    before = "eve-log:\n  enabled: true\n"
    after = "##\n## Performance\n##\nluajit:\n  enabled: true\n"
    came = f"{before}decoder:\n{kinds}\n{after}"
    is_now = subprocess.run(  # noqa: S603 - sed itself, on a text of this test
        ["sed", change],  # noqa: S607
        input=came,
        capture_output=True,
        text=True,
        check=True,
    ).stdout

    assert is_now == f"{before}decoder:\n{kinds.replace('true', 'false')}\n{after}"


def test_a_newer_version_leaves_alone_what_the_owner_of_the_sensor_wrote() -> None:
    """The commands that set a sensor up empty the file with the token, and put the project's
    ``disable.conf`` over the one in which somebody wrote down the signatures that were wrong."""
    [update] = [
        block for block in re.findall(r"```bash\n(.+?)```", guide(), re.S) if "git pull" in block
    ]
    placed = re.findall(r"^ *sudo (?:cp|install -m 755) (.+) \S+$", update, re.M)
    files = {
        path.relative_to(REPO_ROOT)
        for names in placed
        for name in names.split()
        for path in REPO_ROOT.glob(name)
    }
    tools = {Path("tools/home_networks.py"), Path("tools/send_events.py")}

    assert "sender.env" not in update
    assert files == tools | {
        path.relative_to(REPO_ROOT) for path in SENSOR.iterdir() if path.name != "disable.conf"
    }


def test_the_guide_uses_every_file_that_is_there_for_a_sensor() -> None:
    text = guide()
    for path in SENSOR.iterdir():
        patterns = (path.name, f"{path.stem}.*", f"*{path.suffix}")
        assert any(f"infra/sensor/{pattern}" in text for pattern in patterns), path.name
