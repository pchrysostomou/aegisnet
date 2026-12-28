#!/usr/bin/env python3
"""Render the labelled T1 detector fixtures (docs/evaluation.md sections 2 and 3) from the case
definitions below.

Every case is a short, reviewable description: who talks to whom, how often, answered or
not. The rendered ``events.ndjson`` (Suricata EVE ``flow`` records) and ``labels.yml``
are committed under ``backend/tests/fixtures/labelled/<rule>/<positive|negative>/<case>/``
and are byte-identical on regeneration: every ephemeral port and jitter comes from a
seeded generator, and the test suite fails if the committed files drift from this script.

Usage:
    python3 tools/gen_labelled_fixtures.py
"""

from __future__ import annotations

import argparse
import json
import random
import re
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

SEED = 20260905
WINDOW_START = datetime(2026, 9, 1, 10, 0, tzinfo=UTC)
WINDOW_END = WINDOW_START + timedelta(minutes=10)

VERTICAL_PORTS = [
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    111,
    135,
    139,
    143,
    443,
    445,
    465,
    587,
    993,
    995,
    1433,
    1521,
    2049,
    3306,
    3389,
    5432,
    5900,
    5985,
    6379,
    8000,
    8080,
    8443,
    8888,
    9000,
    9090,
    9200,
    9300,
    10000,
    11211,
    27017,
    50000,
    50070,
    61616,
]  # 40 distinct ports


def suricata_timestamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%f") + "+0000"


class Renderer:
    """Deterministic EVE ``flow`` records. Unanswered flows are what a scan leaves behind:
    packets to the server, nothing back, state ``new``. A refused one is closed at once by a
    bare reset, which is a packet too: only the flags tell it from an answer."""

    def __init__(self, seed: int) -> None:
        self.rng = random.Random(seed)  # noqa: S311 - reproducible fixtures, not secrets
        self.next_flow_id = 7_000_000_000_000_000

    def flow(
        self,
        when: datetime,
        src: str,
        dst: str,
        dport: int,
        *,
        answered: bool,
        proto: str = "TCP",
        app_proto: str | None = None,
        bytes_out: int | None = None,
        bytes_in: int | None = None,
        refused: bool = False,
    ) -> dict:
        self.next_flow_id += 1
        sport = self.rng.randint(32768, 60999)
        if answered:
            pkts_out = self.rng.randint(6, 40)
            pkts_in = self.rng.randint(4, 30)
            counters = {
                "pkts_toserver": pkts_out,
                "pkts_toclient": pkts_in,
                "bytes_toserver": pkts_out * self.rng.randint(80, 900),
                "bytes_toclient": pkts_in * self.rng.randint(80, 1400),
                "state": "closed",
                "reason": "timeout",
            }
            if bytes_out is not None:
                counters["bytes_toserver"] = bytes_out
                counters["pkts_toserver"] = max(1, bytes_out // 1400)
            if bytes_in is not None:
                counters["bytes_toclient"] = bytes_in
                counters["pkts_toclient"] = max(1, bytes_in // 1400)
            age = self.rng.randint(1, 45)
        elif refused:
            counters = {
                "pkts_toserver": 1,
                "pkts_toclient": 1,
                "bytes_toserver": 74,
                "bytes_toclient": 60,
                "state": "closed",
                "reason": "timeout",
            }
            age = 0
        else:
            counters = {
                "pkts_toserver": 1,
                "pkts_toclient": 0,
                "bytes_toserver": 60,
                "bytes_toclient": 0,
                "state": "new",
                "reason": "timeout",
            }
            age = 0
        # `when` is when the conversation happened; the record is stamped `age` seconds later,
        # when Suricata's flow manager emits it. Real sensors work this way and this generator
        # did not, which is why the D-004 fixtures passed while D-004 could not read a real
        # beacon at all (docs/evaluation.md §9, L-F1).
        emitted = when + timedelta(seconds=age)
        record = {
            "timestamp": suricata_timestamp(emitted),
            "flow_id": self.next_flow_id,
            "in_iface": "lab0",
            "event_type": "flow",
            "src_ip": src,
            "src_port": sport,
            "dest_ip": dst,
            "dest_port": dport,
            "proto": proto,
            **({"app_proto": app_proto} if app_proto else {}),
            "flow": {
                **counters,
                "start": suricata_timestamp(when),
                "end": suricata_timestamp(emitted),
                "age": age,
                "alerted": False,
            },
        }
        if proto == "TCP":
            # The union of the flags seen, whole and then by direction, as the sensor writes it.
            both, sent, received, state = (
                ("1b", "1b", "1b", "closed")
                if answered
                else ("16", "02", "14", "closed")
                if refused
                else ("02", "02", "00", "syn_sent")
            )
            record["tcp"] = {
                "tcp_flags": both,
                "tcp_flags_ts": sent,
                "tcp_flags_tc": received,
                "state": state,
            }
        return record

    def alert(
        self,
        when: datetime,
        src: str,
        dst: str,
        dport: int,
        sid: int,
        signature: str,
        category: str,
        *,
        app_proto: str = "ssh",
        on_the_answer: bool = False,
        rated: tuple[str, str] | None = None,
        asked_for: str | None = None,
        sent_on_to: str | None = None,
        unasked: bool = False,
        wrapped: tuple[str, str] | None = None,
    ) -> dict:
        """A Suricata signature hit; the auth-failure indicators D-002 reads, and what D-006
        reads. One that matched the server's answer is written down from the server's side.
        ``rated`` is how bad and how sure its publisher calls the signature, ``asked_for`` the
        name in a DNS question that it matched, and ``sent_on_to`` where a web server's redirect
        sends whoever asked. ``unasked`` marks an answer that nobody had asked for, which comes to
        port 53, and ``wrapped`` says who sent the match inside a packet of their own, and to
        whom."""
        self.next_flow_id += 1
        record = {
            "timestamp": suricata_timestamp(when),
            "flow_id": self.next_flow_id,
            "in_iface": "lab0",
            "event_type": "alert",
            "src_ip": src,
            "src_port": self.rng.randint(32768, 60999),
            "dest_ip": dst,
            "dest_port": dport,
            "proto": "TCP",
            "app_proto": app_proto,
            "tx_id": 0,
            "alert": {
                "action": "allowed",
                "gid": 1,
                "signature_id": sid,
                "rev": 1,
                "signature": signature,
                "category": category,
                "severity": 2,
            },
            "direction": "to_server",
        }
        if rated:
            severity, confidence = rated
            record["alert"]["metadata"] = {
                "confidence": [confidence],
                "created_at": ["2026_01_15"],
                "signature_severity": [severity],
            }
        if asked_for:
            question = {"id": 4711, "opcode": 0, "rrname": asked_for, "rrtype": "A"}
            record["dns"] = {"query": [{"type": "query", "tx_id": 0, **question}]}
            record |= {"app_proto": "dns", "proto": "UDP"}
        if sent_on_to:
            host, _, page = sent_on_to.removeprefix("https://").partition("/")
            request = {"hostname": host, "url": f"/{page}", "http_method": "GET"}
            record["http"] = request | {"status": 301, "redirect": sent_on_to, "length": 0}
        if unasked:
            # The sensor counts what the machine's own system says about a closed port as asked.
            record["src_port"], record["dest_port"] = 53, 40000
            packets = {"pkts_toserver": 1, "pkts_toclient": 2}
            sizes = {"bytes_toserver": 118, "bytes_toclient": 180}
            record["flow"] = packets | sizes | {"start": record["timestamp"]}
        if wrapped:
            sender, receiver = wrapped
            ends = {"src_ip": sender, "src_port": 5000, "dest_ip": receiver, "dest_port": 4789}
            record["pkt_src"] = "vxlan encapsulation"
            record["tunnel"] = ends | {"proto": "UDP", "depth": 1, "pkt_src": "wire/pcap"}
        if on_the_answer:
            record["direction"] = "to_client"
            for end in ("ip", "port"):
                source, target = f"src_{end}", f"dest_{end}"
                record[source], record[target] = record[target], record[source]
        return record

    def dns(
        self,
        when: datetime,
        client: str,
        name: str,
        *,
        rrtype: str = "A",
        rcode: str | None = "NOERROR",
        resolver: str = "10.10.0.53",
        version: int = 3,
    ) -> list[dict]:
        """A question from the client and, unless ``rcode`` is None, the reply from the
        resolver, the way Suricata logs both directions.

        ``version`` selects the EVE DNS shape. v3 is what a current sensor writes: the halves
        are named request/response and **both** carry an ``rcode``, which is the shape that
        made D-003 read every record as an answer until Chunk 14 (docs/evaluation.md §9,
        L-F2). v2 names them query/answer and puts an rcode only on the answer; some cases use
        it so the older shape stays covered.
        """
        self.next_flow_id += 1
        flow_id = self.next_flow_id
        port = self.rng.randint(32768, 60999)
        tx_id = self.rng.randint(1, 65535)
        base = {
            "in_iface": "lab0",
            "event_type": "dns",
            "proto": "UDP",
            "flow_id": flow_id,
        }
        query = {
            **base,
            "timestamp": suricata_timestamp(when),
            "src_ip": client,
            "src_port": port,
            "dest_ip": resolver,
            "dest_port": 53,
            "dns": (
                {
                    "version": 3,
                    "type": "request",
                    "id": tx_id,
                    "rcode": rcode or "NOERROR",
                    "rd": True,
                    "opcode": 0,
                    "queries": [{"rrname": name, "rrtype": rrtype}],
                    "tx_id": 0,
                }
                if version == 3
                else {
                    "version": 2,
                    "type": "query",
                    "id": tx_id,
                    "rrname": name,
                    "rrtype": rrtype,
                    "tx_id": 0,
                }
            ),
        }
        if rcode is None:
            return [query]
        answer = {
            **base,
            "timestamp": suricata_timestamp(when + timedelta(milliseconds=self.rng.randint(2, 40))),
            "src_ip": resolver,
            "src_port": 53,
            "dest_ip": client,
            "dest_port": port,
            "dns": (
                {
                    "version": 3,
                    "type": "response",
                    "id": tx_id,
                    "flags": "8180" if rcode == "NOERROR" else "8183",
                    "qr": True,
                    "rd": True,
                    "ra": True,
                    "rcode": rcode,
                    "queries": [{"rrname": name, "rrtype": rrtype}],
                    "answers": _answers(name, rrtype, rcode),
                    "tx_id": 0,
                }
                if version == 3
                else {
                    "version": 2,
                    "type": "answer",
                    "id": tx_id,
                    "flags": "8180" if rcode == "NOERROR" else "8183",
                    "qr": True,
                    "rd": True,
                    "ra": True,
                    "rrname": name,
                    "rrtype": rrtype,
                    "rcode": rcode,
                    "answers": _answers(name, rrtype, rcode),
                }
            ),
        }
        return [query, answer]

    def label(self, length: int, alphabet: str = "abcdefghijklmnopqrstuvwxyz0123456789") -> str:
        return "".join(self.rng.choice(alphabet) for _ in range(length))


def _answers(name: str, rrtype: str, rcode: str | None) -> list[dict]:
    """What a resolver returns: one record for a hit, nothing for anything else."""
    if rcode != "NOERROR":
        return []
    return [{"rrname": name, "rrtype": rrtype, "ttl": 300, "rdata": "192.0.2.10"}]


def spread(start: datetime, seconds: float, count: int) -> Iterator[datetime]:
    """``count`` instants evenly spaced over ``seconds``, starting at ``start``."""
    step = seconds / max(count, 1)
    for index in range(count):
        yield start + timedelta(seconds=index * step)


@dataclass(frozen=True)
class Case:
    rule_id: str
    kind: str  # positive | negative
    name: str
    notes: str
    build: Callable[[Renderer], list[dict]]
    expected_entity: tuple[str, str] | None = None
    expected_min_severity: int | None = None
    window_seconds: int = 600
    baselines: tuple[dict, ...] = ()
    """Precomputed statistics the loader puts on the window (D-005): one entry per address."""

    @property
    def case_id(self) -> str:
        return f"{self.rule_id}-{'pos' if self.kind == 'positive' else 'neg'}-{self.name}"


# ---------------------------------------------------------------- D-001 cases


def vertical_scan(r: Renderer) -> list[dict]:
    return [
        r.flow(when, "10.10.0.99", "10.10.0.20", port, answered=False)
        for when, port in zip(
            spread(WINDOW_START + timedelta(seconds=30), 120, 40), VERTICAL_PORTS, strict=False
        )
    ]


def horizontal_scan(r: Renderer) -> list[dict]:
    return [
        r.flow(when, "10.10.0.99", f"10.10.0.{host}", 445, answered=False)
        for when, host in zip(
            spread(WINDOW_START + timedelta(seconds=15), 90, 30), range(101, 131), strict=False
        )
    ]


def mixed_scan_with_noise(r: Renderer) -> list[dict]:
    records = []
    targets = [(f"10.10.0.{host}", port) for host in range(131, 156) for port in (22, 3389)]
    for when, (host, port) in zip(
        spread(WINDOW_START + timedelta(seconds=5), 480, len(targets)), targets, strict=False
    ):
        records.append(r.flow(when, "10.10.0.77", host, port, answered=False))
    # Benign background from three other workstations: web and DNS, all answered.
    sources = ["10.10.0.11", "10.10.0.12", "10.10.0.13"]
    for index, when in enumerate(spread(WINDOW_START, 590, 60)):
        src = sources[index % 3]
        if index % 4 == 3:
            records.append(r.flow(when, src, "10.10.0.53", 53, answered=True, proto="UDP"))
        else:
            records.append(r.flow(when, src, "192.0.2.10", 443, answered=True))
    return records


def worm_leaving_the_network(r: Renderer) -> list[dict]:
    """One attempt a second at random addresses; a few are home, some turn it away."""
    records = []
    for index, when in enumerate(spread(WINDOW_START + timedelta(seconds=20), 300, 90)):
        host = f"203.0.113.{2 + index * 7 % 250}"
        outcome = {"answered": index % 30 == 0, "refused": index % 5 == 1}
        records.append(r.flow(when, "10.10.0.78", host, 23, **outcome))
    return records


def browsing_dozens_of_servers(r: Renderer) -> list[dict]:
    """What a morning of news sites does: sixty servers in ten minutes, nearly all answering."""
    records = []
    for index, when in enumerate(spread(WINDOW_START + timedelta(seconds=9), 560, 240)):
        host = f"198.51.100.{10 + index * 11 % 60}"
        reached = index * 11 % 60 not in {17, 41}
        records.append(r.flow(when, "10.10.0.16", host, 443, answered=reached, app_proto="tls"))
    return records


def file_sharing_peers(r: Renderer) -> list[dict]:
    """A file-sharing client: every peer listens on a port of its own, and a third are gone."""
    records = []
    for index, when in enumerate(spread(WINDOW_START + timedelta(seconds=4), 580, 180)):
        host, port = f"203.0.113.{1 + index % 250}", 20_000 + index * 37 % 40_000
        records.append(r.flow(when, "10.10.0.17", host, port, answered=index % 3 != 0))
    return records


def lb_health_checks(r: Renderer) -> list[dict]:
    records = []
    for round_index in range(5):
        base = WINDOW_START + timedelta(minutes=2 * round_index)
        for host_index, host in enumerate(range(21, 25)):
            for port_index, port in enumerate((80, 443, 8080)):
                when = base + timedelta(seconds=host_index * 5 + port_index)
                records.append(r.flow(when, "10.10.0.5", f"10.10.0.{host}", port, answered=True))
    return records


def backup_client(r: Renderer) -> list[dict]:
    return [
        r.flow(when, "10.10.0.31", "10.10.0.20", 22, answered=True)
        for when in spread(WINDOW_START + timedelta(seconds=2), 590, 200)
    ]


def service_discovery(r: Renderer) -> list[dict]:
    records = []
    for round_index in range(2):
        base = WINDOW_START + timedelta(minutes=4 * round_index)
        for host_index, host in enumerate(range(41, 49)):
            for port_index, port in enumerate((80, 443)):
                when = base + timedelta(seconds=host_index * 3 + port_index)
                records.append(r.flow(when, "10.10.0.40", f"10.10.0.{host}", port, answered=True))
    return records


def dns_client_bursts(r: Renderer) -> list[dict]:
    return [
        r.flow(when, "10.10.0.15", "10.10.0.53", 53, answered=True, proto="UDP")
        for when in spread(WINDOW_START + timedelta(seconds=1), 595, 300)
    ]


# ---------------------------------------------------------------- D-002 cases

SSH_FAIL = (
    2001219,
    "ET SCAN Potential SSH Brute Force Attempt",
    "Attempted Administrator Privilege Gain",
)
WEB_FAIL = (
    2014020,
    "ET WEB_SERVER WordPress Login Failure - Brute Force",
    "Attempted User Privilege Gain",
)
REFUSED_PAGE = (9200003, "AEGISNET failed password, HTTP", "Unsuccessful User Privilege Gain")
RDP_FAIL = (
    2001972,
    "ET SCAN RDP Brute Force Login Attempt",
    "Attempted Administrator Privilege Gain",
)
INFO_ALERT = (
    2100498,
    "ET INFO Session Traversal Utilities for NAT (STUN Binding Request)",
    "Misc activity",
)


def ssh_brute(r: Renderer) -> list[dict]:
    sid, sig, cat = SSH_FAIL
    return [
        r.alert(when, "10.10.0.66", "10.10.0.20", 22, sid, sig, cat)
        for when in spread(WINDOW_START + timedelta(seconds=20), 90, 200)
    ]


def http_login_burst(r: Renderer) -> list[dict]:
    sid, sig, cat = WEB_FAIL
    return [
        r.alert(when, "10.10.0.67", "10.10.0.30", 443, sid, sig, cat, app_proto="http")
        for when in spread(WINDOW_START + timedelta(minutes=3), 100, 60)
    ]


def password_refused_by_a_camera(r: Renderer) -> list[dict]:
    return [
        r.alert(
            when,
            "10.10.0.69",
            "10.10.0.32",
            80,
            *REFUSED_PAGE,
            app_proto="http",
            on_the_answer=True,
        )
        for when in spread(WINDOW_START + timedelta(minutes=2), 45, 30)
    ]


def spray_two_services_with_noise(r: Renderer) -> list[dict]:
    records = []
    for when in spread(WINDOW_START + timedelta(seconds=5), 60, 12):
        records.append(r.alert(when, "10.10.0.68", "10.10.0.20", 22, *SSH_FAIL))
    for when in spread(WINDOW_START + timedelta(seconds=8), 60, 12):
        records.append(r.alert(when, "10.10.0.68", "10.10.0.31", 3389, *RDP_FAIL, app_proto="rdp"))
    hosts = ["10.10.0.11", "10.10.0.12", "10.10.0.13"]
    for index, when in enumerate(spread(WINDOW_START, 590, 40)):
        records.append(
            r.alert(when, hosts[index % 3], "192.0.2.10", 443, *INFO_ALERT, app_proto="tls")
        )
    for index, when in enumerate(spread(WINDOW_START + timedelta(seconds=1), 590, 30)):
        records.append(r.flow(when, hosts[index % 3], "192.0.2.10", 443, answered=True))
    return records


def fat_finger_then_success(r: Renderer) -> list[dict]:
    records = [
        r.alert(when, "10.10.0.21", "10.10.0.20", 22, *SSH_FAIL)
        for when in spread(WINDOW_START + timedelta(seconds=10), 20, 3)
    ]
    records += [
        r.flow(when, "10.10.0.21", "10.10.0.20", 22, answered=True)
        for when in spread(WINDOW_START + timedelta(seconds=40), 500, 20)
    ]
    return records


def monitoring_probe_steady(r: Renderer) -> list[dict]:
    return [
        r.alert(
            WINDOW_START + timedelta(seconds=5 + 60 * i), "10.10.0.5", "10.10.0.20", 22, *SSH_FAIL
        )
        for i in range(10)
    ]


def unrelated_alert_volume(r: Renderer) -> list[dict]:
    return [
        r.alert(when, "10.10.0.14", "192.0.2.10", 443, *INFO_ALERT, app_proto="tls")
        for when in spread(WINDOW_START + timedelta(seconds=2), 590, 100)
    ]


def eight_failures_under_threshold(r: Renderer) -> list[dict]:
    return [
        r.alert(when, "10.10.0.22", "10.10.0.20", 22, *SSH_FAIL)
        for when in spread(WINDOW_START + timedelta(seconds=30), 30, 8)
    ]


# ---------------------------------------------------------------- D-003 cases


def tunnel_random_subdomains(r: Renderer) -> list[dict]:
    records = []
    for when in spread(WINDOW_START + timedelta(seconds=3), 560, 300):
        records += r.dns(
            when,
            "10.10.0.71",
            f"{r.label(40, '0123456789abcdef')}.t.exfil-example.com",
            rrtype="TXT",
        )
    return records


def nxdomain_storm(r: Renderer) -> list[dict]:
    records = []
    for index, when in enumerate(spread(WINDOW_START + timedelta(seconds=4), 570, 120)):
        tld = r.rng.choice(("com", "net", "org", "info"))
        name = f"{r.label(12, 'abcdefghijklmnopqrstuvwxyz')}.{tld}"
        records += r.dns(when, "10.10.0.72", name, rcode="NXDOMAIN" if index % 12 else "NOERROR")
    return records


def long_labels_c2(r: Renderer) -> list[dict]:
    records = []
    for when in spread(WINDOW_START + timedelta(seconds=6), 500, 40):
        records += r.dns(
            when, "10.10.0.73", f"{r.label(48, 'abcdefghijklmnopqrstuvwxyz234567')}.c2.example.net"
        )
    return records


CDN_HOSTS = [
    "d3k1n2j4f5g6h7.cloudfront.net",
    "a1b2c3d4e5f6.execute-api.eu-west-1.amazonaws.com",
    "e13342.dscb.akamaiedge.net",
    "xyzstorage123.blob.core.windows.net",
    "lh3.googleusercontent.com",
    "assets-cdn-8f3k2.fastly.net",
    "v10.events.data.microsoft.com",
    "gspe1-ssl.ls.apple.com",
]


def cdn_cloud_hostnames(r: Renderer) -> list[dict]:
    records = []
    for index, when in enumerate(spread(WINDOW_START + timedelta(seconds=2), 590, 120)):
        records += r.dns(when, "10.10.0.15", CDN_HOSTS[index % len(CDN_HOSTS)])
    return records


def resolver_high_volume(r: Renderer) -> list[dict]:
    records = []
    for index, when in enumerate(spread(WINDOW_START + timedelta(seconds=1), 595, 400)):
        name = f"svc{index % 150:03d}.example.org"
        records += r.dns(
            when,
            "10.10.0.53",
            name,
            rcode="NXDOMAIN" if index % 20 == 0 else "NOERROR",
            resolver="192.0.2.53",
        )
    return records


def dnssec_txt_heavy(r: Renderer) -> list[dict]:
    records = []
    domains = [f"mail{i:02d}.example.com" for i in range(30)]
    shapes = [
        ("_dmarc.{d}", "TXT"),
        ("default._domainkey.{d}", "TXT"),
        ("{d}", "DNSKEY"),
        ("{d}", "DS"),
        ("{d}", "TXT"),
    ]
    for index, when in enumerate(spread(WINDOW_START + timedelta(seconds=2), 590, 100)):
        pattern, rrtype = shapes[index % len(shapes)]
        records += r.dns(when, "10.10.0.16", pattern.format(d=domains[index % 30]), rrtype=rrtype)
    return records


# ---------------------------------------------------------------- D-004 cases

HOUR = 3600


def beacon(
    r: Renderer,
    src: str,
    dst: str,
    dport: int,
    *,
    interval: float,
    jitter: float,
    count: int,
    app_proto: str | None = None,
    proto: str = "TCP",
) -> list[dict]:
    records = []
    when = WINDOW_START + timedelta(seconds=5)
    for _ in range(count):
        records.append(
            r.flow(when, src, dst, dport, answered=True, proto=proto, app_proto=app_proto)
        )
        when += timedelta(seconds=interval * (1 + r.rng.uniform(-jitter, jitter)))
    return records


def beacon_60s(r: Renderer) -> list[dict]:
    return beacon(r, "10.10.0.41", "198.51.100.7", 443, interval=60, jitter=0.02, count=58)


def beacon_5min_tls(r: Renderer) -> list[dict]:
    return beacon(
        r, "10.10.0.42", "203.0.113.9", 443, interval=300, jitter=0.03, count=11, app_proto="tls"
    )


def beacon_among_noise(r: Renderer) -> list[dict]:
    records = beacon(r, "10.10.0.43", "198.51.100.20", 8443, interval=45, jitter=0.05, count=75)
    when = WINDOW_START + timedelta(seconds=2)
    for index in range(100):
        when += timedelta(seconds=r.rng.uniform(5, 60))
        if when >= WINDOW_START + timedelta(seconds=HOUR - 1):
            break
        host = f"198.51.100.{100 + index % 40}"
        records.append(r.flow(when, "10.10.0.43", host, 443, answered=True, app_proto="tls"))
    return records


def spaced(
    r: Renderer, src: str, dst: str, dport: int, gaps: list[float], *, answered: bool = False
) -> list[dict]:
    """Connections separated by exactly these gaps. The three real shapes below are what
    command-and-control traffic looked like in recorded malware, as Zeek wrote it down
    (ADR-039): most check-ins go to a server that no longer answers."""
    when, records = WINDOW_START + timedelta(seconds=4), []
    for gap in [0.0, *gaps]:
        when += timedelta(seconds=gap)
        records.append(r.flow(when, src, dst, dport, answered=answered))
    return records


def beacon_unanswered_pairs(r: Renderer) -> list[dict]:
    gaps = []
    for _ in range(40):
        first = r.rng.uniform(3.7, 3.9)
        gaps += [first, 11.0 - first]
    return spaced(r, "10.10.0.47", "198.51.100.47", 6667, gaps)


def beacon_missed_check_ins(r: Renderer) -> list[dict]:
    gaps = [60 * r.rng.uniform(0.98, 1.02) * (2 if index % 13 == 7 else 1) for index in range(50)]
    return spaced(r, "10.10.0.48", "198.51.100.48", 443, gaps, answered=True)


def beacon_through_timeouts(r: Renderer) -> list[dict]:
    waits = (2.5, 4.1, 7.2, 8.3, 16.6)
    return spaced(r, "10.10.0.49", "203.0.113.49", 8081, [r.rng.choice(waits) for _ in range(270)])


def dashboard_watched_in_bursts(r: Renderer) -> list[dict]:
    gaps: list[float] = []
    for pause in (260, 410, 190, 520):
        gaps += [r.rng.uniform(3, 15) for _ in range(24)] + [pause]
    return spaced(r, "10.10.0.50", "203.0.113.150", 443, gaps, answered=True)


def traffic_that_ramps_up(r: Renderer) -> list[dict]:
    gaps = [22 * r.rng.uniform(0.3, 1.7) * (0.991**index) for index in range(260)]
    return spaced(r, "10.10.0.51", "198.51.100.151", 443, gaps, answered=True)


def ntp_sync(r: Renderer) -> list[dict]:
    return beacon(
        r,
        "10.10.0.44",
        "203.0.113.123",
        123,
        interval=60,
        jitter=0.01,
        count=58,
        app_proto="ntp",
        proto="UDP",
    )


def update_check_jittered(r: Renderer) -> list[dict]:
    records = []
    when = WINDOW_START + timedelta(seconds=10)
    for index in range(11):
        records.append(
            r.flow(when, "10.10.0.45", "203.0.113.50", 443, answered=True, app_proto="tls")
        )
        when += timedelta(seconds=180 if index % 2 == 0 else 420)
    return records


def monitoring_heartbeat_internal(r: Renderer) -> list[dict]:
    return beacon(r, "10.10.0.46", "10.10.0.60", 9100, interval=30, jitter=0.01, count=115)


def browsing_irregular(r: Renderer) -> list[dict]:
    records = []
    when = WINDOW_START + timedelta(seconds=3)
    gaps = [5, 130, 12, 200, 7, 90, 45, 300, 9, 60, 15, 240, 20, 110, 6, 180, 30, 75, 8, 150]
    for index in range(40):
        records.append(
            r.flow(when, "10.10.0.47", "198.51.100.77", 443, answered=True, app_proto="tls")
        )
        when += timedelta(seconds=gaps[index % len(gaps)])
    return records


# ---------------------------------------------------------------- D-005 cases

MIB = 1024 * 1024
ASSET = "10.10.0.31"


def baseline(mean_mib: float, stddev_mib: float, p95_mib: float, samples: int = 168) -> dict:
    return {
        "address": ASSET,
        "metric": "outbound_bytes_per_hour",
        "window_days": 7,
        "mean": int(mean_mib * MIB),
        "stddev": int(stddev_mib * MIB),
        "p95": int(p95_mib * MIB),
        "sample_count": samples,
    }


def outbound(
    r: Renderer, dst: str, total_mib: float, flows: int, *, inbound: bool = False
) -> list[dict]:
    per_flow = int(total_mib * MIB / flows)
    records = []
    for when in spread(WINDOW_START + timedelta(seconds=15), HOUR - 60, flows):
        if inbound:
            records.append(
                r.flow(
                    when,
                    ASSET,
                    dst,
                    443,
                    answered=True,
                    app_proto="tls",
                    bytes_out=20_000,
                    bytes_in=per_flow,
                )
            )
        else:
            records.append(
                r.flow(when, ASSET, dst, 443, answered=True, app_proto="tls", bytes_out=per_flow)
            )
    return records


def exfil_10x(r: Renderer) -> list[dict]:
    return outbound(r, "198.51.100.9", 400, 40)


def spike_on_quiet_asset(r: Renderer) -> list[dict]:
    return outbound(r, "203.0.113.44", 120, 12)


def slow_drip(r: Renderer) -> list[dict]:
    return outbound(r, "198.51.100.30", 250, 100)


def nightly_backup(r: Renderer) -> list[dict]:
    return outbound(r, "198.51.100.40", 650, 30)


def no_baseline(r: Renderer) -> list[dict]:
    return outbound(r, "198.51.100.9", 300, 30)


def few_samples(r: Renderer) -> list[dict]:
    return outbound(r, "198.51.100.9", 300, 30)


def inbound_download(r: Renderer) -> list[dict]:
    return outbound(r, "198.51.100.50", 500, 25, inbound=True)


# ---------------------------------------------------------------- D-006 cases

SURE_AND_BAD = ("Major", "High")
TROJAN = "A Network Trojan was detected"
CHECK_IN = (1000601, "LAB MALWARE check-in", "Malware Command and Control Activity Detected")
COMMANDERS_NAME = (1000602, "LAB MALWARE name", "Domain Observed Used for C2 Detected")
PAYLOAD = (1000603, "LAB MALWARE payload in the answer", TROJAN)
WORM = (1000604, "LAB MALWARE user agent of a worm", TROJAN)
ODD_AGENT = (1000605, "LAB HUNTING user agent of a small program", TROJAN)
DOUBTFUL = (1000606, "LAB MALWARE possible check-in", TROJAN)
REMOTE_SUPPORT = (1000607, "LAB INFO name of a remote support tool", "Misc activity")
INSTALLER = (1000608, "LAB PUP installer with extras", "Possibly Unwanted Program Detected")


def checks_in_among_noise(r: Renderer) -> list[dict]:
    hosts = ["10.10.0.11", "10.10.0.12", "10.10.0.13"]
    records = [
        r.alert(
            when, "10.10.0.81", "198.51.100.23", 80, *CHECK_IN, app_proto="http", rated=SURE_AND_BAD
        )
        for when in spread(WINDOW_START + timedelta(minutes=2), 1200, 7)
    ]
    records += [
        r.alert(when, hosts[index % 3], "192.0.2.10", 443, *INFO_ALERT, app_proto="tls")
        for index, when in enumerate(spread(WINDOW_START, 3500, 40))
    ]
    return records + [
        r.flow(when, hosts[index % 3], "192.0.2.10", 443, answered=True)
        for index, when in enumerate(spread(WINDOW_START + timedelta(seconds=1), 3500, 30))
    ]


def one_question_for_the_commander(r: Renderer) -> list[dict]:
    when = WINDOW_START + timedelta(minutes=17)
    name = {"asked_for": "cnc.example", "rated": SURE_AND_BAD}
    asked = r.alert(when, "10.10.0.82", "10.10.0.53", 53, *COMMANDERS_NAME, **name)
    when += timedelta(milliseconds=1)
    return [asked, r.alert(when, "10.10.0.53", "192.0.2.53", 53, *COMMANDERS_NAME, **name)]


def payload_in_the_answer(r: Renderer) -> list[dict]:
    how = {"app_proto": "http", "on_the_answer": True, "rated": ("Critical", "Medium")}
    return [
        r.alert(when, "10.10.0.83", "203.0.113.77", 8080, *PAYLOAD, **how)
        for when in spread(WINDOW_START + timedelta(minutes=4), 60, 2)
    ]


def knocking_from_outside(r: Renderer) -> list[dict]:
    ends = "203.0.113.200", "10.10.0.30", 80
    how = {"app_proto": "http", "rated": SURE_AND_BAD}
    times = list(spread(WINDOW_START + timedelta(minutes=1), 3000, 50))
    knocks = [r.alert(when, *ends, *WORM, **how) for when in times]
    page = "https://www.lab.example.test/called-like-the-payload"
    answer = r.alert(times[-1], *ends, *PAYLOAD, on_the_answer=True, sent_on_to=page, **how)
    # Nobody inside has asked for this, and nobody inside has said that.
    worm, server, _ = ends
    name = {"asked_for": "cnc.example", "rated": SURE_AND_BAD}
    unasked = r.alert(
        times[-1], server, worm, 53, *COMMANDERS_NAME, on_the_answer=True, unasked=True, **name
    )
    forged = "10.10.0.86", "10.10.0.53", 53
    wrapped = r.alert(times[-1], *forged, *COMMANDERS_NAME, wrapped=(worm, server), **name)
    return [*knocks, answer, unasked, wrapped]


def harmless_by_their_publishers_own_words(r: Renderer) -> list[dict]:
    records = []
    for when in spread(WINDOW_START + timedelta(seconds=9), 3500, 60):
        for signature, rated in (
            (ODD_AGENT, ("Informational", "High")),
            (ODD_AGENT, ("Minor", "High")),
            (DOUBTFUL, ("Major", "Low")),
        ):
            how = {"app_proto": "http", "rated": rated}
            records.append(r.alert(when, "10.10.0.84", "198.51.100.80", 80, *signature, **how))
    return records


def signatures_about_other_things(r: Renderer) -> list[dict]:
    records = []
    for when in spread(WINDOW_START + timedelta(seconds=3), 3500, 100):
        asked = {"asked_for": "support.example", "rated": SURE_AND_BAD}
        records.append(r.alert(when, "10.10.0.85", "10.10.0.1", 53, *REMOTE_SUPPORT, **asked))
        how = {"app_proto": "http", "rated": SURE_AND_BAD}
        records.append(r.alert(when, "10.10.0.85", "198.51.100.81", 80, *INSTALLER, **how))
    return records


CASES: list[Case] = [
    Case(
        "D-001",
        "positive",
        "vertical-40-ports",
        "One source, one host, 40 distinct ports in two minutes, no replies (SYN scan shape).",
        vertical_scan,
        ("src_ip", "10.10.0.99"),
        3,
    ),
    Case(
        "D-001",
        "positive",
        "horizontal-30-hosts-445",
        "One source, port 445 on 30 hosts in 90 seconds, no replies.",
        horizontal_scan,
        ("src_ip", "10.10.0.99"),
        3,
    ),
    Case(
        "D-001",
        "positive",
        "mixed-with-noise",
        (
            "25 hosts x 2 ports over eight minutes from one source, buried in 60 answered web and "
            "DNS flows from three other workstations; only the scanner may alert."
        ),
        mixed_scan_with_noise,
        ("src_ip", "10.10.0.77"),
        3,
    ),
    Case(
        "D-001",
        "positive",
        "worm-leaving-the-network",
        (
            "Port 23 on 90 outside addresses in five minutes: three answer, a fifth refuse and "
            "the rest stay silent."
        ),
        worm_leaving_the_network,
        ("src_ip", "10.10.0.78"),
        3,
    ),
    Case(
        "D-001",
        "negative",
        "browsing-dozens-of-servers",
        (
            "One person reading the news: 240 connections to 60 outside servers in ten minutes, "
            "two of which never answer. The hard negative: counting every server reached makes "
            "each person who browses a scanner."
        ),
        browsing_dozens_of_servers,
    ),
    Case(
        "D-001",
        "negative",
        "file-sharing-peers",
        (
            "A file-sharing client and 180 peers, each on a port of its own. A third never "
            "answer, but no port is tried on many hosts and no host on many ports."
        ),
        file_sharing_peers,
    ),
    Case(
        "D-001",
        "negative",
        "lb-health-checks",
        (
            "A load balancer probing 4 backends on 3 ports every two minutes: 60 answered flows, "
            "12 distinct targets, well under both thresholds."
        ),
        lb_health_checks,
    ),
    Case(
        "D-001",
        "negative",
        "backup-client-one-port",
        (
            "A backup client opening 200 connections to one host on port 22. The hard negative: "
            "counting connections instead of distinct (host, port) targets would flag it."
        ),
        backup_client,
    ),
    Case(
        "D-001",
        "negative",
        "service-discovery-within-threshold",
        (
            "Service discovery over 8 hosts x 2 ports, twice: 32 answered flows, 16 targets, 8 "
            "hosts and 2 ports, below both thresholds."
        ),
        service_discovery,
    ),
    Case(
        "D-002",
        "positive",
        "ssh-brute-200-in-90s",
        "200 SSH brute-force alerts from one source against one host in 90 seconds.",
        ssh_brute,
        ("src_ip", "10.10.0.66"),
        3,
    ),
    Case(
        "D-002",
        "positive",
        "http-login-failures-60",
        "60 web login-failure alerts from one source against one host in 100 seconds.",
        http_login_burst,
        ("src_ip", "10.10.0.67"),
        3,
    ),
    Case(
        "D-002",
        "positive",
        "password-refused-by-a-camera",
        (
            "30 guesses at the password of a camera's web page in 45 seconds. The signature "
            "matches the camera's refusals, so each alert names the camera as its source; the "
            "one who guesses is at the other end."
        ),
        password_refused_by_a_camera,
        ("src_ip", "10.10.0.69"),
        3,
    ),
    Case(
        "D-002",
        "positive",
        "spray-two-services-with-noise",
        (
            "12 SSH and 12 RDP failure alerts from one source in a minute, among 40 informational "
            "alerts and 30 answered flows from other hosts; only the sprayer may alert."
        ),
        spray_two_services_with_noise,
        ("src_ip", "10.10.0.68"),
        3,
    ),
    Case(
        "D-002",
        "negative",
        "fat-finger-three-then-success",
        "Three failures in twenty seconds, then a normal SSH session: far under the threshold.",
        fat_finger_then_success,
    ),
    Case(
        "D-002",
        "negative",
        "monitoring-probe-steady",
        (
            "A monitoring probe with an invalid credential once a minute: ten failures in the "
            "window, the threshold count, but never more than three in any two-minute span. The "
            "hard negative: counting the window alone would flag it."
        ),
        monitoring_probe_steady,
    ),
    Case(
        "D-002",
        "negative",
        "unrelated-alerts-volume",
        "100 informational alerts from one source with no authentication signature or category.",
        unrelated_alert_volume,
    ),
    Case(
        "D-002",
        "negative",
        "eight-failures-under-threshold",
        "Eight failures in thirty seconds: a burst, but under the count.",
        eight_failures_under_threshold,
    ),
    Case(
        "D-003",
        "positive",
        "tunnel-random-subdomains-txt",
        (
            "300 distinct TXT queries for 40-hex-character labels under one domain from one "
            "client, all answered."
        ),
        tunnel_random_subdomains,
        ("src_ip", "10.10.0.71"),
        3,
    ),
    Case(
        "D-003",
        "positive",
        "nxdomain-storm-dga",
        "120 queries for random twelve-letter domains from one client, 110 of them NXDOMAIN.",
        nxdomain_storm,
        ("src_ip", "10.10.0.72"),
        3,
    ),
    Case(
        "D-003",
        "positive",
        "long-labels-c2",
        "40 distinct queries carrying a 48-character label under one domain, answered.",
        long_labels_c2,
        ("src_ip", "10.10.0.73"),
        3,
    ),
    Case(
        "D-003",
        "negative",
        "cdn-cloud-hostnames",
        (
            "120 queries cycling through eight random-looking CDN and cloud hostnames: "
            "allow-listed suffixes, eight distinct names."
        ),
        cdn_cloud_hostnames,
    ),
    Case(
        "D-003",
        "negative",
        "resolver-high-volume",
        (
            "A resolver forwarding 400 queries for 150 hosts of one organisation with 5% "
            "NXDOMAIN. The hard negative: 150 distinct subdomains under one domain would trip a "
            "unique-subdomain count; the tunnel signal also needs half of them to be long "
            "high-entropy labels."
        ),
        resolver_high_volume,
    ),
    Case(
        "D-003",
        "negative",
        "dnssec-txt-heavy",
        (
            "100 DMARC, DKIM, DNSKEY and DS lookups across 30 mail domains: TXT-heavy, "
            "low entropy, no failures."
        ),
        dnssec_txt_heavy,
    ),
    Case(
        "D-004",
        "positive",
        "beacon-60s-low-jitter",
        "58 outbound connections to one external endpoint every 60 seconds with 2 % jitter.",
        beacon_60s,
        ("src_ip", "10.10.0.41"),
        3,
        window_seconds=HOUR,
    ),
    Case(
        "D-004",
        "positive",
        "beacon-5min-tls",
        "11 TLS connections to one external endpoint every five minutes with 3 % jitter.",
        beacon_5min_tls,
        ("src_ip", "10.10.0.42"),
        3,
        window_seconds=HOUR,
    ),
    Case(
        "D-004",
        "positive",
        "beacon-among-noise",
        (
            "A 45-second beacon to one endpoint buried in a hundred irregular web flows from the "
            "same host to forty other hosts; the per-destination tally isolates it."
        ),
        beacon_among_noise,
        ("src_ip", "10.10.0.43"),
        3,
        window_seconds=HOUR,
    ),
    Case(
        "D-004",
        "positive",
        "beacon-unanswered-pairs",
        (
            "A check-in every 11 seconds to a server that never answers. Each attempt is retried "
            "once, so the sensor files two connections per beat and no single gap is regular."
        ),
        beacon_unanswered_pairs,
        ("src_ip", "10.10.0.47"),
        3,
        window_seconds=HOUR,
    ),
    Case(
        "D-004",
        "positive",
        "beacon-missed-check-ins",
        (
            "A one-minute beacon that misses four check-ins. The misses double four gaps, which "
            "moves the deviation past the jitter bound and leaves the median where it was."
        ),
        beacon_missed_check_ins,
        ("src_ip", "10.10.0.48"),
        3,
        window_seconds=HOUR,
    ),
    Case(
        "D-004",
        "positive",
        "beacon-through-timeouts",
        (
            "Thirty minutes of connection attempts separated by a mixture of five timeouts. No "
            "gap repeats, but the stream never pauses and never speeds up."
        ),
        beacon_through_timeouts,
        ("src_ip", "10.10.0.49"),
        3,
        window_seconds=HOUR,
    ),
    Case(
        "D-004",
        "negative",
        "dashboard-watched-in-bursts",
        (
            "Someone refreshing a dashboard: five bursts of about 25 requests with minutes of "
            "silence between them. Enough connections, but no beat and no steady stream."
        ),
        dashboard_watched_in_bursts,
        window_seconds=HOUR,
    ),
    Case(
        "D-004",
        "negative",
        "traffic-that-ramps-up",
        (
            "260 connections to one address that arrive faster and faster over the hour: never "
            "silent, but not steady either."
        ),
        traffic_that_ramps_up,
        window_seconds=HOUR,
    ),
    Case(
        "D-004",
        "negative",
        "ntp-sync-every-minute",
        (
            "NTP to an external time server every minute: periodic and legitimate, excluded by "
            "port and protocol."
        ),
        ntp_sync,
        window_seconds=HOUR,
    ),
    Case(
        "D-004",
        "negative",
        "update-check-jittered",
        (
            "An update check whose intervals alternate between three and seven minutes: periodic "
            "on average, far outside the jitter bound."
        ),
        update_check_jittered,
        window_seconds=HOUR,
    ),
    Case(
        "D-004",
        "negative",
        "monitoring-heartbeat-internal",
        (
            "A 30-second heartbeat to an internal monitoring collector. The hard negative: "
            "perfectly regular, but internal, and beaconing is outbound."
        ),
        monitoring_heartbeat_internal,
        window_seconds=HOUR,
    ),
    Case(
        "D-004",
        "negative",
        "browsing-irregular",
        "Forty connections to one CDN address at irregular intervals.",
        browsing_irregular,
        window_seconds=HOUR,
    ),
    Case(
        "D-005",
        "positive",
        "exfil-10x-baseline",
        (
            "400 MiB outbound in an hour from an asset whose baseline is 20 MiB mean, 5 MiB "
            "stddev, 30 MiB p95."
        ),
        exfil_10x,
        ("src_ip", ASSET),
        3,
        window_seconds=HOUR,
        baselines=(baseline(20, 5, 30),),
    ),
    Case(
        "D-005",
        "positive",
        "spike-on-quiet-asset",
        "120 MiB outbound from an asset that usually sends about 1 MiB an hour.",
        spike_on_quiet_asset,
        ("src_ip", ASSET),
        3,
        window_seconds=HOUR,
        baselines=(baseline(1, 0.5, 2),),
    ),
    Case(
        "D-005",
        "positive",
        "slow-drip-above-p95",
        (
            "250 MiB over a hundred small flows from an asset with a 50 MiB mean and 80 MiB p95: "
            "above twice the p95."
        ),
        slow_drip,
        ("src_ip", ASSET),
        3,
        window_seconds=HOUR,
        baselines=(baseline(50, 10, 80),),
    ),
    Case(
        "D-005",
        "negative",
        "nightly-backup-within-baseline",
        (
            "650 MiB in an hour from an asset whose nightly backups put its mean at 500 MiB and "
            "p95 at 700 MiB. The hard negative: large in absolute terms, normal for this asset."
        ),
        nightly_backup,
        window_seconds=HOUR,
        baselines=(baseline(500, 100, 700),),
    ),
    Case(
        "D-005",
        "negative",
        "no-baseline-abstain",
        "300 MiB from an address with no baseline row: the rule abstains rather than guessing.",
        no_baseline,
        window_seconds=HOUR,
    ),
    Case(
        "D-005",
        "negative",
        "few-samples-abstain",
        (
            "300 MiB from an asset whose baseline rests on five sampled hours: below the minimum, "
            "so the rule abstains."
        ),
        few_samples,
        window_seconds=HOUR,
        baselines=(baseline(1, 0.5, 2, samples=5),),
    ),
    Case(
        "D-005",
        "negative",
        "inbound-download-not-outbound",
        (
            "500 MiB downloaded with 500 KiB sent from an asset with an 8 MiB p95: inbound bytes "
            "are not the metric."
        ),
        inbound_download,
        window_seconds=HOUR,
        baselines=(baseline(5, 1, 8),),
    ),
    Case(
        "D-001",
        "negative",
        "dns-client-bursts",
        "A client sending 300 DNS queries to the resolver in ten minutes: one target, answered.",
        dns_client_bursts,
    ),
    Case(
        "D-006",
        "positive",
        "checks-in-among-noise",
        (
            "Seven check-ins that a signature knows, in twenty minutes, among 40 informational "
            "alerts and 30 ordinary connections of three other machines."
        ),
        checks_in_among_noise,
        ("src_ip", "10.10.0.81"),
        5,
        window_seconds=HOUR,
    ),
    Case(
        "D-006",
        "positive",
        "one-question-for-the-commander",
        (
            "One DNS question for a name that commands malware. A single match is enough. The "
            "home's own name server passes the question on and is recognised as well; the machine "
            "that asked is the one to name."
        ),
        one_question_for_the_commander,
        ("src_ip", "10.10.0.82"),
        4,
        window_seconds=HOUR,
    ),
    Case(
        "D-006",
        "positive",
        "payload-in-the-answer",
        (
            "A signature that matches what an outside server sent back. The record names the "
            "server as its source; the machine that fetched it is at the other end."
        ),
        payload_in_the_answer,
        ("src_ip", "10.10.0.83"),
        4,
        window_seconds=HOUR,
    ),
    Case(
        "D-006",
        "negative",
        "knocking-from-outside",
        (
            "A worm outside tries a web server fifty times and is recognised each time, and in "
            "the end the server's redirect repeats the page that it asked for. An answer that "
            "nobody had asked for follows, and a packet of the worm's with a question in it that "
            "a neighbour never put. The hard negative: counting every match would accuse the "
            "server and its neighbour, and nothing has happened to either."
        ),
        knocking_from_outside,
        window_seconds=HOUR,
    ),
    Case(
        "D-006",
        "negative",
        "harmless-by-their-publishers-own-words",
        (
            "180 matches in a class that speaks of trojans, by signatures whose publisher calls "
            "them informational, minor or of low confidence."
        ),
        harmless_by_their_publishers_own_words,
        window_seconds=HOUR,
    ),
    Case(
        "D-006",
        "negative",
        "signatures-about-other-things",
        (
            "200 matches about remote support and an installer with extras: signatures, and none "
            "of them in a class that means malware."
        ),
        signatures_about_other_things,
        window_seconds=HOUR,
    ),
]


def labels_for(case: Case) -> str:
    lines = [
        f"case_id: {case.case_id}",
        f"rule_id: {case.rule_id}",
        f"expected: {'detection' if case.kind == 'positive' else 'no_detection'}",
    ]
    if case.expected_entity is not None:
        kind, value = case.expected_entity
        lines.append(f'expected_entity: {{ type: {kind}, value: "{value}" }}')
    if case.expected_min_severity is not None:
        lines.append(f"expected_min_severity: {case.expected_min_severity}")
    end = WINDOW_START + timedelta(seconds=case.window_seconds)
    lines.append(
        f'window: {{ start: "{WINDOW_START.strftime("%Y-%m-%dT%H:%M:%SZ")}", '
        f'end: "{end.strftime("%Y-%m-%dT%H:%M:%SZ")}" }}'
    )
    if case.baselines:
        lines.append("baselines:")
        for b in case.baselines:
            lines.append(
                f'  - {{ address: "{b["address"]}", metric: {b["metric"]}, '
                f"window_days: {b['window_days']}, mean: {b['mean']}, stddev: {b['stddev']}, "
                f"p95: {b['p95']}, sample_count: {b['sample_count']} }}"
            )
    lines.append(f'notes: "{case.notes}"')
    return "\n".join(lines) + "\n"


def render(case: Case) -> tuple[bytes, str]:
    # One generator per case, seeded by the case id: adding a case never changes another.
    seed = SEED + sum(ord(c) for c in case.case_id)
    records = sorted(case.build(Renderer(seed)), key=lambda r: (r["timestamp"], r["flow_id"]))
    body = "".join(json.dumps(r, separators=(",", ":"), sort_keys=True) + "\n" for r in records)
    return body.encode("utf-8"), labels_for(case)


# A directory name this generator is allowed to create: letters, digits and hyphens. Case
# names come from the definitions above rather than from a caller, but they are still turned
# into filesystem paths, and the rule this repository follows for that is the one in
# `adapters/files/registry.py` — validate the segment, then prove the result stayed inside the
# root — rather than trusting where a name came from.
SEGMENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,63}$")


def contained(root: Path, *parts: str) -> Path:
    """``root`` joined with ``parts``, refusing anything that is not a plain name and proving
    the result is still under ``root``."""
    for part in parts:
        if not SEGMENT.match(part):
            raise ValueError(f"unsafe path segment: {part!r}")
    candidate = root.joinpath(*parts)
    if not candidate.resolve().is_relative_to(root.resolve()):
        raise ValueError(f"path escapes the fixtures root: {candidate}")
    return candidate


def write_all(out: Path) -> list[Path]:
    written = []
    out.mkdir(parents=True, exist_ok=True)
    for case in CASES:
        directory = contained(
            out, f"{case.rule_id}-{RULE_DIRS[case.rule_id]}", case.kind, case.name
        )
        directory.mkdir(parents=True, exist_ok=True)
        events, labels = render(case)
        (directory / "events.ndjson").write_bytes(events)
        (directory / "labels.yml").write_text(labels, encoding="utf-8")
        written.append(directory)
    return written


RULE_DIRS = {
    "D-001": "port-scan",
    "D-002": "auth-burst",
    "D-003": "dns-anomaly",
    "D-004": "beaconing",
    "D-005": "volume-anomaly",
    "D-006": "known-malware",
}


FIXTURES_DIR = Path("backend/tests/fixtures/labelled")
# What identifies a checkout, for a script that must not be told where to write.
LAYOUT = (Path("samples/registry.yml"), Path("tools/gen_labelled_fixtures.py"))


def repository_root(start: Path) -> Path:
    """The nearest directory at or above ``start`` that holds the whole layout."""
    for candidate in (start, *start.parents):
        if all((candidate / relative).exists() for relative in LAYOUT):
            return candidate
    raise FileNotFoundError(
        "not inside a repository checkout: "
        + ", ".join(str(relative) for relative in LAYOUT)
        + " were not all found at or above the working directory"
    )


def main(argv: list[str] | None = None) -> int:
    """No path is accepted: the cases are written under the repository root this script finds
    above its working directory. Tests call ``write_all`` with a destination instead, which is
    a parameter rather than something a caller can steer from a command line."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.parse_args(argv)
    try:
        out = repository_root(Path.cwd()) / FIXTURES_DIR
    except FileNotFoundError as error:
        print(f"error: {error}", file=sys.stderr)  # noqa: T201 - CLI
        return 1
    for directory in write_all(out):
        events = directory / "events.ndjson"
        count = sum(1 for _ in events.open("rb"))
        print(f"{directory.relative_to(out)}: {count} events")  # noqa: T201 - CLI
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
