#!/usr/bin/env python3
"""Send what a Suricata sensor writes to AegisNet, for as long as the sensor writes it.

Run it on the machine that has the sensor's ``eve.json`` (docs/live-sensor.md):

    export AEGISNET_INGEST_TOKEN=...      # printed by `make create-service-token NAME=sensor-1`
    python3 tools/send_events.py /var/log/suricata/eve.json --label sensor-1

It sends the file from its beginning and then, once a minute, what was added since. When the
sensor starts a new file it finishes the old one first. While AegisNet is away, or asks for a
pause, the lines wait. It keeps no notes: after a restart it sends the current file again, and
AegisNet skips every line it already has.

The token is read from the environment, because a command line is visible to every user of the
machine. It is sent to the address given with ``--url`` and nowhere else: proxies are not used
and redirects are not followed.

Standard library only, so it runs on a sensor that has nothing but Python 3.9 or newer.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path

UPLOAD_BYTES = 10 * 1024 * 1024
"""Well inside what one upload may hold (50 MiB and 200,000 lines)."""
ABOUT_THE_SENSOR = (b'"event_type":"stats"', b'"event_type":"engine"')
"""Records of the sensor's own health. AegisNet would keep each one as a rejected line."""
LONGEST_PAUSE = 300.0
"""Between two tries when AegisNet does not say how long to wait. When it does, that is kept to."""
LOOPBACK = {"127.0.0.1", "::1", "localhost"}


class NotNowError(Exception):
    """AegisNet cannot take the lines now. ``seconds`` is how long it asked to be left alone."""

    def __init__(self, why: str, seconds: float | None = None) -> None:
        super().__init__(why)
        self.seconds = seconds


class RefusedError(Exception):
    """AegisNet understood the request and said no. The same request will not do better."""


class Log:
    """A file that somebody else is writing, read a block of whole lines at a time."""

    def __init__(self, path: Path, *, new_only: bool = False) -> None:
        self.path = path
        self._open()
        if new_only:
            self._stream.seek(0, os.SEEK_END)

    def _open(self) -> None:
        self._stream = self.path.open("rb")

    def close(self) -> None:
        self._stream.close()

    def _block(self) -> bytes:
        """The next whole lines. The start of a line that is still being written stays put."""
        start = self._stream.tell()
        block = self._stream.read(UPLOAD_BYTES)
        end = block.rfind(b"\n") + 1
        if end == 0 and len(block) == UPLOAD_BYTES:
            raise RefusedError(f"{self.path} holds a line of more than {UPLOAD_BYTES} bytes")
        self._stream.seek(start + end)
        return block[:end]

    def _replaced(self) -> bool:
        """Whether the sensor has begun another file under this name, or emptied this one. An
        empty new file does not count: until something is in it, the sensor may still be
        writing to the old one."""
        try:
            now = self.path.stat()
        except FileNotFoundError:
            return False
        here = os.fstat(self._stream.fileno())
        if (now.st_dev, now.st_ino) != (here.st_dev, here.st_ino):
            return now.st_size > 0
        return now.st_size < self._stream.tell()

    def read(self) -> bytes:
        block = self._block()
        if not block and self._replaced():
            block = self._block()  # what the sensor added between the two looks
            if not block:
                self.close()
                self._open()
                block = self._block()
        return block


class _StayHere(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


_DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}), _StayHere)


def upload(address: str, token: str, lines: bytes) -> None:
    """Hand the lines over. AegisNet answers as soon as it has them and works on them alone."""
    request = urllib.request.Request(  # noqa: S310 - ingest_address allows http and https only
        address,
        data=lines,
        headers={"Content-Type": "application/x-ndjson", "X-Ingest-Token": token},
        method="POST",
    )
    try:
        with _DIRECT.open(request, timeout=130) as answer:
            answer.read()
    except urllib.error.HTTPError as error:
        with error:
            asked = error.headers.get("Retry-After", "")
            said = _message(error.read(65536))
        if error.code in (408, 429) or error.code >= 500:
            seconds = float(asked) if asked.isdigit() else None
            raise NotNowError(f"AegisNet answered {error.code}{said}", seconds) from None
        raise RefusedError(f"AegisNet answered {error.code}{said}") from None
    except (OSError, http.client.HTTPException) as error:
        raise NotNowError(
            f"AegisNet cannot be reached ({getattr(error, 'reason', error)})"
        ) from None


def _message(body: bytes) -> str:
    try:
        return ": " + str(json.loads(body)["error"]["message"])
    except (ValueError, KeyError, TypeError):
        return ""


def follow(
    log: Log,
    send: Callable[[bytes], None],
    *,
    every: float,
    once: bool = False,
    pause: Callable[[float], None] = time.sleep,
    say: Callable[[str], None],
) -> None:
    """Send every block until it is taken, in order, and only then read the next."""
    while True:
        block = log.read()
        lines = [
            line
            for line in block.splitlines(keepends=True)
            if not any(mark in line for mark in ABOUT_THE_SENSOR)
        ]
        wait = 5.0
        while lines:
            try:
                send(b"".join(lines))
            except NotNowError as later:
                rest = wait if later.seconds is None else later.seconds
                say(f"{later}; trying again in {rest:.0f} s")
                pause(rest)
                wait = min(LONGEST_PAUSE, wait * 2)
            else:
                say(f"sent {len(lines)} records")
                break
        if len(block) > UPLOAD_BYTES // 2:
            continue  # there is probably more
        if once:
            if not block:
                return
        else:
            pause(every)


def ingest_address(url: str, label: str, *, allow_http: bool) -> str:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise RefusedError(f"{url!r} is not an http or https address")
    if parts.scheme == "http" and parts.hostname not in LOOPBACK and not allow_http:
        raise RefusedError(
            f"the token would cross the network to {parts.hostname} unencrypted: use https, "
            "or --allow-http on a network where nobody else can listen"
        )
    query = urllib.parse.urlencode({"source_label": label})
    return f"{url.rstrip('/')}/api/v1/ingest/eve?{query}"


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(__doc__ or "").split("\n\n")[0],
        epilog="The ingest token is read from AEGISNET_INGEST_TOKEN.",
    )
    parser.add_argument("log", type=Path, help="the sensor's eve.json")
    parser.add_argument("--label", required=True, help="who sends: one name per sensor")
    parser.add_argument("--url", default="http://127.0.0.1:8000", help="where AegisNet listens")
    parser.add_argument("--every", type=float, default=60.0, help="seconds between two looks")
    parser.add_argument("--new-only", action="store_true", help="skip what the file holds now")
    parser.add_argument("--once", action="store_true", help="send what is there and stop")
    parser.add_argument("--allow-http", action="store_true", help="send the token unencrypted")
    args = parser.parse_args()
    token = os.environ.get("AEGISNET_INGEST_TOKEN", "").strip()
    if not token:
        parser.error("AEGISNET_INGEST_TOKEN is not set")
    if args.every < 1:
        parser.error("--every must be at least 1 second")

    def say(text: str) -> None:
        sys.stdout.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {text}\n")
        sys.stdout.flush()

    try:
        address = ingest_address(args.url, args.label, allow_http=args.allow_http)
        log = Log(args.log, new_only=args.new_only)
        follow(
            log,
            lambda lines: upload(address, token, lines),
            every=args.every,
            once=args.once,
            say=say,
        )
    except (RefusedError, OSError) as error:
        sys.stderr.write(f"send_events: {error}\n")
        return 1
    except KeyboardInterrupt:
        say("stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
