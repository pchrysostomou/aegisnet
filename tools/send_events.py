#!/usr/bin/env python3
"""Send what a Suricata sensor writes to AegisNet, for as long as the sensor writes it.

Run it on the machine that has the sensor's ``eve.json`` (docs/live-sensor.md):

    export AEGISNET_INGEST_TOKEN=...      # printed by `make create-service-token NAME=sensor-1`
    python3 tools/send_events.py /var/log/suricata/eve.json --label sensor-1

It sends the file from its beginning and then, once a minute, what was added since. While
AegisNet is away, or asks for a pause, the lines wait. When the log was rotated in the meantime,
it finishes the old file and every one after it, compressed with gzip or not, before the new one.

With ``--notes FILE`` it writes down how far it got, and goes on from there when it is started
again. Without, it begins with the current file, and AegisNet skips every line it already has.

Every ten minutes it also tells AegisNet how the sensor itself is doing: how many packets it heard
and lost, and how many signatures it knows. That is how AegisNet notices when a sensor goes quiet.

The token is read from the environment, because a command line is visible to every user of the
machine. It is sent to the address given with ``--url`` and nowhere else: proxies are not used
and redirects are not followed.

Standard library only, so it runs on a sensor that has nothing but Python 3.9 or newer.
"""

from __future__ import annotations

import argparse
import contextlib
import gzip
import hashlib
import http.client
import io
import json
import os
import re
import sys
import time
import urllib.parse
import zlib
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import BinaryIO, NamedTuple, cast

UPLOAD_BYTES = 2 * 1024 * 1024
"""An upload may hold 50 MiB and 200,000 lines, but AegisNet waits two minutes for it. This much
takes little more than one over a line that carries a quarter of a megabit a second."""
STATS = b'"event_type":"stats"'
ABOUT_THE_SENSOR = (STATS, b'"event_type":"engine"')
"""Records of the sensor's own health. AegisNet would keep each one as a rejected line."""
REPORT_EVERY = 600.0
"""Seconds between two reports about the sensor. What it wrote longer ago says nothing about now."""
LONGEST_PAUSE = 60.0
"""Between two tries when AegisNet does not say how long to wait. When it does, that is kept to."""
LOOPBACK = {"127.0.0.1", "::1", "localhost"}
ROTATED = re.compile(r"[.-]\d[\d-]*(\.gz)?")
"""What logrotate adds to the name of a file that it puts away: a number, or a date."""
MARK_BYTES = 64 * 1024


class NotNowError(Exception):
    """AegisNet cannot take the lines now. ``seconds`` is how long it asked to be left alone."""

    def __init__(self, why: str, seconds: float | None = None) -> None:
        super().__init__(why)
        self.seconds = seconds


class RefusedError(Exception):
    """AegisNet understood the request and said no. The same request will not do better."""


class Place(NamedTuple):
    """How far a log was read. Its files change their names, so each is known by its first line."""

    first: str = ""  # the SHA-256 of that line, or nothing while the file has none
    at: int = 0  # how many bytes of the file are done
    written: int = 0  # when the file was last written to; whatever is older came before it


def _mark(start: bytes) -> str:
    line, whole, _ = start.partition(b"\n")
    return hashlib.sha256(line).hexdigest() if whole or len(start) == MARK_BYTES else ""


def _open(file: Path) -> BinaryIO:
    # Whoever starts this names the log, and it opens nothing that they could not open themselves.
    if file.suffix == ".gz":
        return cast(BinaryIO, gzip.open(file))  # NOSONAR
    return file.open("rb")  # NOSONAR


def _mark_of(file: Path) -> str:
    try:
        with _open(file) as stream:
            return _mark(stream.read(MARK_BYTES))
    except FileNotFoundError:
        raise
    except (OSError, EOFError, zlib.error):
        return ""


class Log:
    """A file that somebody else is writing, and the older ones that it was before each rotation,
    read a block of whole lines at a time."""

    def __init__(
        self,
        path: Path,
        *,
        place: Place | None = None,
        new_only: bool = False,
        say: Callable[[str], None] = print,
    ) -> None:
        self.path = path
        self.place = place or Place()
        self._say = say
        self._stream: BinaryIO | None = None
        self._ahead = b""
        path.stat()  # a log that is not there is a mistake, and not a reason to wait
        if place is None:
            self._turn_to(path)
            while new_only and self._block():
                pass  # what is there already is read, and not sent

    def read(self) -> bytes:
        """The next whole lines, or nothing while there are none."""
        try:
            block = self._block()
            if not block and self._replaced():
                # once more, for what the sensor added between the two looks
                block = self._block() or self._from_the_next()
        except FileNotFoundError:
            return b""  # it is being rotated at this moment, and the next look will find it
        return block

    def rest(self) -> bytes:
        """A last line that nobody ended, if there is nothing missing from it."""
        line = self._ahead
        try:
            if line.strip():
                json.loads(line)
        except ValueError:
            self._say(f"the last line of {self.path} is not finished and was left out")
            return b""
        self._ahead = b""
        self.place = self.place._replace(at=self.place.at + len(line))
        return line

    def close(self) -> None:
        if self._stream is not None:
            self._stream.close()
            self._stream = None

    def _block(self) -> bytes:
        """The next whole lines of the open file. The start of a line that is still being written
        is kept until the rest of it is there."""
        if self._stream is None:
            return b""
        pieces, room = [self._ahead], UPLOAD_BYTES - len(self._ahead)
        try:
            while more := self._stream.read(min(MARK_BYTES, room)):
                pieces.append(more)
                room -= len(more)
        except (gzip.BadGzipFile, EOFError, zlib.error) as error:
            self._say(f"{self._stream.name} is damaged, and the rest of it is lost ({error})")
            self._stream = cast(BinaryIO, io.BytesIO())
        if self._emptied():
            self.close()
            return b""
        data = b"".join(pieces)
        end = data.rfind(b"\n") + 1
        if len(data) == UPLOAD_BYTES:
            end = end or len(data)  # AegisNet will reject a line as long as that, and list it
        self._ahead = data[end:]
        first = self.place.first or _mark(data[:MARK_BYTES])
        self.place = Place(first, self.place.at + end, self._written())
        return data[:end]

    def _written(self) -> int:
        if isinstance(self._stream, io.BytesIO) or self._stream is None:
            return self.place.written
        return os.fstat(self._stream.fileno()).st_mtime_ns

    def _emptied(self) -> bool:
        """Whether the open file was cut to nothing and begun again, as logrotate's
        ``copytruncate`` does it. What it held is then in a file with another name."""
        if not isinstance(self._stream, io.BufferedReader):
            return False
        here = self._stream.fileno()
        if os.fstat(here).st_size < self._stream.tell():
            return True
        return bool(self.place.first) and _mark(os.pread(here, MARK_BYTES, 0)) != self.place.first

    def _replaced(self) -> bool:
        """Whether the log's name belongs to another file now than to the open one."""
        if self._stream is None or isinstance(self._stream, io.BytesIO):
            return True
        return not os.path.samestat(self.path.stat(), os.fstat(self._stream.fileno()))

    def _from_the_next(self) -> bytes:
        """Go on with what came after the open file."""
        for file, mark in self._left():
            try:
                self._turn_to(file, mark)
            except FileNotFoundError:
                raise
            except (OSError, EOFError, zlib.error) as error:
                if file == self.path:
                    raise
                self._say(f"{file} cannot be read and is left out ({error})")
                continue
            block = self._block()
            if block:
                return block
        return b""

    def _left(self) -> list[tuple[Path, str]]:
        """The files that come after the open one, each with its mark. When there is none open,
        because this has just started or because the file was emptied, they begin with the one that
        was being read."""
        files = self._files()
        left = [(file, _mark_of(file)) for file in files]
        if self._files() != files:
            raise FileNotFoundError(f"{self.path} is being rotated")
        marks = [mark for _, mark in left]
        current, done = left[-1:], self._stream is not None
        if self.place.first and self.place.first in marks:
            left = left[marks.index(self.place.first) + done :] or current
        else:
            newer = [part for part in left[:-1] if part[0].stat().st_mtime_ns >= self.place.written]
            left = newer + current
            if self.place.first and (newer or not done):
                since = time.strftime("%Y-%m-%d %H:%M", time.localtime(self.place.written / 1e9))
                self._say(f"the file it was reading is gone; what came after {since} may be lost")
        if not marks[-1] and (done or len(left) > 1):
            left.pop()  # while it is empty, the sensor may still be writing to the one before it
        return left

    def _files(self) -> dict[Path, int]:
        """What is still there of the log, the oldest first and the current one last, each with
        its number on the disk, which it keeps under another name."""
        name = self.path.name
        old = [
            file
            for file in self.path.parent.iterdir()
            if file.name.startswith(name) and ROTATED.fullmatch(file.name, len(name))
        ]
        # logrotate removes a file as soon as its compressed copy is complete
        old = [file for file in old if file.suffix != ".gz" or file.with_suffix("") not in old]
        state = {file: file.stat() for file in [*old, self.path]}
        order = [*sorted(old, key=lambda file: state[file].st_mtime_ns), self.path]
        return {file: state[file].st_ino for file in order}

    def _turn_to(self, file: Path, expected: str | None = None) -> None:
        """Open a file at its beginning, or where it was left if it is the one that was read."""
        stream = _open(file)
        try:
            first = _mark(stream.read(MARK_BYTES))
            if expected is not None and first != expected:
                raise FileNotFoundError(f"{file} is another file now")
            at = self.place.at if first == self.place.first else 0
            if isinstance(stream, io.BufferedReader) and at > os.fstat(stream.fileno()).st_size:
                at = 0
            stream.seek(at)
        except BaseException:
            stream.close()
            raise
        self.close()
        self._stream, self._ahead = stream, b""
        self.place = Place(first, at, self._written())


def read_notes(file: Path, say: Callable[[str], None]) -> Place | None:
    """Where the last run got to, or nothing when there was none."""
    try:
        notes = json.loads(file.read_bytes())  # NOSONAR - named by whoever starts this
        return Place(str(notes["first"]), int(notes["at"]), int(notes["written"]))
    except FileNotFoundError:
        return None
    except (ValueError, KeyError, TypeError):
        say(f"{file} cannot be understood; sending everything that is still there")
        return Place()


def write_notes(file: Path, place: Place) -> None:
    """Either the old notes are there after this or the new ones, even when the power fails."""
    fresh = file.with_name(f"{file.name}.new")
    with fresh.open("w", encoding="utf-8") as stream:  # NOSONAR - named by whoever starts this
        json.dump(place._asdict(), stream)
        stream.flush()
        os.fsync(stream.fileno())
    fresh.replace(file)  # NOSONAR - the same file


def upload(address: str, token: str, lines: bytes) -> None:
    """Hand the lines over. AegisNet answers as soon as it has them and works on them alone."""
    _post(address, token, lines, "application/x-ndjson", accepted=202)


def tell(address: str, token: str, numbers: dict[str, int]) -> None:
    _post(address, token, json.dumps(numbers).encode(), "application/json", accepted=204)


def _post(address: str, token: str, body: bytes, content_type: str, *, accepted: int) -> None:
    where = urllib.parse.urlsplit(address)
    kind = http.client.HTTPSConnection if where.scheme == "https" else http.client.HTTPConnection
    connection = kind(where.hostname or "", where.port, timeout=130)
    target = where._replace(scheme="", netloc="").geturl()
    headers = {"Content-Type": content_type, "X-Ingest-Token": token}
    try:
        connection.connect()
        with contextlib.suppress(ConnectionError):  # whoever says no may not listen to the end
            connection.request("POST", target, body, headers)
        answer = connection.getresponse()
        asked = answer.headers.get("Retry-After", "")
        try:
            said = _message(answer.read(65536))
        except (OSError, http.client.HTTPException):
            said = ""
    except (OSError, http.client.HTTPException) as error:
        raise NotNowError(f"AegisNet cannot be reached ({error})") from None
    finally:
        connection.close()
    if answer.status in (408, 429) or answer.status >= 500:
        seconds = float(asked) if asked.isdecimal() else None
        raise NotNowError(f"AegisNet answered {answer.status}{said}", seconds)
    if answer.status != accepted:
        raise RefusedError(f"AegisNet answered {answer.status}{said}")


def _message(body: bytes) -> str:
    try:
        return ": " + str(json.loads(body)["error"]["message"])
    except (ValueError, KeyError, TypeError):
        return ""


class Health:
    """What the sensor counts about itself, for a report to AegisNet every ten minutes."""

    def __init__(
        self,
        tell: Callable[[dict[str, int]], None],
        *,
        say: Callable[[str], None],
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._tell, self._say, self._clock = tell, say, clock
        self._line = b""
        self._told: dict[str, int] = {}
        self._at = float("-inf")

    def read(self, block: bytes) -> None:
        for line in block.splitlines():
            if STATS in line:
                self._line = line

    def report(self) -> None:
        """Nothing hangs on a single report. One that is not taken is not sent again, and the
        next one includes what it had to say."""
        now = self._clock()
        if abs(now - self._at) < REPORT_EVERY:
            return
        counted = _counted(self._line, now)
        if counted is None:
            return
        # A sensor that was started again counts from the beginning.
        before = {} if any(counted[key] < self._told.get(key, 0) for key in _TOTALS) else self._told
        since = {key: counted[key] - before.get(key, 0) for key in _TOTALS}
        self._at = now
        try:
            self._tell({**counted, **since, "seconds": max(1, since["seconds"])})
        except (NotNowError, RefusedError) as error:
            self._say(f"the report about the sensor was not taken: {error}")
        else:
            self._told = counted


_TOTALS = ("seconds", "packets", "lost")
"""What the sensor counts from its start. The signatures are as many as it knows now."""


def _counted(line: bytes, now: float) -> dict[str, int] | None:
    """The few numbers of a ``stats`` record that AegisNet asks for, unless it is an old one."""
    try:
        record = json.loads(line)
        written = datetime.strptime(record["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
        stats = record["stats"]
        card = stats.get("capture", {})
        engines = stats.get("detect", {}).get("engines", [])
        counted = {
            "seconds": int(stats["uptime"]),
            "packets": int(card.get("kernel_packets", stats["decoder"]["pkts"])),
            "lost": int(card.get("kernel_drops", 0)),
            "signatures": sum(int(engine["rules_loaded"]) for engine in engines),
            "signatures_failed": sum(int(engine["rules_failed"]) for engine in engines),
        }
    except (ValueError, KeyError, TypeError, AttributeError):
        return None
    return counted if abs(now - written) < REPORT_EVERY else None


def _records(block: bytes) -> list[bytes]:
    return [
        line
        for line in block.splitlines(keepends=True)
        if line.strip() and not any(mark in line for mark in ABOUT_THE_SENSOR)
    ]


def _deliver(
    lines: list[bytes],
    send: Callable[[bytes], None],
    pause: Callable[[float], None],
    say: Callable[[str], None],
) -> bool:
    """Send the lines until they are taken, and tell whether that had to wait."""
    wait, waited = 5.0, False
    while True:
        try:
            send(b"".join(lines))
        except NotNowError as later:
            rest = wait if later.seconds is None else later.seconds
            say(f"{later}; trying again in {rest:.0f} s")
            pause(rest)
            wait, waited = min(LONGEST_PAUSE, wait * 2), True
        else:
            say(f"sent {len(lines)} records")
            return waited


def follow(
    log: Log,
    send: Callable[[bytes], None],
    *,
    every: float,
    once: bool = False,
    notes: Path | None = None,
    health: Health | None = None,
    pause: Callable[[float], None] = time.sleep,
    say: Callable[[str], None],
) -> None:
    """Send every block until it is taken, in order, and only then read the next."""
    while True:
        block = log.read()
        if once and not block:
            block = log.rest()
        lines = _records(block)
        waited = bool(lines) and _deliver(lines, send, pause, say)
        if block and notes is not None:
            write_notes(notes, log.place)
        if health is not None:
            health.read(block)
            health.report()
        if waited or len(block) > UPLOAD_BYTES // 2:
            continue  # there is probably more
        if not once:
            pause(every)
        elif not block:
            return


def checked(url: str, *, allow_http: bool) -> str:
    """The address of AegisNet, if the token may be sent there."""
    try:
        parts = urllib.parse.urlsplit(url)
        usable = parts.scheme in ("http", "https") and parts.hostname and parts.port != 0
    except ValueError:
        usable = False
    if not usable:
        raise RefusedError(f"{url!r} is not an http or https address")
    if parts.scheme == "http" and parts.hostname not in LOOPBACK and not allow_http:
        raise RefusedError(
            f"the token would cross the network to {parts.hostname} unencrypted: use https, "
            "or --allow-http on a network where nobody else can listen"
        )
    return f"{url.rstrip('/')}/api/v1"


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(__doc__ or "").split("\n\n")[0],
        epilog="The ingest token is read from AEGISNET_INGEST_TOKEN.",
    )
    parser.add_argument("log", type=Path, help="the sensor's eve.json, or an older one")
    parser.add_argument("--label", required=True, help="who sends: one name per sensor")
    parser.add_argument("--url", default="http://127.0.0.1:8000", help="where AegisNet listens")
    parser.add_argument("--every", type=float, default=60.0, help="seconds between two looks")
    parser.add_argument("--notes", type=Path, help="a file that keeps the place across restarts")
    parser.add_argument("--new-only", action="store_true", help="begin with what comes from now on")
    parser.add_argument("--once", action="store_true", help="send what is there and stop")
    parser.add_argument("--allow-http", action="store_true", help="send the token unencrypted")
    args = parser.parse_args()
    token = os.environ.get("AEGISNET_INGEST_TOKEN", "").strip()
    if not token:
        parser.error("AEGISNET_INGEST_TOKEN is not set")
    if not re.fullmatch(r"[!-~]+", token):
        parser.error("AEGISNET_INGEST_TOKEN has to be one word: the token, and nothing else")
    if args.every < 1:
        parser.error("--every must be at least 1 second")

    def say(text: str) -> None:
        sys.stdout.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {text}\n")
        sys.stdout.flush()

    try:
        api = checked(args.url, allow_http=args.allow_http)
        records = f"{api}/ingest/eve?{urllib.parse.urlencode({'source_label': args.label})}"
        place = None if args.notes is None else read_notes(args.notes, say)
        log = Log(args.log, place=place, new_only=args.new_only, say=say)
        if args.notes is not None:
            write_notes(args.notes, log.place)
        follow(
            log,
            lambda lines: upload(records, token, lines),
            every=args.every,
            once=args.once,
            notes=args.notes,
            health=Health(lambda numbers: tell(f"{api}/sensors/report", token, numbers), say=say),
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
