"""Upload spool: where an ingest body waits between the request and the worker (T-1.4).

Bytes are streamed to a file under ``SPOOL_DIR`` with a hard cap; a body that grows past
the cap is discarded before anything parses it. The caller mints the entry name with
:meth:`Spool.new_name` *before* touching the body, so nothing derived from an upload ever
becomes part of a path; the directory is the only place a name is resolved, so a message
carrying a spool name (TB-5: ids only) cannot point anywhere else.

An entry stays until its batch is finished (ADR-045), so what is in the directory is what
AegisNet has accepted and still owes an import.
"""

from __future__ import annotations

import contextlib
import fcntl
import os
import re
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import anyio

from aegisnet.adapters.files.ndjson import read_lines

SUFFIX: Final = ".ndjson"
SPOOL_NAME: Final = re.compile(r"^[0-9a-f]{32}\.ndjson$")


class SpoolError(Exception):
    pass


class SpoolTooLargeError(SpoolError):
    pass


class UnknownSpoolError(SpoolError):
    def __init__(self) -> None:
        super().__init__("unknown spool entry")


class SpoolBusyError(SpoolError):
    """Another worker has the entry in its hands."""


class Spool:
    def __init__(self, directory: Path) -> None:
        self._dir = directory

    def ensure_writable(self) -> Path:
        """Create the directory if needed and prove a file can be written there, so a
        wrong volume ownership fails at startup instead of on the first upload."""
        try:
            self._dir.mkdir(parents=True, exist_ok=True)
            probe = self._dir / f".probe-{uuid.uuid4().hex}"
            probe.write_bytes(b"")
            probe.unlink()
        except OSError as error:
            raise SpoolError(f"spool directory is not writable: {error.strerror}") from error
        return self._dir

    def new_name(self) -> str:
        """A fresh random entry name; mint it before reading a single byte of the body."""
        return f"{uuid.uuid4().hex}{SUFFIX}"

    def batch_of(self, name: str) -> uuid.UUID:
        """The id for the batch that an entry becomes. It is the name, so that the file alone is
        enough to find out what it belongs to."""
        return uuid.UUID(self._path(name).name.removesuffix(SUFFIX))

    def holds(self, batch_id: uuid.UUID) -> bool:
        """Whether the file that a batch is to be made of is still here."""
        return self._path(f"{batch_id.hex}{SUFFIX}").is_file()

    def _path(self, name: str) -> Path:
        if not SPOOL_NAME.match(name):
            raise UnknownSpoolError
        return self._dir / name

    async def write(self, name: str, chunks: AsyncIterator[bytes], *, max_bytes: int) -> int:
        """Stream ``chunks`` into entry ``name`` under a hard cap; returns the byte count.
        Past the cap the partial file is removed and ``SpoolTooLargeError`` raised. The bytes are
        on the disk when it returns, because the request is about to be told that they are safe."""
        path = self._path(name)
        self._dir.mkdir(parents=True, exist_ok=True)
        size = 0
        try:
            async with await anyio.open_file(path, "wb") as handle:
                async for chunk in chunks:
                    size += len(chunk)
                    if size > max_bytes:
                        raise SpoolTooLargeError(f"body exceeds {max_bytes} bytes")
                    await handle.write(chunk)
                await handle.flush()
                await anyio.to_thread.run_sync(os.fsync, handle.wrapped.fileno())
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        return size

    async def lines(self, name: str) -> AsyncIterator[bytes]:
        """The entry's lines, read through ``anyio`` so the loop is never blocked."""
        async for line in read_lines(self.open(name)):
            yield line

    def open(self, name: str) -> Path:
        path = self._path(name)
        if not path.is_file():
            raise UnknownSpoolError
        return path

    @contextlib.contextmanager
    def claim(self, name: str) -> Iterator[None]:
        """Keep every other worker away from an entry, which two messages can name. The lock ends
        with the process that holds it, so a worker that is killed leaves nothing locked."""
        try:
            entry = self._path(name).open("rb")
        except FileNotFoundError as error:
            raise UnknownSpoolError from error
        with entry as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise SpoolBusyError("spool entry is being imported") from error
            if not os.fstat(handle.fileno()).st_nlink:  # finished and removed a moment ago
                raise UnknownSpoolError
            yield

    def waiting(self) -> list[tuple[str, datetime]]:
        """Every entry and when it was last handed to the worker, the longest wait first."""
        found = []
        for path in self._dir.glob(f"*{SUFFIX}"):
            with contextlib.suppress(FileNotFoundError):
                if SPOOL_NAME.match(path.name):
                    since = datetime.fromtimestamp(path.stat().st_mtime, UTC)
                    found.append((path.name, since))
        return sorted(found, key=lambda entry: entry[1])

    def handed_over(self, name: str) -> None:
        """Note on the entry that the worker has just been told of it once more."""
        with contextlib.suppress(FileNotFoundError):
            os.utime(self._path(name))

    def remove(self, name: str) -> None:
        self._path(name).unlink(missing_ok=True)

    def count_lines(self, name: str, *, stop_above: int | None = None) -> int:
        """Non-blank lines, scanning without parsing; stops early once past ``stop_above``."""
        count = 0
        with self.open(name).open("rb") as handle:
            for line in handle:
                if line.strip():
                    count += 1
                    if stop_above is not None and count > stop_above:
                        return count
        return count
