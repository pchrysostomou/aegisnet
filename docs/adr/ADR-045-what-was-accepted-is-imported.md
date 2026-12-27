# ADR-045 — What was accepted is imported

- Status: accepted
- Date: 2026-12-27
- Amends [ADR-014](ADR-014-ingest-entrypoints-ports-and-worker-layer.md) (point 5: what is tried again),
  [ADR-016](ADR-016-authentication-rbac-audit-and-rate-limits.md) (point 6: when an upload leaves the
  spool) and [ADR-020](ADR-020-schedule-post-ingest-sweep-and-evaluation-harness.md) (the hours that a
  finished batch has swept, and a fourth periodic actor)

## Context

`202 Accepted` tells whoever sent a file that it can be forgotten. Somebody who uploads by hand looks at
the batch afterwards. The sender of a live sensor does not: it moves on in the log and never comes back.
An independent review of that setup asked what the answer was worth, and found two cases where it was worth
nothing:

- **PostgreSQL goes away while the worker imports.** The import failed, the worker removed the file as it
  did after every failure, and the batch stayed `normalizing`, because there was nobody to tell that it had
  failed. Whatever had not been stored by then was gone.
- **Redis is restarted while uploads wait.** It keeps nothing on disk, so the messages were gone, and with
  them the only reason for the worker to look at the files.

Neither needs an accident. An update replaces the containers, and a machine is restarted now and then.

The first answer to this kept the file when the error said that the connection was lost, and removed it for
everything else. A second review filled the disk of the database for one minute while a sensor was sending:
12,100 of 20,000 accepted lines were gone. A password that was changed, tables of an older version and a
statement that took too long did the same.

The sender had a gap of the same kind on its side. It kept its place in the open file and nowhere else. When it was
restarted after the log had been rotated, or when the log was rotated more than once while AegisNet was away, it
went on with the current file, and the end of the older ones was never sent.

The same review found the sweep after an import doing too much. It covered everything between the first and
the last hour of a file. A connection is filed under its beginning and written down at its end, so one
minute of a live log can hold a connection that was opened thirty days ago, and that minute queued thirty
sweeps of a day each.

## Decision

1. **The file in the spool says what is still owed.** It is removed when its batch is finished and the sweeps
   are queued, or when its own lines are the reason that it cannot be imported: there are too many of them, or
   PostgreSQL does not take a value that is in one. Whatever else goes wrong, the file stays and its batch stays
   open. What can be wrong with a file is a short list, and what can be wrong with everything around it is not.
2. **A batch has the id that is its file's name,** so the file alone is enough to find out what it belongs to.
   The name is still made up before the first byte of the body is read.
3. **Every five minutes `resume_uploads` tells the worker again of what is still there.** An upload is left
   alone for five minutes, and after that the wait doubles every time, up to an hour. Should one ever bring the
   database down, it does so more and more rarely instead of every five minutes. A file without a batch belongs to
   a request that ended before it was accepted, and is removed after a day. A batch without a file that nobody has
   touched for a day belongs to one that was cut off before it could say how it ended, and is closed as `failed`,
   unless somebody finishes it at that moment.
4. **One worker at a time.** The file is locked while it is imported. A message that comes twice finds it taken
   or gone, and ends quietly. The lock ends with the process that holds it.
5. **A batch that was read twice says what one reading would have said.** What its first attempt had stored
   counts as stored and not as a duplicate, and a refused line is noted once.
6. **The file is on the disk, and not only in the machine's memory, before the answer is given.**
7. **Only the hours in which something happened are swept,** neighbours joined into sweeps of at most a day.
   A file whose lines are scattered over more than a hundred separate stretches is swept by whole days.
8. **The sender writes down its place after every `202`,** in a file of its own. It knows a log by its first line,
   because rotation changes the name, and compression the file. After a restart it finds its log again wherever it is
   now, sends the rest of it, and then every newer one in order.

`backend/tests/db/test_accepted_uploads.py` ends the connection of a running import in a real PostgreSQL and
compares the batch with one that was never disturbed. With the disk full for a minute, all 20,000 lines are in
the database ten minutes later. `backend/tests/unit/test_send_events.py` writes, rotates,
compresses, looks and restarts in eighty random orders, and what arrives has to be what was written.

## Consequences

- What a sensor hands over survives a restart of the database, of Redis, of the worker, or of all of them. It
  is imported at most ten minutes after everything is back, and swept then. After hours in which the database
  was there and refused, because its disk was full for example, it can take about an hour.
- A mistake of our own that breaks every import no longer destroys what was sent meanwhile. The files wait for the
  version that corrects it, and the space they take grows until then.
- A sweep that waits in Redis when Redis is restarted is still lost. The scheduled sweep of the last hour or
  two, every ten minutes, makes up for it on a live network. For an old file `make run-detectors` does.
- The import of a registered dataset is not tried again. Its file stays in `samples/`, and whoever asked for it
  can ask again.
- An upload that waits is in the volume `ingest_spool` and nowhere else. `make backup` copies what has been
  imported, and `make down` deletes both volumes.
- A log that logrotate copies and then empties (`copytruncate`) loses what is written between the two steps. No
  reader can bring that back, so the guide has logrotate begin a new file instead.
- No migration is needed.

## Alternatives

- **Let Redis write its queue to disk.** The messages would survive, but the worker had already removed the
  file after the failure. It would also put a second place beside PostgreSQL that has to be kept safe.
- **Let the queue try again.** A retry waits in the same memory as the message.
- **Let the sender ask how its batch ended.** Every other client would have to do the same, and `202` would go
  on promising what it does not keep.
