# Incidents API: cases, their timeline, notes and status

Conventions, the error envelope, sign-in and rate limits are those of
[`api-milestone-1.md`](api-milestone-1.md). Permissions: `incidents.read` (viewer and above),
`incidents.write` (analyst and above). The workflow itself is
[ADR-023](adr/ADR-023-correlation-and-incidents.md); how it is enforced over HTTP is
[ADR-024](adr/ADR-024-incident-api-workflow-enforcement-and-analyst-text.md).

### The workflow

The worker correlates after every sweep it runs, and a case is `new` when correlation opens it
([ADR-039](adr/ADR-039-real-command-and-control-does-not-keep-perfect-time.md)). From there:

| From | May become |
| --- | --- |
| `new` | `triaging`, `investigating`, any closed status |
| `triaging` | `investigating`, `contained_recommended`, any closed status |
| `investigating` | `triaging`, `contained_recommended`, any closed status |
| `contained_recommended` | `investigating`, any closed status |
| `closed_true_positive`, `closed_false_positive`, `closed_benign` | `investigating` only |

Closed is not final: a case reopens, but only to `investigating`, never back to `new` — that
would erase the fact that somebody had already looked at it. Moving a case to the status it
already holds is refused rather than ignored, because a client that has lost track should be
told so. The current row's legal moves are on the detail response as `allowed_transitions`, so
a client never keeps its own copy of this table.

### Incidents

**`GET /api/v1/incidents`** — `incidents.read` · newest first by `created_at`, keyset cursor,
page size ≤ 200. Filters: `status`, `open` (`true` hides closed cases), `severity_min` (1–5),
`correlation_key` (`src_ip=10.10.0.42`).
```json
{ "items": [ { "id": "…", "case_number": "AEG-2026-0001",
  "title": "Port scan, DNS anomaly and beaconing from ws-42.lab.example.test (10.10.0.42)", "severity": 4,
  "severity_rationale": { "formula": "min(5, max(member severities) + (1 if distinct rules >= 3 else 0))",
  "member_max": 3, "distinct_rules": 3, "escalated": true, "result": 4 },
  "status": "new", "primary_asset_id": "…", "correlation_key": "src_ip=10.10.0.42",
  "window_start": "…", "window_end": "…", "distinct_rule_count": 3, "assigned_to": null,
  "closed_at": null, "closure_reason": null, "created_at": "…", "updated_at": "…" } ],
  "next_cursor": null }
```

**`GET /api/v1/incidents/{id}`** — `incidents.read` · the case, plus `alerts` (the linked
alerts in full, oldest first, in the shape `GET /alerts` returns), `timeline` (the newest 200
entries, in the order they happened), `timeline_truncated`, `allowed_transitions` (in the order of the table above),
`revision`: a number that grows when
an alert joins the case or another signature matches, `brief_offer`: where
[a brief](api-milestone-5.md) would come from if somebody asked now, or null, `names` and `signatures`: what the
addresses of its alerts are called and what the signatures behind them recognise, as in
[`GET /alerts/{id}`](api-milestone-2.md#alerts-read-only), and `services`: the regular connections that the case is
about, as `{ "device", "network", "port", "known_since", "first_contact", "names" }`, where `known_since` is null while
they are reported and `names` holds only the names in that network.
`404 not_found` otherwise. A timeline entry is:
```json
{ "id": "…", "occurred_at": "…", "entry_type": "status_change", "summary": "Status changed from new to triaging",
  "detail": { "from": "new", "to": "triaging" }, "alert_id": null, "actor_user_id": "…", "actor_name": "Maria P.",
  "created_at": "…" }
```
`actor_name` is what the account is called now, and null for what the system did by itself
([ADR-053](adr/ADR-053-a-case-says-who-worked-on-it.md)).
`entry_type` is one of `alert_fired`, `observation`, `status_change`, `note_added`,
`brief_generated`, `report_exported`, `asset_linked`. An `observation` is a remark of the correlation: the case
was opened beside one that was already closed, it became more severe because one of its alerts grew, or its services
became known or are reported again.

**`GET /api/v1/incidents/{id}/timeline?limit=&cursor=`** — `incidents.read` · the whole story,
oldest first, keyset-paginated. This is how a case longer than the detail's 200 entries is read.

**`POST /api/v1/incidents/{id}/status`** — `incidents.write` · body
`{ "status": "triaging" }`, or `{ "status": "closed_benign", "closure_reason": "known backup job" }`
(≤ 500 characters, and only on a closing status — otherwise `422`). Answers `200` with the same
body as the detail route.

- **`"from_status"`** is the status that the case had when you read it. When it has another one by now, the answer is
  `409 status_changed_concurrently`, nothing is written, and the case has to be read again. Without it, the move starts
  from whatever status the case has by then. The dashboard always sends it.
- **`"revision"`** is the one that came with the case. With it a closure judges what you have read: when something has
  joined the case since, or one of its alerts has become more severe, the answer is `409 case_has_grown`, nothing is
  written, and the case has to be read again.
  Without it a closure judges whatever the case holds by then. The other moves close nothing and do not look at it.
- **`"remember_services": true`** makes every service of the case a [known one](#known-services). It is only for
  `closed_benign`, needs the `revision`, and answers `409` when the case is about none.

Writes an `incident_timeline` entry of type `status_change` carrying `from`, `to` and, when
closing, the reason; and an audit entry `incident.status_changed`. A move the workflow forbids —
including a move to the status the case already holds — answers `409 conflict` and is audited as
`incident.status_change_refused` with `result: denied`. So is a move that starts from a status
somebody else has changed, since the case was read or in the same moment, with the reason
`status_changed_concurrently`: the analyst reads the case again rather than overwriting a decision
they never saw.

Closing stamps `closed_at` and stores the reason; reopening clears both. The reason survives in
the timeline, which is where a case's history lives.

**`POST /api/v1/incidents/{id}/notes`** — `incidents.write` · body `{ "body": "…" }`, 1–8 000
characters → `201` with the stored note. Control characters are stripped, tab and newline kept,
surrounding whitespace trimmed; a note that is empty once cleaned, or too long, is refused with
`422 validation_failed` naming `body` rather than being silently truncated. Notes are never
edited or deleted.

Writes a `note_added` timeline entry whose summary is `"Note added"` and whose detail is
`{ note_id, length }`, and an audit entry `incident.note_added` with the same. **The body itself
is never copied into the timeline, the audit log or a log line** — one place holds an analyst's
words, and it is the one nothing rewrites (ADR-024).

**`GET /api/v1/incidents/{id}/notes?limit=&cursor=`** — `incidents.read` · newest first,
keyset-paginated, bodies in full, each with its `author_id` and `author_name`.

### Audit actions these routes write

| Action | Result | Written when |
| --- | --- | --- |
| `incident.status_changed` | `success` | a case moved; detail carries `case_number`, `from`, `to`, `closure_reason_chars` |
| `incident.status_change_refused` | `denied` | a move was refused; detail carries `from`, `to`, `reason` (`illegal_transition`, `status_changed_concurrently`, `case_has_grown` or `nothing_to_remember`) |
| `incident.note_added` | `success` | a note was written; detail carries `note_id` and `length`, never the text |
| `rbac.denied` | `denied` | a viewer tried one of the two write routes |

## Acceptance criteria

- [x] Every new route has an explicit permission dependency — the route-enumeration test in `tests/security/test_rbac.py` covers all six.
- [x] Every invalid transition returns `409` and is audit-logged as `denied` — `tests/integration/test_incident_routes.py`.
- [x] RBAC: `viewer` receives `403` on all mutations — the matrix test runs every route against all four roles.
- [x] Timeline entries are ordered, typed, and include the status changes made during the test — asserted over HTTP against the real router.
- [x] Correlation is idempotent and unaffected by the new write path — `tests/db/test_incident_store.py` proves the `ON CONFLICT` still no-ops after `_append_one` was split out.
- [x] A scripted multi-stage scenario opens three cases, and exactly one of them holds four alerts from four distinct rules — `make demo-scenario` (ADR-025); asserted in `tests/detectors/test_demo_scenario.py`.

### Known services

A regular connection of one device to one network and port that somebody called benign
([ADR-048](adr/ADR-048-whoever-closes-a-case-can-say-that-a-service-is-expected.md)). What D-004 says about it is
stored as `suppressed` and opens no case. Services become known only with the closure of a case, and opening that
case again takes them back.

**`GET /api/v1/known-services?limit=&cursor=`** — `incidents.read` · the ones in force, newest first, keyset cursor,
page size ≤ 200.
```json
{ "items": [ { "id": "…", "device": "10.10.0.42", "network": "203.0.113.0/24", "port": 443,
  "incident_id": "…", "case_number": "AEG-2026-0001", "closure_reason": "the smart plug",
  "created_at": "…", "removed_at": null, "last_seen": "…", "last_alert_id": "…" } ], "next_cursor": null }
```
`last_seen` and `last_alert_id` tell of the latest alert that was kept quiet, and are null before the first one.

**`DELETE /api/v1/known-services/{id}`** — `incidents.write` · the service is reported again from the next sweep on.
Answers `200` with the row, which now has a `removed_at`: nothing is deleted. `404` when it is not in force. Audit:
`known_service.removed`. What a closure or a reopening changed is in the audit entry `incident.status_changed`, as
`remembered` and `taken_back`.
