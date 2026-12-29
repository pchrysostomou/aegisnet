# Detections API: alerts, rules, runs, sweeps and baselines

Conventions, the error envelope, sign-in and rate limits are those of
[`api-milestone-1.md`](api-milestone-1.md). Permissions: `alerts.read` (viewer and above),
`detections.read` (analyst and above), `detections.run` (admin).

### Alerts (read-only)

**`GET /api/v1/alerts`** — `alerts.read` · newest first by `first_seen`, keyset cursor, page size
≤ 200. Filters: `severity_min` (1–5), `rule_id` (`D-001`), `entity_type`
(`asset|src_ip|dest_ip|domain`), `entity_value`, `status` (`open|correlated|suppressed`), `from`,
`to` (on `first_seen`; `to` must be after `from`). A `suppressed` alert is about a
[known service](api-milestone-3.md#known-services) and opened no case.
```json
{ "items": [ { "id": "…", "rule_id": "D-001", "rule_version": 1, "severity": 4, "confidence": 1.0,
  "severity_rationale": { "formula": "…", "base": 3, "asset_criticality": 5, "asset_criticality_source": "asset",
  "signal_strength": 0.6667, "raw": 4.3333, "result": 4 },
  "entity_type": "src_ip", "entity_value": "10.10.0.99", "first_seen": "…", "last_seen": "…",
  "evidence": { "distinct_dest_ports": 40, "distinct_dest_hosts": 1, "flows": 40, "unanswered_flows": 40, "…": "…" },
  "event_count": 40, "status": "open", "dedup_key": "D-001:src_ip=10.10.0.99:2026-09-01T10:00:00+00:00",
  "created_at": "…" } ], "next_cursor": null }
```
Evidence is derived and bounded by construction (ADR-017), which is why viewers may read it. Until the case of
an alert is closed, a later sweep that finds more of the same makes `evidence`, `event_count`, `confidence`,
`severity` and its rationale grow (ADR-044).

**`GET /api/v1/alerts/{id}`** — `alerts.read` · the alert plus

- `events`: the saved samples, at most 50, each with its `event_id` and `role`
  (`first|last|peak|sample`);
- `assets`: `asset_id` and `role` (`source|destination`);
- `observations`: each saved sample again, in the order of time, with its columns, and up to five Zeek records that
  match it ([`sensor-evidence.md`](sensor-evidence.md)). A row has `sample_id`, `event_id`, `batch_id`,
  `source_type`, `source_label`, `sensor_uid`, `event_time`, `event_type`, `src_ip`, `dest_ip`,
  `src_port`, `dest_port`, `proto`, `bytes_toserver`, `dns_query`, `sig_signature` and `sig_signature_id`;
- `incident_id` and `case_number` of the case that holds the alert, or null;
- `known_service`: why a `suppressed` alert opened no case, in the shape of the
  [list](api-milestone-3.md#known-services), and null for every other alert;
- `names`: what the addresses of the alert are called, as `{ "address", "name", "source" }`, where `source` is
  `inventory`, `tls`, `http` or `dns`. At most three for one address, the most telling first (ADR-049). A name is text
  from the network that anybody may have chosen;
- `signatures`: what the signatures behind an alert of D-006 or D-002 recognise, as `{ "id", "text" }` in the words of
  their publisher, by their number;
- `first_contact`: for a regular connection, `{ "at", "device_since" }`: when this device first called this network and
  port, and since when the device itself is on record without a gap. Null for the other rules.

`names` and `signatures` are empty and `first_contact` is null when looking them up takes longer than two seconds.

`404 not_found` otherwise.

### Detections

**`GET /api/v1/detections/rules`** — `alerts.read` · the registry: `rule_id`, `name`, `version`,
`enabled`, `base_severity`, `window_seconds`, `params`, `description`, `mitre_hint`, `updated_at`.
Seeded from the code on first read if no sweep has run yet.

**`GET /api/v1/detections/runs?limit=`** — `detections.read` · recent runs, newest first, `limit`
1–200: `rule_id`, `window_start`, `window_end`, `events_examined`, `alerts_created`, `status`
(`success|error|skipped`), `error_detail`, `duration_ms`, `created_at`. A run that ended in `error` says 0
alerts, also when it had stored some before that. A `success` with an `error_detail` left alerts out, and it says how many
([ADR-051](adr/ADR-051-a-flood-of-alerts-neither-buries-the-queue-nor-stops-it.md)).

**`GET /api/v1/detections/baselines`** — `detections.read` · every `asset_baselines` row: `asset_id`,
`metric`, `window_days`, `mean`, `stddev`, `p95`, `sample_count`, `computed_at` (ADR-019).

**`POST /api/v1/detections/baselines/recompute`** — `detections.run` · body
`{ "window_days": 7 }` (1–90, optional) → `202 { "window_days", "queued": true, "message_id" }`.
The worker summarises each asset's hourly outbound history. Audit: `detection.baselines_requested`.

**`POST /api/v1/detections/sweeps`** — `detections.run` · body `{ "from": "…", "to": "…" }`
(aware timestamps, `to` after `from`, at most 24 hours) → `202 { "window_start", "window_end",
"queued": true, "message_id" }`. The worker runs every rule over the interval (ADR-018); poll
`/detections/runs`. Audit: `detection.sweep_requested`. `422 validation_failed` for a bad interval.

### Sweeps nobody asked for (ADR-020)

A **Suricata** batch that completes queues `run_detectors` over the hours that its good lines fall in, new or
already stored, in pieces of at most 24 hours: in the worker after an upload or an import, and inline after
`POST /api/v1/ingest/eve?mode=sync`, whose `ingest.batch_created` audit entry carries `sweeps_queued`. A
Zeek batch queues none, and neither does any batch with `POST_INGEST_SWEEP=false`.

The `scheduler` service sends `scheduled_sweep` every ten minutes, for the last full hour and what there is
of this one. It also sends
`nightly_baselines` at 02:00 and `nightly_retention` at 03:00 UTC; the second does nothing unless
`RETENTION_ENABLED` is on.

Every sweep shows up as ordinary rows in `GET /api/v1/detections/runs`, one for each rule, and one set for
each part when an interval of more than 200,000 events had to be swept in shorter ones. A client that
wants to know whether an upload has been judged polls the runs after the batch reports `complete`. The
worker files what a sweep finds into cases straight after it, in the same job (ADR-039), so
`GET /api/v1/incidents` needs no further request.

## Acceptance criteria

- [x] Every new route has an explicit permission dependency (the route-enumeration test covers it).
- [x] Re-running a sweep over the same window creates zero duplicate alerts — `tests/db/test_detection_store.py`, `tests/detectors/test_detection_service.py`.
- [x] Every alert stores `severity_rationale` reproducing its own score — asserted in both suites with `reproduce`.
- [x] A raised exception in one detector is recorded in `detector_runs` and does not stop the others — `tests/detectors/test_detection_service.py`.
- [x] Evidence payloads contain no raw log lines — bounded at construction (`tests/detectors/test_model.py`).
