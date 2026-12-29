# Architecture decision records

One record per decision, written when the decision was made. A record describes its decision as it
stood then; where a later record changes it, the later one says so. ADR-020 resolves the deferral in
ADR-010, and ADR-021 the one in ADR-009.

ADR-001 – ADR-007 were made during planning and are summarised in
[`ARCHITECTURE.md`](../../ARCHITECTURE.md) §5. There is no ADR-008; the number was never used.

The records use the project's working vocabulary: milestones M0 – M6, chunks, and evidence rows such
as E-27. The key at the top of the [status log](../history/status-log.md) explains it.

| Record | Decision |
|---|---|
| [ADR-009](ADR-009-defer-suricata-lab.md) | Defer the isolated Suricata lab to Milestone 2 |
| [ADR-010](ADR-010-defer-scheduler.md) | Defer the scheduler service and periodiq to Milestone 2 |
| [ADR-011](ADR-011-bootstrap-env-secrets.md) | `make bootstrap` generates development-only secrets |
| [ADR-012](ADR-012-migrations-in-package-and-role-grants.md) | Migrations ship inside the package; grants are part of the schema |
| [ADR-013](ADR-013-event-hash-payload-and-event-type-triage.md) | Event hash subset, payload retention, and event-type triage |
| [ADR-014](ADR-014-ingest-entrypoints-ports-and-worker-layer.md) | Ingest entrypoints, ports in the domain, and the worker layer |
| [ADR-015](ADR-015-asset-inventory-and-event-reads.md) | Asset inventory rules and bounded event reads |
| [ADR-016](ADR-016-authentication-rbac-audit-and-rate-limits.md) | Authentication, RBAC, audit and rate limits in Milestone 1 |
| [ADR-017](ADR-017-detector-interface-and-labelled-fixtures.md) | Detector interface, evidence bounds and labelled fixtures |
| [ADR-018](ADR-018-detection-sweep-alert-storage-and-failure-isolation.md) | The detection sweep: one load, rule-sized buckets, dedup in the database |
| [ADR-019](ADR-019-baselines-precomputed-and-address-keyed.md) | Baselines are precomputed by a job and reach a rule as address-keyed statistics |
| [ADR-020](ADR-020-schedule-post-ingest-sweep-and-evaluation-harness.md) | The periodiq schedule, the post-ingest sweep and the evaluation harness |
| [ADR-021](ADR-021-isolated-suricata-lab.md) | The isolated Suricata lab, and what it found |
| [ADR-022](ADR-022-event-time-and-dns-direction.md) | When an event happened, and which way a DNS record is pointing |
| [ADR-023](ADR-023-correlation-and-incidents.md) | What makes two alerts one case |
| [ADR-024](ADR-024-incident-api-workflow-enforcement-and-analyst-text.md) | Enforcing the workflow over HTTP, and what an analyst's words are allowed to touch |
| [ADR-025](ADR-025-the-scenario-is-data-and-correlation-is-scored-pairwise.md) | The scenario is data, and correlation is scored pairwise |
| [ADR-026](ADR-026-the-dashboard-holds-the-session-and-the-browser-holds-nothing.md) | The dashboard holds the session, and the browser holds nothing |
| [ADR-027](ADR-027-markdown-is-parsed-into-elements-never-into-html.md) | Markdown is parsed into elements, never into HTML |
| [ADR-028](ADR-028-a-browser-suite-for-what-the-other-tests-cannot-see.md) | A browser suite for what the other tests cannot see |
| [ADR-029](ADR-029-nothing-leaves-that-was-not-named.md) | Nothing leaves that was not named |
| [ADR-030](ADR-030-the-model-is-a-witness-not-an-authority.md) | The model is a witness, not an authority |
| [ADR-031](ADR-031-a-brief-is-append-only-and-a-failure-is-a-brief.md) | A brief is append-only, and a failure is a brief |
| [ADR-032](ADR-032-the-report-changes-nothing-and-escapes-everything.md) | The report changes nothing, and escapes everything |
| [ADR-033](ADR-033-deletion-is-a-different-principal.md) | Deletion is a different principal |
| [ADR-034](ADR-034-the-threat-model-is-checked-by-the-suite.md) | The threat model is checked by the suite |
| [ADR-035](ADR-035-three-limits-the-model-claimed-and-the-code-did-not-have.md) | Three limits the model claimed and the code did not have |
| [ADR-036](ADR-036-two-bounds-that-live-inside-the-application.md) | Two bounds that live inside the application |
| [ADR-037](ADR-037-the-last-three-rows-are-about-the-deployment.md) | The last three rows are about the deployment |
| [ADR-038](ADR-038-the-security-tab-said-two-things-and-both-were-wrong.md) | The Security tab said two things and both were wrong |
| [ADR-039](ADR-039-real-command-and-control-does-not-keep-perfect-time.md) | Real command and control does not keep perfect time |
| [ADR-040](ADR-040-a-second-step-the-database-cannot-give-away.md) | A second step the database cannot give away |
| [ADR-041](ADR-041-an-answer-is-read-before-anybody-reads-it.md) | An answer is read before anybody reads it |
| [ADR-042](ADR-042-a-session-ends-where-it-is-stored.md) | A session ends where it is stored, and an outage is not a sign-out |
| [ADR-043](ADR-043-the-rules-are-judged-on-what-their-own-sensor-sees.md) | The rules are judged on what their own sensor sees |
| [ADR-044](ADR-044-an-alert-grows-with-what-it-describes.md) | An alert grows with what it describes |
| [ADR-045](ADR-045-what-was-accepted-is-imported.md) | What was accepted is imported |
| [ADR-046](ADR-046-a-signature-that-knows-malware-opens-a-case.md) | A signature that knows malware opens a case |
| [ADR-047](ADR-047-the-sample-brief-stands-on-sample-data-only.md) | The sample brief stands on sample data only |
| [ADR-048](ADR-048-whoever-closes-a-case-can-say-that-a-service-is-expected.md) | Whoever closes a case can say that a service is expected |
| [ADR-049](ADR-049-an-alert-says-what-the-addresses-are-called.md) | An alert says what the addresses are called, and what it measured |
| [ADR-050](ADR-050-a-sensor-says-how-it-is-doing.md) | A sensor says how it is doing, and the queue says when it does not |
| [ADR-051](ADR-051-a-flood-of-alerts-neither-buries-the-queue-nor-stops-it.md) | A flood of alerts neither buries the queue nor stops it |
| [ADR-052](ADR-052-a-source-is-a-page-that-the-search-returned.md) | A source is a page that the search returned |
| [ADR-053](ADR-053-a-case-says-who-worked-on-it.md) | A case says who worked on it |
| [ADR-054](ADR-054-a-page-runs-only-what-was-sent-with-it.md) | A page runs only what was sent with it |
