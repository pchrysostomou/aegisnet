# ADR-053 — A case says who worked on it

- Status: accepted
- Date: 2026-12-29
- Amends [ADR-024](ADR-024-incident-api-workflow-enforcement-and-analyst-text.md) (what a timeline entry and a note say)
  and [ADR-032](ADR-032-the-report-changes-nothing-and-escapes-everything.md) (what the exported document holds)

## Context

Every analyst may close a case, write on it and move it. The case kept what was done and did not say by whom. A note stood
there without its author, and "Status changed from new to closed_benign" could have been anybody's. The audit trail knew, as
an id, and only an administrator may read that.

With two analysts, whom to ask is the first question about a closed case. Somebody who was given the published version and
asked what a stranger would think of it found this on 29 December 2026.

## Decision

1. **A timeline entry carries the name of whoever did it, a note the name of its author**, and a row of the audit trail the
   name of the account or of the sensor's access. Whoever may read the case sees them, on the page, over the API and in the
   exported document.
2. **What nobody did has no name.** An alert that fired and a case that opened beside another one are the system's work.
3. **A name is looked up when it is read.** The rows go on holding the id alone. No name is stored twice, a new one counts
   everywhere at once, and what was done before this version is named as well.
4. **An operator gives the name and can change it**: `make create-user … NAME="Maria P."` and
   `make change-user EMAIL=… NAME="Maria P."`. Without one, it is the part of the address before the `@`, as before. A name is
   one line of at most 64 characters, and none of them may be invisible or turn the writing around.
5. **A name is not proof of who it was.** Two accounts can have the same one. So the audit page keeps the id below the name,
   and a change of name is on record as `user.changed` with `renamed: true`. The old name is not in that row, because the
   row stays and somebody's name may have to go.
6. **The model learns no name.** The packet for a brief says that a note was added and which status a case has moved to. A test
   sends one and looks for the name, the id, the note and the reason in it.

## Consequences

- The exported document names people. It always held their words, and its first paragraph now says that it holds their names
  too. Whoever hands it on hands on both.
- A viewer learns who the analysts are.
- There is no migration: the ids have been in the tables since the first case.

## What was not done

- **Giving a case to somebody.** `incidents.assigned_to` is reserved for that, and nothing sets it. The status says that
  somebody is at work and the timeline says who, which is enough until two people start on the same case in the same minute.
- **A page to manage accounts.** Whoever may create or rename an account has a shell on the machine
  ([ADR-016](ADR-016-authentication-rbac-audit-and-rate-limits.md)), and a page for it would have to be defended from
  everybody else.
