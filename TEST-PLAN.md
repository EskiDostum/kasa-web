# Test Plan

## Standard basis

This plan uses ISO/IEC/IEEE 29119-style test planning concepts and ISTQB terminology:

- test levels: component, integration, system, acceptance;
- test types: functional, security, negative, recovery, performance smoke, and maintainability;
- test basis: security requirements, API contracts, browser behavior, SQL schemas, and risk scenarios;
- exit criteria: all tests pass, no unassessed High/Critical findings, and traceability coverage complete for changed risk areas.

This repository does not claim formal certification. The plan defines processes and evidence suitable for an ISO/ISTQB-aligned software-quality program.

## Objectives

1. Prevent unauthorized authentication and device approval.
2. Preserve vault confidentiality and integrity across writes, conflicts, password changes, imports, exports, and restores.
3. Prove origin/CSP/cookie controls and sensitive-data caching behavior.
4. Verify recovery and rate-limit behavior.
5. Prevent regressions through repeatable automated tests.

## Scope

In scope:

- password verification and password rotation;
- vault payload validation and revision guards;
- device challenges and setup/recovery codes;
- conflict resolution and history restore;
- Origin/Fetch Metadata, CSP, cache, and cookie controls;
- SQL schema and migration behavior;
- HTTP health/static/API behavior.

Out of scope for the current suite:

- penetration testing against third-party Turso/Render infrastructure;
- hardware-backed WebAuthn/passkey equivalence;
- load testing of PBKDF2 under distributed traffic;
- browser compatibility beyond the project runtime.

## Test levels

| Level | ISTQB style | Example |
|---|---|---|
| Component | unit | hash parsing, secret comparison, history compatibility |
| Integration | API/Turso boundary | HTTP routes, Turso SQL arguments, revision updates |
| System | end-to-end browser/API | login, device approval, vault import/export, restore |
| Acceptance | operational scenario | recovery with setup code and valid password |

## Entry/exit criteria

Entry:

- Node.js 20+;
- dependencies installed;
- schema/migration files available;
- test process isolated from production secrets.

Exit:

- `npm test` passes;
- no test failures;
- all security/quality requirements in the matrix have at least one passing test;
- no live tokens or passwords appear in test output;
- schema changes pass SQLite validation.

## Defect handling

- severity: Critical, High, Medium, Low;
- priority: immediate, next release, scheduled, deferred;
- a security test failure blocks deployment;
- failing tests must identify the requirement ID, not only an implementation detail.
