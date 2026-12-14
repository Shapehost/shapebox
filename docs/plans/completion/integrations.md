# Optional server integrations

**[Independent review](../../design/independent-client-review.md) completed for existing interfaces.** The [queue](integrations.csv) records bounded design or test results for X01–X12. X13 remains open for enabled integrations, upgrades, rollback and installed acceptance. No delegated grants were enabled.

The remaining design reviews cover [event streams](../../design/resumable-change-feeds.md), [interactive transports](../../design/interactive-client-transport.md), [file access](../../design/scoped-file-access.md) and [pool administration](../../design/pool-operator-apis.md).
 These 13 briefs extend the [completion plan](README.md) for self-hosted operators and independent API consumers. They do not change the 50 tracker tasks or the eight milestone gates. Each proposal needs a documented use case, security review and compatibility decision before implementation. Reuse an existing interface when it meets the requirement.

## Boundaries

- The standalone system must install, upgrade, run and recover without a partner account, hosted API, callback, billing service or external telemetry. The operator decides which integrations are enabled. Run the existing CLI and browser checks with all optional features off and on.
- The core owns machine and host authority, identity checks, resource isolation, durable state and truthful lifecycle events. Applications own workflow orchestration, product-specific roles and presentation, pricing and external integrations. An adapter may narrow access. Only the core can grant access to core resources.
- Design for a second independent consumer. Keep private schemas, endpoints, fixtures, trial data and credentials out of the public tree. Publish only generic contracts and synthetic examples after review.
- A server client must authenticate separately and act with bounded user authority. Never convert an arbitrary Authorization header into an exemption from browser protections. Use separate grant handling and reject ambiguous credentials. Keep socket ticket redemption separate from token issuance.
- Provisioning, persistence, execution and live snapshot changes require their own migration, rollback and installed qualification. A support claim is limited to the exact version, deployment mode and capabilities proven.

## Dispatch

Use the [shared handoff](delegation.md) with one card and the [supplemental queue](integrations.csv). Prerequisites apply to implementation. Coordination names identify original owners to consult before reserving files. They are not additional approvals. X01 can start design in parallel with S01 and S02 after authorization. Schedule S11 early. Do not assign X13 to an author of the change being reviewed.

<a id="x01"></a>

### X01 · Server-client trust model

- **Prerequisites** — Baseline confirmed
- **Coordinate with** — S11 S37 S41
- **Work** — Document a disabled-by-default server integration, registered client identity, person and project authority, credential lifetimes, revocation paths and failure cases. Review the HTTP, event and socket boundaries before implementation.
- **Evidence** — Reviewed data-flow diagram, client compatibility table, abuse cases and negative authorization fixtures. No credential appears in a URL, browser payload or log.

<a id="x02"></a>

### X02 · Delegated sessions

- **Prerequisites** — X01 S11
- **Coordinate with** — S37
- **Work** — Specify and implement the approved server-only grant and exchange, audience and scope checks, credential rotation and remote sign-out. Require client authentication before issuing a person-scoped grant. Preserve step-up, policy refusal, quotas and audit attribution.
- **Evidence** — Wrong audience, expired, revoked, ambiguous and mixed credentials fail. Browser login, exact Origin, CSRF, existing CLI and operator recovery still work. Revoke active streams.

<a id="x03"></a>

### X03 · API compatibility

- **Prerequisites** — X01
- **Coordinate with** — S42 S34
- **Work** — Document versioned discovery, supported features, maintenance, error codes, correlation, retry timing, list limits and cursor consistency. Extend only missing generic reads. Do not silently change existing response shapes.
- **Evidence** — Contract fixtures across versions, redacted errors, stable paging during concurrent writes and rejected unsupported query fields. Old clients pass unchanged.

<a id="x04"></a>

### X04 · Replay protection and limits

- **Prerequisites** — X01
- **Coordinate with** — S11 S36 S34
- **Work** — Review per-principal, client, operation, resource and project key scope. Preserve existing replay semantics where safe. Define expiry, durable accounting, shared request budgets and explicit handling for sensitive one-time responses.
- **Evidence** — Cross-user and cross-project replays, changed bodies, concurrency, restart and expired authority cannot disclose secrets or duplicate side effects. Prove trusted address handling and retry signals.

<a id="x05"></a>

### X05 · Portable accounts and memberships

- **Prerequisites** — X01
- **Coordinate with** — S11 S37
- **Work** — Design optional identity-provider and notification interfaces, delegated project reads, role changes, invitations, identity recovery and session inventory. Keep local provisioning available without an external service. Separate approved features into reviewed changes.
- **Evidence** — Demonstrate disabled mode, last-owner protection, single-use verification, prevention of account enumeration, revocation and strict isolation between projects.

<a id="x06"></a>

### X06 · Machine inventory and policy

- **Prerequisites** — X03
- **Coordinate with** — S13 S14 S42
- **Work** — Expose truthful permitted metadata, operation state, failure attribution, expiry policy, eligibility and release reasons. Map existing machine reads before proposing new APIs. Keep runtime suspend as the default.
- **Evidence** — Paged reads match authorized inventory. Failed cleanup remains visible. Suspension, optional expiry, concurrent use and retry have distinct tested outcomes.

<a id="x07"></a>

### X07 · Resumable change feeds

- **Prerequisites** — X02 X03
- **Coordinate with** — S34 S36 S37
- **Work** — Define bounded durable cursors for project and operator changes with permission checks on reconnect and during streaming. Separate sanitized activity from privileged audit records.
- **Evidence** — Prove restart, gaps, resync, backpressure, independent client budgets and live revocation. No cross-project or cross-pool events.

<a id="x08"></a>

### X08 · Interactive client transport

- **Prerequisites** — X02
- **Coordinate with** — S18 S20 S21
- **Work** — Specify terminal, desktop and preview protocols for an approved client relay. Bind short-lived tickets to principal, machine, session and mode. Retain origin checks. Document close reasons, viewer limits and control transfer.
- **Evidence** — One-use tickets resist reuse. Wrong origin, stale control and revoked sessions fail closed. Require guest evidence for keyboard, touch and disconnect behavior before claiming support.

<a id="x09"></a>

### X09 · Scoped file access

- **Prerequisites** — X02
- **Coordinate with** — S19 S38
- **Work** — Design bounded directory reads and time-limited downloads with opaque scoped handles. Keep file size and resource limits explicit. Do not publish arbitrary host paths.
- **Evidence** — Verify traversal refusal, symlink changes, revoked access, interrupted reads, integrity, expiry and cleanup with two projects.

<a id="x10"></a>

### X10 · Pool and operator APIs

- **Prerequisites** — X02 X03
- **Coordinate with** — S12 S14 S34 S04
- **Work** — Model scoped pool operators, allocation reasons, reservations, admission limits, host qualification, enrollment, drain and removal. Reuse trusted host lifecycle checks and authority.
- **Evidence** — Prove cross-pool denial, last-operator recovery, stale capacity behavior, safe drain under load, ticket expiry and audited rollback.

<a id="x11"></a>

### X11 · Snapshot portability and visibility

- **Prerequisites** — X03 S22
- **Coordinate with** — S23 S24 S25
- **Work** — Define scoped read access, measured storage, dependencies, deletion receipts and portable restore eligibility. Evaluate live capture as a separate gated capability with explicit consistency semantics.
- **Evidence** — No live capture claim from stopped-machine tests. Require isolated restore with source absent, reference checks, failure cleanup and capacity reconciliation. Preserve safe teardown.

<a id="x12"></a>

### X12 · Usage and execution evidence

- **Prerequisites** — X03
- **Coordinate with** — S15 S16 S34 S37
- **Work** — Define replayable usage intervals and an authenticated guest job lifecycle with bounded output, cancellation, exit attribution and explicit supported image capabilities. Keep commercial pricing outside.
- **Evidence** — Demonstrate restart-safe deduplication, accurate units, cleanup after lost contact and denial on unsupported images. Verify execution on an approved installed candidate before advertising it.

<a id="x13"></a>

### X13 · Independent client compatibility review

- **Prerequisites** — X02 X03 X04
- **Coordinate with** — S41 S43
- **Work** — Use an independent client and a standalone install. Review every proposed extension as it lands, including enabled and disabled modes, compatibility, audit, migration and rollback. Repeat affected checks at candidate freeze.
- **Evidence** — Return a versioned support matrix with evidence for each claimed feature and withheld claims for missing work. Installation, upgrade and recovery work with all integrations absent.
