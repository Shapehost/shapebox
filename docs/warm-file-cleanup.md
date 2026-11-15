# Historical file cleanup after warm resume

Status: bounded installed acceptance passed in run `service-split-d5b51cbf1b94` at `57dd1cf` with normal cleanup; see the [validation report](reports/m5-warm-file-cleanup-2026-11-15.md). This increment enables narrowly scoped cleanup and metadata reconciliation for an existing file transfer after managed checkpoint resume; it does not enable old-generation file access. M5 and the full M0–M7 goal remain open.

## Authority contract

The original transfer command, command hash and transfer ID remain immutable. A separate signed `WarmCleanup` envelope binds that command to the current runtime and an ordered chain of checkpoint IDs, manifest hashes and exact source/target runtime tuples. The envelope is bounded to 32 hops and 64 KiB. Every hop advances machine generation by one and uses a distinct assignment/start operation; the new assignment epoch is 1, matching checkpoint resume semantics. Project, machine, node, node generation, guest boot and file-agent epoch stay bound. Missing or unsupported lineage fails closed and retains the transfer hold.

The two new scopes authorize release or metadata lookup for at most 30 seconds. Neither permits preparation, bytes, commit, renewal, new tickets or machine launch. An expired original transfer can be cleaned with fresh cleanup authority. The control plane selects the current target from completed checkpoint receipts; callers cannot nominate a different machine. Selection does not lock the machine after taking a transfer lock, avoiding inverted lock order. Concurrent lifecycle changes can stale the selected envelope; the helper independently rechecks it under lifecycle serialization.

The helper verifies the entire protected warm lineage from its disk owner, including predecessors before the transfer began, exact source and intermediate resume exits, current ownership and live process identity. It discovers the actual guest file-agent epoch before forwarding the original command. Cold ancestry, unresolved transitions, stopped/recovered history and identity drift are conservatively refused. This is trusted enrolled-node receipt and protected-helper evidence, not independent cryptographic host attestation.

## Staging and successor protection

Historical cleanup never broadly cancels current file work. Live data/control operations return busy; joined handles can be cleared. Guest release retains its existing exclusive slot and journal lock, exact command and allocated payload inode validation, durable release intent, private payload unlink, fsync and terminal receipt. It does not remove a destination by basename. Unknown entries, replacement, ambiguous publication or missing ownership remain recovery conditions.

Metadata lookup gives no right to read the captured file. The original command and terminal receipt still govern CP accounting; selecting an envelope, an absent status, transport failure or stale-target refusal cannot release a hold. System cleanup rotates unavailable targets rather than allowing one stale transfer to monopolize delivery. Committed transfers remain excluded from automatic cleanup.

## Acceptance requirements and remaining qualification

Focused source tests cover scope/expiry separation, changed command/target/manifest, broken or repeated lineage, multiple new assignments with epoch 1, maximum transport bounds, protected graph checks, actual epoch mismatch and successor stream preservation. PostgreSQL tests must cover historical receipt reconciliation, concurrent lifecycle selection, system cleanup retries and unrelated hold preservation. Exact commands/results belong in the validation report.

The installed fixture must hold a real partial upload, acknowledge actual guest disk writes, perform signed suspend with joined I/O cancellation, and resume the same RAM process. It must refuse old data authority, reconcile/release the exact original staging, demonstrate successor work and same-name destinations remain untouched, replay a lost release response, and finish typed checkpoint deletion plus ordinary network/account cleanup. No database backdating, fabricated receipts or manual guest journal edits may substitute for these observations.

If cleanup refuses, retain the original failed result and storage holds. Do not rewrite the old command to the new generation, delete staging by path, or interpret metadata lookup as data authorization. Any separately authorized maintenance must have its own evidence and cannot convert a failed normal run into a pass.

## Isolated installed fixture (bounded acceptance passed)

The source fixture uses `--checkpoint-file-io --managed-checkpoint --runtime-install-policy --linux-product-candidate DIRECTORY --snapshot-initrd FILE`. It excludes preview, idle and ACK modes, enables the file relay before installation, and preserves the existing two-cycle 64 GiB free-space preflight. Both guests must report an active file-stream service through authenticated execution before I/O starts. The current full guest binary, not the historical minimal clock-only guest, is required.

A dedicated issuer profile avoids blocking checkpoint CLI operations on the client profile lock. The client sends one 64 KiB chunk of a declared 1 MiB PUT and leaves the stream open without a terminal frame. This is not a protocol acknowledgement: independent authenticated guest execution verifies exact payload bytes, allocated inode and original journal command. Closure must occur after signed Suspend begins and before the captured live attachment expiry, excluding ordinary lease/client timeout as evidence. A separate bounded shell writer appends sequence records, fsyncs the file, and publishes an acknowledgement; its PID/start ticks/boot and advancing RAM sequence must survive both cycles.

The original partial stage remains through two warm resumes, with old data tickets denied. Explicit release must start with at least 30 seconds left on the original command, avoiding automatic expiry cleanup masking the operation. After its exact released receipt, a new partial transfer uses the same basename. Replaying the old terminal receipt must leave the new stream and payload unchanged, followed by explicit cancellation and payload/hold checks for both transfers. Because only one unresolved guest stage is allowed, this live replay is a CP terminal-response preservation test, not a concurrent helper-busy proof. Helper busy/no-cancel behavior is tested separately. No lost-response injection is claimed in this fixture.
