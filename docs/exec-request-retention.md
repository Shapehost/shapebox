# Expiring exec request identities

Legacy CLI request names and API keys retain their original durable idempotency
contract and bounded history. They are never automatically deleted or assigned
replacement keys. This includes suspend/resume, machine lifecycle and file requests.

An operator may explicitly choose an expiring exec request name:
`exec-v2-<10-digit Unix seconds>-<32 lowercase hexadecimal nonce>`.
First admission must occur within five minutes of that timestamp, with at most
30 seconds of future clock skew. Retrying the exact name requires the same origin,
user, project, machine and input. The original timestamp never changes on retry.
The corresponding API key preserves that timestamp and has a random 64-hex suffix.
Malformed reserved `exec-v2-` identities fail closed for new requests. Existing
legacy rows and local version-1 files retain their original interpretation even
when their arbitrary keys/names happen to use this prefix.

The replay window is 30 minutes. After it expires, the same identity cannot create
another execution, even if local or server history has been collected. An expired
or uncertain request must not be retried under a newly generated identity: inspect
its original outcome separately. This is explicit bounded idempotency, not an
extension of the legacy indefinite request-name contract.

CLI storage collects only expired v2 exec identities whose `WaitExec` observed a
completed or rejected terminal result. Unknown outcomes and requests used without
terminal observation remain retained. A durable, monotonic rejection watermark
is fsynced before deletion; clock rollback cannot regenerate a collected name.
The existing aggregate 1,024-request budget still includes legacy lifecycle/file
requests and unresolved v2 work. Reclamation does not increase that limit.

The control plane advances its durable project rejection watermark under the exec admission lock, but elapsed time alone never deletes a server execution identity. Helper retirement is available only for original completed v2 results explicitly marked `retirement_version: 1` by the compatible helper. Unmarked pre-upgrade results, legacy requests, rejected results and unknown outcomes remain retained. The request window and eligibility marker are included in their respective command/result hashes; omitted legacy fields preserve old bytes.

The node requests one immutable batch of at most 64 eligible completed entries for a stable helper owner. The control plane records its sequence, node generation, rejection floor, cumulative retired-count frontier and exact original command/result hashes. The immutable batch also carries each original CP completion receipt. Before requesting helper retirement, the node recovers a lost completion reply against its exact command/result hashes, including when expired private bytes are already gone. Missing or contradictory local proof refuses; no guest command is replayed. Fresh signed authorization uses a dedicated exec-retirement scope. The helper durably records the monotonic floor and batch before unlinking only the bound records; partial deletion resumes only that exact batch. A returned receipt acknowledges durable helper collection.

Only after accepting that exact receipt does the control plane transactionally persist its project rejection floor and delete the selected rows. The node then persists its local receipt and delivery floor, removes only matching completed inbox records, fsyncs the directory, and sends a separate acknowledgement. The control plane keeps the latest command and receipt until that acknowledgement, so lost replies cannot silently skip node collection. Lifecycle transitions are fenced while a batch is awaiting acknowledgement. More than 64 completed entries sharing a timestamp are processed over successive batches; unselected entries remain held. A current admissible pending command is newer than the retirement floor.

The existing 1,024 limits remain unchanged. Unknown work can still exhaust them and must fail closed. No new request identity is manufactured to retry expired or uncertain work. CLI collection remains limited to the terminal-observed v2 contract described above; node and server collection additionally require the helper receipt. Private result expiration remains independent from permanent identity collection.

Migration 44 introduced request windows and project watermarks; migration 45 adds default-false helper eligibility and bounded per-owner retirement state. Deploy compatible helper, node and control-plane binaries together. Existing old-helper results are not retroactively eligible. This implementation has focused local protocol, race and PostgreSQL tests; it does not itself establish installed sustained-network acceptance or upgrade live lab state.

### Inspecting node state between bounded execution cycles

The Linux worker takes a shared, nonblocking lock on the node state directory
before polling for retirement. It keeps that descriptor until the cycle ends,
including any helper call, receipt processing and journal sync. The separate
`lock` file stays exclusively held for the client lifetime. If a cooperating
observer already holds the directory exclusively, the worker backs off before
contacting the control plane or changing the rejection floor. After release,
the next cycle runs the normal retention and recovery checks.

An observer must independently verify a participating agent build, the live
directory and the service identities. Taking a directory lock alone cannot
establish cooperation from an older binary. Bound the observation and keep
checking for unrelated writes, including heartbeat and certificate changes.
The lock covers only bounded execution cycles. It grants no upgrade authority
and does not quiesce other workers.

### Lifecycle admission while helper retirement awaits acknowledgement

Migration 46 preserves the existing lifecycle fence and adds a specific PostgreSQL diagnostic identity. Suspend, Stop, Delete and checkpoint-delete return HTTP 409 with `error: exec_retirement_pending`, `admission_status: not_admitted`, and `retryable: true` only after that exact fence refusal and successful transaction rollback. Generic constraint violations, conflicts, server failures and transport uncertainty do not carry this proof. Existing successful idempotency replay remains available.

The user client retains the original request file, body and idempotency key without caching this temporary refusal as a permanent rejection. `shapebox` emits the exact three-field JSON proof on stderr and exits 75; it does not retry internally. A bounded caller may retry that same named lifecycle request only after validating this exact signal. Resume and Start cannot overlap a newly selected retirement batch because selection requires the machine to be both desired-running and observed-running; their existing admission behavior is unchanged. This protocol does not permit retrying an uncertain guest command or bypassing the node acknowledgement barrier.
