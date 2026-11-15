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

The control plane holds its project exec admission lock while advancing a durable
watermark, deleting terminal completed/rejected v2 rows after command and private
result expiration, checking capacity and admitting a new command. Pending and
unknown outcomes remain held. The request window is included in the command hash;
legacy command JSON omits it and retains its prior canonical representation.

The node reclaims only expired v2 inbox records with an exact accepted CP completion
receipt and a completed/rejected outcome. It persists a monotonic delivery rejection
watermark before unlinking identities, then fsyncs the directory. The same floor also guards retained pending commands before authorization or
helper execution; control-plane delivery and grant issuance enforce the project
floor. Existing results may still be acknowledged. Missing receipts,
unknown results and legacy records remain held. The cap remains 1,024.

This slice does not retire helper-owned exec journals: their separate 1,024-per-owner
bound remains. A long-lived owner can still exhaust it and must fail closed. The
100-cycle harness must measure both owner journals before admission and show that
its per-owner command budget fits; rotating machine generations alone does not
prove journal rotation. This does not establish unrestricted sustained exec throughput. A future helper
retirement protocol needs exact completion authority and its own crash/replay proof.

Migration 44 adds request-window metadata and project rejection watermarks. Deploy
compatible control-plane and node/CLI binaries together; old strict decoders need
not accept v2 commands or journals. No live lab state is upgraded by these changes.
