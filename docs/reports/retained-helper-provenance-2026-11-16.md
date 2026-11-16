# Retained helper provenance review

Read-only checks linked the original failed run to its retained source bundle. The launcher intent names source `f5b8f616bf0b581c7e9f1a72b555c482be931856` and source-manifest SHA-256 `50c127818fc07781af4709e7751f3ab71d9bb62f8f759f9d0c1660b30420fe0e`. The remote manifest still matches that digest. Its observer and service harness entries match both retained files; the observer also matches the frozen Git source. The harness digest matches the failed report's recorded harness digest.

[Source observation](evidence/retained-helper-provenance/source-observation.txt) and [stage receipt observation](evidence/retained-helper-provenance/stage-observation.txt) preserve the exact public hashes. The retained stage receipt binds the same source manifest; its own digest is `b8b50e6ce3b451abf52e84f9444207641d39ea72f21001476f074ccdab10d08f`.

The previously verified release receipt has `helper_detached: true`, `completed: false`, and `external_witness_verified: false`. In the frozen observer implementation, the debugger variable is assigned only after the constructor returns. That constructor checks the executable inode/device against the pinned, hash-verified binary and validates its symbol mapping. The frozen release path emits `helper_detached` only when this debugger exists. Together, these records support an administrative inference that the historical helper identity checks completed. They do not prove that the network breakpoint was reached or that a microVM resumed successfully.

The release receipt lacks original helper PID/start ticks. The current original binary's inode is a present observation, not independent proof of historical inode continuity. No PID, start time or successful resume is reconstructed from these records. Hash agreement also does not constitute remote attestation against a compromised privileged host.

## Execution boundary

This is an evidence review, not an installed retirement policy. A scoped administrative attestation must bind the original report, release receipt, source manifest, audited helper binary contract, exact checkpoint/resume command and current retained ownership before signed retirement delivery.

The ordinary helper entry point is unsuitable for a separate recovery service: it initializes delegated cgroups and enforces its ordinary systemd service identity. A dedicated recovery-only helper is being implemented; it must open existing retained state without creating a new fleet, publishing generation, qualifying the node or enabling ordinary runtime routes. The node and helper remain stopped. No retirement, disposal, resource release or warm-resume acceptance follows from this review.
