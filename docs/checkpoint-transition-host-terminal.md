# Transition host terminal, disposal and cleanup source validation

This is source and local Linux fixture evidence through `a0fd9b28ac8f8362bbd848cbd79bdc162b9749af`, not installed guest acceptance. It extends the typed store lifecycle with separate privileged executor protocols. CP admission, grants, helper routes and node dispatch must be composed and reviewed before exposing execution. No remote host, application, service or lab database was changed by this work.

## Exact terminal paths

- Graceful stop and service shutdown preserve the typed resume identity and actual runtime exit; successor suspend keeps its separate typed ownership and collection edge.
- A never-launched attempt refuses every prepared or launched journal and any extant runtime resource. Exclusive sessions pin the actual helper, workspace and partial copy. A durable intent and inventory precede quarantine; the typed retirement never fabricates an exit. Physical disposal remains a separate signed operation.
- A prepared attempt without a durable launched record uses `TransitionAmbiguousCommand`, not the never-launched label. It binds the exact original `TransitionResumeExecution`, signed grant hash and expiry, immutable prepared record, and original v3 claim. Historical authority is verified with the helper's configured public key, never a request-supplied verifier key. The session repeats protected journal verification before and after absence observation.
- Ambiguous absence requires the exact retained cgroup identity, an empty cgroup2 leaf, absence of the original helper numeric PID, and a bounded inventory of every process task's real/effective/saved/filesystem UID. Existing backing and network/namespace verifiers remain active. Unsupported or unreadable observations fail closed. No synthetic launched process or exit proof is constructed.
- Ambiguous quarantine retains runtime resource handles and debt. Its distinct disposal path validates and drains the exact prepared resources, persists a command-bound resource-drained receipt, and only then unlinks the pinned copy. A crash after resource drain can repair while all backing remains; a crash during unlink requires the durable drain receipt and repeats current absence checks.
- Full cleanup requires exact terminal/disposal edges for never-launched or ambiguous attempts. Current authority follows the latest attempted target generation; original writable disk deletion remains anchored to the latest successfully established runtime. Source checkpoint and original disk bytes survive quarantine/copy disposal and are removed only by full cleanup authority.

Protected resource readers retain their original default path. An internal boolean permits only the dedicated ambiguous-quarantine directory for repair, with unchanged prepared object identities. Ordinary runtime paths and legacy validators are not relaxed.

Complete typed cleanup commands use a dedicated 256 KiB bound; a single ambiguous edge measured about 73 KiB. Legacy prelaunch limits remain 64 KiB. Transport adapters must budget the cleanup payload plus their bounded grant envelope. Ten-minute preparation sessions do not extend execution authority: helper delivery must intersect the caller context with the fresh signed grant deadline.

## Observed tests

Linux tests used a static ARM64 test binary, diagnostic image `sha256:8efafb5922b98d5effdccb914f7848c556bdfe45d954a6e2b06b850a6ce52db8`, root inside a read-only container, `--init`, no network, no privileged mode/KVM, 2 CPUs, 2 GiB memory, and bounded private `/run` tmpfs. The sole host bind was the read-only test binary directory. Snapshot payloads, hashes, prepared backing inodes, durable metadata, rename, physical unlink and store transitions are real temporary filesystem operations. The executor fixtures explicitly inject helper provenance/current process/cgroup observations and resource drain; they do not prove actual jailed process death or real cgroup/network teardown.

| Check | Observed result |
| --- | --- |
| Never-launched quarantine/disposal, cancellation and historical-anchor cleanup | Six top-level tests and ten boundary subcases passed |
| Never-launched process death | Child `os.Exit(93)` at five quarantine and four disposal boundaries; reopened repair and exact receipt lookup passed in 8.73 s |
| Ambiguous authority substitution | Changed grant signature, prepared record, launched journal and canceled call all refused before quarantine mutation; 2.14 s |
| Ambiguous process death | Child `os.Exit(93)` at five quarantine and six disposal boundaries, including resource-drain publication and partial unlink; repair passed in 40.95 s |
| Mandatory execution journal | Eight affected Linux lifecycle paths passed, including missing-journal and payload-substitution refusal, dead exit, graceful stop, successor collection and full cleanup |
| Final thread inventory and full ambiguous cleanup | Ten inventory cases including a different task UID, malformed/oversized metadata and cancellation passed; historical-anchor physical cleanup passed in 10.51 s |
| Native focused typed/warm/projection tests | Focused typed/warm/projection command passed in 1.950 s; Linux/root fixture cases skip on native macOS |

Native command:

```sh
TMPDIR=/tmp CGO_ENABLED=0 go test ./internal/hostruntime -run 'TestTransition|TestWarmCleanup|TestCheckpointProjection' -count=1
```

[Retained test transcripts](reports/evidence/transition-host-terminal/) contain the actual bounded Linux results. The final tested tree's Linux test binary SHA-256 was `1b482aaa2a31f9d26b7cfa54e2def21e0ba63852af2ba0543def7c2aa9d12754`; this is a test-binary digest, not an installed release/VCS-stamp claim.

Earlier development failures were investigated: a typed directory was initially outside the existing whitelist; the full cleanup envelope exceeded the legacy 64 KiB bound; and the final warm-cleanup runtime check still selected only the legacy receipt map. Dedicated typed paths/caps and exact typed runtime selection corrected these without normalizing v3 into legacy DTOs.

## Remaining acceptance gates

The immutable execution-authorization journal is now mandatory for every durable v3 running receipt; actual disk fixtures persist signed exact-session grants. Eight affected Linux lifecycle tests passed, including missing-journal and substituted-payload refusal. Accounting validates exact metadata bindings; execution authority still requires configured-key cryptographic verification at mutation boundaries. Complete composed CP/grant/helper/node tests and peer review remain necessary. Actual privileged cgroup/namespace/resource observation and drain, real same-RAM restore, successor capture, service restart, terminal reconciliation and cleanup must pass on an authorized fresh supported installation. These tests do not close M0–M7, independent second-host recovery, Android cycles or long-running reliability gates.

The original retained `13345` checkpoint lacks required historical resource-envelope/protected-generation evidence and remains unsupported for transition. Nothing here supplies missing historical provenance, authorizes reseeding or re-enrollment, or claims that old checkpoint was resumed.
