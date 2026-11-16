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


## Prepared launch, terminal repair and predecessor disposal source

Source dependencies through `77dc5a3b536eabb31ad39617a6a5f9fc0a6b6934` add the host prepared-launch path and close several terminal lifecycle gaps. These are source and bounded local Linux fixture results; they are not installed-helper, actual privileged cgroup/network, same-RAM guest or milestone acceptance.

- Preparation retains trusted helper resource-envelope context, exact source/history, protected root/lane provenance and open payload descriptors. Execution reserves the complete target budget, persists its exact signed authorization, claims once, and repeats checks immediately before the guarded process start. An authorization without a claim or intent remains active with the complete target-copy debt and is barred from legacy mutation consumers. The store/journal orchestration test uses an injected guest backend; it does not prove an actual microVM restore or the positive protected provenance preparation session.
- A real launched journal with a claimed owner can supply a separately signed dead-exit command with exact runtime, prepared hash and launched hash. The host verifies the configured-key historical launch signature and expiry, resolves the protected journals and records the actual exit proof without inventing a running receipt.
- `RepairAuthorization` explicitly binds terminal-only repair to one exact expired launch authorization and the deterministic unchanged-prior-to-v3 claim. The exact terminal intent is durable before a missing claim can be created. Repeated source/retired-attempt process and resource absence is required. Interrupted route/claim/intent repair never launches a guest or releases debt; subsequent quarantine and physical disposal remain separate.
- `TransitionPredecessorDisposalCommand` carries the current transition authority and the unchanged historical V2 retirement. Only its pinned old quarantine is removed. A distinct receipt supplies a standard disposal reference without rewriting a legacy command, receipt, generation or v3 owner. Existing legacy and typed disposal receipts for the same copy cannot both receive credit.
- `PreviousDisposal` explicitly bridges an old interrupted disposal command. An exact protected old intent permits a remaining-subset inventory; if the old issued action never produced an intent, the complete original inventory is required. The observed old-intent presence is bound into the new protected intent and prepared inventory. The old intent remains unchanged.

The guarded process test actually starts and reaps an owned child and verifies retained filesystem object identities. Its cgroup/namespace paths are sentinel files, so it does not qualify real cgroup/network containment. The physical terminal and predecessor tests use real protected directory entries, inode pins, hashes, rename/unlink, store journals and child `os.Exit(93)` boundaries; guest/runtime identities and process/resource inspectors remain fixture evidence where indicated in the test source.

Observed focused results include eight terminal-repair child-death/replay boundaries (19.13 s), four predecessor-disposal child-death/replay boundaries (1.74 s), four interrupted physical-disposal boundaries (2.08 s), the old-intent bridge/refusal matrix (0.85 s), late quarantine replacement refusal (0.24 s), and full physical cleanup consuming the new predecessor reference (1.42 s). Native typed/warm/projection checks passed in 2.451 s; native macOS skips Linux/root fixture bodies. Earlier failures are retained locally: the death-test fixture initially held the parent flock, a new typed directory was initially absent from its exact whitelist, and a cleanup test operation aliased an existing checkpoint identity. Corrections changed the fixtures or named typed path; no public safety constraint was relaxed.

Still required before dispatch: the positive prepared provenance/session path, actual guarded launch with new prepared cgroup/network state accepted by the immediate pre-start checks, full composed CP/grant/helper/node tests and review, real same-RAM restore and the privileged restart/terminal/collection sequence. The predecessor path does not impose a new requirement to dispose old copies before a generation change. Full M0–M7, independent second-host, Android, off-host storage and reliability gates remain open.

The final composed selection on exact source `77dc5a3b` passed all 20 top-level functions (including the subprocess helper function), with the [complete transcript](reports/evidence/transition-host-terminal/linux-composed-77dc5a3b.txt) and [binary/container receipt](reports/evidence/transition-host-terminal/launch-repair-predecessor-77dc5a3b.json). The test binary digest is `918709ac27271be36e831c70bb47091990c8cd68a45f41d8112b5e817964d710`; this is not an installed release claim.

Target artifact-policy consumers are corrected by `6f80985c`: the canonical transition names its approved target policy; successor projection and collection compare that explicit target while retaining the original source manifest policy unchanged. A regression rejects the original source policy even when the inner successor is otherwise valid. Native typed/warm/projection checks passed in 2.409 s. Five affected Linux paths (successor collection, launch core, predecessor full cleanup, late repair authority refusal and unacknowledged exit) passed in 5.00 s; [consumer transcript](reports/evidence/transition-host-terminal/linux-target-policy-consumers.txt). This is source protocol coverage, not privileged guest acceptance.


## Protected preparation session coverage

Source `947dc0f0` adds the positive protected preparation/session fixture. Public preparation still derives host generations and compatibility through the helper's configured observer; only the package-private seam substitutes observations in tests. The fixture writes synthetic historical qualification captures, matching local qualification journals and exact test-key-signed acceptances before command hashes are formed. Root/lane identities and payload descriptors refer to actual protected temporary filesystem objects. This does not qualify a real host generation, cgroup/network, KVM guest or installed helper.

Actual bounded Linux/root execution passed the positive retained-session case (0.39 s), four refusal cases (0.80 s), and expiry/fleet-cancellation cleanup (1.56 s). Preparation preserves the source owner, creates no target route, retains trusted context after the original request ends, and closes borrowed locks, payload/provenance pins and activity entries on expiry or fleet cancellation. Missing envelope, wrong configured issuer, changed observed environment and a missing target qualification receipt fail closed. Native typed/projection tests passed in 2.481 s, with Linux-only bodies excluded on macOS. See the [Linux transcript](reports/evidence/transition-host-terminal/linux-protected-preparation-947dc0f0.txt).

Earlier local fixture failures are retained in `tools/transition-terminal-draft/linux-protected-preparation-{1..6}.txt` under the local agents-cloud-tools evidence root: a 0755 temporary root, mismatched synthetic node ID, expired historical test policy and an assertion that incorrectly expected an existing manager-owned lock to be closed. Fixes corrected test setup and expectations; production checks remain intact. The prior outstanding positive preparation/session item is now covered at this explicit fixture boundary. Actual guarded launch against prepared cgroup/network state, composed transport/accounting review, real same-RAM restore and full lifecycle acceptance remain required before enabling dispatch.


The launch-core fixture is ordered explicitly by `9544ef47`: target prepared/launched journals are absent before execution; its injected backend writes the exact prepared journal before the immediate guard, asserts the launched journal is absent at that boundary, and records launched only after the guard passes. Actual Linux passed in 0.79 s ([transcript](reports/evidence/transition-host-terminal/linux-ordered-launch-core.txt)). This covers the protected no-NIC prepared-state projection boundary, not an actual privileged cgroup or restricted-network intent, guest process start, or microVM restore.


## Read-only recorded terminal ownership

Source `259228ce` and `2e404a4a` add a distinct 30-second ownership-observation request and protected host reader. This reads an existing `transition_exited` owner for one exact accepted running result, including its original signed execution grant and prepared, launched and exit-proof journal hashes. Both the retained runtime and exit runtime must match the accepted runtime, with exit no earlier than its observed start. The configured issuer verifies historical launch authority; fresh observation authorization belongs to the helper transport/control-plane slice. The reader acquires the existing lifecycle gate and directory lock, repeats protected graph/journal validation and returns no inferred exit, repaired journal or accounting credit.

Actual bounded Linux/root fixtures passed graceful-stop and service-shutdown observations with unchanged protected journal bytes, filesystem metadata and retained disk accounting (1.12 s), eight refusal cases (3.35 s), and twelve canonical substitution checks (0.11 s). Refusals include a still-running owner, missing exit/launch/prepared records, wrong issuer, different runtime, expiry and cancellation. The canonical native test passed in 0.559 s. [Transcript](reports/evidence/transition-host-terminal/linux-terminal-observation-2e404a4a.txt).

The exit-producing backend remains injected fixture evidence; observation itself performs real protected filesystem reads and signature checks. This is not live guest exit evidence or permission to release allocations. Composed CP acceptance, transport authorization and full cleanup acceptance remain separate gates.
