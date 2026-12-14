# Reboot collection hashing budget, 14 December 2026

**A fresh collection can require up to 384 GiB of logical reads under
one grant of at most 120 seconds.** At that ceiling, even 3.2 GiB/s of
sustained read-and-hash throughput leaves no time for other work. The
128 GiB inventory limit alone cannot establish that an installed node
can finish. This [CKP-28](../security/findings-register.md#ckp-28)
assessment follows the Linux helper source. It includes no hardware
measurement or installed acceptance.

## What must fit

The [control plane](../../internal/machines/reboot_collection.go) signs
a [collection grant](../../internal/executiongrant/checkpoint.go) until
the earlier of two minutes from issuance and the active registration or
repair expiry. Transport, decoding and local checks consume that window.
The [helper handler](../../internal/localhelper/runtime_reboot_collection.go)
sets its context deadline to grant expiry. The 125-second socket client
timeout, [130-second server write timeout](../../internal/localhelper/server.go)
and [160-second node command budget](../../cmd/node-agent/reboot_retirement.go)
cannot extend it. An earlier cancellation can shorten it.

Let **R** be the sum of regular-file lengths across the registered root,
including peers, and **S** the regular-file lengths selected for collection.
Use logical lengths even for sparse disks. Cached reads still require
SHA-256 processing. The [inventory reader](../../internal/hostruntime/reboot_inventory_linux.go)
runs both `snapshot.walk` and `second.walk` before the intent, comparing
digests. Each walk permits up to 128 GiB and 16,384 directory entries.
The final metadata revalidation adds no payload pass. The
[collection helper](../../internal/hostruntime/reboot_collection_linux.go)
then hashes the selected files once in quarantine before publishing the
marker. It compares their recorded stat data again at unlink. The
[plan](../../internal/hostruntime/reboot_collection.go) also limits selected
resources to 16,384 and their JSON to 8 MiB less 64 KiB.

| Durable state at entry | Hash work before deletion | Ideal minimum rate at 120 s |
| --- | --- | --- |
| Fresh, through publication of intent only | 2R, up to 256 GiB | 2.13 GiB/s |
| Fresh, through quarantine verification in the same attempt | 2R + S, up to 384 GiB | 3.20 GiB/s |
| Intent present, no marker | S, up to 128 GiB | 1.07 GiB/s |
| Marker present, deletion interrupted | All surviving selected bytes, up to 128 GiB | 1.07 GiB/s |
| Durable helper result | No payload reads on receipt replay | None |

Rates are rounded at the byte ceilings. The first two rows overlap.
For a 32 GiB root with 8 GiB selected, a fresh attempt reads 72 GiB.
With 90 seconds available for hashing, that takes 819.2 MiB/s. Use
measured time for each pass when cache effects differ. Allow for grant
delivery, observation, directory traversal, process scans, journal and
directory syncs, deletion and receipt publication. The helper also
serializes recovery operations with an exclusive registry lock.

## Retry decisions

- After a lost response, check [recorded status](../../internal/machines/reboot_collection_status.go)
  and the [node receipt](../../internal/nodeclient/reboot_collection.go).
  A running operation can already have a durable helper result. Keep
  the same operation ID and preserve its journals and holds. A committed
  result ends execution and the control plane refuses another grant.
- Before intent, both root walks must finish in a single attempt. After
  intent, the helper can resume the planned moves and skip both walks.
  Before the marker, the entire planned tree must be present. After the
  marker, completed removals count as progress. Each invocation verifies
  all remaining regular files before deleting any more. An interrupted
  hash carries no credit into the next attempt.
- Request fresh authority for the same operation while the active
  window and generation still qualify. Generation zero requires the
  registered current generation. When that window expires or a later
  boot requires repair, an administrator can open the next repair
  generation for the same command. The store issues ten-minute windows,
  up to 16 generations. Replaying a generation returns its existing
  window. The store allows at most 1,024 grants across the operation.
  Every grant still has the two-minute ceiling.
- Stop repeated attempts if either uninterrupted phase exceeds a fresh
  grant. Preserve the root and accounting holds for review. A repair
  window cannot combine partial hashes. For installed qualification,
  record root, selected and remaining logical bytes, grant time left on
  entry, cold and warm pass durations, journal progress, and elapsed time
  through receipt publication on a disposable root. Verify that expiry
  during quarantine proof leaves surviving files intact and that the
  same operation settles exactly once after a successful retry.

## Local cancellation and expiry rehearsal

At revision `518090cf6`, cancelling immediately after the owner move
still allowed a second rename. Cancelling after the final route unlink
still allowed removal of the quarantine directory. Revision `0ba2d3e72`
checks cancellation and the exclusive grant deadline inside the
[collection helper](../../internal/hostruntime/reboot_collection_linux.go)
immediately before registry and quarantine directory creation, renames,
file unlinks and directory removals. Directory removal gets a fresh check
after recursive work and syncs. An already issued syscall can still finish.

The [Linux fixtures](../../internal/hostruntime/reboot_collection_linux_test.go)
used a disposable root, signed grants, a retired owner and an unrelated peer.
They ran as root on Linux ARM64 in a network-disabled container with a
synthetic machine ID, private scratch space and an init process.

- `TestRebootCollectionCancellationStopsNextMutation` passed at six
  boundaries from quarantine creation through the last route unlink.
  Retrying the same command under its still-valid grant completed cleanup.
- `TestRebootCollectionGrantExpiresDuringProgress` used Go's test clock
  to reach the exact grant deadline after the owner move, after rename
  syncs before verification, and after the last route unlink. All three
  attempts stopped. A fresh grant for the same operation completed each retry.
- All nine cases checked peer contents and identities before retry, then
  checked receipt validity, removal of selected storage, peer inventory
  and the admission fence. Native owner-lock and collection tests passed,
  as did Linux AMD64 vet for `./internal/hostruntime`.

## Expiry partway through quarantine verification

At revision `26e403d4e`, `TestRebootCollectionGrantExpiresDuringQuarantineRead`
ran five times in the same isolated Linux ARM64 setup. Each repetition
started from three durable states on separate synthetic roots.

| State before verification | State retained at expiry |
| --- | --- |
| Renames synced | Intent present, quarantine marker absent |
| Quarantine marker synced | Marker present, deletion pending |
| Data disk already removed | Marker present, root disk still pending |

A test-only observer advanced Go's test clock to the signed deadline
after the first 32 KiB read from a 256 KiB root disk. All 15 attempts
returned `context.DeadlineExceeded` before another read or deletion.
The peer files retained their identities and contents, and no receipt
appeared. Each fresh grant for the same operation reread all 256 KiB
before further deletion. Replaying the completed command returned the
same receipt without reading payloads or making another removal.

The clock advanced after a successful kernel read and before the next
chunk. An already blocked kernel read may still take time to return.
The small sparse file measures no physical throughput. CKP-28 still
needs installed owner ordering and the cold and warm timings above.
No installed hosts, reservation holds or grant limits changed.
