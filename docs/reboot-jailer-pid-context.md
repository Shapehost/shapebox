# Retained jailer PID context

The read-only inventory reader accepts an observed `firecracker.pid` only at the exact jail root derived from a validated prepared ownership record. Its canonical decimal bytes must equal that runtime's validated launched receipt PID, be between 1 and 2147483647, and contain no sign, padding, whitespace or newline. The file remains a regular, single-link, protected inode with its original content hash in the graph. Its graph dependency points to the exact launch record.

The file must be mode0600, UID0, and have the captured owner-directory helper GID. The runtime UID does not own this jailer-produced file. In the retained 442922 capture all four files are root:61002, and all four raw values exactly match their original launched receipts. The inspector's current group is not historical provenance.

The pinned Firecracker jailer producer writes the decimal PID without a newline through `save_exec_file_pid`: [pinned jailer source](https://github.com/firecracker-microvm/firecracker/blob/d83d72b710361a10294480131377b1b00b163af8/src/jailer/src/env.rs). The reader bounds these private metadata reads to ten bytes before allocation, using the existing protected FD walker and second-pass identity verification. Unexpected locations remain unconsumed and refuse the inventory.

An absent PID file carries no exit evidence. An accepted file also carries no liveness evidence: the reader never consults `/proc` for that PID, signals it, adopts its process identity, or releases a hold. Interrupted publication is not reclassified as successful cleanup. Original prepared/launched identities and boot bindings remain required independently.

## Validation

Source `de415d3` adds canonical-format, wrong-PID, oversized/empty, mode and foreign-group refusal cases; a positive historical helper GID61002 case runs under the root inspector. Existing optional absence remains accepted without an exit claim. Linux ARM64 static compilation and Linux vet passed. Root-owned Linux execution passed `TestRebootInventoryJailerPIDContext` and `TestRebootInventoryReadsRealProtectedOldBootFiles` (0.01s each), including historical GID61002 acceptance and malformed/foreign provenance refusals. Evidence: `/Users/cristian/.local/share/agents-cloud-reboot-pid-de415d3-oq3kxaj8/result.json`; binary SHA256 `3e67f45115aaa366f0de5d447f9913b7f730f20406b568494905613f552fe85d`. Original containers were preserved and the owned test container removed. The next actual retained-root diagnostic remains pending; no complete actual inventory is claimed.

Private evidence remains outside the repository: the four-jail metadata capture SHA256 is `3f043984dc1b2add36352f2b8ce261fd50e8973d7343eb1134524ab9ad5d00e5`, and the eight prepared/launched records capture SHA256 is `5cc48529065180d1d3dede9bb05edb90cedbc326e5830a98a9ef7af3e6e2e5b9`. Raw receipt hashes were checked before comparing the four PID values. No raw private receipts or runtime output are committed.
