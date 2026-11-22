# Reserved full qualification lane

This is opt-in, configured only by the root-owned helper configuration:

```json
"qualification_reserve": {"vcpus":1,"memory_mib":768,"disk_mib":768}
```

Fleet capacity/trust and a restricted-network pinned smoke profile are required.
The reserve is separate from unchanged tenant limits. Every new tenant admission
includes one extra CPU/RAM/disk reservation even while the lane is idle; each
qualification checks real MemAvailable and writable XFS free space again. The
combined vCPU entitlement must fit runtime.NumCPU. This does not bypass or raise
an outer VM/host CPU cap and is not a claim of dedicated physical CPU capacity.
The existing conservative host headroom checks remain in force. The lane also
bounds artifact staging plus worst-case journal allowance within its disk reserve.

The fleet owns its original workspace lock throughout opt-in service lifetime,
including when no tenants run. Legacy smoke/persistent callers cannot acquire
that workspace. Qualification owns a protected `qualification` child workspace,
uses the original reserved smoke UID/GID (required distinct from tenant ranges and
helper peer identity), and produces an honest new workspace/profile generation.
The helper uses that same actual profile for generation observation, Run, Lookup,
and Fence. Tenant profile hashes are unchanged. Existing pinned artifacts and
fresh installer policy checks still apply; the changed generation requires full
new qualification. No old lease is extended locally.

The complete Linux smoke runner still clones both pinned images, exercises block
storage, jailer/cgroups/seccomp, guest protocol, and every restricted network
probe, then verifies cleanup and source images. It uses the fleet's owned network
allocator and stronger IPv4-MAC/inter-VM proof instead of the incompatible legacy
fixed-subnet network setup. Qualification namespaces are explicitly
`ac-qualification-<operation>`, while tenants retain `ac-persistent-<operation>`.
Unowned forwarding rules/routes still fail closed. Smoke cgroups remain separate
from persistent tenant cgroups.

A short fleet critical section reserves maintenance activity; the 90-second
smoke and fence work run outside the fleet mutex. Stop/delete may continue.
Owner shutdown cancels maintenance and waits for its bounded cleanup before
releasing the legacy workspace lease. Both Run and Fence participate in this
join. Unfinished journals, retained work trees, qualification namespaces,
unreleased qualification pool claims, and unexpected smoke cgroups block fresh
qualification/admission. They do not prevent helper startup and tenant cleanup.
No PID, unknown table, or orphaned workload is adopted or deleted by this path.

Transitioning to lane mode first rejects incomplete legacy smoke history.
Completed legacy receipts remain readable for explicit qualification recovery;
Run refuses to relaunch their IDs under the new generation, and Fence refuses to
replace completed legacy evidence. Previously fenced legacy IDs remain fenced.
Use explicit recovery before switching an outstanding old-profile qualification.
The lane's own uncertain state requires operator recovery; a restart never erases
or reinterprets it as success. Pool and journal retention remain bounded: settled, unreferenced lane operations and their released pool claims are pruned before each run (docs/qualification-history-retention.md).
