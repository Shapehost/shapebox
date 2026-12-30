# Startup writes from the signed helper on 30 December 2026

**Both signed helpers changed a fresh, drained workspace.** The first
start added `fleet/` and `qualification/`. The R2 helper preserved the
logical tree on subsequent starts, including after R1 initialized it.
Keep `helper_start_writes_state=true`. These results give no automatic
rollback or installed upgrade credit.

## Setup

This test used the [same two signed releases](upgrade-installed-pair-2026-12-30.md#release-inputs)
on two new Ubuntu 24.04 systemd guests with separate writable XFS
volumes. The [fixture observer](../../internal/serviceinstall/helper_start_ins01vm_linux_test.go)
was built at `a4b175a042fb37c374cac2cb88f4628095883a26`. The guest
owner independently checked both unit digests against the corresponding
release sources. The profile used restricted networking, the default
runtime shape, a qualification reserve and no resource envelope.

Only the helper ran. The control plane had stopped before either
fixture started. The guests had no enrolled node or tenant. A separate
test process in each guest verified the signed archives, rendered
helper settings and projected preflight files. The fixture owner
installed only those helper inputs and the verified binary. On the
second guest the owner changed the fixture unit and preflight after R1
stopped. The regular installer and upgrade writer did not run.

## Results

A separate directory walk and the Go workspace reader agreed at all
15 sample points. Both covered relative paths, modes, UIDs, GIDs and
file bytes. They excluded timestamps, inode numbers and unrelated
runtime state outside the workspace.

| Guest | Start | Executable | Before | Serving | Stopped |
| --- | --- | --- | --- | --- | --- |
| A | 1 | R2 | Empty | Initialized | Initialized |
| A | 2 | R2 | Initialized | Initialized | Initialized |
| B | 1 | R1 | Empty | Initialized | Initialized |
| B | 2 | R2 | Initialized | Initialized | Initialized |
| B | 3 | R2 | Initialized | Initialized | Initialized |

Each serving check confirmed the systemd invocation, executable and
held fleet lock. The node UID made two successful process-metrics
requests per start. Both requests checked the listener's peer
credentials against the helper PID. All five starts had distinct
invocations and no automatic restarts. Each main process exited
normally with status zero. Both helper sockets and the helper cgroup
were absent after each stop. The VMs powered off and their disposable
storage was removed.

An earlier attempt did not retain the main process exit record after
stop. It was excluded. The two measured guests held a systemd manager
reference to the unit through the exit check and matched the exited
PID to the running PID before releasing the reference.

| Evidence | SHA-256 |
| --- | --- |
| Empty workspace | `6dc190efa801f2d279145735a347c92cea2b30d14b55266d33f6bd6ee276f72b` |
| Initialized workspace | `3af50421fcca79bc1e1919256bbb8d0fb847f60f511f65d732fc5a8fce84fbcf` |
| R1 helper unit | `9c35c1fb9add441d51cbd955e16582dbf8642ddf58e7179ffc1d85794b93a587` |
| R2 helper unit | `b7b2133fef5461b4c1d8493227136075f97d97660a87e7c2b941ef05d5ccd9f1` |
| Observer executable | `344e8763f55d3d44ee01e935f93bce7dafc3403d6bfea2220ef1cfc52f787cd4` |
| Guest A result | `57723c1793cd5a427d9e68b970a0e9a5038c6ca17082c40437dccca451105d0a` |
| Guest B result | `93700a4269749df4cfd34524a354fc29f40113ac39184e9e3cd93a488a4cc58d` |

## Scope

The [procedure](../testing/upgrade-installed-helper.md#measure-helper-startup)
checks sampled states. It cannot rule out writes that were reversed
between samples. It does not cover a populated workspace, migration,
restart after a crash, service ownership across a live transition or a
different runtime profile. The signed declaration and the production
rollback refusal remain in effect.
