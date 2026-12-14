# S13 interrupted create readback · 14 December 2026

Revision `1b2d6dfe1` changes the [read-only LW4 inspector](../../internal/createkill/absence.go)
and its [Linux fixtures](../../internal/createkill/absence_test.go). The
[database retry tests](s13-interrupted-create-delete-retry-2026-12-14.md)
cover the reservation transaction separately.

Before the change the inspector rejected a fresh owner workspace named
after the operation and treated the retained N3 kernel intent as unexpected.
It also accepted duplicate runtimes, a missing disk and an incomplete
reservation as successful creates in synthetic fixtures.

| Observation | Result after the change |
| --- | --- |
| Fresh owner ID equals the operation ID | The owner directory counts once. An extra route file still prevents success. |
| Prepared and launched records | The canonical records must validate and the launch must bind the prepared digest. Route owner, operation, network mode and command digest must agree. |
| Retained N3 kernel intent | Accepted with a matching operation, command, profile, mode, boot, helper, work directory and time ordering. A malformed, mismatched or orphan intent is mixed. Earlier creates without a kernel intent remain readable. |
| Disks | Both regular files in the jail must have their prepared lengths. |
| Runtime | The recorded launch must be the sole matching runtime and sole cgroup member. A different boot, reused PID, zombie or unreadable process leaves a mixed verdict. |
| Reservations | Both samples require one finite nonnegative whole count for each of vCPU, memory and disk. All three must increase for creation or equal the baseline for cleanup. |

## Local verification

Go 1.27.3 ran 37 top-level tests and 14 subtests three times each on
Linux ARM64 with no skips. The compiled package tests ran in a disposable
read-only container with networking disabled. Linux AMD64 vet also passed.

```sh
go test -count=3 -v ./internal/createkill
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./internal/createkill ./cmd/lab-create-kill
```

The fixtures exercise the [13 resource classes](../runbooks/lw4-create-kill-tool.md)
through simulated files and command output. The inspector samples aggregate
capacity and file lengths. These cannot establish a particular machine's
reservation or live inode ownership. The [installed run](../runbooks/lw4-create-family-kills.md)
still requires comparison with the uninterrupted reference, control-plane
state, actual kernel objects, cleanup and separate reboot evidence. No
installed actions ran and the trigger is unchanged.
