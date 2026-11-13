# Systemd-delegated runtime cgroups

Status: implementation and lab validation in progress. This addresses repeated loss of manually prepared root controller delegation after the isolated VM reboot. It does not establish reboot acceptance or production readiness yet.

The supported profile declares `cgroup_root: /sys/fs/cgroup/system.slice/agents-cloud-helper.service`. The helper unit requests `Delegate=cpu memory pids`. Planning accepts this exact future path before installation; actual startup verifies systemd delegation, effective controllers and its own cgroup membership. The helper moves only its own PID into its `supervisor` child, then enables controllers in its owned root and `smoke`/`persistent` children. It never moves unrelated processes or writes arbitrary host cgroup roots.

The helper creates each owned runtime leaf, writes and reads back its fixed CPU, memory and PID limits, then binds `Cmd.Start` atomically to the leaf using Go `SysProcAttr.UseCgroupFD` (`clone3`). The pinned jailer receives no cgroup flags. Unsupported `clone3` fails closed; there is no launch-then-move fallback.

This avoids the pinned jailer's recursive ancestor-controller writes: see [Firecracker v1.16.0 cgroup.rs](https://github.com/firecracker-microvm/firecracker/blob/v1.16.0/src/jailer/src/cgroup.rs#L353-L369) and [env.rs](https://github.com/firecracker-microvm/firecracker/blob/v1.16.0/src/jailer/src/env.rs#L174-L227), alongside [Go syscall Linux process attributes](https://go.dev/src/syscall/exec_linux.go). Jailer paths are derived from this verified delegation. Legacy standalone lab profiles remain separately scoped; they must not silently borrow authority from a running service. Enabling the new profile changes qualified identity and requires fresh qualification. Systemd owns unit-subtree lifecycle; the installer/fixture must not remove unrelated cgroups.

## Required acceptance

Run the complete owned fixture twice consecutively without manual root `cgroup.subtree_control` writes. Systemd may legitimately enable ancestor controllers while realizing delegation. The guarantee is no application or jailer writes to ancestors and unchanged outer VM CPU quota configuration, not equality of root `cgroup.subtree_control` contents. Each run must verify actual unit ControlGroup, an empty delegated root process list, effective cpu/memory/pids controllers, bounded guest resource enforcement, helper restart and clean runtime children before helper shutdown. Systemd may remove the empty unit subtree afterward. Keep failed attempts, exact source manifests and fresh parent observations. A test pass without reboot does not establish reboot recovery.

The lab fixture prepares images/profile before service apply and validates cgroups only after helper startup. It does not create or remove cgroup roots. Remaining M0 independent-host/off-host/Android-cycle gates and wider M1–M7 acceptance remain open.

Read-only verification on 13 November found four outer vCPUs, each with `cpu.max=100000 100000`; the domain/emulator cgroups have `max 100000`. This is not an aggregate one-core cap. Libvirt distinguishes per-vCPU `quota` from domain `global_quota` ([CPU tuning](https://libvirt.org/formatdomain.html#cpu-tuning)). This work preserves the existing configuration and makes no global-cap claim.
