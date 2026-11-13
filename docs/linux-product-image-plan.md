# Minimal Linux product image and trusted resource profiles

Status: the bounded base-profile implementation, single-guest Ubuntu lifecycle and two-build byte reproducibility are verified in the [acceptance report](reports/m2-qualified-linux-base-2026-11-13.md). Two concurrent Ubuntu peers also passed source-bound lifecycle, isolation and cleanup acceptance. The design sections below preserve the original proposal; desktop, mixed-image registry and full milestone gates remain open.

## Distribution and reproducible inputs

The source plan requires `linux-minimal` and `linux-desktop` with a versioned kernel, ext4 root/data, init/systemd and guest agent; Ubuntu 24.04 is mandated for the first host, not explicitly for guests. Propose Ubuntu 24.04 minimal for the first product guest because the existing Android builder already establishes signed Ubuntu bootstrap inputs and it supports a later systemd/Xfce desktop. Debian is viable but introduces another distribution input; Alpine introduces different libc/package behavior without addressing current runtime resource limits.

Include systemd, udev, apt, CA certificates, guest networking/DNS, basic diagnostics and the pinned static guest agent. Exclude Docker, Android, cloud agents and desktop packages initially. Installed packages and dpkg state persist on writable root; `/data` is a distinct persistent ext4 disk. Container-layer placement needs its own documented policy when containers are introduced.

Require a signed-metadata-verified immutable base digest, fixed repository snapshot and package versions, exact kernel/agent hashes and package inventory. A moving apt repository does not establish reproducibility. Record deterministic filesystem inputs and compare a second build before claiming byte-identical images; UUIDs, timestamps and package-generated state must be controlled or differences explicitly documented.

## Candidate resource shape

Propose one vCPU, 1,024 MiB guest memory plus 512 MiB host overhead, a 2,048 MiB root disk and 1,024 MiB data disk, with separately declared snapshot/clone headroom. These are candidate budgets, not measured minimums. The host VMM cgroup PID/thread limit is 64; it is not a limit on guest systemd or package processes. Retain the pinned guest kernel initially, subject to actual boot and package-workload qualification. Restricted networking must support the selected repository transport and prove TLS where HTTPS is claimed.

## Original source-change plan

- `internal/hostruntime/profile.go` currently caps artifact reads at 512 MiB. Introduce artifact-kind-specific limits and bounded streaming hashes for larger images.
- `internal/hostruntime/persistent_linux.go` caps combined disks and individual retained image reads at 256 MiB, configures one vCPU/256 MiB guest RAM and checks fixed memory/disk headroom. Derive all these values from the same trusted immutable profile, including cold restart validation.
- `internal/hostruntime/fleet.go` uses count-based 768 MiB reservations. Sum durable per-owner resource shapes for mixed profiles, while retaining disk reservations after stop and excluding the qualification reserve from tenant capacity.
- Use the delegated-cgroup implementation's helper-owned leaf limits and atomic placement. Do not restore jailer cgroup flags or ancestor writes.
- `internal/machines/command.go` already carries template resources and reservation totals. Bind them to an exact approved profile/artifact-size tuple at control-plane admission and local execution; permissive numeric ranges alone do not authorize arbitrary combinations.

Start with a small root-owned profile registry: the existing lab shape and one Ubuntu candidate. Version resource identity, artifact digests/logical sizes and supported capabilities together. Commands, grants, durable journals and receipts must agree. Old journals need explicit compatibility handling; enabling a new registry must not silently reinterpret old reservations. BusyBox qualification is not Ubuntu qualification.

## Implementation order and acceptance

1. Implement profile validation, exact resource matching, durable mixed-profile accounting and restart compatibility with focused tests. No image download is needed for these unit contracts.
2. Add a bounded reproducible image builder with locked inputs, provenance and independent output directory; retain the known-working lab artifacts.
3. Qualify the candidate through installed services and register its exact artifact policy. Do not promote it merely because it compiles or boots once.
4. Through authenticated exec, install a pinned small package, execute it and write distinct root/data markers. Stop and cold-start to a new boot/incarnation; verify the package and both markers persist.
5. Repeat with a second guest, prove isolation and unchanged immutable source hashes, reject capacity/headroom/profile mismatches before launch, then delete and verify cleanup.
6. Rebuild from identical inputs and report measured reproducibility and image/runtime resource use.

After that bounded product-image acceptance, implement guest-mediated file transfer and persistent PTY access. Desktop/private previews, independent-host qualification, off-host snapshot recovery, Android cycles and full M0–M7 acceptance remain open. No purchases or deployment authorization is inferred by this plan.

## Smallest first implementation boundary

Keep one active artifact tuple per qualified node. The present host-generation and qualification contracts bind one tuple; a registry alone must not authorize multiple unqualified images. First register the existing lab shape, carry its immutable profile digest in a new command/template version, match reservations exactly and replace count-based local accounting with durable resource sums. Exercise another shape synthetically before enabling Ubuntu.

The helper should construct a typed start specification only after command/grant validation and registry matching. It must contain operation and command identity, profile digest, resource shape and network mode. Local journals retain immutable profile/resource values for historical accounting even if a registry entry is removed. Removal may block new execution but must not lose reservations or prevent owned cleanup. Old commands keep explicit legacy interpretation and unchanged hashes; cold restart preserves shape and resizing remains unsupported.

Acceptance must reject mismatches before allocation, prevent overflow/concurrent over-admission, release compute only on verified stop, retain disk/headroom until deletion, preserve uncertain ownership reservations and keep qualification maintenance capacity separate. The existing image must complete actual lifecycle acceptance through this path before new-image credit. Two proposed Ubuntu guests require a separately approved and enforced tenant budget sufficient for both 1,536 MiB reservations; the current 1,536 MiB total tenant budget is insufficient.

## First implementation boundary — 13 November 2026

The [trusted runtime-profile increment](reports/m2-trusted-runtime-profiles-2026-11-13.md) is merged as PR #47. It permits actual execution only for the existing qualified legacy shape, preserves historical omitted-field encoding and binds explicit shapes into runtime ownership/accounting. Candidate registration is not admission or qualification. No mutable registry, new image or multiple artifact tuple is enabled. The later Ubuntu increment now has a signed-input builder, two byte-identical builds on the pinned lab toolchain, and successful single-guest package/cold-restart acceptance. Two concurrent Ubuntu peers subsequently passed; see the current acceptance report.
