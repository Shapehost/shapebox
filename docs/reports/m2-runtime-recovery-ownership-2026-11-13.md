# Durable runtime recovery ownership — 13 November 2026

Status: bounded source and actual ownership-record validation passed on `codex/runtime-recovery-ownership`; final review and PR completion remain pending. This foundation precedes any recovery mutation; it is not helper-crash qualification.

## Ownership records

Before starting the jailer, persist a prepared record binding owned resource device/inode identities, disk sizes, runtime UID, profile and command identity, plus the owning helper boot/PID/start identity. After the child reaches API readiness, persist its PID/start-time and executable identity in a launched record before configuring the guest.

These records supply evidence for a later narrowly authorized cleanup/recovery API. Their presence alone must not authorize adoption or termination of a process, deletion of disks, release of reservations, or a new launch. Existing uncertain journals remain fail-closed. A partial or missing record does not prove absence of a runtime.

## Qualification boundaries

Validate durable ordering, exact identities, immutable replay, partial-write and crash boundaries, malformed or replaced resources, and legacy journal behavior. Actual evidence must bind the tested source and show records matching the owned live process/resources with final cleanup. The observed acceptance is recorded below.

The next recovery mutation must separately prove exclusive ownership and safe stopped/cleaned state before releasing capacity. Helper crash qualification, local disk snapshots, desktop/private previews, off-host durability and complete M0–M7 acceptance remain open. Root is the sole remote executor; no PID adoption or automatic recovery is introduced by this increment.

## Source validation

Revision `21ddcb9e88a4691109ca59809630dc733a2a6d85` received two peer reviews with no blocking findings. Race checks passed for hostruntime (5.573 seconds), localhelper (6.486 seconds), serviceinstall (1.040 seconds) and node-agent command (1.016 seconds). Vet and Linux node-agent, vmctl and control-plane builds, plus Darwin vmctl, passed. All 437 preflight source hashes matched.

An initial syntax error in a new test caused gofmt to fail and was corrected before validation. No actual run used the syntax-failing source. The actual candidate workflow passed as recorded below. It does not deliberately crash the helper and cannot qualify recovery mutation or helper-crash handling.

## Actual bounded result

Source `21ddcb9` passed run `4cfdd213e174` in 412.153746 seconds with verified cleanup, 437 matching source hashes and 31 successful execs. Three prepared/launched ownership pairs were checked live: two initial guests and one cold-start successor. Resource inode identities, disk sizes, host boot, helper PID/start time, VMM PID/start time/executable, jail, namespace, cgroup and network claim matched. The result retains the complete prepared and launched records.

Package and root/data persistence, peer preservation, normal lifecycle deletion, reservation release and unchanged source images passed. The parent comparison covers 16:12:17.427384–16:19:54.373178 UTC and records unchanged current containers, services and firewall.

No helper was deliberately crashed. No runtime adoption, recovery mutation or reservation release based solely on the new records was performed. Reservation release here came from the existing normal lifecycle cleanup. Next is an explicit dead-owner proof and guarded cleanup/recovery API, followed by actual helper-crash qualification; offline disk snapshots follow that recovery boundary. Full M0–M7 acceptance remains open.
