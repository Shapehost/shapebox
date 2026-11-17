# Fresh network attempt refused installer admission

The fresh witness `4b534e90c09725ac9d48abd60aaee859` reached a new guest attempt,
`service-split-9eb629ef99d4`, which failed during `vmctl service-plan` admission.
The guest report records failure after 5.127142 seconds and verified cleanup;
`managed_runtime_attempt` is empty. Its final control-plane summary contains zero
machines, checkpoints and machine/checkpoint/cold-source holds. No new workload,
checkpoint cycle or external network acceptance is credited.

Unlike the preceding incomplete controller run, this attempt retains explicit
terminal evidence. The operator supervisor PID 886 recorded controller PID 888
exiting 1 at 2026-11-17 07:38:46.990582 UTC. Launcher QGA 29617 also exited 1.
These operator wrappers are separate from the product code. The guest report
SHA256 is `3b4da7cd617203be0dd17e3907d47c18c7c97cffe92be41978e484cb0e11de4e`.
The [sanitized receipt](evidence/network-4b53-preflight/result.json) preserves
terminal and diagnostic hashes without credentials or raw logs.

The original command reported:

```
apply planning requires passed preflight, node config and systemd-safe data path
```

The original preflight snapshot was not retained. A subsequent explicit installer
preflight at 07:42:18.500417678 UTC returned `NeedsReboot`, with
`kernel.reboot_required` as its only non-observational finding. The diagnostic
wrapper QGA 29765 exited 0 while preserving the installer CLI exit 1. The guest was
running kernel `6.8.0-147-generic`; the fresh marker diagnostic named pending
`linux-image-6.8.0-149-generic` and `linux-base`. This is a confirmed sufficient
admission blocker in the later observation, not a reconstructed original-time
snapshot or proof that no other condition existed at the original failure.

At delivered product source `e6c21ba`, the installer checks
`/var/run/reboot-required` and marks the snapshot `NeedsReboot`; apply planning
requires `PreflightPassed`. The observed refusal is consistent with this guard.
The later diagnostic also confirmed clock synchronization, accessible KVM,
CPU virtualization, XFS and 98,888,298,496 bytes available. The mount diagnostic
reported read-write storage. Read-only preflight expressly did not qualify
reflink behavior, VM boot, isolation, networking or readiness.

No guard bypass, retry or reboot is credited by this report. The earlier endpoint
retirement and sequence 0 activation remain valid historical observations in the
[separate retirement report](network-7d0-retirement-2026-11-17.md); they do not
make this failed attempt pass. A scoped prerequisite resolution and a fresh
admission check are required before any newly reviewed workload attempt. No new
parent-app comparison is claimed here.

Private evidence remains in `agents-cloud-network-run-4b534e90`, including
`guest-result.json`, `controller-exit.json`, `launcher/terminal.json`,
`installer-preflight` and `preflight-diagnostics`. Documentation validation
re-read those retained receipts, checked terminal codes, empty runtime attempt,
zero control-plane counts and the later diagnostic findings. No remote action
was performed while preparing this report.
