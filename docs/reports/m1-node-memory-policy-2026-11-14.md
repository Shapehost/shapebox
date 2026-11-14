# Node process memory policy — 14 November 2026

Source revision `c6e8fd3` adds an optional split-service installation policy with explicit node process memory limits, separate host reserve accounting, and typed runtime trust/capacity configuration. The [configuration guide](../node-memory-policy.md) describes the contract and its limits. Fresh managed v2 admission remains disabled.

## Source validation

At `c6e8fd3`, actual Linux root race tests passed for `internal/resourcepolicy` (1.010 s), `internal/installer` (1.196 s) and `internal/serviceinstall` (1.049 s). Vet and Linux builds of node-agent, control-plane and vmctl passed. Two Python memory-policy tests and seven generation-capture tests passed locally. Native focused service-install race checks passed (1.206 s); installer passed (1.220 s), and resource-policy tests passed from cache. These are separate from live systemd acceptance.

The initial Linux run failed the existing `TestForwardingPrivateReadBoundAndType`: its intended 0644 creation was masked to 0600 by the test shell's umask 077. Test-only `c6e8fd3` sets and checks the negative fixture permissions explicitly. The full Linux rerun passed under the same restrictive umask; production permission checks were not weakened. The failed log is retained separately.

Product source `db6d43e` and pure-policy `f6fb8e3` received specialist source review without blocking findings. Root review additionally required executable identity and before/after UID/GID checks inside the stable process observation, then reviewed the final permission-test fix. The source manifest contains 658 delivered files; pre-run comparison found zero mismatches.

## Scope and remaining gates

The lab mode is deliberately inventory-only. It validates the experimental 256 MiB node limit and zero swap against systemd and kernel cgroup files, plus node identity, and tests replay refusal after temporary drift of the owned leaf limit. It does not start a guest, publish compressed snapshots or qualify runtime capacity. The reserved system/helper/runtime quantities are explicit accounting values, not measured production requirements or helper/ancestor enforcement.

Typed runtime configuration and trust installation have source tests. The enrollment-to-runtime trust activation workflow and clean runtime-enabled fresh installation still need acceptance. OOM recovery, effective ancestor capacity, helper memory enforcement, generation-attested CP capacity limits, managed compressed restore, independent storage, second-host recovery and full M0–M7 remain open.

Evidence is retained in [the evidence directory](evidence/m1-node-memory-policy/). The first live run passed; no live rerun was needed.

## Live inventory-only service acceptance

Run `service-split-c06a32ba3305` passed in **12.735642 seconds** on the authorized `agents-cloud-m0-01` VM, UUID `7d884427-4524-4109-a73b-fc847229a72d`. Strict SSH host verification passed before access. The installed node binary SHA256 was `751ec2d7ba6b90b539c3fe675145f8c2dd3cae5628cb79cbf828a885778e136d`, built from the delivered `c6e8fd3` source.

Fresh apply and completed replay verified 268435456-byte memory.max and zero swap. Raising only the owned leaf to 512 MiB caused replay refusal. The fixture restored 256 MiB in `finally`, and subsequent replay passed with unchanged PID 14744/start ticks 966200. This demonstrates drift detection/readback, not an OOM stress test. The ordinary later service restart was intentional; identity and heartbeat sequence survived. Foreign-root refusal, protected inputs, exact peer UID rejection, TLS enrollment replay, missing client certificate rejection and revoked heartbeat HTTP403 also passed.

All 658 source hashes matched both before and after. Cleanup passed and removed the disposable node/helper services and installation state. PostgreSQL and the local object store remained active; the DATA directory remained root0700. Immediate parent before/after container inventory, running services and normalized firewall hash were identical. No VM reboot, parent application mutation, new provider resource or off-host test occurred. No fresh runtime trust activation or managed-v2 readiness is claimed.
