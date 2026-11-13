# Owned terminal gateway crash — 13 November 2026

Status: source validation passed; actual qualification is running on `codex/terminal-gateway-crash`, based on merged [PR #58](https://github.com/ccycv/agents-cloud/pull/58), commit `8dff071`. Revision `a7d4c23d4bfe565e2b70dfcdbfe556fc19c8d0fe` was reviewed with no blocking findings. No actual crash-qualification result is claimed yet. The [terminal end-state report](m3-terminal-end-state-2026-11-13.md) records prior combined browser/runtime acceptance separately.

## Exact scope

The lab fixture will kill only its exact owned control-plane process through its retained `Popen.kill()` handle, then restart that disposable control plane. The target condition is input sent by the client without a received acknowledgement. This does not prove that the server or helper was deterministically executing the input at the instant of the crash.

Recovery must use the original authenticated session, terminal identity, guest epoch and exact input sequence and bytes. It must show one marker side effect or an explicit UNKNOWN outcome without an automatic replacement command, new sequence or shell. A missing reply must never be presented as proof that input did not execute. Check durable metadata and guest shell identity separately from the restarted gateway process.

## Acceptance still required

Record the owned old/new control-plane process identities, source hashes, original and recovered terminal/epoch, exact retry decision, marker count or explicit uncertainty, current authorization and final cleanup. Preserve any failed attempts. Parent application/service/firewall observation is root-owned and must be reported only when collected.

This qualifier does not cover node-relay, helper or guest-agent crashes, deterministic server/helper in-flight interruption, distributed gateway ownership, browser absolute-lifetime expiry, native IME or latency guarantees. Full M0–M7 acceptance remains open. Root is the sole remote executor; the Go client and Python fixture workers only prepare source.

## Source validation and actual invocation

Two Go race tests passed in 1.009 seconds; vet and the lab-client build passed. Five Python tests and three invalid-flag configurations passed. All 430 source hashes matched the lab snapshot.

With PostgreSQL environment loaded from its protected file, the actual command is:

```sh
python3 /opt/agents-cloud-lab/terminal-end-state-source/scripts/lab/service_split_smoke.py --linux-product-candidate /var/lib/agents-cloud/linux-images/candidate-HNV89aZ3 --terminal-gateway-crash
```

The crash scenario uses a 600-second shell idle limit, 900-second absolute lifetime and a 12-minute client bound. After two guest boots and marker setup, it includes a bounded 65-second attachment-lease wait. These values support the crash scenario; they are not new production defaults or proof of browser lifetime behavior. The actual run is underway without a result or cleanup claim yet.
