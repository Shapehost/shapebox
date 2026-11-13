# Owned terminal gateway crash — 13 November 2026

Status: bounded owned-gateway crash qualification passed; PR #59 is ready for final review on `codex/terminal-gateway-crash`, based on merged [PR #58](https://github.com/ccycv/agents-cloud/pull/58), commit `8dff071`. Revision `a7d4c23d4bfe565e2b70dfcdbfe556fc19c8d0fe` was reviewed with no blocking findings. Actual run `43a8f849982d` passed in 467.449944 seconds with cleanup verified and 430 matching source hashes. The [terminal end-state report](m3-terminal-end-state-2026-11-13.md) records prior combined browser/runtime acceptance separately.

## Exact scope

The lab fixture will kill only its exact owned control-plane process through its retained `Popen.kill()` handle, then restart that disposable control plane. The target condition is input sent by the client without a received acknowledgement. This does not prove that the server or helper was deterministically executing the input at the instant of the crash.

Recovery must use the original authenticated session, terminal identity, guest epoch and exact input sequence and bytes. It must show one marker side effect or an explicit UNKNOWN outcome without an automatic replacement command, new sequence or shell. A missing reply must never be presented as proof that input did not execute. Check durable metadata and guest shell identity separately from the restarted gateway process.

## Evidence requirements and remaining boundaries

Record the owned old/new control-plane process identities, source hashes, original and recovered terminal/epoch, exact retry decision, marker count or explicit uncertainty, current authorization and final cleanup. Preserve any failed attempts. Parent application/service/firewall observation is root-owned and must be reported only when collected.

This qualifier does not cover node-relay, helper or guest-agent crashes, deterministic server/helper in-flight interruption, distributed gateway ownership, browser absolute-lifetime expiry, native IME or latency guarantees. Full M0–M7 acceptance remains open. Root is the sole remote executor; the Go client and Python fixture workers only prepare source.

## Source validation and actual invocation

Two Go race tests passed in 1.009 seconds; vet and the lab-client build passed. Five Python tests and three invalid-flag configurations passed. All 430 source hashes matched the lab snapshot.

With PostgreSQL environment loaded from its protected file, the actual command is:

```sh
python3 /opt/agents-cloud-lab/terminal-end-state-source/scripts/lab/service_split_smoke.py --linux-product-candidate /var/lib/agents-cloud/linux-images/candidate-HNV89aZ3 --terminal-gateway-crash
```

The crash scenario uses a 600-second shell idle limit, 900-second absolute lifetime and a 12-minute client bound. After two guest boots and marker setup, it includes a bounded 65-second attachment-lease wait. These values support the crash scenario; they are not new production defaults or proof of browser lifetime behavior. The actual run passed with the outcome recorded below.

## Actual bounded result

Run `43a8f849982d` passed in 467.449944 seconds. The fixture killed its owned control-plane PID 51279 with SIGKILL (exit status -9) and restarted PID 51866 with the same configuration. Node/helper process identities, guest boot identities and peer data were preserved. The attachment-lease wait lasted 65.00008258 seconds.

Gateway recovery reported `exactly_once`: exact replay occurred once, the marker existed exactly once, and the same shell and epoch survived without a replacement shell. Old-incarnation access after cold restart was denied. All 33 execs passed; package and root/data state survived cold restart, both guests were deleted, reservations were released and cleanup was verified.

The parent comparison covers 14:45:41.985284–14:54:28.993063 UTC and records unchanged current containers, services and firewall. This is a lab-client qualification, not browser crash acceptance. It does not establish deterministic server/helper in-flight interruption or the runtime UNKNOWN recovery branch; that branch was not the observed outcome.

Next is a separately owned node-relay crash qualifier. Helper and guest-agent crashes, broader failure matrices and full M0–M7 acceptance remain open.
