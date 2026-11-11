# Concurrent networked runtime verification — 11 November 2026

Final [run service-split-d8c326387dbc](evidence/m2-concurrent-networked-runtime/service-split-d8c326387dbc.json) passed with verified cleanup and all 249 [source hashes](evidence/m2-concurrent-networked-runtime/tested-source-sha256.json) matching. Two persistent restricted-network guests ran concurrently as UIDs 200000 and 200001 at guest addresses ending .6/.10. This qualifies the bounded fixed-profile fleet, not full M2 or M0 completion.

## Verified product-path scope

The receipt confirms two running guests, denial of a third admission, inter-VM access denial, cold-restart data persistence, and preservation of the peer PID/network/data. Node-agent restart preserved the peer. Both machines deleted successfully. Helper shutdown cleaned two active children, and helper restart did not resurrect them. All named assertions passed, including exact resource cleanup.

Network proof covers DNS, HTTP and TCP443 reachability, counter-backed restricted egress and isolation, including IPv4-specific MAC-spoof drops. TCP443 is not a TLS handshake/certificate check; HTTPS qualification remains separate.

Each guest remains one vCPU, 256 MiB RAM plus 512 MiB overhead, 256 MiB disk plus 512 MiB headroom. Root runtime_capacity provides aggregate budgets and unique monotonic UID/GID allocation; networks use unique durable 32-slot allocation. Historical records are bounded at 1,024 without GC. Unknown ownership fails closed; legacy no-NIC semantics remain supported. See [architecture](../architecture/concurrent-networked-runtime.md).

## Final revision and validation

[Recorded validation commands and results](evidence/m2-concurrent-networked-runtime/validation.txt) preserve the exact test, vet, build and harness invocations.

The final source differs from failed full run 5 only in `scripts/lab/managed_smoke.py`. Go source and binaries are unchanged from its passing affected tests, vet and four builds. Machines race passed in 34.920 seconds; hostruntime/helper tests also passed. Python compilation and the complete final harness passed after the fixture correction.

Serial evidence from the failed peer reproduction showed PID 1 exiting with status 0 around 23 seconds followed by kernel panic. Why ash wait ended remains unproven. The fixture now execs BusyBox init with `::once:guest-agent`, without automatic agent restart or an artificial 300-second lifetime. Diagnostic cf324a78b19e passed the original peer command and same-guest follow-up while the cgroup stayed alive; the final full run then passed. This fixture failure is not attributed to network policy.

## Retained attempts and review fixes

| Stage | Outcome and evidence boundary |
| --- | --- |
| Initial tests | Machines fixture used 640 MiB versus 768 required; network fixtures lacked protected path provisioning. Migrations 25.172 s/nodeclient 9.110 s/localhelper 6.325 s/HTTP 5.346 s/serviceinstall 1.057 s passed. Corrected affected machines 38.889 s/hostruntime 9.272 s, vet and four builds passed. |
| `7a78dfe13ec7` | First fleet guest failed to reach running; cleanup passed. |
| Later review | Corrected interface-name character validation; added clean-failed-start proof; rechecked legacy state under reacquired base lock with regression coverage. Earlier runs do not validate those later revisions. |
| `1638017602e3` | First fleet running wait failed; cleanup passed. |
| Diagnostic `bd7eee7a2f0a` | Invalid broadcast spoof-IP target corrected to valid next-slot host IP with all-slot tests. Cleanup passed. |
| Diagnostic `9e6630184f65` | First guest network checks passed; second guest preflight refused recovery. Cleanup passed. |
| Diagnostic `fe01a592979e` | Localized owned-interface identity refusal: address output lacked ifalias. Added separate link metadata observation. |
| Diagnostic `fa09405450d3` | Spoof-MAC counter failed; cleanup passed. Pinning TAP MAC was added to remove an ARP dependency, not establish a proven root cause. |
| Diagnostic `6500` | BusyBox did not support ip-neigh replacement; switched to validated permanent ARP through BusyBox arp. |
| Diagnostic `719127b91edb` | Both live guests, UIDs 200000 and 200001, passed the then-implemented flags/counters; fleet Close returned nil and cleanup passed. Later review invalidated the generic MAC counter as robust IPv4-spoof proof; see correction below. |
| Full run `1f9624831775` | Both startup spoof-MAC probes failed execution with counter 0→0; cleanup passed; 249 hashes bind failed revision. That revision did not qualify the full product path. |


Additional history: full run 1427e010f34b passed both strengthened startups but failed the peer command with incomplete-frame closure; cleanup passed and 249 hashes bind that failed revision. The observed PID 1 exit explains the connection loss, without proving why the original wait ended. Final d8c326387dbc supersedes that fixture revision, not its retained evidence.

Earlier generic MAC-drop counts could include unsolicited IPv6 traffic and did not establish robust IPv4 MAC-spoof proof. The final policy/probe uses the IPv4-specific counter; earlier generic-counter diagnostic passes are not relabeled as equivalent evidence.

## Parent comparison and remaining product gates

The fresh [parent comparison](evidence/m2-concurrent-networked-runtime/parent-observation.json), 09:15→10:36, preserved containers, services and firewall. No parent application writes were performed. Older historical-baseline differences remain separately recorded; this does not claim their restoration.

Next deliver the project machine user path: eligible template discovery, lifecycle controls, honest observed state/operation progress and replay-safe real-browser workflows. Broader resource profiles, two-host scheduling, guest access/terminal/files/desktop, retention, TLS probing and original M0/M1/M3–M7 gates remain open.
