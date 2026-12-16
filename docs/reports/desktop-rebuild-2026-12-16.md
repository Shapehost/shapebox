# Linux guest images, 16 December 2026

The [agent review](m2-image-review-2026-12-16.md) found that the previous
images contained an older agent. M2-02 remains open. This build uses
`099cfea86a52a515d07a9c2e60eaacddbbc9894c` on lab02 with kernel
`6.8.0-155-generic`. The two Linux amd64 format 4 archives built with
Go 1.27.3 matched at SHA-256
`a0d3596f40858b3aa12c26033bad0fba0a73458e9649ed35453768eec35fdb84`.
Both Ed25519 signatures verified over the [release domain and manifest](../../internal/release/archive.go).
The first manual check omitted the domain prefix and was rejected.
Independent reads matched all 17 regular files per archive against the
signed names, modes, sizes and digests. The 7,952,131-byte guest agent
matched `5214cae0ba696b202422da2e9e34975384a8b8d9f57d165defe4036bf96beb7c`.
These signatures use a disposable lab key.

## First minimal build

The parent had 123,366,940,672 bytes available immediately before lab02
started. The full capacity check refused. Excluding only future growth
of the powered-off lab01 under the six-hour exception left 69,364,555,776
bytes projected free. The first guest preflight stopped before staging.
The next passed with the guest clock synchronized. The staged build tools
matched the selected revision. Only staging paths changed in admission.

At 09:04:22 UTC the first minimal build exited successfully with the
network rebind profile. The [verifier record](evidence/desktop-rebuild-2026-12-16/check-m.txt)
for `candidate-u9YLNuHQ` confirms the embedded agent, signed Ubuntu
snapshot, file stream service and disk sizes. Compared with [15 December](desktop-rebuild-2026-12-15.md#candidate-evidence),
the root digest changed and the data digest stayed the same. A single
build cannot establish reproducibility. The candidate is unqualified.

## Agent comparison after the acceptance changes

At `07ba3d795af42322325a3ce9be2a5b31576f2674` the
[agent build command](m2-image-review-2026-12-16.md#source-checks)
using Go 1.27.3 and GOAMD64 v1 produced the same size and SHA-256
as the signed input above. A byte comparison with the agent staged
for the replacement Android build passed. This covers the agent only.

## First desktop build

At 09:30:08 UTC the monitor observed a successful exit for
`candidate-SDjdN59j`. The [desktop verification record](evidence/desktop-rebuild-2026-12-16/check-a.txt)
confirms the embedded agent, enabled file stream service, 15 retained
APT indexes and checksum list. The 4 GiB root digest changed from
[15 December](evidence/desktop-rebuild-2026-12-15/check-a.txt).
The 1 GiB data digest matched. This first check covers image contents
only. No desktop session or guest workload ran.

## Second minimal build

At 09:36:33 UTC the monitor observed a successful exit for
`candidate-csNuiDcw`. Its [verification record](evidence/desktop-rebuild-2026-12-16/check-n.txt)
and the first minimal record report the same root and data digests.
Each candidate passed its own checksum and embedded agent checks.
