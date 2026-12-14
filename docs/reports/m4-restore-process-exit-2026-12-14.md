# Restore after a partial data write on 14 December 2026

**Both loopback stores passed.** The [paired process contract](../../internal/snapshotstore/paired_process_integration_test.go)
at `219756e33b39dee851fc20e046b484f97bb92519` extends the
[publication exit rehearsal](local-storage-recovery-2026-12-13.md#paired-disks-after-process-death-on-14-december)
to the receiving process. The test used Go 1.27.3 on one ARM64 Mac.

| Local provider | Execution | v1 runs | v2 runs | Publication exits | Restore exits |
| --- | --- | ---: | ---: | ---: | ---: |
| MinIO RELEASE.2025-10-15T17-29-55Z | macOS ARM64 race-enabled client, Darwin AMD64 server | 3 | 3 | 18 | 6 |
| SeaweedFS 4.53 | Linux ARM64 container with loopback only | 3 | 3 | 18 | 6 |

Each case used a root with a zero extent and a nonzero tail, and a
compressible data disk. Three client processes exited with status 73,
each after the store accepted a different object. No manifest was visible
after either of the first two exits. A new process retried publication
against the verified manifest digest and left three objects.

The parent closed the publishing client and deleted the source directory.
A restore child wrote the root and half of the first data write to real
scratch files. It exited with status 74 before returning the write result.
The parent verified the complete root digest and a nonempty, incomplete
data prefix against the synthetic input pattern. It kept the interrupted
pair separate while another child restored into new, prefilled files.
Both final sizes and digests, the publication ID, format and manifest
digest matched. Neither interrupted file changed. Three objects remained
before contract cleanup.

To repeat on a [disposable loopback provider](../testing/s3-contract-suite.md#loopback-mode-default),
check for six passing format cases and no skips. The Linux run used a
cross-compiled test binary without the race detector.

```sh
go test -tags integration -race -v -count=3 \
  -run '^TestContractPairedProcessLoss$' ./internal/snapshotstore
```

The test deliberately writes a prefix and exits. It proves retry from a
fresh destination. It does not test physical power loss, automatic cleanup
of interrupted scratch, guest boot or independent hardware. M4-02 and
[SNP-04](../security/findings-register.md#snp-04) still need installed
second-host recovery with the source unavailable. Beta snapshot capture
remains limited to the paired disks of a cleanly stopped machine on its
source host.
