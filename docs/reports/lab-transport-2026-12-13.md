# Lab upload and cleanup audit, 13 December 2026

S06 reviewed commit `04e4e17b282d939d9bf35ce720b098bcb0c0a9a8` offline.
**The release verifier rejected a truncated archive but left the partial file at
its final name.** The writer is external to this checkout. No host was contacted,
no pinned payload changed and no finding was closed.

## Where bytes enter the guest

The [release-N conventions and B.2](../runbooks/release-n-lab02-install.md)
inherit the [fresh-cycle conventions](../runbooks/m3-lab02-fresh-cycle.md).
`send` passes scripts on stdin to `qga.py`. File uploads use a separate
`$TOOLS/fresh-m0-02-33oqxraz/upload.py` (recorded SHA-256 prefix `e0832e63`).
`git ls-files '*upload*.py'` finds tests and a fake, with no production writer.
The historical [M5 driver](../../scripts/lab/m5_transition_chain.py) also
passes local and target paths to the external uploader.

- **B.2** uses [release-stage.sh](../../scripts/lab/m3_lab02_fresh/release-stage.sh)
  to create fresh root-only directories at mode `0700`. After six uploads,
  [release-verify.sh](../../scripts/lab/m5_lab02/release-verify.sh) checks names,
  file types and link counts, applies ownership and mode `0400`, then verifies
  hashes before bootstrap. Changing ownership here obscures an unexpected
  original owner. The verifier cannot guarantee private creation or atomic delivery.
- **D.1 and enrollment** use [install-stage.sh](../../scripts/lab/release_n_lab02_install/install-stage.sh)
  to create a private directory and later an empty `0600` ticket. The tool and
  public key are sealed after upload. [install-seal.sh](../../scripts/lab/release_n_lab02_install/install-seal.sh)
  checks the tool against a supplied digest and prints the public key digest.
  S05 owns this interface. The [November observation](m3-lab02-install-2026-11-18.md)
  recorded new uploads at `0666` and in-place truncation for a precreated ticket
  (LAB-18). The external writer was not inspected in this review.
- **SSH delivery** is a separate failure (TST-022). The [measurement retry](m4-generation-measurement-2026-11-14.md)
  succeeded with chunks, while the [allocation retry](m4-import-allocation-recovery-2026-11-14.md)
  ran the old harness after argument-size failure. Neither proves the current
  uploader handles interrupted or oversized transfers.

## Cleanup and prior evidence

- **LAB-13 and LAB-20.** The [debugger cleanup](networked-checkpoint-contracts-2026-11-15.md)
  removed both input archives after verification. The [M3 teardown](m3-lab02-fresh-teardown-2026-11-19.md)
  recorded all 21 archive moves. Its [independent observer](../../scripts/lab/m3_lab02_fresh/teardown-observe.sh)
  included the old install directory among the 19 absent paths. Step
  `10-archive-13` in the [recorded layout](../../internal/m3teardown/testdata/m3-layout-golden.json)
  moved that directory to `/opt/.agents-cloud-recovery-m3-20261118/install-tool`.
  The [subsequent purge](m3-lab02-secret-purge-2026-11-19.md) preserved the
  18 November anchors, still inventoried [on 6 December](m5-lab02-purge-l-w6-2026-12-06.md).
  The reports establish removal from the active path. They do not prove
  deletion or a mode change of the archived key. Preserve the archive pending
  a separately authorized inventory and retention decision.
- **LAB-12.** The [November install](m3-lab02-install-2026-11-18.md) reports
  70 unchanged other-account checks and the teardown records a configuration
  digest. L01 still needs current effective SSH policy for root, forwarding
  and other accounts on the candidate host.
- **LAB-57.** At the audited revision, [M3](../../internal/m3purge/fs_linux.go)
  and [M5](../../internal/m5purge/fs_linux.go) ignored errors while reading
  process descriptors and mappings. See the [subsequent correction](#lab-57-recheck-on-14-december).

## Lab02 evidence reconciliation on 14 December

The [19 November fresh installation](m3-lab02-fresh-install-2026-11-19.md)
reported a successful route-account step on lab02 with 70 unchanged
checks. The [archived installer](../../internal/m3teardown/testdata/install-20261119/m3_lab02_install.py#L262)
matched the reported SHA-256
`f18bcf15d4b5e99285828905e0e8aeb5ee35e16f96de31422f8275d7bf0188ee`.
It required unchanged effective settings for all other accounts including
root on two peers and checked the forwarding account on loopback.
This resolves LAB-12 for that installation. It establishes no absolute
root-login value and supplies no current candidate policy.

The [original XFS trial](fresh-m0-lab-02-2026-11-16.md) verified that
writes to a clone preserved the source. On 14 December the [kernel clone
trial](s26-clone-observer-2026-12-14.md#lab02-xfs-proof) confirmed the
lab02 data volume still supported reflinks. LAB-17 covers that filesystem.
The [installer](../../internal/installer/preflight.go#L444) remains read-only
and reports unverified storage. L01 still requires fresh evidence for both
the effective configuration and the selected storage.

## LAB-57 recheck on 14 December

At `5b1fc91294b8c639aa787eeddf6853ff710af007` both tools use the
[shared scanner](../../internal/purgeholders/scan_linux.go). It holds the
process directory open and checks its identity again after the scan. It
refuses a changed PID identity, any unreadable listing or mapping, and
descriptor stat errors except for a vanished descriptor (`ENOENT` or
`ESRCH`). A closed descriptor does not suppress the mapping check. A
missing descriptor directory or maps file requires confirmation that the
process vanished. An incomplete scan returns no partial list.

The [scanner tests](../../internal/purgeholders/scan_linux_test.go)
injected failures for all three reads, process exit, PID reuse and
an error after an earlier match. The [M3](../../internal/m3purge/holders_linux_test.go)
and [M5](../../internal/m5purge/holders_linux_test.go) fixtures injected
`EIO` after the first removal intent. Both refused before unlinking and
left all synthetic archive files intact. Existing descriptor, memory
mapping, mid-apply and successful removal checks also passed.

Go 1.27.3 built Linux ARM64 test binaries with CGO disabled. Each of
13 focused top-level tests passed twice in isolated Ubuntu 24.04
containers with networking disabled, read-only root, private tmpfs and
only CHOWN, FOWNER and DAC_OVERRIDE for fixture ownership. Both Linux
ARM64 and amd64 vet passed, as did the host path inventory guard.

The scan cannot exclude a new holder appearing after its last observation.
Preserve the operator's quiescence checks and require separately reviewed
builds and pins before any reuse. No historical binary, archived payload
or lab state changed. This source correction gives no teardown clearance.

## Offline checks and handoff

Eight existing tests passed under Python 3.12 with temporary roots and fakes.
Run from `scripts/lab` with `python3.12 -B -m unittest -v` and these selectors.

- `test_m3_lab02_fresh.RelocatedInstall`
- `test_m3_lab02_fresh.RelocatedRelease.test_stage_refuses_an_existing_directory`
- `test_m5_lab02_release_verify.RelocatedM5Release`

An additional offline probe reproduced the partial file. Run in the same
directory with Python 3.12. The fixture removes its temporary root on exit.

```python
from test_m5_lab02_release_verify import RelocatedM5Release
case = RelocatedM5Release()
case.setUp()
try:
    case.stage('v0.0.0-lab+m5.0123abcd')
    archive = case.files['tar.gz']
    case.write(archive, b'tar', 0o666)
    result = case.run_payload()
    assert result.returncode and 'FAILED' in result.stdout + result.stderr
    assert archive.read_bytes() == b'tar' and case.mode(archive) == 0o400
    assert not case.companion_calls()
finally:
    case.tearDown()
```

S06 should bring a reviewed uploader into source control and agree the
ticket handoff with S05 before changing pins. Test a bounded stream outside
argv into an exclusive `0600` temporary file under a verified root `0700`
directory. Check byte count, digest and descriptor identity before publishing
without replacement. Simulate short writes, interruption, a swapped inode,
owner changes and a preexisting destination. Failures must leave existing
inputs untouched and must never trigger execution of the previous harness.
