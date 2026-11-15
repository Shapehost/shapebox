# Abandoned cold preparation disposal — bounded installed acceptance

This increment follows the cold-recovery acceptance merged in PR #116. It adds explicit disposal of a cold attempt that has not launched, retaining the source checkpoint and logical machine charge until separate typed source cleanup. The full implementation goal and M5 remain in progress.

## Contract and review

Disposal binds an exact cold command and uses a dedicated short-lived grant. The helper writes a durable fence under the same ownership locks as cold preparation, verifies absence of launch/session/resource evidence, and removes only files and directories pinned by protected allocation records. An incomplete allocation without an inode receipt remains held; a launch marker remains uncertain even if no live process is visible.

A completed cold runtime wins the race. Review identified a publication gap when its target completion was durable but its source completion was missing. The helper now repairs only that exact source publication under disposal authority, without launching, fencing or removing the completed owner; the worker subsequently reports the completed result normally.

The control plane separately tracks target disk release, retaining the logical machine row and old-source debt. Typed source collection after disposal names the actual old source; it never fabricates a stopped cold runtime.

## Current validation

- Shared contract/grant native race checks and vet passed.
- Actual PostgreSQL tests passed for disposal/winner races, exact replay, unrelated reservation preservation, logical machine quota, target-only compute/disk release, final source cleanup, inventory, HTTP authorization/Origin/CSRF, and migration preservation.
- Focused native worker/client/HTTP race checks and 40 dashboard tests passed. Actual Linux root validation at aggregate `0aa3335` passed: hostruntime 54.101s, helper 2.530s, grants 1.084s, node 26.756s and serviceinstall 1.038s. All new disposal cases executed; opt-in RAM/reset tests were skipped. Final actual PostgreSQL disposal/completion race checks passed in 6.908s. Installed acceptance subsequently passed below.
- Four disposal fixture tests, seven existing refusal/cold tests and Python compilation passed.
- Fresh strict SSH verification reached the expected isolated VM UUID. Guest preflight at `2026-11-15T04:17:56.055772Z` found previous fixture resources absent, forwarding disabled, no network namespaces, local object storage active and the old quarantine preserved.

## Lab-only fault preflight

A temporary bounded unit verified a distinct mount namespace. The first preflight stopped before mounting because `PrivateMounts=yes` alone left a shared covering mount. Its failure log is retained. The corrected preflight made only the exact covering mount private inside a namespace held by a file descriptor, verified non-shared propagation, and bound an owned test file. The helper view changed while the host view remained unchanged. An `openat2` check using the product's resolution flags returned `EXDEV`; exact unmount restored the original view. The owned unit and test directory were removed.

The installed fixture will inject this mount-boundary fault only after an exact source claim is observed and before launch. It must observe an authenticated complete root clone, absent data clone/launch evidence, and a joined incomplete helper call before removing the fault and requesting disposal. Inotify close-write observation is not by itself a power-loss durability claim. No product fault hook or filesystem guard relaxation is used.

## Installed attempt 1 and separate maintenance

Run `service-split-312e13ac35b0` failed after the helper-only bind succeeded but before the fault watcher accepted its propagation state. Its original result remains `passed=false`, `cleanup_verified=false`, SHA-256 `03dda56074faa00dacd99b0bcd629f70671dee1d08a9341fd543e0ab73defd20`. The watcher retained the unresolved mount rather than treating the incomplete call as joined. Both services later stopped; their private namespace disappeared before inspection.

A separate cross-filesystem namespace preflight reproduced a shared bind when the fault file lived on rootfs and its destination on XFS. Making the destination covering mount private did not make the new bind private. The corrected harness pins the unique new mount ID and fault inode, makes only that leaf private, then verifies the same ID, private propagation and unchanged host view. The reproduced preflight passed exact unmount and `EXDEV` checks and removed its owned unit/directories. This supports the failure diagnosis without claiming that the vanished original namespace was inspected.

Read-only digest review also found that Python JSON reserialization can change field order from Go's canonical command bytes. The join now hashes the exact bounded, protected Go-written source claim bytes after semantic equality and stable file-pin checks. An archived valid cold command round trip through actual Go marshaling produced the same digest in Go and Python (`90279373599dcabcb32d2f69c6cce2bc428400d2dde5a32d903ce0cf27862210`). Six focused Python tests passed in 0.018s, including shared-leaf correction, mount replacement/duplicate/view refusal and reordered-input digest binding. This digest issue was caught in review, not observed as the first run's failure.

Separate typed maintenance disposed the target and collected the source with cleanup operation `40955129aff07d5321d6108be0b345b7`; both machines became deleted, the checkpoint retired and source debt was released. Teardown finished at 04:40:48 UTC; independent inspection at 04:41:07 found the owned fixture clean. Parent containers, services and firewall matched the baseline. The original failed result was not rewritten. Fresh installed acceptance subsequently passed below; the failed result remains unchanged.

## Accepted installed run

Run `service-split-67417638cfae` passed in **293.939816 seconds**, with normal cleanup, at reviewed harness `8d547552b3b510c99d8aa1ea3c23f991adcc57e7`. The product is unchanged from tested aggregate `0aa3335`; source manifest comparison permitted only the two fault-harness Python changes and verified reuse of all four binaries. All 1,180 source hashes and four binary hashes matched before and after execution.

The helper-only fault produced an authenticated 2 GiB root clone while the data clone and launch markers remained absent. The read-only lookup joined the incomplete cold call before the exact fault mount was removed. The original source remained unchanged. Disposal `ae01d827b954a767f7c2e9e6ba9cd21b` removed the recorded target, released target compute/disk charges, and retained source debt and logical machine count without rolling generation backward. Ordinary lifecycle and second-cold admission were refused. Separate source cleanup `58f8cff8cd2d8d02196843cf70d53ddb` collected the old source and released all remaining holds.

The private mount and namespace override were restored. Independent guest inspection at **04:48:25 UTC** verified the owned installation, account and run directories absent, no network namespaces, forwarding disabled, local object storage active and the old quarantine preserved. Current parent containers, services and normalized firewall matched the before-state. The owned local PostgreSQL container was removed and the original eight local containers preserved.

The [evidence index](evidence/m5-cold-preparation-disposal/index.json) preserves original accepted bytes (SHA-256 `fb42bd7e2ec39b5a654c4ea2a800fee98122f902024b1056b09e7739ef8508ba`), source/binary pins, tests, preflights, failed attempt and separate maintenance. `disposal-final-pg.log` records an initial command without the integration tag that ran no tests; only `disposal-final-pg-actual.log` supplies the final PostgreSQL integration proof.

This is bounded prelaunch disposal acceptance. It does not test an uncertain launched owner, corrupted RAM, off-host durability, or subsequent cold-owner Start/Suspend parity. CLI replay evidence covers cached admission plus fresh terminal reads, not an injected lost HTTP reply. Full M5 and the full build remain in progress.
